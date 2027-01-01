"""ZeroTrustGuard orchestrator + FastAPI dependency and ASGI middleware.

Pipeline: Ingress sanitization -> handler/LLM -> tool firewall -> egress DLP.
Any stage raising a SecurityPolicyViolation blocks the request (403).
"""
from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware

from .audit_logger import AuditLogger
from .exceptions import SecurityPolicyViolation
from .rbac_tools import ZeroTrustToolExecutor
from .sanitizer import EgressSanitizer, IngressSanitizer
from .schemas import SecurityContext

ROLE_TOOLS: dict[str, list[str]] = {
    "guest": ["get_order_status"],
    "user": ["get_order_status"],
    "admin": ["get_order_status", "issue_full_refund"],
}


class ZeroTrustGuard:
    """Coordinates ingress, tool firewall, and egress with audit logging."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        ingress: IngressSanitizer | None = None,
        egress: EgressSanitizer | None = None,
        executor: ZeroTrustToolExecutor | None = None,
    ):
        self.audit_logger = audit_logger or AuditLogger()
        self.ingress = ingress or IngressSanitizer()
        self.egress = egress or EgressSanitizer()
        self.executor = executor or ZeroTrustToolExecutor(self.audit_logger)

    # -- stages -----------------------------------------------------------
    def process_input(self, text: str, context: SecurityContext) -> str:
        """Returns nonce-wrapped untrusted input, or raises PromptInjectionDetected."""
        result = self.ingress.inspect(text)
        self.audit_logger.log_event(
            stage="ingress", action="allow" if result.allowed else "block",
            reason=result.reason, context=context,
            details={"matched_patterns": result.matched_patterns,
                     "risk_score": result.risk_score})
        if not result.allowed or result.sanitized_text is None:
            from .exceptions import PromptInjectionDetected
            raise PromptInjectionDetected(result.reason, reason=result.reason)
        return result.sanitized_text

    def process_output(self, text: str, context: SecurityContext) -> str:
        """Returns text unchanged if clean, or raises DataLeakageDetected."""
        result = self.egress.inspect(text)
        self.audit_logger.log_event(
            stage="egress", action="allow" if result.allowed else "block",
            reason=result.reason, context=context,
            details={"matched_patterns": result.matched_patterns,
                     "risk_score": result.risk_score})
        if not result.allowed:
            from .exceptions import DataLeakageDetected
            raise DataLeakageDetected(result.reason, reason=result.reason)
        return text

    def execute_tool(self, tool_name: str, context: SecurityContext, **kwargs: Any) -> Any:
        return self.executor.execute(tool_name, context, **kwargs)

    async def run(
        self,
        handler: Callable[[str, SecurityContext], Awaitable[Any] | Any],
        user_input: str,
        context: SecurityContext,
    ) -> Any:
        """Full pipeline: Ingress -> handler (LLM; may call guarded tools) -> Egress."""
        wrapped = self.process_input(user_input, context)
        output = handler(wrapped, context)
        if hasattr(output, "__await__"):
            output = await output
        if isinstance(output, str):
            return self.process_output(output, context)
        if isinstance(output, dict) and isinstance(output.get("response"), str):
            output = {**output, "response": self.process_output(output["response"], context)}
        return output


Authenticator = Callable[[Request], "SecurityContext | None"]


def bearer_authenticator(tokens: dict[str, tuple[str, str]]) -> Authenticator:
    """Map opaque bearer tokens to (user_id, role). Replace with JWT/session checks."""

    def authenticate(request: Request) -> SecurityContext | None:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or token not in tokens:
            return None
        user_id, role = tokens[token]
        return SecurityContext(user_id=user_id, role=role, session_id=f"user:{user_id}",
                               allowed_tools=ROLE_TOOLS[role])

    return authenticate


async def get_security_context(request: Request) -> SecurityContext:
    """FastAPI dependency using ``app.state.authenticator``. No authenticator means 401."""
    authenticator = getattr(request.app.state, "authenticator", None)
    context = authenticator(request) if authenticator else None
    if context is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return context


def blocked_response(exc: SecurityPolicyViolation) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={"detail": "request blocked by zero-trust guard",
                 "error": type(exc).__name__, "stage": exc.stage},
    )


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for pair in value.items() for item in pair for s in _strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return []


class ZeroTrustMiddleware(BaseHTTPMiddleware):
    """ASGI middleware applying ingress + egress checks to protected paths.

    Ingress: parses the JSON body's ``prompt``/``message`` field and blocks
    injections before the handler runs. Egress: scans successful response
    bodies for leaked secrets/PII and replaces them with 403 if found.
    """

    def __init__(self, app, authenticator: Authenticator, guard: ZeroTrustGuard | None = None,
                 protected_paths: tuple[str, ...] = ("/v1/chat/guarded",)):
        super().__init__(app)
        self.guard = guard or ZeroTrustGuard()
        self.authenticator = authenticator
        self.protected_paths = protected_paths

    async def dispatch(self, request: Request, call_next):
        if request.url.path not in self.protected_paths or request.method != "POST":
            return await call_next(request)

        body = await request.body()
        # Replay the body for the downstream handler.
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}
        request._receive = receive  # noqa: SLF001 - standard Starlette replay

        context = self.authenticator(request)
        if context is None:
            return JSONResponse(status_code=401, content={"detail": "authentication required"})

        try:
            payload = json.loads(body)
            prompt = payload.get("prompt") or payload.get("message") or ""
            if not isinstance(prompt, str):
                raise TypeError("prompt must be a string")
        except (ValueError, TypeError, AttributeError):
            return JSONResponse(status_code=400, content={"detail": "invalid request body"})

        if prompt:
            result = self.guard.ingress.inspect(prompt)
            if not result.allowed:
                self.guard.audit_logger.log_event(
                    stage="ingress", action="block", reason=result.reason,
                    context=context,
                    details={"matched_patterns": result.matched_patterns, "via": "middleware"})
                from .exceptions import PromptInjectionDetected
                return blocked_response(PromptInjectionDetected(result.reason, reason=result.reason))
        request.state.security_context = context

        response = await call_next(request)
        if response.status_code != 200:
            return response
        chunks = [chunk async for chunk in response.body_iterator]
        raw = b"".join(chunks)
        text = raw.decode("utf-8", "ignore")
        try:
            scan_text = "\n".join(_strings(json.loads(text)))
        except ValueError:
            scan_text = text
        result = self.guard.egress.inspect(scan_text)
        if not result.allowed:
            self.guard.audit_logger.log_event(
                stage="egress", action="block", reason=result.reason, context=context,
                details={"matched_patterns": result.matched_patterns, "via": "middleware"})
            from .exceptions import DataLeakageDetected
            return blocked_response(DataLeakageDetected(result.reason, reason=result.reason))
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        return Response(content=raw, status_code=response.status_code, headers=headers)
