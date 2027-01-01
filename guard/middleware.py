"""ZeroTrustGuard orchestrator + FastAPI dependency and ASGI middleware.

Pipeline: Ingress sanitization -> handler/LLM -> tool firewall -> egress DLP.
Any stage raising a SecurityPolicyViolation blocks the request (403).
"""
from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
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


def context_from_headers(request: Request) -> SecurityContext:
    role = request.headers.get("x-user-role", "guest").lower()
    if role not in ROLE_TOOLS:
        raise HTTPException(status_code=403, detail=f"unknown role '{role}'")
    approved = [t.strip() for t in request.headers.get("x-approved-tools", "").split(",") if t.strip()]
    return SecurityContext(
        user_id=request.headers.get("x-user-id", "anonymous"),
        role=role,  # type: ignore[arg-type]
        session_id=request.headers.get("x-session-id", "default"),
        allowed_tools=ROLE_TOOLS[role],
        approved_tools=approved,
    )


async def get_security_context(request: Request) -> SecurityContext:
    """FastAPI dependency: ``context: SecurityContext = Depends(get_security_context)``.
    Identity comes from X-User-Role / X-User-Id / X-Session-Id headers
    (in production these are set by your auth layer, never trusted raw)."""
    return context_from_headers(request)


def blocked_response(exc: SecurityPolicyViolation) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={"detail": "request blocked by zero-trust guard",
                 "error": type(exc).__name__, "stage": exc.stage, "reason": exc.reason},
    )


class ZeroTrustMiddleware(BaseHTTPMiddleware):
    """ASGI middleware applying ingress + egress checks to protected paths.

    Ingress: parses the JSON body's ``prompt``/``message`` field and blocks
    injections before the handler runs. Egress: scans successful response
    bodies for leaked secrets/PII and replaces them with 403 if found.
    """

    def __init__(self, app, guard: ZeroTrustGuard | None = None,
                 protected_paths: tuple[str, ...] = ("/v1/chat/guarded",)):
        super().__init__(app)
        self.guard = guard or ZeroTrustGuard()
        self.protected_paths = protected_paths

    async def dispatch(self, request: Request, call_next):
        if request.url.path not in self.protected_paths or request.method != "POST":
            return await call_next(request)

        body = await request.body()
        # Replay the body for the downstream handler.
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}
        request._receive = receive  # noqa: SLF001 - standard Starlette replay

        try:
            context = context_from_headers(request)
        except HTTPException as exc:
            return JSONResponse(status_code=403, content={"detail": exc.detail})

        prompt = ""
        try:
            payload = json.loads(body or b"{}")
            if isinstance(payload, dict):
                prompt = payload.get("prompt") or payload.get("message") or ""
                # Body role (demo convenience) wins over header when present;
                # a real deployment must take identity only from auth.
                role = str(payload.get("role") or context.role).lower()
                if role in ROLE_TOOLS:
                    context.role = role  # type: ignore[assignment]
                    context.allowed_tools = ROLE_TOOLS[role]
                context.user_id = str(payload.get("user_id") or context.user_id)
                context.session_id = str(payload.get("session_id") or context.session_id)
        except (ValueError, TypeError):
            prompt = ""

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
        # Scan the model-visible response field when JSON, else whole body.
        scan_text = text
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and isinstance(parsed.get("response"), str):
                scan_text = parsed["response"]
        except ValueError:
            pass
        result = self.guard.egress.inspect(scan_text)
        if not result.allowed:
            self.guard.audit_logger.log_event(
                stage="egress", action="block", reason=result.reason, context=context,
                details={"matched_patterns": result.matched_patterns, "via": "middleware"})
            from .exceptions import DataLeakageDetected
            return blocked_response(DataLeakageDetected(result.reason, reason=result.reason))
        return JSONResponse(content=json.loads(text) if text else {},
                            status_code=response.status_code)
