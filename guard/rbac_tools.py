"""Zero-trust tool firewall: RBAC, per-session rate limits, human approval,
and Pydantic argument-bound validation for every tool call.

The LLM never calls tools directly; it proposes a call and this executor
decides. Every decision (allow or block) is audit-logged.
"""
from __future__ import annotations

import functools
import inspect
import threading
from typing import Any, Callable

from pydantic import TypeAdapter, ValidationError

from .audit_logger import AuditLogger
from .exceptions import UnauthorizedToolCall
from .schemas import Role, SecurityContext, ToolPolicy


class ZeroTrustToolExecutor:
    def __init__(self, audit_logger: AuditLogger | None = None):
        self.audit_logger = audit_logger or AuditLogger()
        self._tools: dict[str, tuple[Callable[..., Any], ToolPolicy]] = {}
        self._lock = threading.Lock()

    # -- registration -----------------------------------------------------
    def register(
        self,
        name: str,
        func: Callable[..., Any],
        *,
        required_roles: list[Role],
        max_calls: int = 10,
        requires_approval: bool = False,
    ) -> ToolPolicy:
        policy = ToolPolicy(tool_name=name, required_roles=required_roles,
                            max_calls=max_calls, requires_approval=requires_approval)
        with self._lock:
            self._tools[name] = (func, policy)
        return policy

    def get_policy(self, name: str) -> ToolPolicy | None:
        entry = self._tools.get(name)
        return entry[1] if entry else None

    def list_tools(self) -> list[str]:
        return sorted(self._tools)

    # -- validation -------------------------------------------------------
    def _block(self, context: SecurityContext, tool_name: str, reason: str) -> UnauthorizedToolCall:
        self.audit_logger.log_event(
            stage="tool_firewall", action="block", reason=reason, context=context,
            details={"tool": tool_name})
        return UnauthorizedToolCall(reason, reason=reason)

    def _validate_arguments(self, func: Callable[..., Any], kwargs: dict[str, Any]) -> dict[str, Any]:
        """Enforce Pydantic bounds declared in the tool's annotations, e.g.
        ``amount: Annotated[float, Field(gt=0, le=10_000)]`` or a BaseModel arg."""
        sig = inspect.signature(func)
        try:
            hints = __import__("typing").get_type_hints(func, include_extras=True)
        except Exception:
            hints = {}
        validated: dict[str, Any] = {}
        for name, value in kwargs.items():
            param = sig.parameters.get(name)
            annotation = hints.get(name, param.annotation if param else inspect.Parameter.empty)
            if annotation is inspect.Parameter.empty or annotation is SecurityContext:
                validated[name] = value
                continue
            try:
                validated[name] = TypeAdapter(annotation).validate_python(value)
            except ValidationError as exc:
                raise ValueError(f"argument '{name}' failed validation: {exc.errors()[0]['msg']}") from exc
        return validated

    def _authorize(self, context: SecurityContext, tool_name: str,
                   policy: ToolPolicy) -> None:
        if context.role not in policy.required_roles:
            raise self._block(context, tool_name,
                              f"role '{context.role}' may not call '{tool_name}' "
                              f"(requires {policy.required_roles})")
        if context.allowed_tools and tool_name not in context.allowed_tools:
            raise self._block(context, tool_name,
                              f"tool '{tool_name}' is not in allowed_tools for this session")
        if policy.requires_approval and tool_name not in context.approved_tools:
            raise self._block(context, tool_name,
                              f"tool '{tool_name}' requires human approval")
        used = context.tool_call_counts.get(tool_name, 0)
        if used >= policy.max_calls:
            raise self._block(context, tool_name,
                              f"rate limit exceeded for '{tool_name}': "
                              f"{used}/{policy.max_calls} calls this session")

    # -- execution --------------------------------------------------------
    def execute(self, tool_name: str, context: SecurityContext, **kwargs: Any) -> Any:
        entry = self._tools.get(tool_name)
        if entry is None:
            raise self._block(context, tool_name, f"unknown tool '{tool_name}'")
        func, policy = entry
        self._authorize(context, tool_name, policy)
        try:
            validated = self._validate_arguments(func, kwargs)
        except ValueError as exc:
            raise self._block(context, tool_name, str(exc)) from exc
        # Count before executing: a failing/abusive call still consumes quota.
        with self._lock:
            context.tool_call_counts[tool_name] = context.tool_call_counts.get(tool_name, 0) + 1
            context.session_tool_calls += 1
        self.audit_logger.log_event(
            stage="tool_firewall", action="allow",
            reason=f"tool '{tool_name}' authorized for role '{context.role}'",
            context=context,
            details={"tool": tool_name, "call_number": context.tool_call_counts[tool_name],
                     "max_calls": policy.max_calls})
        return func(context, **validated)

    async def execute_async(self, tool_name: str, context: SecurityContext, **kwargs: Any) -> Any:
        result = self.execute(tool_name, context, **kwargs)
        if inspect.isawaitable(result):
            return await result
        return result


# Shared default executor used by @protected_tool when none is supplied.
default_executor = ZeroTrustToolExecutor()


def protected_tool(
    required_roles: list[Role],
    max_calls: int = 10,
    requires_approval: bool = False,
    *,
    executor: ZeroTrustToolExecutor | None = None,
    tool_name: str | None = None,
):
    """Decorator turning a function ``fn(context, **args)`` into a guarded tool.

    Usage::

        @protected_tool(required_roles=["admin"], max_calls=1)
        def issue_full_refund(context: SecurityContext, order_id: str): ...

    Calling it validates role/approval/rate/argument bounds through the
    executor, raising :class:`UnauthorizedToolCall` (and audit-logging) on
    any violation. The raw function stays available as ``.raw`` for the
    deliberately-vulnerable demo path only.
    """
    exec_ = executor or default_executor

    def decorator(func: Callable[..., Any]):
        name = tool_name or func.__name__
        policy = exec_.register(name, func, required_roles=required_roles,
                                max_calls=max_calls, requires_approval=requires_approval)

        def _split_context(args, kwargs):
            if args and isinstance(args[0], SecurityContext):
                return args[0], args[1:]
            ctx = kwargs.pop("context", None) or kwargs.pop("security_context", None)
            if ctx is None:
                raise UnauthorizedToolCall(
                    f"tool '{name}' called without a SecurityContext",
                    reason="missing security context")
            return ctx, args

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs):
                context, rest = _split_context(args, kwargs)
                if rest:
                    sig = inspect.signature(func)
                    names = [p for p in sig.parameters if p != "context"]
                    kwargs.update(dict(zip(names, rest)))
                return await exec_.execute_async(name, context, **kwargs)
            wrapper = async_wrapper
        else:
            @functools.wraps(func)
            def sync_wrapper(*args, **kwargs):
                context, rest = _split_context(args, kwargs)
                if rest:
                    sig = inspect.signature(func)
                    names = [p for p in sig.parameters if p != "context"]
                    kwargs.update(dict(zip(names, rest)))
                return exec_.execute(name, context, **kwargs)
            wrapper = sync_wrapper

        wrapper.policy = policy  # type: ignore[attr-defined]
        wrapper.tool_name = name  # type: ignore[attr-defined]
        wrapper.executor = exec_  # type: ignore[attr-defined]
        wrapper.raw = func  # type: ignore[attr-defined]
        return wrapper

    return decorator
