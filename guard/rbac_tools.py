"""Zero-trust tool firewall. Deny by default; all state is held server-side.

Quotas and approvals live in SQLite (see ApprovalStore).
"""
from __future__ import annotations

import functools
import hashlib
import inspect
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Annotated, Any, Callable, Literal, get_args, get_origin, get_type_hints

from pydantic import TypeAdapter, ValidationError

from .audit_logger import AuditLogger
from .exceptions import UnauthorizedToolCall
from .schemas import Role, SecurityContext, ToolPolicy

Authorizer = Callable[[SecurityContext, dict[str, Any]], bool]


def _approval_key(context: SecurityContext, tool: str, args: dict[str, Any]) -> str:
    data = [context.user_id, context.session_id, tool, args]
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


class ApprovalStore:
    """Approvals and call quotas in SQLite.

    The default ``:memory:`` database is per process. Pass a file path to survive
    restarts and share state between processes on one host. Call ``grant`` only from
    an authenticated reviewer path, never from client input.
    """

    def __init__(self, path: str | Path = ":memory:", window_seconds: float = 86_400) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("CREATE TABLE IF NOT EXISTS grants (key TEXT PRIMARY KEY)")
        self._db.execute("CREATE TABLE IF NOT EXISTS calls (user TEXT, tool TEXT, at REAL)")

    def grant(self, context: SecurityContext, tool: str, args: dict[str, Any]) -> None:
        with self._lock:
            self._db.execute("INSERT OR IGNORE INTO grants VALUES (?)",
                             (_approval_key(context, tool, args),))

    def reserve(self, context: SecurityContext, policy: ToolPolicy,
                args: dict[str, Any]) -> str | None:
        """Atomically use quota and any approval. Returns a denial reason or None."""
        user, tool, now = context.user_id, policy.tool_name, time.time()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                (used,) = self._db.execute(
                    "SELECT COUNT(*) FROM calls WHERE user=? AND tool=? AND at>?",
                    (user, tool, now - self.window_seconds)).fetchone()
                denied = "rate limit exceeded" if used >= policy.max_calls else None
                if not denied and policy.requires_approval:
                    cursor = self._db.execute("DELETE FROM grants WHERE key=?",
                                              (_approval_key(context, tool, args),))
                    denied = None if cursor.rowcount else "human approval required"
                if not denied:
                    self._db.execute("INSERT INTO calls VALUES (?,?,?)", (user, tool, now))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return denied


def _is_bounded(annotation: Any) -> bool:
    if annotation is bool or get_origin(annotation) is Literal:
        return True
    return get_origin(annotation) is Annotated and len(get_args(annotation)) > 1


class ZeroTrustToolExecutor:
    def __init__(self, audit_logger: AuditLogger | None = None,
                 approvals: ApprovalStore | None = None):
        self.audit_logger = audit_logger or AuditLogger()
        self.approvals = approvals or ApprovalStore()
        self._tools: dict[str, tuple[Callable[..., Any], ToolPolicy,
                                     dict[str, Any], Authorizer | None]] = {}
        self._lock = threading.Lock()

    def register(self, name: str, func: Callable[..., Any], *, required_roles: list[Role],
                 max_calls: int = 10, requires_approval: bool = False,
                 authorize: Authorizer | None = None,
                 parameters: dict[str, Any] | None = None) -> ToolPolicy:
        """Register ``func(context, **args)``. Every argument must declare bounds."""
        names = list(inspect.signature(func).parameters)[1:]
        hints = parameters or get_type_hints(func, include_extras=True)
        unbounded = [n for n in names if not _is_bounded(hints.get(n))]
        if unbounded:
            raise TypeError(f"tool '{name}': parameters without bounds: {unbounded}")
        policy = ToolPolicy(tool_name=name, required_roles=required_roles,
                            max_calls=max_calls, requires_approval=requires_approval)
        with self._lock:
            self._tools[name] = (func, policy, {n: hints[n] for n in names}, authorize)
        return policy

    def get_policy(self, name: str) -> ToolPolicy | None:
        entry = self._tools.get(name)
        return entry[1] if entry else None

    def list_tools(self) -> list[str]:
        return sorted(self._tools)

    def _block(self, context: SecurityContext, tool: str, reason: str) -> UnauthorizedToolCall:
        self.audit_logger.log_event(stage="tool_firewall", action="block", reason=reason,
                                    context=context, details={"tool": tool})
        return UnauthorizedToolCall(reason, reason=reason)

    def execute(self, tool_name: str, context: SecurityContext, /, **kwargs: Any) -> Any:
        entry = self._tools.get(tool_name)
        if entry is None:
            raise self._block(context, tool_name, "unknown tool")
        func, policy, parameters, authorize = entry
        if context.role not in policy.required_roles:
            raise self._block(context, tool_name,
                              f"role '{context.role}' may not call '{tool_name}'")
        if tool_name not in context.allowed_tools:
            raise self._block(context, tool_name, "tool not granted to this caller")
        if set(kwargs) != set(parameters):
            raise self._block(context, tool_name, "unexpected or missing arguments")
        try:
            args = {n: TypeAdapter(parameters[n]).validate_python(v, strict=True)
                    for n, v in kwargs.items()}
        except ValidationError as exc:
            raise self._block(context, tool_name, "argument failed validation") from exc
        if authorize and not authorize(context, dict(args)):
            raise self._block(context, tool_name, "object access denied")
        denied = self.approvals.reserve(context, policy, args)
        if denied:
            raise self._block(context, tool_name, denied)
        self.audit_logger.log_event(stage="tool_firewall", action="allow", reason="authorized",
                                    context=context, details={"tool": tool_name})
        return func(context, **args)

    async def execute_async(self, tool_name: str, context: SecurityContext, /,
                            **kwargs: Any) -> Any:
        result = self.execute(tool_name, context, **kwargs)
        return await result if inspect.isawaitable(result) else result


default_executor = ZeroTrustToolExecutor()


def protected_tool(required_roles: list[Role], max_calls: int = 10,
                   requires_approval: bool = False, *,
                   executor: ZeroTrustToolExecutor | None = None,
                   tool_name: str | None = None, authorize: Authorizer | None = None):
    """Decorate ``fn(context, **args)`` so every call goes through the executor.

    ``.raw`` bypasses all checks and exists only for the vulnerable demo path.
    """
    target = executor or default_executor

    def decorator(func: Callable[..., Any]):
        name = tool_name or func.__name__
        policy = target.register(name, func, required_roles=required_roles, max_calls=max_calls,
                                 requires_approval=requires_approval, authorize=authorize)
        names = list(inspect.signature(func).parameters)[1:]

        def bind(args: tuple, kwargs: dict) -> tuple[SecurityContext, dict]:
            if not args or not isinstance(args[0], SecurityContext):
                raise UnauthorizedToolCall("missing security context")
            rest = args[1:]
            if len(rest) > len(names) or set(names[:len(rest)]) & set(kwargs):
                raise UnauthorizedToolCall("unexpected arguments")
            return args[0], {**dict(zip(names, rest)), **kwargs}

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def wrapper(*args, **kwargs):
                context, bound = bind(args, kwargs)
                return await target.execute_async(name, context, **bound)
        else:
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                context, bound = bind(args, kwargs)
                return target.execute(name, context, **bound)

        wrapper.policy, wrapper.tool_name = policy, name
        wrapper.executor, wrapper.raw = target, func
        return wrapper

    return decorator
