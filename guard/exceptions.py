"""Typed security exceptions. Every guard failure is one of these (fail-closed)."""


class SecurityPolicyViolation(Exception):
    """Base class for all zero-trust policy violations."""

    stage = "ingress"

    def __init__(self, message: str, *, reason: str | None = None, stage: str | None = None):
        super().__init__(message)
        self.message = message
        self.reason = reason or message
        if stage is not None:
            self.stage = stage


class PromptInjectionDetected(SecurityPolicyViolation):
    """Ingress: user input attempted to override system/developer instructions (OWASP LLM01)."""

    stage = "ingress"


class UnauthorizedToolCall(SecurityPolicyViolation):
    """Tool firewall: role, rate-limit, approval, or argument-bound violation."""

    stage = "tool_firewall"


class DataLeakageDetected(SecurityPolicyViolation):
    """Egress: model output contained secrets, PII, canary, or system-prompt material (OWASP LLM02)."""

    stage = "egress"
