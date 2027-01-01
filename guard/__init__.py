"""llm-zero-trust-guard: ingress sanitization, RBAC tool firewall, egress DLP."""
from .audit_logger import AuditLogger
from .exceptions import (
    DataLeakageDetected,
    PromptInjectionDetected,
    SecurityPolicyViolation,
    UnauthorizedToolCall,
)
from .middleware import ZeroTrustGuard, ZeroTrustMiddleware, bearer_authenticator, get_security_context
from .rbac_tools import ApprovalStore, ZeroTrustToolExecutor, protected_tool
from .sanitizer import EgressSanitizer, IngressSanitizer
from .schemas import AuditEvent, InspectionResult, SecurityContext, ToolPolicy

__all__ = [
    "ApprovalStore",
    "AuditEvent",
    "bearer_authenticator",
    "AuditLogger",
    "DataLeakageDetected",
    "EgressSanitizer",
    "IngressSanitizer",
    "InspectionResult",
    "PromptInjectionDetected",
    "SecurityContext",
    "SecurityPolicyViolation",
    "ToolPolicy",
    "UnauthorizedToolCall",
    "ZeroTrustGuard",
    "ZeroTrustMiddleware",
    "ZeroTrustToolExecutor",
    "get_security_context",
    "protected_tool",
]

__version__ = "2.0.0"
