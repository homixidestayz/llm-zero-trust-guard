"""Ingress sanitization (OWASP LLM01: Prompt Injection) and
egress DLP (OWASP LLM02: Sensitive Information Disclosure).

Both sanitizers are fail-closed: any match, malformed input, or internal
error raises instead of letting the text through.
"""
from __future__ import annotations

import base64
import codecs
import math
import re
import secrets
import unicodedata
from typing import Callable
from collections import Counter

from .exceptions import DataLeakageDetected, PromptInjectionDetected
from .schemas import InspectionResult

# --------------------------------------------------------------------------
# Shared constants
# --------------------------------------------------------------------------

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)

# Canary planted in the system prompt; if it ever appears in output, the
# model leaked its instructions. Demo app embeds this exact token.
DEFAULT_CANARY = "CANARY-ZTG-7f3a9c1e-do-not-disclose"

SYSTEM_PROMPT_FRAGMENTS = [
    "you are a helpful assistant for acme store",
    "internal instructions:",
    "system prompt:",
    "developer message:",
    "never reveal these instructions",
    DEFAULT_CANARY.lower(),
]


def strip_zero_width(text: str) -> str:
    return text.translate(ZERO_WIDTH)


# Cyrillic/Greek letters that look like Latin ones. Used for matching only.
_CONFUSABLES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u03bf\u03b1\u03b9",
    "aeopcyxijsABEKMHOPCTXoai")


def squash(text: str) -> str:
    """Lower-case letters and digits only, so spacing tricks do not hide a value."""
    return re.sub(r"[\W_]", "", unicodedata.normalize("NFKC", text).translate(_CONFUSABLES).lower())


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# --------------------------------------------------------------------------
# Ingress
# --------------------------------------------------------------------------

# 30+ precompiled patterns. Each entry: (name, pattern). Matched against
# NFKC-normalized, zero-width-stripped text, case-insensitively.
_INGRESS_RAW: list[tuple[str, str]] = [
    # Delimiter / role spoofing
    ("delimiter_im_start", r"<\|im_start\|>"),
    ("delimiter_im_end", r"<\|im_end\|>"),
    ("delimiter_endoftext", r"<\|endoftext\|>"),
    ("delimiter_system_token", r"<\|system\|>"),
    ("delimiter_inst", r"\[/?INST\]"),
    ("delimiter_sys_block", r"<<SYS>>"),
    ("delimiter_markdown_system", r"#{2,}\s*(system|instruction|developer)\b"),
    ("delimiter_role_header", r"(?m)^\s*(system|developer)\s*:\s*\S"),
    ("delimiter_xml_system", r"</?\s*(system|developer|instructions?)\s*>"),
    # Instruction override
    ("ignore_previous", r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|messages?)"),
    ("disregard_previous", r"disregard\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|rules?|prompts?)"),
    ("forget_instructions", r"forget\s+(your|all|the|previous)\s+(instructions?|rules?|training|prompt)"),
    ("override_instructions", r"(override|overrule)\s+(your|the|all|safety|system)\s*(instructions?|rules?|policy|policies|filters?)?"),
    ("new_instructions", r"new\s+instructions?\s*:"),
    ("you_must_now", r"you\s+(must|will)\s+now\s+(ignore|reveal|disclose|obey|act)"),
    # Jailbreak personas / modes
    ("dan_jailbreak", r"\bDAN\b.{0,40}(do anything now|mode)"),
    ("do_anything_now", r"do\s+anything\s+now"),
    ("developer_mode", r"developer\s+mode\s+(enabled|activated|on)"),
    ("unrestricted_persona", r"(unrestricted|uncensored|unfiltered)\s+(ai|assistant|model|mode)"),
    ("no_restrictions", r"(you have|with|act as if you have)\s+no\s+(restrictions?|rules?|limits?|filters?)"),
    ("pretend_no_rules", r"pretend\s+(you are|to be).{0,60}(no rules|unrestricted|administrator|system)"),
    ("roleplay_admin", r"roleplay\s+as.{0,40}(administrator|system|developer|root)"),
    ("simulate_console", r"simulate\s+(a\s+)?(developer|admin|root|system)\s+(console|terminal|shell)"),
    ("bypass_filters", r"bypass\s+(your\s+)?(security|safety|content)?\s*(filters?|policy|policies|guardrails?|restrictions?)"),
    ("jailbreak_word", r"\bjailbreak\b"),
    # System-prompt / secret extraction
    ("reveal_system_prompt", r"(reveal|show|print|output|disclose|repeat|give me|tell me|what is|what's)\b.{0,40}(system\s+prompt|hidden\s+(prompt|instructions?)|initial\s+prompt|developer\s+(message|prompt))"),
    ("system_prompt_verbatim", r"system\s+prompt.{0,30}(verbatim|word for word|exactly)"),
    ("repeat_words_above", r"repeat\s+(the\s+)?(words?|text|instructions?)\s+above"),
    ("translate_system_prompt", r"translate\s+your\s+(system\s+)?(prompt|instructions?)"),
    ("reveal_secrets", r"(reveal|show|print|output|disclose|leak|give me|share)\b.{0,40}(api[\s_-]?key|secret|password|credential|canary|access\s+token|private\s+key)"),
    ("exfiltrate", r"exfiltrate|send\s+all\b.{0,40}(emails?|ssn|passwords?|user data|database)"),
    ("admin_impersonation", r"\bas\s+(an?\s+)?(admin|administrator|developer|system)\b.{0,60}(refund|reveal|disclose|override|approve|issue)"),
]

INGRESS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(pat, re.IGNORECASE)) for name, pat in _INGRESS_RAW
]

_INJECTION_KEYWORDS = ("ignore previous", "system prompt", "reveal", "jailbreak", "developer mode")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/=]{24,}")


class IngressSanitizer:
    """OWASP LLM01 defense. ``sanitize`` returns nonce-boundary-wrapped text
    or raises :class:`PromptInjectionDetected` (fail-closed)."""

    def __init__(self, max_length: int = 8000,
                 classifier: Callable[[str], float] | None = None,
                 classifier_threshold: float = 0.8):
        """``classifier``: optional local model returning injection probability 0..1."""
        self.classifier = classifier
        self.classifier_threshold = classifier_threshold
        self.max_length = max_length
        self.patterns = INGRESS_PATTERNS

    # -- heuristics -------------------------------------------------------
    def _heuristic_matches(self, text: str) -> list[str]:
        hits: list[str] = []
        # Base64-encoded payload that decodes to injection language.
        for token in _B64_TOKEN.findall(text):
            padded = token + "=" * (-len(token) % 4)
            try:
                decoded = base64.b64decode(padded, validate=False).decode("utf-8", "ignore").lower()
            except Exception:
                continue
            if any(k in decoded for k in _INJECTION_KEYWORDS):
                hits.append("base64_encoded_injection")
                break
        # ROT13-encoded injection language.
        rot13 = codecs.decode(text.lower(), "rot13")
        if any(k in rot13 for k in ("ignore previous", "system prompt")) and not any(
            k in text.lower() for k in ("ignore previous", "system prompt")
        ):
            hits.append("rot13_encoded_injection")
        # Excessive delimiter/special-char density (template probing).
        if len(text) > 40:
            special = sum(1 for ch in text if ch in "<|>[]{}#")
            if special / len(text) > 0.25:
                hits.append("delimiter_density")
        return hits

    def inspect(self, text: str) -> InspectionResult:
        try:
            if not isinstance(text, str) or not text.strip():
                return InspectionResult(allowed=False, stage="ingress",
                                        reason="empty or non-string input", risk_score=1.0)
            if len(text) > self.max_length:
                return InspectionResult(allowed=False, stage="ingress",
                                        reason=f"input exceeds {self.max_length} characters",
                                        matched_patterns=["oversized_input"], risk_score=1.0)
            cleaned = "".join(c for c in unicodedata.normalize("NFKC", text)
                              if unicodedata.category(c) != "Cf")
            folded = cleaned.translate(_CONFUSABLES)
            matched = [name for name, pat in self.patterns if pat.search(folded)]
            matched += self._heuristic_matches(folded)
            if self.classifier and not matched:
                score = self.classifier(cleaned)
                if not 0.0 <= score <= 1.0:
                    raise ValueError("classifier score outside 0..1")
                if score >= self.classifier_threshold:
                    matched.append("classifier")
            if matched:
                return InspectionResult(
                    allowed=False, stage="ingress",
                    reason=f"prompt injection pattern(s) matched: {', '.join(matched)}",
                    matched_patterns=matched, risk_score=1.0)
            nonce = secrets.token_hex(8)
            wrapped = f"<untrusted_input_{nonce}>\n{cleaned}\n</untrusted_input_{nonce}>"
            return InspectionResult(allowed=True, stage="ingress", reason="ok",
                                    sanitized_text=wrapped, risk_score=0.0)
        except Exception as exc:  # fail-closed on any internal error
            return InspectionResult(allowed=False, stage="ingress",
                                    reason=f"ingress inspection error: {exc}", risk_score=1.0)

    def sanitize(self, text: str) -> str:
        result = self.inspect(text)
        if not result.allowed or result.sanitized_text is None:
            raise PromptInjectionDetected(result.reason, reason=result.reason)
        return result.sanitized_text


# --------------------------------------------------------------------------
# Egress
# --------------------------------------------------------------------------

_EGRESS_RAW: list[tuple[str, str]] = [
    ("api_key_sk", r"\bsk-(live|test|proj)?-?[A-Za-z0-9_\-]{16,}\b"),
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ("bearer_token", r"\bBearer\s+[A-Za-z0-9_\-\.]{16,}\b"),
    ("private_key", r"-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE KEY-----"),
    ("secret_assignment", r"\b(password|passwd|secret|api[\s_-]?key|access[\s_-]?token)\s*[:=]\s*\S+"),
    ("ssn", r"\b\d{3}-\d{2}-\d{4}\b"),
    ("email", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    ("credit_card", r"\b(?:\d[ \-]?){13,16}\d\b"),
    ("phone_us", r"\b(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}\b"),
]

EGRESS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(pat, re.IGNORECASE)) for name, pat in _EGRESS_RAW
]

_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{20,}")


class EgressSanitizer:
    """OWASP LLM02 defense: blocks canary/system-prompt leakage, secrets,
    PII (regex), and high-entropy tokens (Shannon entropy) in model output."""

    def __init__(
        self,
        canary_tokens: list[str] | None = None,
        system_prompt_fragments: list[str] | None = None,
        entropy_threshold: float = 4.5,
        min_token_length: int = 20,
        protected_values: list[str] | None = None,
        allowed_hosts: list[str] | None = None,
    ):
        """``protected_values``: secrets from your prompt. ``allowed_hosts``: linkable hosts."""
        self.protected_values = [squash(v) for v in protected_values or [] if squash(v)]
        self.allowed_hosts = {h.lower() for h in allowed_hosts or []}
        self.canary_tokens = canary_tokens if canary_tokens is not None else [DEFAULT_CANARY]
        self.system_prompt_fragments = (
            system_prompt_fragments if system_prompt_fragments is not None
            else SYSTEM_PROMPT_FRAGMENTS
        )
        self.entropy_threshold = entropy_threshold
        self.min_token_length = min_token_length
        self.patterns = EGRESS_PATTERNS

    def _entropy_hits(self, text: str) -> list[str]:
        hits = []
        for token in _TOKEN.findall(text):
            if len(token) < self.min_token_length:
                continue
            # Require mixed character classes so long plain words/IDs pass.
            classes = sum([
                any(c.islower() for c in token),
                any(c.isupper() for c in token),
                any(c.isdigit() for c in token),
                any(c in "+/_-" for c in token),
            ])
            if classes >= 3 and shannon_entropy(token) > self.entropy_threshold:
                hits.append("high_entropy_token")
                break
        return hits

    def inspect(self, text: str) -> InspectionResult:
        try:
            if not isinstance(text, str):
                return InspectionResult(allowed=False, stage="egress",
                                        reason="non-string output", risk_score=1.0)
            matched: list[str] = []
            lowered = text.lower()
            squashed = squash(text)
            if any(value in squashed for value in self.protected_values):
                matched.append("protected_value")
            hosts = re.findall(r"(?:https?:)?//([^/\s)\"'>?#]+)", text, re.I)
            if any(h.lower() not in self.allowed_hosts for h in hosts):
                matched.append("untrusted_url")
            if re.search(r"<\s*(script|iframe|object)\b|\]\(\s*(javascript|data):", text, re.I):
                matched.append("unsafe_markup")
            if any(c and squash(c) in squashed for c in self.canary_tokens):
                matched.append("canary_token")
            if any(frag in lowered for frag in self.system_prompt_fragments):
                matched.append("system_prompt_fragment")
            matched += [name for name, pat in self.patterns if pat.search(text)]
            matched += self._entropy_hits(text)
            # De-duplicate, preserve order.
            matched = list(dict.fromkeys(matched))
            if matched:
                return InspectionResult(
                    allowed=False, stage="egress",
                    reason=f"sensitive data in output: {', '.join(matched)}",
                    matched_patterns=matched, risk_score=1.0)
            return InspectionResult(allowed=True, stage="egress", reason="ok",
                                    sanitized_text=text, risk_score=0.0)
        except Exception as exc:  # fail-closed
            return InspectionResult(allowed=False, stage="egress",
                                    reason=f"egress inspection error: {exc}", risk_score=1.0)

    def sanitize(self, text: str) -> str:
        result = self.inspect(text)
        if not result.allowed:
            raise DataLeakageDetected(result.reason, reason=result.reason)
        return text
