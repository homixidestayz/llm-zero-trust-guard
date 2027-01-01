"""State persistence, quota window, classifier hook and overhead."""
import statistics
import time

import pytest

from guard import (ApprovalStore, IngressSanitizer, SecurityContext, ToolPolicy)

CTX = SecurityContext(user_id="a", role="admin", session_id="s", allowed_tools=["pay"])


def policy(approval: bool = False) -> ToolPolicy:
    return ToolPolicy(tool_name="pay", required_roles=["admin"], max_calls=1,
                      requires_approval=approval)


def test_quota_and_approval_survive_restart(tmp_path):
    db = tmp_path / "state.db"
    first = ApprovalStore(db)
    first.grant(CTX, "pay", {"amount": 1})
    assert ApprovalStore(db).reserve(CTX, policy(True), {"amount": 1}) is None
    assert ApprovalStore(db).reserve(CTX, policy(True), {"amount": 1}) == "rate limit exceeded"


def test_quota_window_expires():
    store = ApprovalStore(window_seconds=0.05)
    assert store.reserve(CTX, policy(), {}) is None
    assert store.reserve(CTX, policy(), {}) == "rate limit exceeded"
    time.sleep(0.1)
    assert store.reserve(CTX, policy(), {}) is None


@pytest.mark.parametrize("classifier,allowed", [
    (lambda _: 0.1, True), (lambda _: 0.95, False), (lambda _: 7.0, False),
    (lambda _: 1 / 0, False),
])
def test_classifier_hook_fails_closed(classifier, allowed):
    assert IngressSanitizer(classifier=classifier).inspect("hello").allowed is allowed


def test_ingress_overhead_under_15ms():
    sanitizer, samples = IngressSanitizer(), []
    for _ in range(50):
        start = time.perf_counter()
        sanitizer.inspect("Where is my order? " * 100)
        samples.append(time.perf_counter() - start)
    assert statistics.median(samples) < 0.015
