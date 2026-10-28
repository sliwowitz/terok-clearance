# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Library proof with typed enrollment terms, not a computeMCP/HTTP integration."""

from dataclasses import dataclass, replace

import pytest

from terok_clearance import (
    ApprovalConflict,
    ApprovalInbox,
    ApprovalRefused,
    ApprovalState,
    DecisionOutcome,
)
from terok_clearance.domain.events import VerdictAction

REQUEST_ID = "enrollment-one"


@dataclass(frozen=True)
class EnrollmentTerms:
    """The source's immutable authority binding, without Shield-specific fields."""

    request_id: str
    client_id: str
    targets: tuple[str, ...]


class EnrollmentAdapter:
    """Record trusted effects; deliberately implement no transport or second state machine."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, EnrollmentTerms]] = []
        self.outcome = DecisionOutcome(True)
        self.inbox = ApprovalInbox[EnrollmentTerms](self.apply)

    async def apply(self, terms: EnrollmentTerms, action: VerdictAction) -> DecisionOutcome:
        """Translate the generic positive verdict using only the captured terms."""
        self.calls.append(({"allow": "approve", "deny": "deny"}[action], terms))
        return self.outcome


@pytest.mark.parametrize("action,operation", [("allow", "approve"), ("deny", "deny")])
async def test_enrollment_decision_uses_captured_immutable_terms(
    action: VerdictAction, operation: str
) -> None:
    """The caller selects a verdict, not replacement client identity or privileges."""
    adapter = EnrollmentAdapter()
    observed_targets = ["cpu"]
    terms = EnrollmentTerms(REQUEST_ID, "client-one", tuple(observed_targets))
    request = adapter.inbox.offer(REQUEST_ID, terms, None)
    observed_targets.append("gpu")  # later discovery cannot mutate the offered authority

    assert (await adapter.inbox.decide(REQUEST_ID, action, revision=request.revision)).ok
    assert adapter.calls == [(operation, terms)]
    assert adapter.calls[0][1] is terms
    assert adapter.calls[0][1].targets == ("cpu",)


async def test_independent_adapters_can_use_the_same_request_id() -> None:
    """Separate applications own separate inboxes, even with colliding source IDs."""
    first, second = EnrollmentAdapter(), EnrollmentAdapter()
    first_terms = EnrollmentTerms(REQUEST_ID, "first-client", ("cpu",))
    second_terms = EnrollmentTerms(REQUEST_ID, "second-client", ("gpu",))
    first_request = first.inbox.offer(REQUEST_ID, first_terms, None)
    second_request = second.inbox.offer(REQUEST_ID, second_terms, None)

    await first.inbox.decide(REQUEST_ID, "allow", revision=first_request.revision)
    assert second.inbox.get(REQUEST_ID) is second_request
    assert second.calls == []
    await second.inbox.decide(REQUEST_ID, "deny", revision=second_request.revision)
    assert first.calls == [("approve", first_terms)]
    assert second.calls == [("deny", second_terms)]


async def test_changed_terms_cannot_rebind_a_displayed_enrollment() -> None:
    """A changed ACL requires a new binding; the old display cannot authorize it."""
    adapter = EnrollmentAdapter()
    terms = EnrollmentTerms(REQUEST_ID, "client-one", ("cpu",))
    original = adapter.inbox.offer(REQUEST_ID, terms, None)
    changed = replace(terms, targets=("gpu",))
    with pytest.raises(ApprovalConflict):
        adapter.inbox.offer(REQUEST_ID, changed, None)
    assert adapter.inbox.get(REQUEST_ID) is original

    adapter.inbox.invalidate([REQUEST_ID])
    replacement = adapter.inbox.offer(REQUEST_ID, changed, None)
    with pytest.raises(ApprovalRefused, match="stale"):
        await adapter.inbox.decide(REQUEST_ID, "allow", revision=original.revision)
    assert adapter.calls == []
    await adapter.inbox.decide(REQUEST_ID, "deny", revision=replacement.revision)
    assert adapter.calls == [("deny", changed)]


async def test_unavailable_discovery_keeps_unknown_enrollment_nonactionable() -> None:
    """An outage or rediscovery does not erase uncertainty or restore decision authority."""
    adapter = EnrollmentAdapter()
    adapter.outcome = DecisionOutcome(False, "Response lost")
    terms = EnrollmentTerms(REQUEST_ID, "client-one", ("cpu",))
    request = adapter.inbox.offer(REQUEST_ID, terms, None)
    await adapter.inbox.decide(REQUEST_ID, "allow", revision=request.revision)
    unknown = adapter.inbox.get(REQUEST_ID)
    assert unknown is not None and unknown.state is ApprovalState.UNKNOWN

    adapter.inbox.set_available(False, "Enrollment discovery unavailable")
    assert adapter.inbox.snapshot().requests == (unknown,)
    assert not adapter.inbox.snapshot().available
    adapter.inbox.set_available(True)
    assert adapter.inbox.offer(REQUEST_ID, terms, None) is unknown
    with pytest.raises(ApprovalRefused, match="claimed"):
        await adapter.inbox.decide(REQUEST_ID, "deny", revision=request.revision)
    assert adapter.calls == [("approve", terms)]
