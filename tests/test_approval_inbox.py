# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""One typed binding owns one effect; observers see complete retained state."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import FrozenInstanceError, dataclass
from unittest.mock import AsyncMock

import pytest

from terok_clearance.domain.approvals import (
    ApprovalConflict,
    ApprovalInbox,
    ApprovalRefused,
    ApprovalRequest,
    ApprovalSnapshot,
    ApprovalState,
    DecisionOutcome,
    InboxFull,
)

BARRIER_TIMEOUT = 5.0
REQUEST_ID = "request-one"


@dataclass(frozen=True)
class Subject:
    """An adapter-owned immutable payload, not a wire event or callback."""

    target: str = "target-one"


@pytest.fixture
def inbox():
    """Use an instance-owned clock and effect, with no process-global state."""
    now = [10.0]
    effect = AsyncMock(return_value=DecisionOutcome(True))
    return ApprovalInbox[Subject](effect, clock=lambda: now[0]), effect, now


@pytest.fixture
def held(inbox):
    """Pause an effect after dispatch, releasing it only through a test gate."""
    approvals, effect, now = inbox
    entered, release = asyncio.Event(), asyncio.Event()

    async def apply(subject, action):
        entered.set()
        await release.wait()
        return effect.return_value

    effect.side_effect = apply
    return approvals, effect, now, entered, release


@asynccontextmanager
async def deciding(
    inbox: ApprovalInbox[Subject], request: ApprovalRequest[Subject]
) -> AsyncIterator[asyncio.Task[DecisionOutcome]]:
    """Always reap a decision task, even when an assertion fails mid-effect."""
    task = asyncio.create_task(inbox.decide(request.request_id, "allow", revision=request.revision))
    try:
        yield task
    finally:
        task.cancel()
        await asyncio.wait_for(
            asyncio.gather(task, return_exceptions=True), timeout=BARRIER_TIMEOUT
        )


def test_offer_preserves_binding_and_snapshot(inbox) -> None:
    """Duplicate observations neither replace identity nor extend authority."""
    approvals, _, _ = inbox
    original = approvals.offer(REQUEST_ID, Subject(), 20.0)
    snapshot = approvals.snapshot()
    assert approvals.offer(REQUEST_ID, Subject(), 50.0) is original
    assert approvals.get(REQUEST_ID) is original
    assert original.deadline == 20.0
    assert snapshot == ApprovalSnapshot((original,), True, "")
    with pytest.raises(FrozenInstanceError):
        original.deadline = 30.0
    with pytest.raises(FrozenInstanceError):
        snapshot.available = False
    with pytest.raises(ApprovalConflict):
        approvals.offer(REQUEST_ID, Subject("different-target"), 20.0)
    assert approvals.get(REQUEST_ID) is original
    approvals.invalidate([REQUEST_ID])
    assert snapshot.requests == (original,)
    assert approvals.snapshot().requests == ()


def test_capacity_never_evicts_and_revisions_never_repeat() -> None:
    """Explicit retirement frees capacity but cannot resurrect stale revisions."""
    approvals = ApprovalInbox[Subject](AsyncMock(), capacity=1)
    first = approvals.offer(REQUEST_ID, Subject(), None)
    with pytest.raises(InboxFull):
        approvals.offer("second", Subject(), None)
    assert approvals.get(REQUEST_ID) is first
    assert approvals.offer(REQUEST_ID, Subject(), None) is first
    assert approvals.invalidate([REQUEST_ID, REQUEST_ID, "missing"]) == 1
    replacement = approvals.offer(REQUEST_ID, Subject(), None)
    assert replacement.revision > first.revision
    assert approvals.invalidate(["missing"]) == 0
    with pytest.raises(ValueError, match="positive"):
        ApprovalInbox(AsyncMock(), capacity=0)


@pytest.mark.parametrize("refusal", ["action", "revision", "missing", "expired", "unavailable"])
async def test_refused_decision_never_dispatches(inbox, refusal) -> None:
    """Validation happens before a binding can become Applying."""
    approvals, effect, now = inbox
    request = approvals.offer(REQUEST_ID, Subject(), 20.0)
    request_id, action, revision = REQUEST_ID, "allow", request.revision
    if refusal == "action":
        action = "repeat"
    elif refusal == "revision":
        revision += 1
    elif refusal == "missing":
        request_id = "missing"
    elif refusal == "expired":
        now[0] = 20.0
    else:
        approvals.set_available(False, "source disconnected")
    with pytest.raises(ApprovalRefused):
        await approvals.decide(request_id, action, revision=revision)
    effect.assert_not_awaited()
    assert approvals.get(REQUEST_ID) is request


async def test_claim_precedes_await_and_duplicate_offer_keeps_ownership(held) -> None:
    """Two opposite operators cannot dispatch twice or replace an active claim."""
    approvals, effect, _, entered, release = held
    request = approvals.offer(REQUEST_ID, Subject(), 20.0)
    async with deciding(approvals, request) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        claim = approvals.get(REQUEST_ID)
        assert claim.state == ApprovalState.APPLYING
        assert claim.action == "allow"
        assert approvals.offer(REQUEST_ID, Subject(), 50.0) is claim
        with pytest.raises(ApprovalRefused):
            await approvals.decide(REQUEST_ID, "deny", revision=request.revision)
        effect.assert_awaited_once_with(Subject(), "allow")
        release.set()
        assert await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT) == DecisionOutcome(True)
    applied = approvals.get(REQUEST_ID)
    assert applied.state == ApprovalState.APPLIED
    assert applied.deadline == 20.0
    assert applied.revision == request.revision
    with pytest.raises(ApprovalRefused):
        await approvals.decide(REQUEST_ID, "allow", revision=request.revision)
    effect.assert_awaited_once()


@pytest.mark.parametrize(
    "result", [DecisionOutcome(True, "confirmed"), DecisionOutcome(False, "lost")]
)
async def test_outcome_retains_action_and_detail(inbox, result) -> None:
    """Only confirmed success is Applied; every unconfirmed outcome is Unknown."""
    approvals, effect, _ = inbox
    effect.return_value = result
    request = approvals.offer(REQUEST_ID, Subject(), None)
    assert await approvals.decide(REQUEST_ID, "deny", revision=request.revision) == result
    completed = approvals.get(REQUEST_ID)
    assert completed.state == (ApprovalState.APPLIED if result.ok else ApprovalState.UNKNOWN)
    assert completed.action == "deny"
    assert completed.detail == result.detail
    with pytest.raises(ApprovalRefused):
        await approvals.decide(REQUEST_ID, "allow", revision=request.revision)
    effect.assert_awaited_once()


async def test_effect_exception_consumes_claim_as_unknown(inbox) -> None:
    """An adapter exception is not evidence that the effect never happened."""
    approvals, effect, _ = inbox
    effect.side_effect = BrokenPipeError("reply lost")
    request = approvals.offer(REQUEST_ID, Subject(), None)
    outcome = await approvals.decide(REQUEST_ID, "allow", revision=request.revision)
    assert not outcome.ok and "reply lost" in outcome.detail
    assert approvals.get(REQUEST_ID).state == ApprovalState.UNKNOWN
    with pytest.raises(ApprovalRefused):
        await approvals.decide(REQUEST_ID, "deny", revision=request.revision)
    effect.assert_awaited_once()


async def test_cancellation_propagates_after_retaining_unknown(held) -> None:
    """Cancelling a caller neither hides uncertainty nor restores its action."""
    approvals, effect, _, entered, _ = held
    request = approvals.offer(REQUEST_ID, Subject(), None)
    async with deciding(approvals, request) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert approvals.get(REQUEST_ID).state == ApprovalState.UNKNOWN
    with pytest.raises(ApprovalRefused):
        await approvals.decide(REQUEST_ID, "deny", revision=request.revision)
    effect.assert_awaited_once()


async def test_capacity_never_evicts_applying_or_unknown(held) -> None:
    """Memory pressure cannot turn an uncertain binding into a fresh request."""
    _, effect, _, entered, release = held
    approvals = ApprovalInbox[Subject](effect, capacity=1)
    request = approvals.offer(REQUEST_ID, Subject(), None)
    async with deciding(approvals, request) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        with pytest.raises(InboxFull):
            approvals.offer("other", Subject(), None)
        assert approvals.get(REQUEST_ID).state == ApprovalState.APPLYING
        effect.return_value = DecisionOutcome(False)
        release.set()
        await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT)
    with pytest.raises(InboxFull):
        approvals.offer("other", Subject(), None)
    assert approvals.get(REQUEST_ID).state == ApprovalState.UNKNOWN
    assert approvals.offer(REQUEST_ID, Subject(), None).revision == request.revision


@pytest.mark.parametrize("completion", ["success", "failure", "cancellation"])
async def test_late_completion_cannot_touch_reused_id(held, completion) -> None:
    """A new revision owns its ID even when a retired effect is still running."""
    approvals, effect, _, entered, release = held
    request = approvals.offer(REQUEST_ID, Subject(), None)
    async with deciding(approvals, request) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        assert approvals.invalidate([REQUEST_ID]) == 1
        replacement = approvals.offer(REQUEST_ID, Subject("new-target"), None)
        assert replacement.revision > request.revision
        if completion == "cancellation":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            effect.return_value = DecisionOutcome(completion == "success")
            release.set()
            await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT)
    assert approvals.get(REQUEST_ID) is replacement
    with pytest.raises(ApprovalRefused):
        await approvals.decide(REQUEST_ID, "allow", revision=request.revision)
    effect.assert_awaited_once()


async def test_expiry_retains_applying_and_unknown(held) -> None:
    """A passed deadline cannot erase an in-flight or uncertain effect."""
    approvals, effect, now, entered, release = held
    request = approvals.offer(REQUEST_ID, Subject(), 20.0)
    async with deciding(approvals, request) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        now[0] = 30.0
        assert approvals.expire() == 0
        assert approvals.get(REQUEST_ID).state == ApprovalState.APPLYING
        effect.return_value = DecisionOutcome(False)
        release.set()
        await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT)
    assert approvals.expire() == 0
    assert approvals.get(REQUEST_ID).state == ApprovalState.UNKNOWN


async def test_expiry_retires_only_pending_and_applied(inbox) -> None:
    """Expiry uses the injected clock and leaves non-expiring bindings alone."""
    approvals, _, now = inbox
    pending = approvals.offer("pending", Subject(), 20.0)
    applied = approvals.offer("applied", Subject(), 20.0)
    retained = approvals.offer("retained", Subject(), None)
    await approvals.decide("applied", "allow", revision=applied.revision)
    assert approvals.expire() == 0
    now[0] = 20.0
    assert approvals.expire() == 2
    assert approvals.snapshot().requests == (retained,)
    assert approvals.offer("pending", Subject(), 30.0).revision > pending.revision


async def test_unavailability_keeps_inflight_result_and_retained_state(held) -> None:
    """Source failure disables new actions but does not erase a claimed result."""
    approvals, _, _, entered, release = held
    request = approvals.offer(REQUEST_ID, Subject(), None)
    async with deciding(approvals, request) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        approvals.set_available(False, "fetch failed")
        release.set()
        await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT)
    unavailable = approvals.snapshot()
    assert not unavailable.available and unavailable.reason == "fetch failed"
    assert unavailable.requests[0].state == ApprovalState.APPLIED
    approvals.set_available(True)
    assert approvals.snapshot().available
    assert approvals.snapshot().reason == ""
    assert not unavailable.available


async def test_watch_seeds_late_observers_and_coalesces_complete_snapshots(inbox) -> None:
    """Slow readers skip event history, never requests from the current state."""
    approvals, _, _ = inbox
    original = approvals.offer(REQUEST_ID, Subject(), None)
    first, second = approvals.watch(), approvals.watch()
    try:
        assert (await anext(first)).requests == (original,)
        assert (await anext(second)).requests == (original,)
        for index in range(25):
            approvals.offer(f"burst-{index}", Subject(), None)
        approvals.invalidate([REQUEST_ID])
        approvals.set_available(False, "offline")
        latest = approvals.snapshot()
        assert len(latest.requests) == 25
        assert await asyncio.wait_for(anext(first), timeout=BARRIER_TIMEOUT) == latest
        assert await asyncio.wait_for(anext(second), timeout=BARRIER_TIMEOUT) == latest
        await first.aclose()
        assert len(approvals._observers) == 1
        reconnect = approvals.watch()
        try:
            assert await anext(reconnect) == latest
        finally:
            await reconnect.aclose()
    finally:
        await first.aclose()
        await second.aclose()
    assert not approvals._observers


async def test_watch_wakeup_and_cancel_cleanup(inbox) -> None:
    """A suspended reader wakes on change and unregisters when cancelled."""
    approvals, _, _ = inbox
    watcher = approvals.watch()
    assert (await anext(watcher)).requests == ()
    next_snapshot = asyncio.create_task(anext(watcher))
    asyncio.get_running_loop().call_soon(approvals.offer, REQUEST_ID, Subject(), None)
    assert await asyncio.wait_for(next_snapshot, timeout=BARRIER_TIMEOUT) == approvals.snapshot()
    pending = asyncio.create_task(anext(watcher))
    asyncio.get_running_loop().call_soon(pending.cancel)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(pending, timeout=BARRIER_TIMEOUT)
    assert not approvals._observers


async def test_watch_publishes_claim_and_uncertain_completion(held) -> None:
    """An attached observer and a late observer both see non-actionable state."""
    approvals, _, _, entered, _ = held
    request = approvals.offer(REQUEST_ID, Subject(), None)
    watcher = approvals.watch()
    try:
        assert (await anext(watcher)).requests == (request,)
        async with deciding(approvals, request) as task:
            await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
            applying = await asyncio.wait_for(anext(watcher), timeout=BARRIER_TIMEOUT)
            assert applying.requests[0].state == ApprovalState.APPLYING
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        unknown = await asyncio.wait_for(anext(watcher), timeout=BARRIER_TIMEOUT)
        assert unknown.requests[0].state == ApprovalState.UNKNOWN
        late = approvals.watch()
        try:
            assert await anext(late) == unknown
        finally:
            await late.aclose()
        assert applying.requests[0].state == ApprovalState.APPLYING
    finally:
        await watcher.aclose()


async def test_instances_do_not_share_requests_effects_or_observers() -> None:
    """Identical source-local IDs are independent in separately embedded cores."""
    left_effect = AsyncMock(return_value=DecisionOutcome(True))
    right_effect = AsyncMock(return_value=DecisionOutcome(False))
    left, right = ApprovalInbox[Subject](left_effect), ApprovalInbox[Subject](right_effect)
    first = left.offer(REQUEST_ID, Subject(), None)
    second = right.offer(REQUEST_ID, Subject("other-source"), None)
    await left.decide(REQUEST_ID, "allow", revision=first.revision)
    assert right.get(REQUEST_ID) is second
    right_effect.assert_not_awaited()
    await right.decide(REQUEST_ID, "deny", revision=second.revision)
    assert left.get(REQUEST_ID).state == ApprovalState.APPLIED
    assert right.get(REQUEST_ID).state == ApprovalState.UNKNOWN
    left.set_available(False)
    assert right.snapshot().available
    left.invalidate([REQUEST_ID])
    assert right.get(REQUEST_ID) is not None


def test_core_imports_and_runs_without_transport_dependencies() -> None:
    """A clean interpreter can embed the inbox with every adapter import blocked."""
    script = """
import asyncio
import importlib.abc
import sys

class NoAdapters(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {
            'asyncvarlink', 'dbus_fast', 'terok_shield', 'terok_sandbox', 'terok_util', 'yaml'
        }:
            raise AssertionError(f'Unexpected adapter import: {fullname}')

sys.meta_path.insert(0, NoAdapters())
from terok_clearance.domain.approvals import ApprovalInbox, DecisionOutcome

async def apply(subject, action):
    return DecisionOutcome(True)

async def main():
    inbox = ApprovalInbox(apply)
    request = inbox.offer('id', ('immutable', 'subject'), None)
    assert (await inbox.decide('id', 'allow', revision=request.revision)).ok

asyncio.run(main())
"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=BARRIER_TIMEOUT
    )
    assert result.returncode == 0, result.stderr
