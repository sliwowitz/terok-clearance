# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Deterministic snapshot, notification and decision interleavings."""

import asyncio
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager
from dataclasses import FrozenInstanceError, dataclass, replace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from terok_clearance.domain.approvals import (
    ApprovalRequest,
    ApprovalSnapshot,
    ApprovalState,
    DecisionOutcome,
)
from terok_clearance.notifications.approvals import ApprovalPresenter, ApprovalPrompt
from terok_clearance.notifications.callback import CallbackNotifier, Notification

TIMEOUT = 5.0
REQUEST = ApprovalRequest("request-1", "Subject", None, 1)
PROMPT = ApprovalPrompt(
    "Review Subject", "Details", "container", "label", "project", "task", "build"
)


def snapshot(*requests: ApprovalRequest[str], available: bool = True) -> ApprovalSnapshot[str]:
    """Make a complete source snapshot with an explicit outage explanation."""
    return ApprovalSnapshot(requests, available, "" if available else "Source disconnected")


@asynccontextmanager
async def running(coroutine: Coroutine[Any, Any, Any]) -> AsyncIterator[asyncio.Task[Any]]:
    """Bound every spawned test task's lifetime even when an assertion fails."""
    task = asyncio.create_task(coroutine)
    try:
        yield task
    finally:
        task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), TIMEOUT)


@dataclass
class Harness:
    """Observed notifier effects and a caller-controlled decision callback."""

    presenter: ApprovalPresenter[str]
    notifier: CallbackNotifier
    decide: AsyncMock
    notices: list[Notification]
    closed: list[int]
    delivered: asyncio.Queue[Notification]

    async def update(self, snapshot: ApprovalSnapshot[str]) -> None:
        """Admit state, then await the owned renderer only where a test needs delivery."""
        await self.presenter.update(snapshot)
        if task := self.presenter._render_task:
            await asyncio.wait_for(asyncio.shield(task), TIMEOUT)

    async def state(self, state: str) -> Notification:
        """Await an observed state, not an arbitrary scheduler delay."""
        async with asyncio.timeout(TIMEOUT):
            while (notice := await self.delivered.get()).state != state:
                pass
        return notice


@pytest.fixture
async def harness() -> AsyncIterator[Harness]:
    """Keep the injected notifier alive while the presenter owns only its handles."""
    notices: list[Notification] = []
    closed: list[int] = []
    delivered: asyncio.Queue[Notification] = asyncio.Queue()

    def record(notice: Notification) -> None:
        notices.append(notice)
        delivered.put_nowait(notice)

    notifier = CallbackNotifier(record, on_close=closed.append)
    decide = AsyncMock(return_value=DecisionOutcome(True))
    presenter = ApprovalPresenter(notifier, describe=lambda _: PROMPT, decide=decide)
    harness = Harness(presenter, notifier, decide, notices, closed, delivered)
    try:
        yield harness
    finally:
        await asyncio.wait_for(harness.presenter.close(), TIMEOUT)


async def test_pending_labels_actions_and_attention_hints(harness: Harness) -> None:
    """Both structured consumers and desktop notifications receive complete context."""
    harness.notifier.notify = AsyncMock(wraps=harness.notifier.notify)
    await harness.update(snapshot(REQUEST))
    notice = harness.notices[-1]
    assert notice.summary == "Pending: Review Subject"
    assert notice.body == PROMPT.body
    assert notice.actions == [("allow", "Allow"), ("deny", "Deny")]
    assert notice.timeout_ms == 0
    assert (notice.container_id, notice.container_name) == ("container", "label")
    assert (notice.project, notice.task_id, notice.task_name) == ("project", "task", "build")
    hints = harness.notifier.notify.call_args.kwargs["hints"]
    assert hints["urgency"].value == 2
    assert hints["resident"].value is True
    with pytest.raises(FrozenInstanceError):
        PROMPT.title = "Changed"
    await harness.update(snapshot(REQUEST))
    assert len(harness.notices) == 1


async def test_initial_applied_history_is_not_replayed(harness: Harness) -> None:
    """Reconnecting does not manufacture confirmation popups for old decisions."""
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.APPLIED, action="allow")))
    assert not harness.notices


async def test_double_click_claims_before_dispatch_and_stale_pending_is_harmless(
    harness: Harness,
) -> None:
    """Even a backend invoking the same callback twice cannot schedule two effects."""
    entered, finish = asyncio.Event(), asyncio.Event()

    async def decide(*_: object) -> DecisionOutcome:
        entered.set()
        await finish.wait()
        return DecisionOutcome(True)

    harness.decide.side_effect = decide
    await harness.update(snapshot(REQUEST))
    callback = harness.notifier._callbacks[harness.notices[-1].nid]
    callback("allow")
    callback("deny")
    await asyncio.wait_for(entered.wait(), TIMEOUT)
    await harness.update(snapshot(REQUEST))
    assert harness.notices[-1].state == "applying"
    assert not harness.notices[-1].actions
    harness.decide.assert_awaited_once_with(REQUEST, "allow")
    finish.set()
    applied = await harness.state("allowed")
    assert not applied.actions
    assert applied.timeout_ms == -1
    await harness.update(snapshot(REQUEST))
    assert harness.notices[-1].state == "allowed"


@pytest.mark.parametrize(
    "failure",
    [DecisionOutcome(False, "No reply"), RuntimeError("Lost reply"), asyncio.CancelledError()],
)
async def test_uncertainty_stays_action_free_after_stale_snapshot(
    harness: Harness, failure: DecisionOutcome | BaseException
) -> None:
    """False, failed and cancelled effects all consume their one local claim."""
    if isinstance(failure, BaseException):
        harness.decide.side_effect = failure
    else:
        harness.decide.return_value = failure
    await harness.update(snapshot(REQUEST))
    callback = harness.notifier._callbacks[harness.notices[-1].nid]
    callback("deny")
    unknown = await harness.state("unknown")
    assert not unknown.actions
    assert unknown.timeout_ms == 0
    assert unknown.summary.startswith("Unknown:")
    assert "may have taken effect; check the source" in unknown.body
    await harness.update(snapshot(REQUEST))
    callback("allow")
    assert harness.notices[-1].state == "unknown"
    harness.decide.assert_awaited_once_with(REQUEST, "deny")


async def test_unavailable_pending_disables_old_callbacks_until_reconnected(
    harness: Harness,
) -> None:
    """Source outage is not an uncertain effect if nothing was ever dispatched."""
    await harness.update(snapshot(REQUEST))
    callback = harness.notifier._callbacks[harness.notices[-1].nid]
    await harness.update(snapshot(REQUEST, available=False))
    callback("allow")
    assert harness.notices[-1].state == "pending"
    assert not harness.notices[-1].actions
    assert "Source disconnected" in harness.notices[-1].body
    harness.decide.assert_not_called()
    await harness.update(snapshot(REQUEST))
    assert harness.notices[-1].actions
    harness.notifier.invoke_action(harness.notices[-1].nid, "deny")
    await harness.state("denied")


@pytest.mark.parametrize("state", [ApprovalState.PENDING, ApprovalState.APPLIED])
async def test_absence_retires_unclaimed_or_confirmed_rows(
    harness: Harness, state: ApprovalState
) -> None:
    """A complete snapshot can retire safe-to-forget presentations."""
    await harness.update(snapshot(REQUEST))
    nid = harness.notices[-1].nid
    callback = harness.notifier._callbacks[nid]
    if state == ApprovalState.APPLIED:
        await harness.update(snapshot(replace(REQUEST, state=state, action="allow")))
    await harness.update(snapshot())
    callback("allow")
    assert nid in harness.closed
    harness.decide.assert_not_called()


@pytest.mark.parametrize("state", [ApprovalState.APPLYING, ApprovalState.UNKNOWN])
async def test_missing_claimed_row_retains_unknown_attention(
    harness: Harness, state: ApprovalState
) -> None:
    """A source forgetting a possible effect does not make the warning disappear."""
    await harness.update(snapshot(replace(REQUEST, state=state, action="allow")))
    nid = harness.notices[-1].nid
    await harness.update(snapshot())
    assert harness.notices[-1].state == "unknown"
    assert not harness.notices[-1].actions
    assert nid not in harness.closed
    await harness.update(snapshot(REQUEST))
    assert harness.notices[-1].state == "unknown"
    harness.decide.assert_not_called()


async def test_confirmed_snapshot_resolves_unknown(harness: Harness) -> None:
    """Authoritative matching completion can resolve a previous missing reply."""
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.UNKNOWN)))
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.APPLIED, action="deny")))
    assert harness.notices[-1].state == "denied"
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.UNKNOWN)))
    assert harness.notices[-1].state == "denied"


async def test_confirmed_snapshot_wins_over_late_failed_decision(harness: Harness) -> None:
    """Reply/event ordering cannot turn confirmed application back into uncertainty."""
    entered, finish = asyncio.Event(), asyncio.Event()

    async def decide(*_: object) -> DecisionOutcome:
        entered.set()
        await finish.wait()
        return DecisionOutcome(False, "Reply lost")

    harness.decide.side_effect = decide
    await harness.update(snapshot(REQUEST))
    harness.notifier.invoke_action(harness.notices[-1].nid, "allow")
    await asyncio.wait_for(entered.wait(), TIMEOUT)
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.APPLIED, action="allow")))
    finish.set()
    await asyncio.gather(*tuple(harness.presenter._tasks))
    assert harness.notices[-1].state == "allowed"


async def test_late_completion_cannot_modify_new_revision(harness: Harness) -> None:
    """An old binding's uncertain row is distinct from a replacement's live action."""
    entered, finish = asyncio.Event(), asyncio.Event()

    async def decide(*_: object) -> DecisionOutcome:
        entered.set()
        await finish.wait()
        return DecisionOutcome(True)

    harness.decide.side_effect = decide
    await harness.update(snapshot(REQUEST))
    old_id = harness.notices[-1].nid
    harness.notifier.invoke_action(old_id, "allow")
    await asyncio.wait_for(entered.wait(), TIMEOUT)
    replacement = replace(REQUEST, revision=2, subject="Replacement")
    await harness.update(snapshot(replacement))
    new_id = harness.notices[-1].nid
    assert new_id != old_id
    assert harness.notices[-1].state == "pending"
    finish.set()
    assert (await harness.state("allowed")).nid == old_id
    assert new_id in harness.notifier._callbacks
    assert next(n for n in reversed(harness.notices) if n.nid == new_id).state == "pending"


async def test_slow_notification_cannot_restore_replaced_binding(harness: Harness) -> None:
    """Overlapping updates admit replacements before desktop delivery completes."""
    entered, finish = asyncio.Event(), asyncio.Event()
    original_notify = harness.notifier.notify

    async def slow_notify(*args: Any, **kwargs: Any) -> int:
        entered.set()
        await finish.wait()
        return await original_notify(*args, **kwargs)

    harness.notifier.notify = AsyncMock(side_effect=slow_notify)
    async with running(harness.presenter.update(snapshot(REQUEST))) as first:
        await asyncio.wait_for(entered.wait(), TIMEOUT)
        replacement = replace(REQUEST, revision=2)
        async with running(harness.presenter.update(snapshot(replacement))) as second:
            await asyncio.wait_for(asyncio.gather(first, second), TIMEOUT)
            finish.set()
            await asyncio.wait_for(harness.presenter._render_task, TIMEOUT)
    assert harness.closed == [harness.notices[0].nid]
    assert set(harness.notifier._callbacks) == {harness.notices[-1].nid}
    harness.notifier.invoke_action(harness.notices[-1].nid, "allow")
    await harness.state("allowed")
    harness.decide.assert_awaited_once_with(replacement, "allow")


async def test_cancelling_consumer_does_not_orphan_its_notification(harness: Harness) -> None:
    """Notification work stays owned if a watch consumer is interrupted."""
    entered, finish = asyncio.Event(), asyncio.Event()
    original_notify = harness.notifier.notify

    async def slow_notify(*args: Any, **kwargs: Any) -> int:
        entered.set()
        await finish.wait()
        return await original_notify(*args, **kwargs)

    harness.notifier.notify = AsyncMock(side_effect=slow_notify)

    async def consume() -> None:
        await harness.presenter.update(snapshot(REQUEST))
        await asyncio.Event().wait()

    async with running(consume()) as update:
        await asyncio.wait_for(entered.wait(), TIMEOUT)
        update.cancel()
        with pytest.raises(asyncio.CancelledError):
            await update
        finish.set()
        await harness.state("pending")
    await harness.presenter.close()
    assert harness.notices[-1].nid in harness.closed
    assert not harness.notifier._callbacks
    assert not harness.presenter._tasks


async def test_close_cancels_decision_and_revokes_captured_callbacks(harness: Harness) -> None:
    """Closing owns all local tasks without disconnecting the injected notifier."""
    entered, cancelled = asyncio.Event(), asyncio.Event()

    async def decide(*_: object) -> DecisionOutcome:
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()
        raise AssertionError("unreachable")

    harness.decide.side_effect = decide
    harness.notifier.disconnect = AsyncMock()
    await harness.update(snapshot(REQUEST))
    callback = harness.notifier._callbacks[harness.notices[-1].nid]
    callback("allow")
    await asyncio.wait_for(entered.wait(), TIMEOUT)
    await harness.presenter.close()
    assert cancelled.is_set()
    assert not harness.presenter._tasks
    assert not harness.notifier._callbacks
    callback("deny")
    await harness.update(snapshot(REQUEST))
    harness.decide.assert_awaited_once()
    harness.notifier.disconnect.assert_not_called()


async def test_slow_notify_returning_after_close_is_retired(harness: Harness) -> None:
    """Even a notifier that finishes during cancellation cannot install a stale action."""
    entered = asyncio.Event()
    original_notify = harness.notifier.notify

    async def notify_during_cancel(*args: Any, **kwargs: Any) -> int:
        entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            return await original_notify(*args, **kwargs)

    harness.notifier.notify = AsyncMock(side_effect=notify_during_cancel)
    async with running(harness.presenter.update(snapshot(REQUEST))):
        await asyncio.wait_for(entered.wait(), TIMEOUT)
        await harness.presenter.close()
    assert harness.closed == [harness.notices[-1].nid]
    assert not harness.notifier._callbacks
    assert not harness.presenter._tasks


async def test_applied_notification_can_be_suppressed_without_enabling_retry(
    harness: Harness,
) -> None:
    """Shield can preserve its category settings while Unknown remains attention-worthy."""
    await harness.presenter.close()
    harness.presenter = ApprovalPresenter(
        harness.notifier, describe=lambda _: PROMPT, decide=harness.decide, notify_applied=False
    )
    await harness.update(snapshot(REQUEST))
    nid = harness.notices[-1].nid
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.UNKNOWN, action="allow")))
    assert harness.notices[-1].state == "unknown"
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.APPLIED, action="allow")))
    assert nid in harness.closed
    await harness.update(snapshot(REQUEST))
    assert not harness.notifier._callbacks
    assert not any(n.state == "allowed" for n in harness.notices)


async def test_cancelled_close_caller_does_not_cancel_handle_cleanup(harness: Harness) -> None:
    """The owner can await the same cleanup again after its first waiter is cancelled."""
    await harness.update(snapshot(REQUEST))
    entered, finish = asyncio.Event(), asyncio.Event()
    original_close = harness.notifier.close

    async def slow_close(nid: int) -> None:
        entered.set()
        await finish.wait()
        await original_close(nid)

    harness.notifier.close = AsyncMock(side_effect=slow_close)
    async with running(harness.presenter.close()) as closing:
        await asyncio.wait_for(entered.wait(), TIMEOUT)
        closing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await closing
        finish.set()
        await harness.presenter.close()
    assert not harness.notifier._callbacks


async def test_failed_handle_cleanup_still_awaits_other_handles(harness: Harness) -> None:
    """One backend close failure must not abandon the other notification tasks."""
    await harness.update(snapshot(REQUEST, replace(REQUEST, request_id="request-2")))
    first_id, second_id = (notice.nid for notice in harness.notices)
    entered, finish = asyncio.Event(), asyncio.Event()
    original_close = harness.notifier.close

    async def close(nid: int) -> None:
        await original_close(nid)
        if nid == first_id:
            raise RuntimeError("Close transport failed")
        entered.set()
        await finish.wait()

    harness.notifier.close = AsyncMock(side_effect=close)
    async with running(harness.presenter.close()) as closing:
        await asyncio.wait_for(entered.wait(), TIMEOUT)
        assert not closing.done()
        finish.set()
        with pytest.raises(RuntimeError, match="Close transport failed"):
            await closing
    assert second_id in harness.closed
    assert not harness.notifier._callbacks
    # The fixture also awaits close; preserve the observed failure in this test only.
    harness.presenter = ApprovalPresenter(
        harness.notifier, describe=lambda _: PROMPT, decide=harness.decide
    )


async def test_invalid_action_is_not_dispatched(harness: Harness) -> None:
    """Only the two fixed protocol actions can consume a local claim."""
    await harness.update(snapshot(REQUEST))
    callback = harness.notifier._callbacks[harness.notices[-1].nid]
    callback("repeat")
    callback("default")
    harness.decide.assert_not_called()
    callback("allow")
    await harness.state("allowed")


async def test_cancellation_during_action_registration_closes_the_handle(harness: Harness) -> None:
    """A returned notification ID is owned before the next await registers its action."""
    entered = asyncio.Event()

    async def slow_registration(*_: object) -> None:
        entered.set()
        await asyncio.Event().wait()

    harness.notifier.on_action = AsyncMock(side_effect=slow_registration)
    async with running(harness.presenter.update(snapshot(REQUEST))):
        await asyncio.wait_for(entered.wait(), TIMEOUT)
        await harness.presenter.close()
    assert harness.closed == [harness.notices[-1].nid]
    assert not harness.presenter._tasks


async def test_unconfirmed_property_tracks_claim_missing_row_and_confirmation(
    harness: Harness,
) -> None:
    """Discovery retains a vanished source only while a warning would otherwise be lost."""
    entered, finish = asyncio.Event(), asyncio.Event()

    async def decide(*_: object) -> DecisionOutcome:
        entered.set()
        await finish.wait()
        return DecisionOutcome(False)

    harness.decide.side_effect = decide
    assert not harness.presenter.has_unconfirmed
    await harness.update(snapshot(REQUEST))
    assert not harness.presenter.has_unconfirmed
    harness.notifier.invoke_action(harness.notices[-1].nid, "allow")
    assert harness.presenter.has_unconfirmed
    await asyncio.wait_for(entered.wait(), TIMEOUT)
    await harness.update(snapshot())
    assert harness.presenter.has_unconfirmed
    finish.set()
    await asyncio.gather(*tuple(harness.presenter._tasks))
    assert harness.presenter.has_unconfirmed
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.APPLIED, action="allow")))
    assert not harness.presenter.has_unconfirmed
    await harness.update(snapshot(replace(REQUEST, revision=2, state=ApprovalState.UNKNOWN)))
    assert harness.presenter.has_unconfirmed
    await harness.presenter.close()
    assert not harness.presenter.has_unconfirmed


async def test_sequential_source_updates_do_not_wait_for_slow_desktop(harness: Harness) -> None:
    """A blocked notifier cannot prevent a watch loop from disabling old actions."""
    await harness.update(snapshot(REQUEST))
    callback = harness.notifier._callbacks[harness.notices[-1].nid]
    entered, finish = asyncio.Event(), asyncio.Event()
    original_notify = harness.notifier.notify

    async def slow_notify(*args: Any, **kwargs: Any) -> int:
        entered.set()
        await finish.wait()
        return await original_notify(*args, **kwargs)

    harness.notifier.notify = AsyncMock(side_effect=slow_notify)
    changed = replace(REQUEST, detail="Updated prompt")
    await asyncio.wait_for(harness.presenter.update(snapshot(changed)), TIMEOUT)
    await asyncio.wait_for(entered.wait(), TIMEOUT)
    await asyncio.wait_for(harness.presenter.update(snapshot(changed, available=False)), TIMEOUT)
    callback("allow")
    harness.decide.assert_not_called()
    finish.set()
    await asyncio.wait_for(harness.presenter._render_task, TIMEOUT)
    assert harness.notices[-1].state == "pending"
    assert not harness.notices[-1].actions


async def test_source_loss_turns_applying_into_unknown(harness: Harness) -> None:
    """An interrupted observation must not present an indefinitely ongoing effect."""
    applying = replace(REQUEST, state=ApprovalState.APPLYING, action="allow")
    await harness.update(snapshot(applying))
    assert harness.notices[-1].state == "applying"
    await harness.update(snapshot(applying, available=False))
    notice = harness.notices[-1]
    assert notice.state == "unknown"
    assert "may have taken effect; check the source" in notice.body
    await harness.update(snapshot(applying))
    assert harness.notices[-1].state == "unknown"
    await harness.update(snapshot(replace(applying, state=ApprovalState.APPLIED)))
    assert harness.notices[-1].state == "allowed"
    await harness.update(snapshot(applying, available=False))
    assert harness.notices[-1].state == "allowed"


@pytest.mark.parametrize("cancelled", [False, True])
async def test_authoritative_unknown_detail_survives_late_generic_failure(
    harness: Harness, cancelled: bool
) -> None:
    """The source's specific refusal is not replaced by a lost/cancelled RPC reply."""
    entered, finish = asyncio.Event(), asyncio.Event()
    detail = "Mandatory security tier still denies this destination"

    async def decide(*_: object) -> DecisionOutcome:
        entered.set()
        await finish.wait()
        if cancelled:
            raise asyncio.CancelledError
        return DecisionOutcome(False)

    harness.decide.side_effect = decide
    await harness.update(snapshot(REQUEST))
    harness.notifier.invoke_action(harness.notices[-1].nid, "allow")
    await asyncio.wait_for(entered.wait(), TIMEOUT)
    observed = replace(REQUEST, state=ApprovalState.UNKNOWN, action="allow", detail=detail)
    await harness.update(snapshot(observed))
    finish.set()
    await asyncio.gather(*tuple(harness.presenter._tasks), return_exceptions=True)
    await harness.update(snapshot(replace(observed, detail="")))
    assert detail in harness.notices[-1].body
    assert harness.notices[-1].state == "unknown"


async def test_authoritative_unknown_detail_arriving_after_failed_reply_is_displayed(
    harness: Harness,
) -> None:
    """A later source reason improves the local warning without resurrecting actions."""
    harness.decide.return_value = DecisionOutcome(False)
    await harness.update(snapshot(REQUEST))
    harness.notifier.invoke_action(harness.notices[-1].nid, "deny")
    await harness.state("unknown")
    detail = "Kernel update did not finish"
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.UNKNOWN, detail=detail)))
    assert detail in harness.notices[-1].body
    assert not harness.notices[-1].actions
    await harness.update(snapshot(replace(REQUEST, state=ApprovalState.APPLIED, action="deny")))
    assert detail not in harness.notices[-1].body
    assert harness.notices[-1].state == "denied"


async def test_detailed_failed_reply_after_outage_is_not_masked(harness: Harness) -> None:
    """Generic source loss consumes no diagnostic slot ahead of the actual failure."""
    entered, finish = asyncio.Event(), asyncio.Event()
    detail = "Mandatory security tier still denies this destination"

    async def decide(*_: object) -> DecisionOutcome:
        entered.set()
        await finish.wait()
        return DecisionOutcome(False, detail)

    harness.decide.side_effect = decide
    await harness.update(snapshot(REQUEST))
    harness.notifier.invoke_action(harness.notices[-1].nid, "allow")
    await asyncio.wait_for(entered.wait(), TIMEOUT)
    await harness.update(snapshot(REQUEST, available=False))
    assert harness.notices[-1].state == "unknown"
    finish.set()
    await asyncio.gather(*tuple(harness.presenter._tasks))
    await harness.update(snapshot(REQUEST, available=False))
    assert detail in harness.notices[-1].body
