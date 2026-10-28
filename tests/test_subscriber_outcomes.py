# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Deterministic interleavings of verdict replies, streamed outcomes and UI actions."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest

from terok_clearance.client.subscriber import NOTIFY_BLOCKED, EventSubscriber
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.notifications.callback import CallbackNotifier, Notification

from .conftest import CONTAINER, DEST_IP

REQUEST = f"{CONTAINER}:1"
BARRIER_TIMEOUT = 5.0


def _block(request: str = REQUEST) -> ClearanceEvent:
    """A request whose destination is shared by successive reader events."""
    return ClearanceEvent(
        type="connection_blocked", container=CONTAINER, request_id=request, dest=DEST_IP
    )


def _outcome(ok: bool) -> ClearanceEvent:
    """The stream's application outcome for the first request."""
    return ClearanceEvent(
        type="verdict_applied", container=CONTAINER, request_id=REQUEST, action="allow", ok=ok
    )


@pytest.fixture
def presentation() -> tuple[EventSubscriber, CallbackNotifier, list[Notification]]:
    """Use the real callback backend, but a controllable verdict transport."""
    notifications: list[Notification] = []
    notifier = CallbackNotifier(on_notify=notifications.append)
    client = MagicMock(verdict=AsyncMock(return_value=False), stop=AsyncMock())
    return EventSubscriber(notifier, client=client), notifier, notifications


@asynccontextmanager
async def _running_verdict(subscriber: EventSubscriber) -> AsyncIterator[asyncio.Task[None]]:
    """Bound race-test waits and reap the action even when an assertion fails."""
    task = asyncio.create_task(subscriber._send_verdict(subscriber._pending[REQUEST], "allow"))
    try:
        async with asyncio.timeout(BARRIER_TIMEOUT):
            yield task
    finally:
        task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), BARRIER_TIMEOUT)


@pytest.mark.parametrize("error", [None, OSError("reply lost")])
async def test_unconfirmed_reply_stays_unknown_without_actions(presentation, error) -> None:
    """Neither refusal nor transport failure proves that access was left unchanged."""
    subscriber, notifier, notifications = presentation
    subscriber._client.verdict.side_effect = error
    await subscriber._on_event(_block())
    pending = subscriber._pending[REQUEST]
    await subscriber._send_verdict(pending, "allow")

    assert notifications[-1].state == "unknown"
    assert notifications[-1].timeout_ms == 0
    assert notifications[-1].actions == []
    assert subscriber._pending[REQUEST] is pending
    notifier.invoke_action(pending.notification_id, "allow")
    subscriber._client.verdict.assert_awaited_once()


@pytest.mark.parametrize("reason_first", [False, True])
async def test_unknown_diagnostic_survives_reply_stream_order(presentation, reason_first) -> None:
    """The bare RPC result never erases a diagnostic delivered on the event stream."""
    subscriber, _, notifications = presentation
    await subscriber._on_event(_block())
    detailed = _outcome(False)
    detailed.reason = "Policy refusal: review the override."
    outcomes = [detailed, _outcome(False)] if reason_first else [_outcome(False), detailed]
    for event in outcomes:
        await subscriber._on_event(event)

    assert detailed.reason in notifications[-1].body
    assert notifications[-1].state == "unknown"
    assert notifications[-1].actions == []


async def test_unknown_survives_new_block_and_duplicate_does_not_reactivate(presentation) -> None:
    """Only a pending prompt can be coalesced; Unknown retains its own attention row."""
    subscriber, _, notifications = presentation
    await subscriber._on_event(_block())
    await subscriber._on_event(_outcome(False))
    unknown = subscriber._pending[REQUEST]
    await subscriber._on_event(_block())
    assert notifications[-1].state == "unknown"
    await subscriber._on_event(_block(f"{CONTAINER}:2"))
    assert subscriber._pending[REQUEST] is unknown
    assert unknown.state == "unknown"
    assert notifications[-1].replaces_id == 0
    assert notifications[-1].nid != unknown.notification_id


async def test_stale_action_cannot_claim_replacement(presentation) -> None:
    """A callback queued before coalescing cannot act on the new prompt."""
    subscriber, _, _ = presentation
    await subscriber._on_event(_block())
    prior = subscriber._pending[REQUEST]
    await subscriber._on_event(_block(f"{CONTAINER}:2"))
    await subscriber._send_verdict(prior, "allow")
    subscriber._client.verdict.assert_not_called()


@pytest.mark.parametrize("late_reply", [False, True])
async def test_stream_confirmation_wins_over_late_rpc_reply(presentation, late_reply) -> None:
    """A confirmed application cannot be regressed by a later RPC failure."""
    subscriber, _, notifications = presentation
    entered, release = asyncio.Event(), asyncio.Event()

    async def verdict(*_args):
        entered.set()
        await asyncio.wait_for(release.wait(), BARRIER_TIMEOUT)
        return late_reply

    subscriber._client.verdict.side_effect = verdict
    await subscriber._on_event(_block())
    async with _running_verdict(subscriber) as task:
        await entered.wait()
        await subscriber._on_event(_outcome(True))
        release.set()
        await task
    assert notifications[-1].state == "allowed"
    assert REQUEST not in subscriber._pending


async def test_inflight_duplicate_cannot_restore_actions(presentation) -> None:
    """A second action and repeated reader event do not reopen a claimed prompt."""
    subscriber, _, notifications = presentation
    entered, release = asyncio.Event(), asyncio.Event()

    async def verdict(*_args):
        entered.set()
        await asyncio.wait_for(release.wait(), BARRIER_TIMEOUT)
        return False

    subscriber._client.verdict.side_effect = verdict
    await subscriber._on_event(_block())
    pending = subscriber._pending[REQUEST]
    async with _running_verdict(subscriber) as task:
        await entered.wait()
        await subscriber._send_verdict(pending, "deny")
        await subscriber._on_event(_block())
        assert notifications[-1].state == "applying"
        assert notifications[-1].actions == []
        release.set()
        await task
    subscriber._client.verdict.assert_awaited_once()


async def test_old_reply_cannot_replace_new_request_after_purge(presentation) -> None:
    """Identity, not the request's spelling, fences completion after lifecycle cleanup."""
    subscriber, _, notifications = presentation
    entered, release = asyncio.Event(), asyncio.Event()

    async def verdict(*_args):
        entered.set()
        await asyncio.wait_for(release.wait(), BARRIER_TIMEOUT)
        return False

    subscriber._client.verdict.side_effect = verdict
    await subscriber._on_event(_block())
    async with _running_verdict(subscriber) as task:
        await entered.wait()
        await subscriber._purge_container(CONTAINER)
        await subscriber._on_event(_block())
        replacement = subscriber._pending[REQUEST]
        release.set()
        await task
    assert subscriber._pending[REQUEST] is replacement
    assert notifications[-1].state == "pending"


async def test_unknown_is_attention_not_optional_confirmation(presentation) -> None:
    """Suppressing informational verdict popups must not hide an uncertain outcome."""
    subscriber, _, notifications = presentation
    subscriber._enabled_categories = frozenset({NOTIFY_BLOCKED})
    await subscriber._on_event(_block())
    await subscriber._on_event(_outcome(False))
    assert notifications[-1].state == "unknown"


async def test_confirmed_outcome_resolves_unknown(presentation) -> None:
    """A later genuine application event resolves uncertainty without an automatic retry."""
    subscriber, _, notifications = presentation
    await subscriber._on_event(_block())
    await subscriber._send_verdict(subscriber._pending[REQUEST], "allow")
    await subscriber._on_event(_outcome(True))
    assert notifications[-1].state == "allowed"
    assert REQUEST not in subscriber._pending


async def test_successful_rpc_is_confirmation_without_stream_event(presentation) -> None:
    """A lost stream notification need not leave a confirmed RPC outcome applying forever."""
    subscriber, _, notifications = presentation
    subscriber._client.verdict.return_value = True
    await subscriber._on_event(_block())
    await subscriber._send_verdict(subscriber._pending[REQUEST], "deny")
    assert notifications[-1].state == "denied"
    assert REQUEST not in subscriber._pending


@pytest.mark.parametrize("lifecycle", ["container_exited", "shield_down", "shield_disengaged"])
async def test_lifecycle_cleanup_precedes_next_stream_request(presentation, lifecycle) -> None:
    """An old-run purge must not be queued behind the next run's new request."""
    subscriber, _, _ = presentation
    subscriber._enabled_categories = frozenset({NOTIFY_BLOCKED})
    await subscriber._on_event(_block())
    await subscriber._on_event(ClearanceEvent(type=lifecycle, container=CONTAINER))
    await subscriber._on_event(_block(f"{CONTAINER}:2"))
    await asyncio.wait_for(asyncio.gather(*subscriber._tasks), BARRIER_TIMEOUT)
    assert REQUEST not in subscriber._pending
    assert subscriber._pending[f"{CONTAINER}:2"].state == "pending"


async def test_applying_display_failure_does_not_drop_elected_verdict(presentation) -> None:
    """A broken popup must not strand a claimed operator action before its RPC."""
    subscriber, notifier, _ = presentation
    await subscriber._on_event(_block())
    notifier.notify = AsyncMock(side_effect=[OSError("display unavailable"), 1])
    await subscriber._send_verdict(subscriber._pending[REQUEST], "allow")
    subscriber._client.verdict.assert_awaited_once()
    assert subscriber._pending[REQUEST].state == "unknown"


async def test_unknown_display_failure_does_not_suppress_later_outcome(presentation) -> None:
    """A subsequent outcome can display Unknown after a transient notifier failure."""
    subscriber, notifier, _ = presentation
    await subscriber._on_event(_block())
    notifier.notify = AsyncMock(side_effect=[OSError("display unavailable"), 1])
    await subscriber._on_event(_outcome(False))
    await subscriber._on_event(_outcome(False))
    assert notifier.notify.await_count == 2
    assert subscriber._pending[REQUEST].state == "unknown"


async def test_confirmed_display_failure_closes_obsolete_prompt(presentation) -> None:
    """Do not leave a known-resolved request presented as actionable when its update fails."""
    subscriber, notifier, _ = presentation
    await subscriber._on_event(_block())
    notifier.notify = AsyncMock(side_effect=OSError("display unavailable"))
    notifier.close = AsyncMock()
    await subscriber._on_event(_outcome(True))
    notifier.close.assert_awaited_once_with(1)
    assert REQUEST not in subscriber._pending


async def test_replacement_ids_are_used_for_updates_and_cleanup(presentation) -> None:
    """Track the notifier's actual ID, including a backend that allocates anew."""
    subscriber, notifier, _ = presentation
    await subscriber._on_event(_block())
    pending = subscriber._pending[REQUEST]
    notifier.notify = AsyncMock(side_effect=[2, 3])
    notifier.close = AsyncMock()
    await subscriber._send_verdict(pending, "allow")
    assert [call.kwargs["replaces_id"] for call in notifier.notify.await_args_list] == [1, 2]
    assert pending.notification_id == 3
    await subscriber._purge_container(CONTAINER)
    notifier.close.assert_awaited_once_with(3)


async def test_shutdown_retires_rows_and_refuses_incoming_actions(presentation) -> None:
    """Callbacks queued during transport shutdown cannot submit new verdicts."""
    subscriber, notifier, notifications = presentation
    closed = notifier._on_close = Mock()
    await subscriber._on_event(_block())

    async def stop():
        notifier.invoke_action(1, "allow")
        await subscriber._on_event(_block(f"{CONTAINER}:2"))

    subscriber._client.stop.side_effect = stop
    await subscriber.stop()
    subscriber._client.verdict.assert_not_called()
    closed.assert_called_once_with(1)
    assert len(notifications) == 1
    assert not subscriber._pending
    assert not subscriber._tasks
