# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Shield snapshot projection preserves authority, identity and uncertain decisions."""

import asyncio
from collections.abc import AsyncIterator
from dataclasses import replace
from unittest.mock import AsyncMock, MagicMock

import pytest

from terok_clearance.client.subscriber import NOTIFY_BLOCKED, EventSubscriber
from terok_clearance.domain.approvals import DecisionOutcome
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.notifications.callback import CallbackNotifier, Notification
from terok_clearance.wire.approvals import ShieldApproval, ShieldApprovalSnapshot

from .conftest import CONTAINER, DEST_IP, DOMAIN

REQUEST = f"{CONTAINER}:1"
EPOCH = "first-hub"
BARRIER_TIMEOUT = 5.0


def _snapshot(
    state: str = "pending", *, epoch: str = EPOCH, request: str = REQUEST, revision: int = 1
) -> ShieldApprovalSnapshot:
    """One authoritative binding with a complete trusted dossier."""
    event = ClearanceEvent(
        type="connection_blocked",
        container=CONTAINER,
        request_id=request,
        dest=DEST_IP,
        domain=DOMAIN,
        port=443,
        proto=6,
        dossier={"project": "p", "task": "t", "name": "original", "container_name": "worker"},
    )
    return ShieldApprovalSnapshot(
        epoch,
        [ShieldApproval(event, revision, state, "allow" if state != "pending" else "", "")],
        True,
        "",
    )


async def _feed(subscriber: EventSubscriber, snapshot: ShieldApprovalSnapshot | None) -> None:
    """Admit a snapshot, then observe its separately owned notification delivery."""
    await subscriber._on_approvals(snapshot)
    if subscriber._presenter._render_task is not None:
        await asyncio.wait_for(asyncio.shield(subscriber._presenter._render_task), BARRIER_TIMEOUT)


@pytest.fixture
async def presentation() -> AsyncIterator[
    tuple[EventSubscriber, CallbackNotifier, list[Notification]]
]:
    """Use a real callback backend and controlled one-shot decision transport."""
    notifications: list[Notification] = []
    notifier = CallbackNotifier(on_notify=notifications.append)
    client = MagicMock(
        decide=AsyncMock(return_value=DecisionOutcome(False, "reply lost")), stop=AsyncMock()
    )
    subscriber = EventSubscriber(notifier, client=client)
    try:
        yield subscriber, notifier, notifications
    finally:
        await subscriber.stop()


async def test_snapshot_identity_and_exact_decision_binding(presentation) -> None:
    subscriber, notifier, notifications = presentation
    await _feed(subscriber, _snapshot())
    row = notifications[-1]
    assert (row.container_id, row.container_name, row.project, row.task_id, row.task_name) == (
        CONTAINER,
        "worker",
        "p",
        "t",
        "original",
    )
    notifier.invoke_action(row.nid, "allow")
    async with asyncio.timeout(BARRIER_TIMEOUT):
        while not subscriber._client.decide.await_count:
            await asyncio.sleep(0)
        await asyncio.gather(*subscriber._presenter._tasks)
    subscriber._client.decide.assert_awaited_once_with(EPOCH, REQUEST, 1, "allow")
    assert notifications[-1].state == "unknown"
    assert notifications[-1].actions == []
    assert subscriber.has_unconfirmed


async def test_audit_events_cannot_create_or_resolve_approval(presentation) -> None:
    subscriber, _, notifications = presentation
    await subscriber._on_event(_snapshot().requests[0].event)
    assert notifications == []
    await _feed(subscriber, _snapshot("unknown"))
    await subscriber._on_event(
        ClearanceEvent(
            type="verdict_applied",
            container=CONTAINER,
            request_id=REQUEST,
            action="allow",
            ok=True,
        )
    )
    assert notifications[-1].state == "unknown"


async def test_same_destination_distinct_authoritative_ids_never_coalesce(presentation) -> None:
    subscriber, _, notifications = presentation
    first, second = _snapshot(), _snapshot(request=f"{CONTAINER}:2", revision=2)
    await _feed(subscriber, replace(first, requests=first.requests + second.requests))
    assert len(notifications) == 2
    assert all(row.replaces_id == 0 for row in notifications)


async def test_new_epoch_is_distinct_and_old_unknown_survives_absence(presentation) -> None:
    subscriber, _, notifications = presentation
    await _feed(subscriber, _snapshot("unknown"))
    old = notifications[-1]
    await _feed(subscriber, _snapshot(epoch="replacement-hub"))
    assert notifications[-1].state == "pending"
    assert notifications[-1].nid != old.nid
    assert subscriber.has_unconfirmed
    await _feed(subscriber, None)
    assert notifications[-1].state == "pending"
    assert notifications[-1].actions == []
    assert subscriber.has_unconfirmed


@pytest.mark.parametrize("lifecycle", ["container_exited", "shield_down", "shield_disengaged"])
async def test_lifecycle_does_not_erase_unknown_without_confirmation(
    presentation, lifecycle
) -> None:
    subscriber, _, notifications = presentation
    await _feed(subscriber, _snapshot("unknown"))
    await subscriber._on_event(ClearanceEvent(type=lifecycle, container=CONTAINER))
    await _feed(subscriber, replace(_snapshot(), requests=[]))
    assert subscriber.has_unconfirmed
    assert any(row.state == "unknown" for row in notifications)


async def test_snapshot_captured_identity_survives_changed_dossier(presentation) -> None:
    subscriber, _, notifications = presentation
    await _feed(subscriber, _snapshot())
    updated = _snapshot("applied")
    updated.requests[0].event.dossier["name"] = "renamed"
    await _feed(subscriber, updated)
    assert notifications[-1].state == "allowed"
    assert notifications[-1].task_name == "original"
    assert "original" in notifications[-1].body
    assert "renamed" not in notifications[-1].body


async def test_confirmation_category_never_hides_uncertainty(presentation) -> None:
    subscriber, _, notifications = presentation
    subscriber._presenter._notify_applied = False
    await _feed(subscriber, _snapshot("unknown"))
    assert notifications[-1].state == "unknown"
    await _feed(subscriber, _snapshot("applied"))
    assert not subscriber.has_unconfirmed


async def test_disabled_block_category_does_not_offer_actions(presentation) -> None:
    subscriber, _, notifications = presentation
    subscriber._enabled_categories -= {NOTIFY_BLOCKED}
    await _feed(subscriber, _snapshot())
    assert notifications == []


async def test_withdrawn_snapshot_disables_queued_action(presentation) -> None:
    subscriber, notifier, notifications = presentation
    await _feed(subscriber, _snapshot())
    nid = notifications[-1].nid
    await _feed(subscriber, replace(_snapshot(), requests=[]))
    notifier.invoke_action(nid, "allow")
    subscriber._client.decide.assert_not_called()


async def test_stop_closes_action_admission_before_transport_await(presentation) -> None:
    subscriber, notifier, notifications = presentation
    await _feed(subscriber, _snapshot())
    nid = notifications[-1].nid
    entered, release = asyncio.Event(), asyncio.Event()

    async def stop():
        entered.set()
        await release.wait()

    subscriber._client.stop.side_effect = stop
    stopping = asyncio.create_task(subscriber.stop())
    try:
        async with asyncio.timeout(BARRIER_TIMEOUT):
            await entered.wait()
            notifier.invoke_action(nid, "allow")
            subscriber._client.decide.assert_not_called()
            release.set()
            await stopping
    finally:
        release.set()
        await stopping


async def test_explicit_restart_uses_a_fresh_presenter(presentation) -> None:
    subscriber, _, notifications = presentation
    subscriber._client.start = AsyncMock()
    await _feed(subscriber, _snapshot())
    await subscriber.stop()
    await subscriber.start()
    await _feed(subscriber, _snapshot(epoch="fresh-hub"))
    assert notifications[-1].state == "pending"
    assert notifications[-1].actions


async def test_confirmation_does_not_imply_a_port_scoped_grant(presentation) -> None:
    subscriber, _, notifications = presentation
    await _feed(subscriber, _snapshot())
    await _feed(subscriber, _snapshot("applied"))
    assert notifications[-1].summary == f"Allowed: {DOMAIN}"
    assert "Observed: TCP port 443" in notifications[-1].body
    assert "Decision scope: destination (all ports)." in notifications[-1].body


async def test_failed_notification_close_still_drains_lifecycle_tasks() -> None:
    notifier = AsyncMock()
    notifier.notify.return_value = 1
    notifier.close.side_effect = RuntimeError("desktop closed")
    client = MagicMock(stop=AsyncMock())
    subscriber = EventSubscriber(notifier, client=client)
    entered, drained = asyncio.Event(), asyncio.Event()

    async def lifecycle():
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            drained.set()

    await _feed(subscriber, _snapshot())
    subscriber._dispatch(lifecycle())
    async with asyncio.timeout(BARRIER_TIMEOUT):
        await entered.wait()
        with pytest.raises(RuntimeError, match="desktop closed"):
            await subscriber.stop()
    assert drained.is_set()
    assert not subscriber._tasks
    client.stop.assert_awaited_once()
