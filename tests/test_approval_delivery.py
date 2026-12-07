# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Current-state approval delivery over real Unix sockets, without replaying decisions."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import aclosing, asynccontextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import terok_clearance.client.client as client_module
import terok_clearance.hub.server as hub_module
from terok_clearance.client.client import ClearanceClient
from terok_clearance.domain.approvals import ApprovalState
from terok_clearance.hub.server import ClearanceHub
from terok_clearance.wire.approvals import ShieldApprovalSnapshot

from .conftest import CONTAINER, DEST_IP, DOMAIN

REQUEST = "reader-instance:1"
SECOND_REQUEST = "reader-instance:2"
BARRIER_TIMEOUT = 5.0


@pytest.fixture
async def hub(private_runtime_dir: Path) -> AsyncIterator[ClearanceHub]:
    """A real socket authority with no kernel or container effects."""
    hub = ClearanceHub(
        clearance_socket=private_runtime_dir / "hub.sock",
        reader_socket=private_runtime_dir / "reader.sock",
        verdict_ttl=60,
    )
    hub._verdict_client.apply = AsyncMock(return_value=(True, ""))
    await hub.start()
    try:
        yield hub
    finally:
        await hub.stop()


async def _observe(hub: ClearanceHub, request_id: str = REQUEST, **overrides) -> None:
    """Admit a reader observation through the sanitizing ingress boundary."""
    await hub._relay_reader_event(
        {
            "type": "pending",
            "container": CONTAINER,
            "id": request_id,
            "dest": DEST_IP,
            "domain": DOMAIN,
            "port": 443,
            "proto": 6,
            **overrides,
        }
    )


@asynccontextmanager
async def _watch(hub: ClearanceHub):
    """Bound every receive and own both live client channels until test teardown."""
    snapshots: asyncio.Queue[ShieldApprovalSnapshot | None] = asyncio.Queue()
    client = ClearanceClient(socket_path=hub._clearance_socket)
    await client.start(AsyncMock(), on_approvals=snapshots.put)
    try:
        async with asyncio.timeout(BARRIER_TIMEOUT):
            yield client, snapshots
    finally:
        await client.stop()


async def _next(snapshots: asyncio.Queue, condition=lambda s: s is not None):
    """Consume wire observations until the requested transition arrives."""
    while True:
        snapshot = await snapshots.get()
        if condition(snapshot):
            return snapshot


async def test_initial_snapshot_recovers_request_with_no_live_event(hub) -> None:
    """Late subscribers do not need a blocked packet to happen again."""
    await _observe(hub)
    async with _watch(hub) as (_, snapshots):
        snapshot = await _next(snapshots)
        assert snapshot.epoch == hub._epoch
        assert [row.event.request_id for row in snapshot.requests] == [REQUEST]
        assert snapshot.requests[0].state == "pending"


async def test_audit_queue_overflow_cannot_erase_live_approval(hub) -> None:
    await _observe(hub)
    async with aclosing(hub._subscribe()) as events:
        # Register a legacy audit queue, then overflow it with unrelated lifecycle notices.
        first = asyncio.create_task(anext(events))
        await asyncio.sleep(0)
        await hub._relay_reader_event({"type": "container_started", "container": CONTAINER})
        await first
        for _ in range(hub_module._SUBSCRIBER_QUEUE_DEPTH + 1):
            await hub._relay_reader_event({"type": "container_started", "container": CONTAINER})
        async with _watch(hub) as (_, snapshots):
            assert (await _next(snapshots)).requests[0].event.request_id == REQUEST


async def test_slow_snapshot_observer_gets_current_state_not_transition_backlog(hub) -> None:
    async with aclosing(hub._watch_approvals()) as changes:
        assert not (await anext(changes)).requests
        await _observe(hub)
        request = hub._inbox.get(REQUEST)
        await hub._decide(hub._epoch, REQUEST, request.revision, "allow")
        latest = await anext(changes)
        assert len(latest.requests) == 1
        assert latest.requests[0].state == "applied"
        assert latest.requests[0].action == "allow"


@pytest.mark.parametrize("stale", ["epoch", "revision"])
async def test_stale_client_identity_cannot_dispatch(hub, stale) -> None:
    await _observe(hub)
    async with _watch(hub) as (client, snapshots):
        view = await _next(snapshots)
        request = view.requests[0]
        outcome = await client.decide(
            "previous-hub" if stale == "epoch" else view.epoch,
            REQUEST,
            request.revision + (stale == "revision"),
            "allow",
        )
        assert not outcome.ok
        hub._verdict_client.apply.assert_not_called()
        assert hub._inbox.get(REQUEST).state == ApprovalState.PENDING


async def test_two_clients_claim_exact_binding_once(hub) -> None:
    await _observe(hub)
    async with _watch(hub) as (first, snapshots), _watch(hub) as (second, _):
        view = await _next(snapshots)
        request = view.requests[0]
        outcomes = await asyncio.gather(
            *(
                client.decide(view.epoch, REQUEST, request.revision, "allow")
                for client in (first, second)
            )
        )
        assert sorted(outcome.ok for outcome in outcomes) == [False, True]
        hub._verdict_client.apply.assert_awaited_once_with(CONTAINER, DOMAIN, "allow")
        applied = await _next(
            snapshots, lambda s: s is not None and s.requests[0].state == "applied"
        )
        assert applied.requests[0].revision == request.revision


async def test_reconnect_publishes_unavailable_then_current_replacement_epoch(hub) -> None:
    await _observe(hub)
    async with _watch(hub) as (client, snapshots):
        original = await _next(snapshots)
        await hub.stop()
        assert await _next(snapshots, lambda s: s is None) is None
        replacement = ClearanceHub(
            clearance_socket=hub._clearance_socket,
            reader_socket=hub._reader_socket,
            verdict_ttl=None,
        )
        replacement._verdict_client.apply = AsyncMock(return_value=(True, ""))
        await replacement.start()
        try:
            await _observe(replacement)
            client.poke_reconnect()
            current = await _next(snapshots)
            assert current.epoch != original.epoch
            assert current.requests[0].event.request_id == REQUEST
            replacement._verdict_client.apply.assert_not_called()
        finally:
            await replacement.stop()


async def test_snapshot_metadata_and_detail_use_ingress_sanitizer(hub) -> None:
    await _observe(hub, dossier={"name": "worker\x1b[31m\nraw"})
    hub._verdict_client.apply = AsyncMock(return_value=(False, "bad\x1b[31m\nreason"))
    async with _watch(hub) as (client, snapshots):
        before = await _next(snapshots)
        assert "\x1b" not in before.requests[0].event.dossier["name"]
        await client.decide(before.epoch, REQUEST, before.requests[0].revision, "allow")
        after = await _next(snapshots, lambda s: s is not None and s.requests[0].state == "unknown")
        assert "\x1b" not in after.requests[0].detail
        assert "\n" not in after.requests[0].detail


async def test_watch_cancellation_releases_core_observer(hub) -> None:
    baseline = len(hub._inbox._observers)
    changes = hub._watch_approvals()
    await anext(changes)
    waiting = asyncio.create_task(anext(changes))
    await asyncio.sleep(0)
    waiting.cancel()
    await asyncio.gather(waiting, return_exceptions=True)
    await changes.aclose()
    assert len(hub._inbox._observers) == baseline


async def test_old_connection_generation_cannot_publish_late_snapshot(
    tmp_path, monkeypatch
) -> None:
    """A late yielded frame is fenced before handing its epoch to the consumer."""
    entered, release = asyncio.Event(), asyncio.Event()
    client = ClearanceClient(socket_path=tmp_path / "hub.sock")
    callback = AsyncMock()

    async def stream():
        entered.set()
        await release.wait()
        yield {"snapshot": ShieldApprovalSnapshot("old-hub", [], True, "")}

    @asynccontextmanager
    async def connection(_path):
        yield SimpleNamespace(WatchApprovals=stream)

    monkeypatch.setattr(client_module, "_one_shot", connection)
    task = asyncio.create_task(client._run_approvals(callback))
    try:
        async with asyncio.timeout(BARRIER_TIMEOUT):
            await entered.wait()
            client._approval_generation += 1
            release.set()
            await task
        callback.assert_not_called()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_expiry_worker_rearms_to_earlier_deadline_and_retains_unknown(
    hub, monkeypatch
) -> None:
    """Use a controlled real timeout instead of timing a CI sleep against expiry."""
    # Replace the worker with one whose timer can be expired at an exact barrier.
    hub._cleanup_task.cancel()
    await asyncio.gather(hub._cleanup_task, return_exceptions=True)
    timer_started = asyncio.Queue()
    real_timeout = asyncio.timeout

    def timer(delay):
        deadline = real_timeout(None)
        timer_started.put_nowait((delay, deadline))
        return deadline

    monkeypatch.setattr(hub_module, "asyncio", SimpleNamespace(timeout=timer))
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(hub_module, "time", SimpleNamespace(monotonic=lambda: clock.now))
    hub._inbox._clock = lambda: clock.now
    hub._cleanup_task = asyncio.create_task(hub._cleanup_loop())
    async with asyncio.timeout(BARRIER_TIMEOUT):
        delay, _ = await timer_started.get()
        assert delay is None
        await _observe(hub)
        delay, _ = await timer_started.get()
        assert delay == 60.0
        hub._verdict_ttl = 5.0
        await _observe(hub, SECOND_REQUEST, domain="")
        delay, deadline = await timer_started.get()
        assert delay == 5.0
        clock.now += 6.0
        deadline.reschedule(asyncio.get_running_loop().time())
        delay, _ = await timer_started.get()
        assert delay == 54.0
        assert hub._inbox.get(SECOND_REQUEST) is None
        original = hub._inbox.get(REQUEST)
        hub._inbox._requests[REQUEST] = replace(original, state=ApprovalState.UNKNOWN)
        hub._inbox.set_available(False, "wake observer")
        delay, _ = await timer_started.get()
        assert delay is None
        assert hub._inbox.get(REQUEST).state == ApprovalState.UNKNOWN
    # Restore the module's asyncio before normal fixture teardown.
    monkeypatch.undo()


async def test_failed_unavailable_callback_cannot_kill_read_only_reconnect(
    tmp_path, monkeypatch
) -> None:
    """Consumer notification trouble is not authority transport ownership."""
    client = ClearanceClient(socket_path=tmp_path / "hub.sock")
    delivered = asyncio.Event()
    connections = []

    async def stream():
        if len(connections) == 1:
            raise ConnectionResetError("source unavailable")
        yield {"snapshot": ShieldApprovalSnapshot("returned-hub", [], True, "")}
        await asyncio.Event().wait()

    @asynccontextmanager
    async def connection(_path):
        connections.append(object())
        yield SimpleNamespace(WatchApprovals=stream)

    async def callback(snapshot):
        if snapshot is None:
            client.poke_reconnect()
            raise RuntimeError("consumer failed to render availability")
        delivered.set()

    monkeypatch.setattr(client_module, "_one_shot", connection)
    task = asyncio.create_task(client._run_approvals(callback))
    try:
        async with asyncio.timeout(BARRIER_TIMEOUT):
            await delivered.wait()
        assert len(connections) == 2
        assert not task.done()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
