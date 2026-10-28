# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Verdict deadlines and asynchronous invalidation never reopen authorization."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import terok_clearance.hub.server as hub_module
import terok_clearance.verdict.client as verdict_module
from terok_clearance.domain.approvals import ApprovalState
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.hub.server import ClearanceHub
from terok_clearance.verdict.client import VerdictClient
from terok_clearance.wire.errors import ShieldCliFailed, UnknownRequest

from .conftest import CONTAINER, DOMAIN, DOMAIN_ALT

REQUEST_ID = f"{CONTAINER}:lifecycle"
VERDICT_TTL = 10.0
BARRIER_TIMEOUT = 5.0


def _observe(hub: ClearanceHub, dest: str = DOMAIN) -> None:
    """Admit one request without starting a reader or helper process."""
    hub._update_live_verdicts(
        ClearanceEvent(
            type="connection_blocked", container=CONTAINER, request_id=REQUEST_ID, dest=dest
        )
    )


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Advance hub time without altering asyncio's global monotonic clock."""
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(hub_module, "time", SimpleNamespace(monotonic=lambda: clock.now))
    return clock


@pytest.fixture
def hub(tmp_path: Path, clock: SimpleNamespace) -> ClearanceHub:
    """Create an isolated hub whose helper cannot execute real commands."""
    helper = VerdictClient(socket_path=tmp_path / "verdict.sock")
    helper.apply = AsyncMock(return_value=(True, ""))
    hub = ClearanceHub(
        clearance_socket=tmp_path / "hub.sock",
        reader_socket=tmp_path / "reader.sock",
        verdict_client=helper,
        verdict_ttl=VERDICT_TTL,
    )
    _observe(hub)
    return hub


@asynccontextmanager
async def _dispatch(
    hub: ClearanceHub, *, ok: bool = False
) -> AsyncIterator[tuple[asyncio.Task[bool], asyncio.Event]]:
    """Hold a dispatched helper at a barrier and always reap its task."""
    entered, release = asyncio.Event(), asyncio.Event()

    async def apply(container: str, dest: str, action: str) -> tuple[bool, str]:
        entered.set()
        await release.wait()
        return ok, "" if ok else "helper did not confirm success"

    hub._verdict_client.apply = AsyncMock(side_effect=apply)
    task = asyncio.create_task(hub._apply_verdict(CONTAINER, REQUEST_ID, DOMAIN, "allow"))
    try:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        yield task, release
    finally:
        release.set()
        await asyncio.wait_for(
            asyncio.gather(task, return_exceptions=True), timeout=BARRIER_TIMEOUT
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("elapsed", [VERDICT_TTL, VERDICT_TTL + 1.0])
async def test_expired_request_never_dispatches(
    hub: ClearanceHub, clock: SimpleNamespace, elapsed: float
) -> None:
    """The deadline is checked on the decision path, not just by cleanup."""
    clock.now = elapsed
    with pytest.raises(UnknownRequest):
        await hub._apply_verdict(CONTAINER, REQUEST_ID, DOMAIN, "allow")
    hub._verdict_client.apply.assert_not_awaited()


@pytest.mark.asyncio
async def test_simultaneous_decisions_dispatch_once(hub: ClearanceHub) -> None:
    """Another caller cannot claim a request while its helper is running."""
    async with _dispatch(hub, ok=True) as (task, release):
        with pytest.raises(UnknownRequest):
            await hub._apply_verdict(CONTAINER, REQUEST_ID, DOMAIN, "deny")
        release.set()
        assert await task is True
    assert hub._verdict_client.apply.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "invalidation", ["container_exited", "shield_down", "shield_disengaged", "stop"]
)
@pytest.mark.parametrize("ok", [True, False])
async def test_late_completion_cannot_restore_invalidated_request(
    hub: ClearanceHub, invalidation: str, ok: bool
) -> None:
    """Lifecycle changes revoke a claim even while its helper is suspended."""
    hub._fan_out = MagicMock()
    async with _dispatch(hub, ok=ok) as (task, release):
        if invalidation == "stop":
            await asyncio.wait_for(hub.stop(), timeout=BARRIER_TIMEOUT)
        else:
            hub._update_live_verdicts(ClearanceEvent(type=invalidation, container=CONTAINER))
        release.set()
        if ok:
            assert await task is True
        else:
            with pytest.raises(ShieldCliFailed):
                await task
        with pytest.raises(UnknownRequest):
            await hub._apply_verdict(CONTAINER, REQUEST_ID, DOMAIN, "allow")
    assert hub._verdict_client.apply.await_count == 1
    hub._fan_out.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("ok", [True, False])
async def test_old_completion_cannot_overwrite_new_binding(hub: ClearanceHub, ok: bool) -> None:
    """A former claim has no authority over a later record reusing its ID."""
    async with _dispatch(hub, ok=ok) as (task, release):
        hub._update_live_verdicts(ClearanceEvent(type="container_exited", container=CONTAINER))
        _observe(hub, DOMAIN_ALT)
        replacement = hub._inbox.get(REQUEST_ID)
        release.set()
        if ok:
            assert await task is True
        else:
            with pytest.raises(ShieldCliFailed):
                await task
        assert hub._inbox.get(REQUEST_ID) is replacement


@pytest.mark.asyncio
async def test_cancellation_consumes_claim_as_unknown(hub: ClearanceHub) -> None:
    """Cancelling the caller cannot prove the helper rolled back an effect."""
    hub._fan_out = MagicMock()
    async with _dispatch(hub) as (task, _):
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert hub._inbox.get(REQUEST_ID).state is ApprovalState.UNKNOWN
    assert hub._fan_out.call_args.args[0].ok is False
    with pytest.raises(UnknownRequest):
        await hub._apply_verdict(CONTAINER, REQUEST_ID, DOMAIN, "allow")
    assert hub._verdict_client.apply.await_count == 1


@pytest.mark.asyncio
async def test_exception_consumes_claim_as_unknown(hub: ClearanceHub) -> None:
    """An unexpected helper error must not strand or reopen the claim."""
    hub._verdict_client.apply.side_effect = RuntimeError("reply lost")
    with pytest.raises(ShieldCliFailed):
        await hub._apply_verdict(CONTAINER, REQUEST_ID, DOMAIN, "allow")
    assert hub._inbox.get(REQUEST_ID).state is ApprovalState.UNKNOWN


@pytest.mark.asyncio
async def test_expiry_keeps_in_flight_and_unknown_outcome(
    hub: ClearanceHub, clock: SimpleNamespace
) -> None:
    """Admission deadlines cannot cancel effects or hide uncertainty."""
    async with _dispatch(hub) as (task, release):
        clock.now = VERDICT_TTL
        assert hub._cleanup_stale_verdicts() == 0
        assert hub._inbox.get(REQUEST_ID).state is ApprovalState.APPLYING
        release.set()
        with pytest.raises(ShieldCliFailed):
            await task
    assert hub._cleanup_stale_verdicts() == 0
    assert hub._inbox.get(REQUEST_ID).state is ApprovalState.UNKNOWN


@pytest.mark.parametrize("dest", [DOMAIN, DOMAIN_ALT])
def test_duplicate_observation_cannot_refresh_binding(
    hub: ClearanceHub, clock: SimpleNamespace, dest: str
) -> None:
    """The first immutable binding owns the deadline and requested target."""
    original = hub._inbox.get(REQUEST_ID)
    clock.now = VERDICT_TTL - 1.0
    _observe(hub, dest)
    assert hub._inbox.get(REQUEST_ID) is original


@pytest.mark.asyncio
async def test_stopping_hub_rejects_reader_ingestion(hub: ClearanceHub) -> None:
    """Reader work arriving after shutdown starts cannot create authorization."""
    await hub.stop()
    hub._fan_out = MagicMock()
    await hub._relay_reader_event(
        {
            "type": "pending",
            "container": CONTAINER,
            "id": REQUEST_ID,
            "dest": DOMAIN,
            "port": 443,
            "proto": 6,
        }
    )
    assert not hub._inbox.snapshot().requests
    hub._fan_out.assert_not_called()


@pytest.mark.asyncio
async def test_lost_helper_reply_is_not_redispatched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Transport failure after Apply may follow a completed side effect."""
    proxy = SimpleNamespace(Apply=AsyncMock(side_effect=BrokenPipeError("reply lost")))
    transport, protocol = MagicMock(), MagicMock()
    protocol.make_proxy.return_value = proxy
    monkeypatch.setattr(verdict_module, "VarlinkClientProtocol", lambda: protocol)
    monkeypatch.setattr(
        verdict_module,
        "connect_unix_varlink",
        AsyncMock(return_value=(transport, protocol)),
    )
    client = VerdictClient(socket_path=tmp_path / "verdict.sock")
    try:
        await client.apply(CONTAINER, DOMAIN, "allow")
    finally:
        await client.stop()
    assert proxy.Apply.await_count == 1
