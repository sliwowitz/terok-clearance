# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Shield observations share one authoritative pending approval per effective grant."""

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import terok_clearance.hub.server as hub_module
from terok_clearance.domain.approvals import ApprovalInbox
from terok_clearance.hub.server import ClearanceHub
from terok_clearance.verdict.client import VerdictClient
from terok_clearance.wire.errors import ShieldCliFailed, UnknownRequest

from .conftest import CONTAINER, DEST_IP, DEST_IP_ALT, DOMAIN, PROJECT

FIRST_REQUEST = f"{CONTAINER}:first"
SECOND_REQUEST = f"{CONTAINER}:second"
THIRD_REQUEST = f"{CONTAINER}:third"
OTHER_CONTAINER = f"{CONTAINER}-other"
FIRST_PORT = 443
OTHER_PORT = 80
VERDICT_TTL = 10.0
BARRIER_TIMEOUT = 5.0


async def _observe(
    hub: ClearanceHub,
    request_id: str = FIRST_REQUEST,
    *,
    container: str = CONTAINER,
    dest: str = DEST_IP,
    domain: str = DOMAIN,
    port: int = FIRST_PORT,
    dossier: dict[str, str] | None = None,
) -> None:
    """Pass a real reader-shaped observation through the hub's translation boundary."""
    await hub._relay_reader_event(
        {
            "type": "pending",
            "container": container,
            "id": request_id,
            "dest": dest,
            "domain": domain,
            "port": port,
            "proto": 6,
            "dossier": dossier or {},
        }
    )


def _requests(hub: ClearanceHub) -> dict:
    """Index the authoritative snapshot rather than presentation-local notification state."""
    return {request.request_id: request for request in hub._inbox.snapshot().requests}


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Advance admission time without touching asyncio's event-loop clock."""
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(hub_module, "time", SimpleNamespace(monotonic=lambda: clock.now))
    return clock


@pytest.fixture
def hub_factory(tmp_path: Path, clock: SimpleNamespace) -> Callable[[str], ClearanceHub]:
    """Create isolated, process-free hubs with helpers that only record calls."""

    def create(name: str) -> ClearanceHub:
        helper = VerdictClient(socket_path=tmp_path / name / "verdict.sock")
        helper.apply = AsyncMock(return_value=(True, ""))
        hub = ClearanceHub(
            clearance_socket=tmp_path / name / "hub.sock",
            reader_socket=tmp_path / name / "reader.sock",
            verdict_client=helper,
            verdict_ttl=VERDICT_TTL,
        )
        hub._fan_out = MagicMock()
        return hub

    return create


@pytest.fixture
def hub(hub_factory: Callable[[str], ClearanceHub]) -> ClearanceHub:
    """One ordinary Shield hub, without starting its sockets or subprocesses."""
    return hub_factory("first")


@asynccontextmanager
async def _applying(hub: ClearanceHub) -> AsyncIterator[tuple[asyncio.Task[bool], asyncio.Event]]:
    """Hold a claimed verdict until the test releases it, with bounded cleanup."""
    entered, release = asyncio.Event(), asyncio.Event()

    async def apply(*_args):
        entered.set()
        await asyncio.wait_for(release.wait(), BARRIER_TIMEOUT)
        return True, ""

    hub._verdict_client.apply = AsyncMock(side_effect=apply)
    task = asyncio.create_task(hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow"))
    try:
        async with asyncio.timeout(BARRIER_TIMEOUT):
            await entered.wait()
            yield task, release
    finally:
        task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), BARRIER_TIMEOUT)


async def test_same_grant_keeps_first_id_and_no_hidden_authorizations(hub: ClearanceHub) -> None:
    """Coalescing belongs to authority, not a frontend hiding still-actionable records."""
    await _observe(hub)
    await _observe(hub, SECOND_REQUEST)
    await _observe(hub, THIRD_REQUEST)

    assert set(_requests(hub)) == {FIRST_REQUEST}
    assert _requests(hub)[FIRST_REQUEST].state.value == "pending"
    assert [call.args[0].request_id for call in hub._fan_out.call_args_list] == [
        FIRST_REQUEST,
        FIRST_REQUEST,
        FIRST_REQUEST,
    ]
    for hidden in (SECOND_REQUEST, THIRD_REQUEST):
        with pytest.raises(UnknownRequest):
            await hub._apply_verdict(CONTAINER, hidden, DOMAIN, "allow")
    hub._verdict_client.apply.assert_not_awaited()

    assert await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow") is True
    assert not any(record.state.value == "pending" for record in _requests(hub).values())
    assert SECOND_REQUEST not in _requests(hub)
    assert THIRD_REQUEST not in _requests(hub)
    hub._verdict_client.apply.assert_awaited_once_with(CONTAINER, DOMAIN, "allow")


async def test_ports_and_resolved_addresses_do_not_narrow_domain_grant(hub: ClearanceHub) -> None:
    """Observed ports and resolved IPs are not restrictions on today's domain-wide grant."""
    await _observe(hub)
    first = _requests(hub)[FIRST_REQUEST]
    await _observe(hub, SECOND_REQUEST, dest=DEST_IP_ALT, port=OTHER_PORT)
    records = _requests(hub)
    assert set(records) == {FIRST_REQUEST}
    assert records[FIRST_REQUEST].subject == first.subject
    assert records[FIRST_REQUEST].deadline == first.deadline
    assert await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow") is True
    hub._verdict_client.apply.assert_awaited_once_with(CONTAINER, DOMAIN, "allow")


async def test_coalescing_never_extends_first_deadline(hub: ClearanceHub, clock) -> None:
    """New packet IDs cannot keep an old authorization claimable indefinitely."""
    await _observe(hub)
    first_deadline = _requests(hub)[FIRST_REQUEST].deadline
    assert first_deadline == clock.now + VERDICT_TTL
    clock.now += VERDICT_TTL - 1
    await _observe(hub, SECOND_REQUEST)
    assert _requests(hub)[FIRST_REQUEST].deadline == first_deadline
    clock.now = first_deadline
    with pytest.raises(UnknownRequest):
        await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow")
    with pytest.raises(UnknownRequest):
        await hub._apply_verdict(CONTAINER, SECOND_REQUEST, DOMAIN, "allow")
    hub._verdict_client.apply.assert_not_awaited()


async def test_domain_enrichment_is_not_the_same_effective_grant(hub: ClearanceHub) -> None:
    """A later domain observation must not silently widen a displayed IP authorization."""
    await _observe(hub, domain="")
    first = _requests(hub)[FIRST_REQUEST]
    await _observe(hub, SECOND_REQUEST)
    assert set(_requests(hub)) == {FIRST_REQUEST, SECOND_REQUEST}
    assert _requests(hub)[FIRST_REQUEST] == first
    assert await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DEST_IP, "allow") is True
    hub._verdict_client.apply.assert_awaited_once_with(CONTAINER, DEST_IP, "allow")


async def test_different_containers_do_not_share_a_grant(hub: ClearanceHub) -> None:
    """Equal destinations do not make separate resource subjects interchangeable."""
    await _observe(hub)
    await _observe(hub, SECOND_REQUEST, container=OTHER_CONTAINER)
    assert set(_requests(hub)) == {FIRST_REQUEST, SECOND_REQUEST}


async def test_new_observation_does_not_replace_applying_claim(hub: ClearanceHub) -> None:
    """An in-flight decision retains its identity and cannot regain pending actions."""
    await _observe(hub)
    async with _applying(hub) as (task, release):
        applying = _requests(hub)[FIRST_REQUEST]
        assert applying.state.value == "applying"
        await _observe(hub, SECOND_REQUEST)
        records = _requests(hub)
        assert set(records) == {FIRST_REQUEST, SECOND_REQUEST}
        assert records[FIRST_REQUEST] == applying
        assert records[SECOND_REQUEST].state.value == "pending"
        with pytest.raises(UnknownRequest):
            await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "deny")
        release.set()
        assert await task is True
    assert _requests(hub)[SECOND_REQUEST].state.value == "pending"


async def test_new_observation_does_not_replace_unknown_outcome(hub: ClearanceHub) -> None:
    """Unknown remains an attention record; new traffic cannot turn it into a retry."""
    await _observe(hub)
    hub._verdict_client.apply.return_value = (False, "reply lost")
    with pytest.raises(ShieldCliFailed):
        await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow")
    unknown = _requests(hub)[FIRST_REQUEST]
    assert unknown.state.value == "unknown"

    await _observe(hub, SECOND_REQUEST)
    records = _requests(hub)
    assert set(records) == {FIRST_REQUEST, SECOND_REQUEST}
    assert records[FIRST_REQUEST] == unknown
    assert records[SECOND_REQUEST].state.value == "pending"
    with pytest.raises(UnknownRequest):
        await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow")
    hub._verdict_client.apply.assert_awaited_once()


async def test_identical_request_ids_in_independent_hubs_are_isolated(hub_factory) -> None:
    """Library reuse never means sharing a live approval authority between services."""
    first, second = hub_factory("first"), hub_factory("second")
    await _observe(first)
    await _observe(second)
    second_request = _requests(second)[FIRST_REQUEST]

    first._verdict_client.apply.return_value = (False, "reply lost")
    with pytest.raises(ShieldCliFailed):
        await first._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow")
    assert _requests(first)[FIRST_REQUEST].state.value == "unknown"
    assert _requests(second)[FIRST_REQUEST] == second_request
    second._verdict_client.apply.assert_not_awaited()

    await first._relay_reader_event({"type": "container_exited", "container": CONTAINER})
    assert _requests(first) == {}
    assert _requests(second)[FIRST_REQUEST] == second_request
    assert await second._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "deny") is True
    second._verdict_client.apply.assert_awaited_once_with(CONTAINER, DOMAIN, "deny")


@pytest.mark.parametrize("state", ["pending", "applied"])
async def test_expired_full_inbox_admits_new_observation_without_cleanup_tick(
    hub: ClearanceHub, clock, state: str
) -> None:
    """Reclaim expired admission records before rejecting a new request for capacity."""
    hub._inbox = ApprovalInbox(hub._dispatch_verdict, clock=lambda: clock.now, capacity=1)
    await _observe(hub)
    if state == "applied":
        assert await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow") is True
    assert _requests(hub)[FIRST_REQUEST].state.value == state
    hub._fan_out.reset_mock()

    clock.now += VERDICT_TTL
    await _observe(hub, SECOND_REQUEST)

    records = _requests(hub)
    assert set(records) == {SECOND_REQUEST}
    assert records[SECOND_REQUEST].state.value == "pending"
    assert records[SECOND_REQUEST].deadline == clock.now + VERDICT_TTL
    hub._fan_out.assert_called_once()
    assert hub._fan_out.call_args.args[0].request_id == SECOND_REQUEST


async def test_full_inbox_does_not_evict_unknown_for_new_observation(
    hub: ClearanceHub, clock, caplog: pytest.LogCaptureFixture
) -> None:
    """An uncertain effect survives expiry and capacity pressure, without fresh authorization."""
    hub._inbox = ApprovalInbox(hub._dispatch_verdict, clock=lambda: clock.now, capacity=1)
    await _observe(hub)
    hub._verdict_client.apply.return_value = (False, "reply lost")
    with pytest.raises(ShieldCliFailed):
        await hub._apply_verdict(CONTAINER, FIRST_REQUEST, DOMAIN, "allow")
    unknown = _requests(hub)[FIRST_REQUEST]
    hub._fan_out.reset_mock()
    clock.now += VERDICT_TTL

    with caplog.at_level(logging.WARNING, logger=hub_module.__name__):
        await _observe(hub, SECOND_REQUEST)
        await _observe(hub, FIRST_REQUEST)

    assert _requests(hub) == {FIRST_REQUEST: unknown}
    assert _requests(hub)[FIRST_REQUEST] is unknown
    assert unknown.state.value == "unknown"
    hub._fan_out.assert_not_called()
    assert "approval inbox full" in caplog.text
    assert SECOND_REQUEST in caplog.text
    hub._verdict_client.apply.assert_awaited_once()


async def test_mutable_reader_and_consumer_dossiers_cannot_change_admitted_subject(
    hub: ClearanceHub,
) -> None:
    """Freeze presentation metadata at admission, including against consumer-side mutation."""
    dossier = {"project": PROJECT}
    await _observe(hub, dossier=dossier)
    subject = _requests(hub)[FIRST_REQUEST].subject
    dossier["project"] = "changed-by-reader"
    hub._fan_out.call_args.args[0].dossier["project"] = "changed-by-consumer"

    assert subject.dossier == (("project", PROJECT),)
    await _observe(hub, SECOND_REQUEST)
    assert hub._fan_out.call_args.args[0].dossier == {"project": PROJECT}
    assert _requests(hub)[FIRST_REQUEST].subject is subject
