# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Each verdict owns its connection; losing a reply never replays an effect."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from asyncvarlink import (
    VarlinkInterfaceRegistry,
    VarlinkTransport,
    connect_unix_varlink,
    create_unix_server,
)

import terok_clearance.verdict.client as client_module
from terok_clearance.verdict.client import VerdictClient
from terok_clearance.verdict.interface import Verdict1Interface

from .conftest import CONTAINER, DOMAIN

BARRIER_TIMEOUT = 5.0


def _connection(apply: AsyncMock) -> tuple[MagicMock, MagicMock]:
    """Give one Apply callable an independently closable transport."""
    transport, protocol = MagicMock(spec=VarlinkTransport), MagicMock()
    protocol.make_proxy.return_value.Apply = apply
    return transport, protocol


@asynccontextmanager
async def _running_call(client: VerdictClient) -> AsyncIterator[asyncio.Task[tuple[bool, str]]]:
    """Start a verdict and always reap it, including after assertion failures."""
    task = asyncio.create_task(client.apply(CONTAINER, DOMAIN, "allow"))
    try:
        yield task
    finally:
        task.cancel()
        await asyncio.wait_for(
            asyncio.gather(task, return_exceptions=True), timeout=BARRIER_TIMEOUT
        )


@pytest.fixture
async def client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[tuple[VerdictClient, AsyncMock]]:
    """Supply a real client with only its connection factory replaced."""
    connect = AsyncMock()

    async def connect_owned(factory, path):
        transport, stub = await connect(factory, path)
        protocol = factory()
        protocol.connection_made(transport)
        protocol.make_proxy = stub.make_proxy
        return transport, protocol

    monkeypatch.setattr(client_module, "connect_unix_varlink", connect_owned)
    client = VerdictClient(socket_path=tmp_path / "verdict.sock")
    try:
        yield client, connect
    finally:
        await client.stop()


async def test_failed_call_cannot_close_concurrent_connection(client) -> None:
    """A lost reply closes only its owner while the other call stays live."""
    verdict, connect = client
    first_entered, second_entered = asyncio.Event(), asyncio.Event()
    fail_first, finish_second = asyncio.Event(), asyncio.Event()

    async def fail(**kwargs) -> None:
        first_entered.set()
        await fail_first.wait()
        raise BrokenPipeError("reply lost")

    async def succeed(**kwargs) -> dict:
        second_entered.set()
        await finish_second.wait()
        return {"ok": True, "stderr": ""}

    first_apply, second_apply = AsyncMock(side_effect=fail), AsyncMock(side_effect=succeed)
    first, second = _connection(first_apply), _connection(second_apply)
    connect.side_effect = [first, second]
    async with _running_call(verdict) as first_task:
        await asyncio.wait_for(first_entered.wait(), timeout=BARRIER_TIMEOUT)
        async with _running_call(verdict) as second_task:
            await asyncio.wait_for(second_entered.wait(), timeout=BARRIER_TIMEOUT)
            fail_first.set()
            ok, reason = await asyncio.wait_for(first_task, timeout=BARRIER_TIMEOUT)
            assert not ok and "unknown" in reason
            first[0].close.assert_called_once()
            second[0].close.assert_not_called()
            assert not second_task.done()
            finish_second.set()
            assert await asyncio.wait_for(second_task, timeout=BARRIER_TIMEOUT) == (True, "")
    second[0].close.assert_called_once()
    assert connect.await_count == 2
    assert first_apply.await_count == second_apply.await_count == 1


async def test_stop_during_connect_fences_dispatch(client) -> None:
    """A connection arriving after stop is closed before any Apply is sent."""
    verdict, connect = client
    entered, release = asyncio.Event(), asyncio.Event()
    apply = AsyncMock(return_value={"ok": True, "stderr": ""})
    connection = _connection(apply)

    async def delayed_connect(*args) -> tuple:
        entered.set()
        await release.wait()
        return connection

    connect.side_effect = delayed_connect
    async with _running_call(verdict) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        await verdict.stop()
        release.set()
        ok, reason = await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT)
    assert not ok and "stopped before dispatch" in reason
    apply.assert_not_awaited()
    connection[0].close.assert_called_once()
    connect.assert_awaited_once()


async def test_cancellation_closes_own_connection_without_retry(client) -> None:
    """Cancellation propagates, closes the transport and cannot redispatch."""
    verdict, connect = client
    entered, release = asyncio.Event(), asyncio.Event()

    async def suspended(**kwargs) -> None:
        entered.set()
        await release.wait()

    apply = AsyncMock(side_effect=suspended)
    connection = _connection(apply)
    connect.return_value = connection
    async with _running_call(verdict) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT)
    connection[0].close.assert_called_once()
    connect.assert_awaited_once()
    apply.assert_awaited_once_with(container=CONTAINER, dest=DOMAIN, action="allow")


async def test_fresh_call_succeeds_after_failed_call(client) -> None:
    """Failure does not replay that decision or poison the next explicit one."""
    verdict, connect = client
    failed = AsyncMock(side_effect=ConnectionResetError("helper vanished"))
    succeeded = AsyncMock(return_value={"ok": True, "stderr": ""})
    first, second = _connection(failed), _connection(succeeded)
    connect.side_effect = [first, second]
    ok, reason = await verdict.apply(CONTAINER, DOMAIN, "allow")
    assert not ok and "unknown" in reason
    assert connect.await_count == 1
    first[0].close.assert_called_once()
    assert await verdict.apply(CONTAINER, DOMAIN, "deny") == (True, "")
    assert connect.await_count == 2
    failed.assert_awaited_once_with(container=CONTAINER, dest=DOMAIN, action="allow")
    succeeded.assert_awaited_once_with(container=CONTAINER, dest=DOMAIN, action="deny")
    second[0].close.assert_called_once()


@pytest.mark.parametrize("stage", ["connect", "apply"])
async def test_deadline_bounds_opening_and_reply_without_retry(
    client, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    """Expire a real timeout at a known wait, without wall-clock sleeps."""
    verdict, connect = client
    entered, release = asyncio.Event(), asyncio.Event()
    deadline = asyncio.timeout(None)
    timeout = MagicMock(return_value=deadline)
    monkeypatch.setattr(
        client_module,
        "asyncio",
        SimpleNamespace(timeout=timeout, CancelledError=asyncio.CancelledError),
    )

    async def suspended(*args, **kwargs):
        entered.set()
        await release.wait()

    apply = AsyncMock(side_effect=suspended)
    connection = _connection(apply)
    if stage == "connect":
        connect.side_effect = suspended
    else:
        connect.return_value = connection
    async with _running_call(verdict) as task:
        await asyncio.wait_for(entered.wait(), timeout=BARRIER_TIMEOUT)
        deadline.reschedule(asyncio.get_running_loop().time())
        ok, reason = await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT)
    assert not ok and "unknown" in reason and "timed out" in reason
    assert deadline.expired()
    timeout.assert_called_once_with(client_module._HELPER_RPC_TIMEOUT_S)
    connect.assert_awaited_once()
    if stage == "connect":
        apply.assert_not_awaited()
    else:
        apply.assert_awaited_once()
        connection[0].close.assert_called_once()
    assert not verdict._protocols


async def test_cancellation_while_real_connection_opens_closes_transport(
    private_runtime_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancel after transport creation but before asyncvarlink returns it."""
    opened = []

    async def cancel_at_handoff(factory, path):
        def cancelling_factory():
            protocol = factory()
            original = protocol.connection_made

            def connection_made(transport):
                opened.append(transport)
                original(transport)

            protocol.connection_made = connection_made
            asyncio.get_running_loop().call_soon(asyncio.current_task().cancel)
            return protocol

        return await connect_unix_varlink(cancelling_factory, path)

    monkeypatch.setattr(client_module, "connect_unix_varlink", cancel_at_handoff)
    apply = AsyncMock(return_value=(True, ""))
    registry = VarlinkInterfaceRegistry()
    registry.register_interface(Verdict1Interface(apply_verdict=apply))
    socket_path = private_runtime_dir / "verdict.sock"
    server = await create_unix_server(registry.protocol_factory, path=str(socket_path))
    verdict = VerdictClient(socket_path=socket_path)
    try:
        async with _running_call(verdict) as task:
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT)
        assert len(opened) == 1
        assert opened[0].is_closing()
        await asyncio.wait_for(opened[0].closed_future, timeout=BARRIER_TIMEOUT)
        apply.assert_not_awaited()
        assert not verdict._protocols
    finally:
        await verdict.stop()
        for transport in opened:
            transport.close()
        server.close_clients()
        server.close()
        await asyncio.wait_for(server.wait_closed(), timeout=BARRIER_TIMEOUT)


async def test_real_socket_lost_reply_does_not_repeat_effect(private_runtime_dir: Path) -> None:
    """A real varlink connection drops after the helper effect, before reply."""
    effects = []

    async def apply(container: str, dest: str, action: str) -> tuple[bool, str]:
        effects.append((container, dest, action))
        server.close_clients()
        return True, ""

    registry = VarlinkInterfaceRegistry()
    registry.register_interface(Verdict1Interface(apply_verdict=apply))
    socket_path = private_runtime_dir / "verdict.sock"
    server = await create_unix_server(registry.protocol_factory, path=str(socket_path))
    verdict = VerdictClient(socket_path=socket_path)
    try:
        ok, reason = await asyncio.wait_for(
            verdict.apply(CONTAINER, DOMAIN, "allow"), timeout=BARRIER_TIMEOUT
        )
        assert not ok and "unknown" in reason
        assert effects == [(CONTAINER, DOMAIN, "allow")]
    finally:
        await verdict.stop()
        server.close_clients()
        server.close()
        await asyncio.wait_for(server.wait_closed(), timeout=BARRIER_TIMEOUT)
