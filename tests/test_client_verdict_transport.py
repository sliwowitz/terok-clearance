# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""UI-to-hub verdicts own their connections, deadline and one dispatch."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from asyncvarlink import VarlinkInterfaceRegistry, connect_unix_varlink, create_unix_server

import terok_clearance.client.client as client_module
from terok_clearance.client.client import ClearanceClient
from terok_clearance.wire.interface import Clearance1Interface

from .conftest import CONTAINER, DOMAIN

BARRIER_TIMEOUT = 5.0
REQUEST = f"{CONTAINER}:1"


def _protocol(verdict: AsyncMock) -> MagicMock:
    """Supply one owned protocol with a controllable Verdict operation."""
    protocol = MagicMock()
    protocol.make_proxy.return_value.Verdict = verdict
    return protocol


@pytest.fixture
async def client(tmp_path: Path) -> AsyncIterator[ClearanceClient]:
    """Enable the RPC lifecycle without connecting to a real subscription socket."""
    client = ClearanceClient(socket_path=tmp_path / "clearance.sock")
    client._stream_task = asyncio.create_task(asyncio.Event().wait())
    try:
        yield client
    finally:
        await asyncio.wait_for(client.stop(), BARRIER_TIMEOUT)


@asynccontextmanager
async def _running_call(client: ClearanceClient) -> AsyncIterator[asyncio.Task[bool]]:
    """Bound barriers and reap in-flight calls even after a failed assertion."""
    task = asyncio.create_task(client.verdict(CONTAINER, REQUEST, DOMAIN, "allow"))
    try:
        async with asyncio.timeout(BARRIER_TIMEOUT):
            yield task
    finally:
        task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), BARRIER_TIMEOUT)


@pytest.mark.parametrize("stage", ["connect", "reply"])
async def test_deadline_bounds_connection_and_reply_without_retry(
    client, monkeypatch, stage
) -> None:
    """Expire a real timeout at an exact barrier rather than sleeping against the clock."""
    entered = asyncio.Event()
    deadline = asyncio.timeout(None)
    timeout = MagicMock(return_value=deadline)
    monkeypatch.setattr(
        client_module,
        "asyncio",
        SimpleNamespace(timeout=timeout, CancelledError=asyncio.CancelledError),
    )

    async def suspended(*_args, **_kwargs):
        entered.set()
        await asyncio.wait_for(asyncio.Event().wait(), BARRIER_TIMEOUT)

    verdict = AsyncMock(side_effect=suspended)
    protocol = _protocol(verdict)
    factory = MagicMock(return_value=protocol)
    connect = AsyncMock(side_effect=suspended if stage == "connect" else None)
    monkeypatch.setattr(client_module, "VarlinkClientProtocol", factory)
    monkeypatch.setattr(client_module, "connect_unix_varlink", connect)
    async with _running_call(client) as task:
        await entered.wait()
        deadline.reschedule(asyncio.get_running_loop().time())
        assert await task is False
    assert deadline.expired()
    timeout.assert_called_once_with(client_module._VERDICT_RPC_TIMEOUT_S)
    factory.assert_called_once()
    connect.assert_awaited_once()
    assert verdict.await_count == (stage == "reply")
    protocol.close.assert_called_once()
    assert not client._rpc_protocols


async def test_failed_call_does_not_close_another_verdict(client, monkeypatch) -> None:
    """A lost reply cannot disrupt another decision or cause either to replay."""
    first_entered, second_entered = asyncio.Event(), asyncio.Event()
    lose_reply, finish_second = asyncio.Event(), asyncio.Event()

    async def first(**_kwargs):
        first_entered.set()
        await asyncio.wait_for(lose_reply.wait(), BARRIER_TIMEOUT)
        raise BrokenPipeError("reply lost")

    async def second(**_kwargs):
        second_entered.set()
        await asyncio.wait_for(finish_second.wait(), BARRIER_TIMEOUT)
        return {"ok": True}

    first_call, second_call = AsyncMock(side_effect=first), AsyncMock(side_effect=second)
    first_protocol, second_protocol = _protocol(first_call), _protocol(second_call)
    monkeypatch.setattr(
        client_module,
        "VarlinkClientProtocol",
        MagicMock(side_effect=[first_protocol, second_protocol]),
    )
    connect = AsyncMock()
    monkeypatch.setattr(client_module, "connect_unix_varlink", connect)
    async with _running_call(client) as first_task:
        await first_entered.wait()
        async with _running_call(client) as second_task:
            await second_entered.wait()
            lose_reply.set()
            assert await first_task is False
            first_protocol.close.assert_called_once()
            second_protocol.close.assert_not_called()
            assert not second_task.done()
            finish_second.set()
            assert await second_task is True
    first_call.assert_awaited_once()
    second_call.assert_awaited_once()
    assert connect.await_count == 2


async def test_stop_fences_connection_arriving_after_shutdown(client, monkeypatch) -> None:
    """A transport which finishes opening after stop cannot dispatch a verdict."""
    entered, release = asyncio.Event(), asyncio.Event()
    verdict = AsyncMock(return_value={"ok": True})
    protocol = _protocol(verdict)

    async def connect(*_args):
        entered.set()
        await asyncio.wait_for(release.wait(), BARRIER_TIMEOUT)

    monkeypatch.setattr(client_module, "VarlinkClientProtocol", MagicMock(return_value=protocol))
    monkeypatch.setattr(client_module, "connect_unix_varlink", connect)
    async with _running_call(client) as task:
        await entered.wait()
        await client.stop()
        release.set()
        assert await task is False
    verdict.assert_not_awaited()
    assert protocol.close.call_count >= 1
    assert not client._rpc_protocols


async def test_cancellation_closes_only_owned_protocol(client, monkeypatch) -> None:
    """Cancelling a waiter abandons its connection, never dispatching the effect again."""
    entered = asyncio.Event()

    async def verdict(**_kwargs):
        entered.set()
        await asyncio.wait_for(asyncio.Event().wait(), BARRIER_TIMEOUT)

    call = AsyncMock(side_effect=verdict)
    protocol = _protocol(call)
    monkeypatch.setattr(client_module, "VarlinkClientProtocol", MagicMock(return_value=protocol))
    monkeypatch.setattr(client_module, "connect_unix_varlink", AsyncMock())
    async with _running_call(client) as task:
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    protocol.close.assert_called_once()
    call.assert_awaited_once()
    assert not client._rpc_protocols


async def test_stream_reconnect_does_not_close_inflight_verdict(client, monkeypatch) -> None:
    """Subscription housekeeping never owns or closes verdict transports."""
    stream_dropped, reconnected = asyncio.Event(), asyncio.Event()
    verdict_entered, verdict_release = asyncio.Event(), asyncio.Event()
    subscription_transport = MagicMock()

    async def old_stream():
        await asyncio.wait_for(stream_dropped.wait(), BARRIER_TIMEOUT)
        if False:
            yield

    async def new_stream():
        await asyncio.wait_for(asyncio.Event().wait(), BARRIER_TIMEOUT)
        if False:
            yield

    async def reconnect():
        client._sub_proxy = SimpleNamespace(Subscribe=new_stream)
        reconnected.set()

    async def verdict(**_kwargs):
        verdict_entered.set()
        await asyncio.wait_for(verdict_release.wait(), BARRIER_TIMEOUT)
        return {"ok": True}

    protocol = _protocol(AsyncMock(side_effect=verdict))
    monkeypatch.setattr(client_module, "VarlinkClientProtocol", MagicMock(return_value=protocol))
    monkeypatch.setattr(client_module, "connect_unix_varlink", AsyncMock())
    monkeypatch.setattr(client, "_connect", reconnect)
    client._stream_task.cancel()
    await asyncio.wait_for(
        asyncio.gather(client._stream_task, return_exceptions=True), BARRIER_TIMEOUT
    )
    client._sub_transport = subscription_transport
    client._sub_proxy = SimpleNamespace(Subscribe=old_stream)
    client._stream_task = asyncio.create_task(client._run_stream())
    async with _running_call(client) as task:
        await verdict_entered.wait()
        client.poke_reconnect()
        stream_dropped.set()
        await reconnected.wait()
        subscription_transport.close.assert_called_once()
        protocol.close.assert_not_called()
        verdict_release.set()
        assert await task is True
    protocol.close.assert_called_once()


@pytest.mark.parametrize("cancel_during_connect", [False, True])
async def test_real_socket_ownership_at_connect_and_reply_loss(
    client, private_runtime_dir: Path, monkeypatch, cancel_during_connect: bool
) -> None:
    """Real socket handoff cancellation and post-effect reply loss never replay a verdict."""
    effects, opened = [], []

    async def no_events():
        if False:
            yield

    async def apply(*args):
        effects.append(args)
        server.close_clients()
        return True

    registry = VarlinkInterfaceRegistry()
    registry.register_interface(
        Clearance1Interface(no_events, apply, AsyncMock(), AsyncMock(), no_events, AsyncMock())
    )
    client._socket_path = private_runtime_dir / "clearance.sock"
    server = await create_unix_server(registry.protocol_factory, path=str(client._socket_path))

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

    if cancel_during_connect:
        monkeypatch.setattr(client_module, "connect_unix_varlink", cancel_at_handoff)
    try:
        async with _running_call(client) as task:
            if cancel_during_connect:
                with pytest.raises(asyncio.CancelledError):
                    await task
                assert len(opened) == 1
                assert opened[0].is_closing()
                await asyncio.wait_for(opened[0].closed_future, BARRIER_TIMEOUT)
                assert effects == []
            else:
                assert await task is False
                assert effects == [(CONTAINER, REQUEST, DOMAIN, "allow")]
        assert not client._rpc_protocols
    finally:
        for transport in opened:
            transport.close()
        server.close_clients()
        server.close()
        await asyncio.wait_for(server.wait_closed(), BARRIER_TIMEOUT)
