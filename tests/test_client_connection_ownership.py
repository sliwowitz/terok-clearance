# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Every client connection owns its socket before cancellation can interrupt handoff."""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from asyncvarlink import VarlinkInterfaceRegistry, connect_unix_varlink, create_unix_server

import terok_clearance.client.client as client_module
from terok_clearance.wire.interface import Clearance1Interface

from .conftest import CONTAINER_SHORT_ID

TIMEOUT = 5.0


@pytest.mark.parametrize("operation", ["subscribe", "watch", "set_mute", "mutes"])
async def test_cancelled_handoff_closes_real_transport(
    operation: str, private_runtime_dir: Path, monkeypatch
) -> None:
    """Cancel after connection_made, before asyncvarlink returns the owned transport."""
    opened = []
    effects = AsyncMock()

    async def no_events():
        if False:
            yield

    registry = VarlinkInterfaceRegistry()
    registry.register_interface(
        Clearance1Interface(no_events, effects, effects, effects, no_events, effects)
    )
    path = private_runtime_dir / "handoff.sock"
    server = await create_unix_server(registry.protocol_factory, path=str(path))

    async def cancel_at_handoff(factory, socket_path):
        def cancellation_factory():
            protocol = factory()
            connected = protocol.connection_made

            def connection_made(transport):
                opened.append(transport)
                connected(transport)

            protocol.connection_made = connection_made
            asyncio.get_running_loop().call_soon(asyncio.current_task().cancel)
            return protocol

        return await connect_unix_varlink(cancellation_factory, socket_path)

    monkeypatch.setattr(client_module, "connect_unix_varlink", cancel_at_handoff)
    client = client_module.ClearanceClient(socket_path=path)
    calls = {
        "subscribe": lambda: client.start(AsyncMock()),
        "watch": lambda: client._run_approvals(AsyncMock()),
        "set_mute": lambda: client_module.set_container_mute(path, CONTAINER_SHORT_ID, True),
        "mutes": lambda: client_module.container_mutes(path),
    }
    try:
        task = asyncio.create_task(calls[operation]())
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, TIMEOUT)
        assert len(opened) == 1
        assert opened[0].is_closing()
        await asyncio.wait_for(opened[0].closed_future, TIMEOUT)
        effects.assert_not_awaited()
        assert client._sub_transport is None
        assert client._sub_proxy is None
    finally:
        await client.stop()
        for transport in opened:
            transport.close()
        server.close_clients()
        server.close()
        await asyncio.wait_for(server.wait_closed(), TIMEOUT)
