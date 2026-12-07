# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Transport-only varlink client for ``org.terok.Clearance1``.

Connects to the hub over the clearance unix socket, streams events via
a background subscriber task, and exposes verdict and mute calls on independent
per-call connections. Callers with no subscription use
[`set_container_mute`][terok_clearance.client.client.set_container_mute] and
[`container_mutes`][terok_clearance.client.client.container_mutes].
Doesn't know anything about notification
rendering or desktop state — that's [`EventSubscriber`][terok_clearance.EventSubscriber]'s job and
lives one module up.

A long-lived ``Subscribe(more=true)`` cannot share its connection with
verdict calls. Each verdict also owns its connection so timeout,
cancellation and stream reconnect cannot disrupt another decision.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

from asyncvarlink import (
    VarlinkClientProtocol,
    VarlinkInterfaceProxy,
    VarlinkTransport,
    connect_unix_varlink,
)
from asyncvarlink.error import VarlinkErrorReply

from terok_clearance.domain.approvals import DecisionOutcome
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.wire.approvals import ShieldApprovalSnapshot
from terok_clearance.wire.interface import Clearance1Interface
from terok_clearance.wire.socket import default_clearance_socket_path

_log = logging.getLogger(__name__)

#: Bound connection and reply waits, allowing the helper's 15s deadline to finish first.
_VERDICT_RPC_TIMEOUT_S = 30.0

EventCallback = Callable[[ClearanceEvent], Awaitable[None]]
ApprovalCallback = Callable[[ShieldApprovalSnapshot | None], Awaitable[None]]


@contextlib.asynccontextmanager
async def _one_shot(socket_path: Path) -> AsyncIterator[VarlinkInterfaceProxy]:
    """Connect to one hub for a single call and close the connection however it ends.

    Callers bound the whole exchange with [`asyncio.wait_for`][asyncio.wait_for]
    when a wedged hub must not stall them; cancellation still closes the socket.
    """
    proto = VarlinkClientProtocol()
    try:
        await connect_unix_varlink(lambda: proto, str(socket_path))
        yield proto.make_proxy(Clearance1Interface)
    finally:
        with contextlib.suppress(Exception):
            proto.close()


async def set_container_mute(socket_path: Path, container: str, muted: bool) -> bool:
    """Mute or unmute one container's prompts over a single short-lived connection.

    For callers with no live subscription — a CLI verb, a one-off action — that
    want the RPC without the event stream `ClearanceClient.start` opens.

    *container* is the key the hub's events carry in ``ClearanceEvent.container``:
    under the terok supervisor, the 12-char short container id — never the
    podman name, and never a task name.  The supervisor's per-container hub
    sits at ``$XDG_RUNTIME_DIR/terok/clearance/<short id>/hub.sock``, so the
    same id addresses both the socket and the mute.

    Returns the state the hub now holds.  Raises when the hub cannot be
    reached or refuses the call (``UnknownContainer`` for a key it does not
    serve): a one-shot caller has nothing else to tell the operator, and a
    guess would put a mute on screen that the hub never applied.
    """
    async with _one_shot(socket_path) as proxy:
        reply = await proxy.SetMute(container=container, muted=muted)
    return bool(reply["muted"])


async def container_mutes(socket_path: Path) -> frozenset[str]:
    """Read back which containers one hub is not prompting about.

    The query half of [`set_container_mute`][terok_clearance.client.client.set_container_mute],
    over its own short-lived connection, in the keys events carry (the 12-char
    short id under the terok supervisor).  An empty set is the hub saying
    nothing is muted.

    Raises when the hub cannot be reached, and when it predates ``Mutes()``
    (a varlink ``org.varlink.service.MethodNotFound`` error).  Either way the
    state is unknown, which a caller must show as unknown — never as audible.
    """
    async with _one_shot(socket_path) as proxy:
        reply = await proxy.Mutes()
    return frozenset(reply["containers"])


class ClearanceClient:
    """Thin async client for the Clearance1 varlink service.

    Two async coroutines to drive:

    * [`start`][terok_clearance.client.client.ClearanceClient.start] — open the subscription and begin
      relaying events to the user-supplied callback. Events arrive via
      ``on_event`` from then on; verdict connections open on demand.
    * [`verdict`][terok_clearance.client.client.ClearanceClient.verdict] — RPC call; returns ``True`` if ``terok-shield``
      applied the action, ``False`` when application is not confirmed.
      The refusal reason is logged at WARNING.

    [`set_mute`][terok_clearance.client.client.ClearanceClient.set_mute] and
    [`mutes`][terok_clearance.client.client.ClearanceClient.mutes] ride the
    same per-call connection lifecycle. Both answer ``None`` when the call did not land,
    so a UI can say "unknown" instead of repeating what it asked for.

    The callback runs on the same event loop as the rest of the client;
    exceptions it raises are logged and swallowed so one bad handler
    can't kill the stream for every subsequent event.
    """

    #: Cap on the reconnect back-off.  Keeps latency-after-hub-restart
    #: bounded for the TUI + notifier while still damping a flapping hub.
    _MAX_RECONNECT_BACKOFF_S = 10.0

    #: Socket-closed error classes that should trigger a silent reconnect.
    #: Anything else in the Subscribe() loop is logged as an exception.
    _DISCONNECT_ERRORS = (
        ConnectionResetError,
        ConnectionAbortedError,
        BrokenPipeError,
        EOFError,
        OSError,
    )

    #: Every way a mute RPC can fail to land: the hub refused it (a varlink
    #: error reply) or the connection went away under it.
    _RPC_FAILURES = (VarlinkErrorReply, *_DISCONNECT_ERRORS)

    def __init__(self, *, socket_path: Path | None = None) -> None:
        """Remember the target socket; defaults to [`default_clearance_socket_path`][terok_clearance.client.client.default_clearance_socket_path]."""
        self._socket_path = socket_path or default_clearance_socket_path()
        self._on_event: EventCallback | None = None
        self._sub_transport: VarlinkTransport | None = None
        self._sub_proxy: VarlinkInterfaceProxy | None = None
        self._rpc_protocols: set[VarlinkClientProtocol] = set()
        self._generation = 0
        self._stream_task: asyncio.Task[None] | None = None
        self._approval_task: asyncio.Task[None] | None = None
        self._approval_generation = 0
        self._stopping = False
        # Set by [`poke_reconnect`][terok_clearance.client.client.ClearanceClient.poke_reconnect]; awaited inside the back-off
        # window.  Constructed here (not lazily) so a focus-gain poke
        # that lands between ``start()`` and the first ``_run_stream``
        # iteration isn't silently dropped.
        self._reconnect_poke = asyncio.Event()

    async def start(
        self, on_event: EventCallback, *, on_approvals: ApprovalCallback | None = None
    ) -> None:
        """Open the subscription and begin relaying events to *on_event*.

        The initial connect is awaited synchronously so callers see
        ``start()`` return only after the subscription is live — a
        hub that's down at startup still propagates as an exception.
        Subsequent drops are handled by `_run_stream`'s internal
        reconnect loop so long-running consumers (TUI, notifier)
        survive a ``systemctl restart terok-clearance`` without
        restarting themselves. Optional *on_approvals* receives independent
        complete snapshots, or ``None`` while unavailable. It must admit state
        promptly rather than wait for desktop rendering. Each read-only
        reconnection begins with current authority; no decision is replayed.
        """
        self._on_event = on_event
        self._stopping = False
        await self._connect()
        self._stream_task = asyncio.create_task(self._run_stream())
        if on_approvals is not None:
            self._approval_task = asyncio.create_task(self._run_approvals(on_approvals))

    async def _connect(self) -> None:
        """Open the subscription connection and build its proxy.

        Roll back the transport if proxy creation fails. Reconnecting
        the stream never closes an in-flight verdict connection.
        """
        sub_proto = VarlinkClientProtocol()
        try:
            self._sub_transport, _ = await connect_unix_varlink(
                lambda: sub_proto, str(self._socket_path)
            )
            self._sub_proxy = sub_proto.make_proxy(Clearance1Interface)
        except BaseException:
            with contextlib.suppress(Exception):
                sub_proto.close()
            self._sub_transport = None
            self._sub_proxy = None
            raise

    def _close_subscription(self) -> None:
        """Drop the event channel without disturbing independent verdict calls."""
        if self._sub_transport is not None:
            with contextlib.suppress(Exception):
                self._sub_transport.close()
        self._sub_transport = None
        self._sub_proxy = None

    async def stop(self) -> None:
        """Fence opening calls, close active connections and await the stream task."""
        self._stopping = True
        self._generation += 1
        self._approval_generation += 1
        if self._approval_task is not None:
            self._approval_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._approval_task
            self._approval_task = None
        for protocol in tuple(self._rpc_protocols):
            with contextlib.suppress(Exception):
                protocol.close()
        self._rpc_protocols.clear()
        if self._stream_task is not None:
            self._stream_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._stream_task
            self._stream_task = None
        self._close_subscription()

    def poke_reconnect(self) -> None:
        """Skip any in-flight reconnect back-off and retry immediately.

        Idempotent; a no-op when the stream is healthy because the
        event is only awaited inside `_run_stream`'s back-off
        window.
        """
        self._reconnect_poke.set()

    async def verdict(self, container: str, request_id: str, dest: str, action: str) -> bool:
        """Apply *action* (``allow`` / ``deny``) to *dest* via the hub's ``Verdict`` RPC.

        Returns ``True`` when the hub accepted and applied the verdict,
        ``False`` when application is unconfirmed, including refusal,
        timeout or transport loss. One connection owns one dispatch;
        failures never replay the decision. Cancelling or closing a call
        cannot undo effects the hub may already have applied.
        """
        if self._stream_task is None or self._stopping:
            _log.error("verdict() called while clearance client is stopped")
            return False
        try:
            async with self._rpc_connection() as proxy:
                reply = await proxy.Verdict(
                    container=container,
                    request_id=request_id,
                    dest=dest,
                    action=action,
                )
            return bool(reply.get("ok", False))
        except VarlinkErrorReply as err:
            _log.warning(
                "Verdict refused for %s (%s → %s): %s",
                container,
                request_id,
                action,
                err,
            )
            return False
        except TimeoutError:
            _log.warning("Verdict outcome unknown for %s: hub timed out", request_id)
            return False
        except Exception as exc:
            _log.warning("Verdict outcome unknown for %s: %s", request_id, exc)
            return False

    @contextlib.asynccontextmanager
    async def _rpc_connection(self) -> AsyncIterator[VarlinkInterfaceProxy]:
        """Own one bounded RPC, fencing connections that finish opening after stop."""
        if self._stream_task is None or self._stopping:
            raise ConnectionError("clearance client is stopped")
        generation = self._generation
        # Own the protocol even if connect is cancelled after connection_made.
        protocol = VarlinkClientProtocol()
        self._rpc_protocols.add(protocol)
        try:
            async with asyncio.timeout(_VERDICT_RPC_TIMEOUT_S):
                await connect_unix_varlink(lambda: protocol, str(self._socket_path))
                if generation != self._generation:
                    raise ConnectionError("clearance client stopped while connecting")
                yield protocol.make_proxy(Clearance1Interface)
        finally:
            self._rpc_protocols.discard(protocol)
            with contextlib.suppress(Exception):
                protocol.close()

    async def decide(
        self, epoch: str, request_id: str, revision: int, action: str
    ) -> DecisionOutcome:
        """Submit one observed approval binding once, preserving uncertainty on reply loss."""
        try:
            async with self._rpc_connection() as proxy:
                reply = await proxy.Decide(
                    epoch=epoch, request_id=request_id, revision=revision, action=action
                )
            return DecisionOutcome(bool(reply["ok"]))
        except Exception as exc:
            _log.warning("Decision outcome unconfirmed for %s: %s", request_id, exc)
            return DecisionOutcome(False, str(exc))

    async def _run_approvals(self, callback: ApprovalCallback) -> None:
        """Reconnect the read-only snapshot stream; each connection starts from current state."""
        backoff = 1.0
        while not self._stopping:
            self._approval_generation += 1
            generation = self._approval_generation
            try:
                async with _one_shot(self._socket_path) as proxy:
                    async for reply in proxy.WatchApprovals():
                        if generation != self._approval_generation:
                            return
                        await self._deliver_approval(callback, reply["snapshot"])
                        backoff = 1.0
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _log.info("approval stream unavailable (%s); reconnecting", exc)
            if generation != self._approval_generation:
                return
            await self._deliver_approval(callback, None)
            try:
                await asyncio.wait_for(self._reconnect_poke.wait(), timeout=backoff)
            except TimeoutError:
                backoff = min(backoff * 2, self._MAX_RECONNECT_BACKOFF_S)
            else:
                self._reconnect_poke.clear()

    @staticmethod
    async def _deliver_approval(
        callback: ApprovalCallback, snapshot: ShieldApprovalSnapshot | None
    ) -> None:
        """Keep a consumer failure from ending subsequent authority observations."""
        try:
            await callback(snapshot)
        except Exception:
            _log.exception("approval callback failed")

    async def set_mute(self, container: str, muted: bool) -> bool | None:
        """Mute or unmute *container*'s prompts via the hub's ``SetMute`` RPC.

        *container* is the key the hub's events carry in
        ``ClearanceEvent.container`` — the 12-char short id under the terok
        supervisor, never a podman or task name.

        Returns the mute state the hub now holds, or ``None`` when the call
        did not land: no live connection, a connection that dropped under
        the call, or a refusal such as ``UnknownContainer``.  ``None`` means
        the state is unknown — the reason is logged at WARNING — and a UI
        must say so rather than claim either state.
        """
        try:
            async with self._rpc_connection() as proxy:
                reply = await proxy.SetMute(container=container, muted=muted)
        except self._RPC_FAILURES as err:
            _log.warning("SetMute for %s (muted=%s) failed: %s", container, muted, err)
            return None
        return bool(reply["muted"])

    async def mutes(self) -> frozenset[str] | None:
        """Read back which containers the hub is not prompting about, via ``Mutes()``.

        Returns the set in the keys events carry — empty when nothing is
        muted — or ``None`` when it cannot be known: no live connection, a
        dropped connection, or a hub that predates ``Mutes()`` and answers
        ``org.varlink.service.MethodNotFound``.  ``None`` must read as
        "unknown", never as "not muted"; the reason is logged at WARNING.
        """
        try:
            async with self._rpc_connection() as proxy:
                reply = await proxy.Mutes()
        except self._RPC_FAILURES as err:
            _log.warning("Mutes() on %s failed: %s", self._socket_path, err)
            return None
        return frozenset(reply["containers"])

    async def _run_stream(self) -> None:
        """Pump Subscribe() events into the user callback, reconnecting on drop.

        Lifecycle/audit events during a disconnected window are lost. Approval
        authority is delivered by the separate current-state snapshot stream,
        never reconstructed from these events.
        """
        if self._sub_proxy is None:
            raise RuntimeError("ClearanceClient._run_stream called before connect()")
        backoff = 1.0
        while not self._stopping:
            try:
                async for reply in self._sub_proxy.Subscribe():
                    event = reply["event"]
                    if self._on_event is None:
                        continue
                    try:
                        await self._on_event(event)
                    except Exception:
                        _log.exception("event callback raised for %r", event)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - any drop falls through to reconnect
                # ``_stopping`` is flipped by ``stop()`` from another task, so
                # the check below isn't unreachable as mypy thinks.
                if self._stopping:
                    return  # type: ignore[unreachable]
                if isinstance(exc, self._DISCONNECT_ERRORS):
                    _log.info(
                        "clearance event stream ended (%s); reconnecting in %.1fs", exc, backoff
                    )
                else:
                    _log.exception("clearance event stream died; reconnecting in %.1fs", backoff)
            if self._stopping:
                return  # type: ignore[unreachable]
            self._close_subscription()
            try:
                await asyncio.wait_for(self._reconnect_poke.wait(), timeout=backoff)
            except TimeoutError:
                backoff = min(backoff * 2, self._MAX_RECONNECT_BACKOFF_S)
            else:
                self._reconnect_poke.clear()
                backoff = 1.0
            try:
                await self._connect()
                _log.info("clearance client reconnected to hub")
                backoff = 1.0
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - retry any connect failure
                _log.info("hub reconnect failed (%s); retrying", exc)
