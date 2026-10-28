# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Dispatch each pre-validated verdict once on its own helper connection.

A missing reply leaves the outcome unknown: the helper may already
have changed policy. Neither transport errors nor cancellation retry
that decision or interfere with another decision's connection.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from pathlib import Path

from asyncvarlink import (
    VarlinkClientProtocol,
    connect_unix_varlink,
)

from terok_clearance.verdict.interface import Verdict1Interface
from terok_clearance.verdict.socket import default_verdict_socket_path

_log = logging.getLogger(__name__)

#: Bound opening and reply waits, with headroom beyond the helper's CLI timeout.
_HELPER_RPC_TIMEOUT_S = 15.0


class VerdictClient:
    """Call ``Apply`` on the verdict helper over its unix varlink socket.

    Each decision owns one connection and one dispatch. A lost reply
    cannot establish whether the helper changed policy, so it never
    triggers a second dispatch. Concurrent decisions do not share
    transports that one failing caller could close under another.
    """

    def __init__(self, *, socket_path: Path | None = None) -> None:
        """Remember the socket; default to [`default_verdict_socket_path`][terok_clearance.verdict.client.default_verdict_socket_path]."""
        self._socket_path = socket_path or default_verdict_socket_path()
        self._protocols: set[VarlinkClientProtocol] = set()
        self._generation = 0

    async def apply(self, container: str, dest: str, action: str) -> tuple[bool, str]:
        """Run one verdict via the helper; return ``(ok, stderr_snippet)``.

        ``False`` means success is not confirmed, not that no policy
        changed. Closing or cancelling this call cannot undo a remote
        mutation. Opening and reply waits share a bounded deadline;
        timing out never retries. The next decision opens a new connection.
        """
        generation = self._generation
        # Own the protocol before connecting: asyncvarlink can be cancelled
        # after connection_made but before returning the new transport.
        protocol = VarlinkClientProtocol()
        self._protocols.add(protocol)
        try:
            async with asyncio.timeout(_HELPER_RPC_TIMEOUT_S):
                await connect_unix_varlink(lambda: protocol, str(self._socket_path))
                if generation != self._generation:
                    return False, "verdict client stopped before dispatch"
                reply = await protocol.make_proxy(Verdict1Interface).Apply(
                    container=container, dest=dest, action=action
                )
            return bool(reply["ok"]), str(reply.get("stderr", ""))
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            _log.warning("verdict outcome unknown: helper timed out")
            return False, f"verdict outcome unknown: timed out after {_HELPER_RPC_TIMEOUT_S:g}s"
        except Exception as exc:
            _log.warning("verdict outcome unknown: %s", exc)
            return False, f"verdict outcome unknown: {exc}"
        finally:
            self._protocols.discard(protocol)
            with contextlib.suppress(Exception):
                protocol.close()

    async def stop(self) -> None:
        """Close current connections and fence any still-opening calls.

        A later call may open a fresh connection. No claim is made that
        closing a connection cancels the helper's side effects.
        """
        self._generation += 1
        for protocol in tuple(self._protocols):
            with contextlib.suppress(Exception):
                protocol.close()
        self._protocols.clear()
