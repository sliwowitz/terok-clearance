# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Typed varlink errors the hub can raise from ``Verdict`` and ``SetMute``.

Subclasses of `asyncvarlink.TypedVarlinkErrorReply` — the hub
raises one of these on a refusal path (four for ``Verdict``, one for
``SetMute``), and clients pattern-match on the error name instead of
stringly-matching a message.  All of them share the
``org.terok.Clearance1`` interface namespace.
"""

from asyncvarlink import TypedVarlinkErrorReply

from terok_clearance.wire.interface import CLEARANCE_INTERFACE_NAME


class UnknownRequest(TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""):
    """``Verdict`` referenced no currently claimable request.

    Fail-closed for the attacker's dream-up case: a peer connecting to
    the clearance socket synthesises a verdict for a block that was
    never broadcast. Expired, consumed and invalidated requests also
    refuse dispatch. No live pending binding, no action.
    """

    class Parameters:
        """Typed payload for the varlink error reply."""

        request_id: str


class VerdictTupleMismatch(
    TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""
):
    """``(container, dest)`` don't match the hub's pending record.

    Cheap defence against replay attackers who sniffed a ``request_id``
    on this connection but try to apply a verdict against a different
    destination.  ``expected_*`` are what the hub recorded when it
    emitted ``connection_blocked``; ``got_*`` are what the call
    carried.
    """

    class Parameters:
        """Typed payload for the varlink error reply."""

        expected_container: str
        expected_dest: str
        got_container: str
        got_dest: str


class InvalidAction(TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""):
    """``action`` wasn't one of ``allow`` / ``deny``."""

    class Parameters:
        """Typed payload for the varlink error reply."""

        action: str


class ShieldCliFailed(TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""):
    """The helper did not confirm successful application.

    This includes non-zero exits, timeouts and lost replies. Policy may
    already have changed: clients must present Unknown, not assert that
    the firewall rejected the verdict. ``stderr`` carries helper output
    or a transport diagnostic. The existing wire name is unchanged.
    """

    class Parameters:
        """Typed payload for the varlink error reply."""

        action: str
        stderr: str


class UnknownContainer(TypedVarlinkErrorReply, interface=CLEARANCE_INTERFACE_NAME, paramprefix=""):
    """``SetMute`` named a container this hub does not serve.

    A per-container hub knows its container by one canonical key — the
    12-char short id every event carries — plus the aliases its launcher
    registered (the full id, the podman name).  Any other key could never
    match an event, so accepting it would report a mute while every prompt
    kept coming.  ``expected`` is the canonical key the caller should have
    used.
    """

    class Parameters:
        """Typed payload for the varlink error reply."""

        container: str
        expected: str
