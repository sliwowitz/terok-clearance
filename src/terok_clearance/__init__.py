# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Approval inbox, Shield hub and operator notification library.

The operator-UI plane for terok-shield: turns shield's blocked-
connection events into Allow/Deny prompts and routes the operator's
verdict back to shield for enforcement. These boundaries of pluggability
apply:

* **Approval core — reusable.** [`ApprovalInbox`][terok_clearance.ApprovalInbox]
  holds immutable subjects supplied by a trusted adapter, claims decisions
  once, and exposes complete current-state snapshots. Each application owns
  an independent inbox and effect callback; it needs neither Shield nor D-Bus.
* **Shield transport — specialized.** The existing hub's wire vocabulary
  (``shield_up``, ``connection_blocked``, …) and verdict helper remain
  Shield-specific. Other applications use the inbox library, not this hub's
  sockets or running instances.
* **Operator UI (consumer) — open.**  Anything that subscribes to
  the hub's varlink stream and implements the
  [`Notifier`][terok_clearance.notifications.protocol.Notifier] protocol on
  the verdict-routing side is a valid UI: today the D-Bus desktop notifier
  ([`DbusNotifier`][terok_clearance.notifications.desktop.DbusNotifier]),
  the standalone Textual ``terok clearance`` app, and the embedded
  ``terok-tui`` screen all ride on this seam.

Container-runtime inspection is no longer a clearance concern: the
shield reader resolves the orchestrator-supplied dossier at emit
time and ships it on the wire (``ClearanceEvent.dossier``), so
clearance has no Python-level coupling to any runtime.

Two unrelated wire formats live under this one package as a result:

* ``org.terok.Clearance1`` over a unix-socket **varlink** transport —
  the hub ([`ClearanceHub`][terok_clearance.ClearanceHub]) and the client library
  ([`ClearanceClient`][terok_clearance.ClearanceClient], [`EventSubscriber`][terok_clearance.EventSubscriber]) that drive the
  per-container block / verdict / lifecycle flow.
* ``org.freedesktop.Notifications`` over **D-Bus** — the
  [`DbusNotifier`][terok_clearance.notifications.desktop.DbusNotifier]
  wrapper that renders those events as desktop popups.  Kept because
  that's the OS API; the in-package transport is varlink.

The supervisor (in terok-sandbox) composes one
[`ClearanceHub`][terok_clearance.ClearanceHub] and one
[`VerdictServer`][terok_clearance.VerdictServer] in-process per
container.  Each container has its own hub socket, so operator UIs
multiplex across the per-container sockets via
[`MultiSocketSubscriber`][terok_clearance.MultiSocketSubscriber].
"""

from typing import TYPE_CHECKING

# Lazy re-export map: public name → the submodule that defines it.  The
# barrel is Tier-A — importing ``terok_clearance`` binds nothing beyond
# this table, so ``asyncvarlink`` (hub/client/verdict), ``dbus_fast``
# (subscriber/notifications), ``pydantic`` (config schema) and even
# ``terok_util`` (``COMMANDS``) stay off the import path until the
# matching symbol is first touched.
_LAZY = {
    "ApprovalConflict": "terok_clearance.domain.approvals",
    "ApprovalInbox": "terok_clearance.domain.approvals",
    "ApprovalPrompt": "terok_clearance.notifications.approvals",
    "ApprovalPresenter": "terok_clearance.notifications.approvals",
    "ApprovalRefused": "terok_clearance.domain.approvals",
    "ApprovalRequest": "terok_clearance.domain.approvals",
    "ApprovalSnapshot": "terok_clearance.domain.approvals",
    "ApprovalState": "terok_clearance.domain.approvals",
    "DecisionOutcome": "terok_clearance.domain.approvals",
    "InboxFull": "terok_clearance.domain.approvals",
    "ALL_NOTIFY_CATEGORIES": "terok_clearance.client.subscriber",
    "NOTIFY_BLOCKED": "terok_clearance.client.subscriber",
    "NOTIFY_VERDICT": "terok_clearance.client.subscriber",
    "EventSubscriber": "terok_clearance.client.subscriber",
    "MultiSocketSubscriber": "terok_clearance.client.subscriber",
    "ClearanceClient": "terok_clearance.client.client",
    "set_container_mute": "terok_clearance.client.client",
    "container_mutes": "terok_clearance.client.client",
    "ClearanceEvent": "terok_clearance.domain.events",
    "ClearanceHub": "terok_clearance.hub.server",
    "VerdictClient": "terok_clearance.verdict.client",
    "VerdictServer": "terok_clearance.verdict.server",
    "CallbackNotifier": "terok_clearance.notifications.callback",
    "Notification": "terok_clearance.notifications.callback",
    "create_notifier": "terok_clearance.notifications.factory",
    "default_clearance_socket_path": "terok_clearance.wire.socket",
    "COMMANDS": "terok_clearance.commands",
    "RawClearanceSection": "terok_clearance.config_schema",
    "parse_verdict_ttl": "terok_clearance.domain.verdict_ttl",
}

__all__ = [
    "ALL_NOTIFY_CATEGORIES",
    "ApprovalConflict",
    "ApprovalInbox",
    "ApprovalPrompt",
    "ApprovalPresenter",
    "ApprovalRefused",
    "ApprovalRequest",
    "ApprovalSnapshot",
    "ApprovalState",
    "COMMANDS",
    "CallbackNotifier",
    "ClearanceClient",
    "set_container_mute",
    "container_mutes",
    "ClearanceEvent",
    "ClearanceHub",
    "DecisionOutcome",
    "EventSubscriber",
    "InboxFull",
    "MultiSocketSubscriber",
    "NOTIFY_BLOCKED",
    "NOTIFY_VERDICT",
    "Notification",
    "RawClearanceSection",
    "VerdictClient",
    "VerdictServer",
    "create_notifier",
    "default_clearance_socket_path",
    "parse_verdict_ttl",
]


def __getattr__(name: str) -> object:
    """Import and cache a public symbol on first access (PEP 562)."""
    try:
        module = _LAZY[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    import importlib

    value = getattr(importlib.import_module(module), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """List resolved and lazy names alike for tab-completion and ``dir()``."""
    return sorted({*globals(), *_LAZY})


if TYPE_CHECKING:  # keep IDEs and mypy seeing the full public surface
    from terok_clearance.client.client import (
        ClearanceClient,
        container_mutes,
        set_container_mute,
    )
    from terok_clearance.client.subscriber import (
        ALL_NOTIFY_CATEGORIES,
        NOTIFY_BLOCKED,
        NOTIFY_VERDICT,
        EventSubscriber,
        MultiSocketSubscriber,
    )
    from terok_clearance.commands import COMMANDS
    from terok_clearance.config_schema import RawClearanceSection
    from terok_clearance.domain.approvals import (
        ApprovalConflict,
        ApprovalInbox,
        ApprovalRefused,
        ApprovalRequest,
        ApprovalSnapshot,
        ApprovalState,
        DecisionOutcome,
        InboxFull,
    )
    from terok_clearance.domain.events import ClearanceEvent
    from terok_clearance.domain.verdict_ttl import parse_verdict_ttl
    from terok_clearance.hub.server import ClearanceHub
    from terok_clearance.notifications.approvals import ApprovalPresenter, ApprovalPrompt
    from terok_clearance.notifications.callback import CallbackNotifier, Notification
    from terok_clearance.notifications.factory import create_notifier
    from terok_clearance.verdict.client import VerdictClient
    from terok_clearance.verdict.server import VerdictServer
    from terok_clearance.wire.socket import default_clearance_socket_path

__version__ = "0.0.0"
