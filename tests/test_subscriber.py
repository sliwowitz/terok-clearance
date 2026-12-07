# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for [`EventSubscriber`][terok_clearance.EventSubscriber] — the notification-rendering layer.

Exercises lifecycle dispatch and snapshot identity in isolation by mocking the
[`ClearanceClient`][terok_clearance.ClearanceClient] transport.  Real varlink round-trips live in
``test_client.py``; here we feed [`ClearanceEvent`][terok_clearance.ClearanceEvent] instances
into the lifecycle/snapshot callbacks and inspect the
notifier it drives.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from unittest.mock import AsyncMock, MagicMock

import pytest

from terok_clearance.client.subscriber import (
    _HINT_CONFIRMATION,
    _HINT_LIFECYCLE,
    _HINT_SECURITY_ALERT,
    ALL_NOTIFY_CATEGORIES,
    NOTIFY_BLOCKED,
    NOTIFY_CONTAINER_STARTED,
    NOTIFY_SHIELD_DOWN,
    EventSubscriber,
)
from terok_clearance.domain.events import ClearanceEvent
from terok_clearance.wire.approvals import ShieldApproval, ShieldApprovalSnapshot

from .conftest import CONTAINER, DEST_IP, DOMAIN

# ── Fixtures ──────────────────────────────────────────────────────────


@pytest.fixture
def mock_notifier() -> AsyncMock:
    """Notifier stub — notify() returns a monotonic id, close() is a no-op."""
    notifier = AsyncMock()
    notifier.notify = AsyncMock(return_value=42)
    notifier.on_action = AsyncMock()
    notifier.close = AsyncMock()
    return notifier


@pytest.fixture
def subscriber(mock_notifier: AsyncMock) -> EventSubscriber:
    """A subscriber with a mocked client — no actual varlink traffic."""
    client = MagicMock()
    client.start = AsyncMock()
    client.stop = AsyncMock()
    return EventSubscriber(mock_notifier, client=client)


def _blocked(
    request_id: str = f"{CONTAINER}:1",
    *,
    container: str = CONTAINER,
    dest: str = DEST_IP,
    domain: str = DOMAIN,
    port: int = 443,
    proto: int = 6,
    dossier: dict[str, str] | None = None,
) -> ClearanceEvent:
    """Build a ``connection_blocked`` event with sensible defaults."""
    return ClearanceEvent(
        type="connection_blocked",
        container=container,
        request_id=request_id,
        dest=dest,
        port=port,
        proto=proto,
        domain=domain,
        dossier=dossier or {},
    )


async def _present(subscriber: EventSubscriber, event: ClearanceEvent) -> None:
    """Feed the authoritative snapshot rather than the independent audit event."""
    await subscriber._on_approvals(
        ShieldApprovalSnapshot("hub-epoch", [ShieldApproval(event, 1, "pending", "", "")], True, "")
    )
    if subscriber._presenter._render_task is not None:
        await subscriber._presenter._render_task


# ── shield_down / shield_up ───────────────────────────────────────────


class TestShieldState:
    """Persistent ShieldDown alerts get retired on ShieldUp."""

    @pytest.mark.parametrize(
        ("member", "expected_title", "body_hint"),
        [
            ("shield_down", "Shield down: ", "bypassed"),
            ("shield_disengaged", "Shield disengaged: ", "disengaged"),
        ],
    )
    @pytest.mark.asyncio
    async def test_shield_down_posts_security_alert(
        self,
        subscriber: EventSubscriber,
        mock_notifier: AsyncMock,
        member: str,
        expected_title: str,
        body_hint: str,
    ) -> None:
        await subscriber._on_event(ClearanceEvent(type=member, container=CONTAINER))
        # The _notify_shield_down dispatch is scheduled as a background task;
        # yield the loop so it gets a chance to run.
        for _ in range(3):
            await asyncio.sleep(0)
        alert_calls = [
            c for c in mock_notifier.notify.await_args_list if c.args[0].startswith(expected_title)
        ]
        assert len(alert_calls) == 1
        assert body_hint in alert_calls[0].args[1]
        assert alert_calls[0].kwargs["hints"] is _HINT_SECURITY_ALERT
        assert alert_calls[0].kwargs["timeout_ms"] == -1
        # Tracked so a later ShieldUp can close it.
        assert subscriber._shield_down_notifs[CONTAINER] == 42

    @pytest.mark.asyncio
    async def test_shield_up_closes_tracked_down_popup(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        subscriber._shield_down_notifs[CONTAINER] = 77
        await subscriber._on_event(ClearanceEvent(type="shield_up", container=CONTAINER))
        for _ in range(3):
            await asyncio.sleep(0)
        mock_notifier.close.assert_awaited_once_with(77)
        assert CONTAINER not in subscriber._shield_down_notifs
        # Followed by a brief confirmation.
        confirmation = [
            c for c in mock_notifier.notify.await_args_list if c.args[0].startswith("Shield up:")
        ]
        assert len(confirmation) == 1
        assert confirmation[0].kwargs["hints"] is _HINT_CONFIRMATION


# ── container lifecycle ───────────────────────────────────────────────


class TestContainerLifecycle:
    """ContainerStarted/Exited fire low-urgency transient popups."""

    @pytest.mark.asyncio
    async def test_container_started_renders_lifecycle_popup(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        await subscriber._on_event(ClearanceEvent(type="container_started", container=CONTAINER))
        for _ in range(3):
            await asyncio.sleep(0)
        started = [
            c
            for c in mock_notifier.notify.await_args_list
            if c.args[0].startswith("Container started:")
        ]
        assert len(started) == 1
        assert started[0].kwargs["hints"] is _HINT_LIFECYCLE
        assert started[0].kwargs["timeout_ms"] == -1

    @pytest.mark.asyncio
    async def test_container_exited_renders_with_reason(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        await subscriber._on_event(
            ClearanceEvent(type="container_exited", container=CONTAINER, reason="poststop")
        )
        for _ in range(3):
            await asyncio.sleep(0)
        stopped = [
            c
            for c in mock_notifier.notify.await_args_list
            if c.args[0].startswith("Container stopped:")
        ]
        assert len(stopped) == 1
        assert "poststop" in stopped[0].args[1]

    @pytest.mark.asyncio
    async def test_container_exited_closes_tracked_shield_down_popup(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """A dying container drops its ShieldDown popup too — no ghost alerts."""
        subscriber._shield_down_notifs[CONTAINER] = 77
        await subscriber._on_event(
            ClearanceEvent(type="container_exited", container=CONTAINER, reason="poststop")
        )
        for _ in range(3):
            await asyncio.sleep(0)
        close_ids = {c.args[0] for c in mock_notifier.close.await_args_list}
        assert 77 in close_ids
        assert CONTAINER not in subscriber._shield_down_notifs


# ── dossier rendering ────────────────────────────────────────────────


class TestDossierRendering:
    """Per-event dossier shapes the notification body without any resolver."""

    @pytest.mark.asyncio
    async def test_task_dossier_surfaces_in_body(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """A ``project + task + name`` dossier renders the task-aware body line."""
        await _present(
            subscriber, _blocked(dossier={"project": "warp-core", "task": "t42", "name": "build"})
        )
        call = mock_notifier.notify.await_args
        assert "warp-core/t42" in call.args[1]
        assert "build" in call.args[1]
        # The notifier kwargs reflect the same identity for downstream consumers.
        assert call.kwargs["project"] == "warp-core"
        assert call.kwargs["task_id"] == "t42"
        assert call.kwargs["task_name"] == "build"

    @pytest.mark.asyncio
    async def test_empty_dossier_falls_back_to_container_id(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """No orchestrator dossier → body labels the bare container ID."""
        await _present(subscriber, _blocked(dossier={}))
        call = mock_notifier.notify.await_args
        assert CONTAINER in call.args[1]
        # Body line is "Container: <id>" (no Task: prefix).
        assert "Task:" not in call.args[1]

    @pytest.mark.asyncio
    async def test_container_name_only_dossier_renders_container_line(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """A standalone container with only a ``name`` gets the Container: line."""
        await _present(subscriber, _blocked(dossier={"name": "alpine-7"}))
        call = mock_notifier.notify.await_args
        assert "Container: alpine-7" in call.args[1]

    @pytest.mark.asyncio
    async def test_subscriber_trusts_pre_sanitised_dossier(
        self, subscriber: EventSubscriber, mock_notifier: AsyncMock
    ) -> None:
        """Subscriber forwards dossier verbatim — sanitisation happens upstream.

        The wire-format invariant is enforced once at
        ``hub.server._translate_reader_event``; subscribers see only
        printable-ASCII dossier values by the time events fan out.  See
        ``test_hub.py`` for the boundary tests that exercise the
        producer-side transformation directly.
        """
        await _present(
            subscriber, _blocked(dossier={"name": "alpine-7", "project": "p", "task": "t"})
        )
        call = mock_notifier.notify.await_args
        assert "alpine-7" in call.args[1]
        assert call.kwargs["task_name"] == "alpine-7"


# ── category gating ──────────────────────────────────────────────────


@pytest.fixture
def filtered_subscriber_factory(
    mock_notifier: AsyncMock,
) -> Callable[[set[str]], EventSubscriber]:
    """Build a subscriber with a custom ``enabled_categories`` allowlist."""

    def _make(categories: set[str]) -> EventSubscriber:
        client = MagicMock()
        client.start = AsyncMock()
        client.stop = AsyncMock()
        return EventSubscriber(mock_notifier, client=client, enabled_categories=categories)

    return _make


class TestEnabledCategories:
    """``enabled_categories`` gates which events render desktop popups."""

    @pytest.mark.asyncio
    async def test_default_none_keeps_every_category(self, mock_notifier: AsyncMock) -> None:
        """``enabled_categories=None`` matches the historical render-everything default."""
        client = MagicMock()
        client.start = AsyncMock()
        client.stop = AsyncMock()
        sub = EventSubscriber(mock_notifier, client=client)
        assert sub._enabled_categories == ALL_NOTIFY_CATEGORIES

    @pytest.mark.asyncio
    async def test_unknown_category_is_silently_dropped(self, mock_notifier: AsyncMock) -> None:
        """Caller noise (typos in category names) shouldn't poison the set."""
        client = MagicMock()
        client.start = AsyncMock()
        sub = EventSubscriber(
            mock_notifier,
            client=client,
            enabled_categories={NOTIFY_BLOCKED, "totally-not-a-category"},
        )
        assert sub._enabled_categories == frozenset({NOTIFY_BLOCKED})

    @pytest.mark.asyncio
    async def test_empty_set_silences_every_popup(
        self,
        filtered_subscriber_factory: Callable[[set[str]], EventSubscriber],
        mock_notifier: AsyncMock,
    ) -> None:
        """An operator who passes an empty set gets a fully muted notifier."""
        sub = filtered_subscriber_factory(set())
        for event in (
            _blocked(),
            ClearanceEvent(type="container_started", container=CONTAINER),
            ClearanceEvent(type="container_exited", container=CONTAINER, reason="poststop"),
            ClearanceEvent(type="shield_up", container=CONTAINER),
            ClearanceEvent(type="shield_down", container=CONTAINER),
        ):
            await sub._on_event(event)
        for _ in range(3):
            await asyncio.sleep(0)
        mock_notifier.notify.assert_not_called()

    @pytest.mark.asyncio
    async def test_lifecycle_categories_silence_passive_popups_individually(
        self,
        filtered_subscriber_factory: Callable[[set[str]], EventSubscriber],
        mock_notifier: AsyncMock,
    ) -> None:
        """Each lifecycle category toggles independently of the others."""
        sub = filtered_subscriber_factory({NOTIFY_CONTAINER_STARTED})
        for event in (
            ClearanceEvent(type="container_started", container=CONTAINER),
            ClearanceEvent(type="container_exited", container=CONTAINER, reason="poststop"),
            ClearanceEvent(type="shield_up", container=CONTAINER),
            ClearanceEvent(type="shield_down", container=CONTAINER),
        ):
            await sub._on_event(event)
        for _ in range(3):
            await asyncio.sleep(0)
        titles = [c.args[0] for c in mock_notifier.notify.await_args_list]
        assert any(t.startswith("Container started:") for t in titles)
        assert not any(t.startswith("Container stopped:") for t in titles)
        assert not any(t.startswith("Shield up:") for t in titles)
        assert not any(t.startswith("Shield down:") for t in titles)

    @pytest.mark.asyncio
    async def test_shield_up_closes_stale_down_popup_even_when_disabled(
        self,
        filtered_subscriber_factory: Callable[[set[str]], EventSubscriber],
        mock_notifier: AsyncMock,
    ) -> None:
        """Stale ShieldDown cleanup is a security concern — never gated."""
        sub = filtered_subscriber_factory({NOTIFY_SHIELD_DOWN})
        sub._shield_down_notifs[CONTAINER] = 77
        await sub._on_event(ClearanceEvent(type="shield_up", container=CONTAINER))
        for _ in range(3):
            await asyncio.sleep(0)
        mock_notifier.close.assert_awaited_once_with(77)
        assert CONTAINER not in sub._shield_down_notifs
        # No "Shield up: …" confirmation rendered.
        assert not any(
            c.args[0].startswith("Shield up:") for c in mock_notifier.notify.await_args_list
        )
