# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for the terminal clearance tool and its COMMANDS registry entry."""

from __future__ import annotations

import asyncio
import io
import sys
from unittest.mock import AsyncMock, Mock, patch

import pytest

from terok_clearance.cli.terminal_clearance import _TerminalClearance, run_clearance
from terok_clearance.client.subscriber import NOTIFY_BLOCKED, EventSubscriber
from terok_clearance.commands import COMMANDS
from terok_clearance.domain.events import VERDICT_ACTIONS, ClearanceEvent
from terok_clearance.notifications.callback import Notification
from terok_clearance.wire.approvals import ShieldApproval, ShieldApprovalSnapshot

from .conftest import CONTAINER, DEST_IP


def _make_notification(**overrides: object) -> Notification:
    """Build a Notification with sensible defaults."""
    defaults: dict[str, object] = {
        "nid": 1,
        "summary": "Blocked: foo.com:443",
        "body": "Container: c1",
        "actions": [(action, action.capitalize()) for action in VERDICT_ACTIONS],
        "replaces_id": 0,
        "timeout_ms": 0,
        "state": "pending",
    }
    return Notification(**(defaults | overrides))


class TestOnNotify:
    """Tests for _TerminalClearance._on_notify signal handling."""

    def test_new_blocked_connection(self, capsys) -> None:
        """A notification with actions is added to pending and printed."""
        tc = _TerminalClearance()
        n = _make_notification(actions=[("allow", "Allow")])
        tc._on_notify(n)
        assert 1 in tc._pending
        assert "BLOCKED" in capsys.readouterr().out

    def test_verdict_allowed(self, capsys) -> None:
        """An 'Allowed' replaces_id notification removes from pending."""
        tc = _TerminalClearance()
        tc._pending[1] = _make_notification()
        n = _make_notification(
            summary="Allowed: foo.com", replaces_id=1, timeout_ms=5000, state="allowed"
        )
        tc._on_notify(n)
        assert 1 not in tc._pending
        out = capsys.readouterr().out
        assert "Allowed" in out
        assert "\033[32m" in out  # green

    def test_verdict_denied(self, capsys) -> None:
        """A 'Denied' replaces_id notification uses red color."""
        tc = _TerminalClearance()
        tc._pending[2] = _make_notification(nid=2)
        n = _make_notification(nid=2, summary="Denied: foo.com", replaces_id=2, state="denied")
        tc._on_notify(n)
        assert 2 not in tc._pending
        out = capsys.readouterr().out
        assert "Denied" in out
        assert "\033[31m" in out  # red

    def test_informational_notification(self, capsys) -> None:
        """A notification without actions or replaces_id is printed plainly."""
        tc = _TerminalClearance()
        n = _make_notification(summary="Info", body="details", state="", actions=[])
        tc._on_notify(n)
        assert 1 not in tc._pending
        out = capsys.readouterr().out
        assert "Info" in out
        assert "details" in out

    def test_replaces_unknown_nid_treated_as_informational(self, capsys) -> None:
        """replaces_id pointing to an unknown nid falls through to plain print."""
        tc = _TerminalClearance()
        n = _make_notification(replaces_id=99, state="", actions=[])
        tc._on_notify(n)
        capsys.readouterr()  # just ensure no crash

    @pytest.mark.parametrize("state", ["pending", "applying", "unknown"])
    def test_attention_state_replacement_stays_listed(self, capsys, state: str) -> None:
        """Replacing a prompt need not mean that its outcome was confirmed."""
        tc = _TerminalClearance()
        tc._on_notify(_make_notification())
        update = _make_notification(summary=state.title(), replaces_id=1, state=state, actions=[])
        tc._on_notify(update)
        assert tc._pending[1] is update
        capsys.readouterr()
        tc._handle_input("list")
        assert state.title() in capsys.readouterr().out

    def test_denied_color_ignores_allowed_in_summary(self, capsys) -> None:
        """A target label cannot turn a denial into a green confirmation."""
        tc = _TerminalClearance()
        tc._on_notify(_make_notification(summary="Allowed in target name", state="denied"))
        assert "\033[31m" in capsys.readouterr().out

    @pytest.mark.parametrize("lifecycle", ["container_exited", "shield_down", "shield_disengaged"])
    async def test_lifecycle_cannot_retire_unknown(self, lifecycle: str) -> None:
        """Only a matching confirmation or explicit UI stop retires uncertainty."""
        tc = _TerminalClearance()
        subscriber = EventSubscriber(
            tc._notifier, client=Mock(stop=AsyncMock()), enabled_categories={NOTIFY_BLOCKED}
        )
        event = ClearanceEvent(
            type="connection_blocked", container=CONTAINER, request_id="1", dest=DEST_IP
        )
        await subscriber._on_approvals(
            ShieldApprovalSnapshot(
                "hub", [ShieldApproval(event, 1, "unknown", "allow", "")], True, ""
            )
        )
        await subscriber._presenter._render_task
        assert tc._pending[1].state == "unknown"
        await subscriber._on_event(ClearanceEvent(type=lifecycle, container=CONTAINER))
        await subscriber._on_approvals(ShieldApprovalSnapshot("hub", [], True, ""))
        await subscriber._presenter._render_task
        assert tc._pending[1].state == "unknown"
        await subscriber.stop()
        assert not tc._pending


class TestHandleInput:
    """Tests for _TerminalClearance._handle_input command parsing."""

    def test_allow(self) -> None:
        """'a <N>' invokes the callback with the hub-accepted ``allow``."""
        tc = _TerminalClearance()
        cb = Mock()
        tc._notifier._callbacks[1] = cb
        tc._pending[1] = _make_notification()
        tc._handle_input("a 1")
        cb.assert_called_once_with("allow")
        assert tc._pending[1].state == "applying"
        assert not tc._pending[1].actions

    @pytest.mark.parametrize("state", ["applying", "unknown"])
    def test_consumed_request_cannot_invoke_stale_action(self, capsys, state: str) -> None:
        """Unknown remains visible without permitting Allow or Deny."""
        tc = _TerminalClearance()
        callback = tc._notifier._callbacks[1] = Mock()
        tc._pending[1] = _make_notification(state=state)
        tc._handle_input("a 1")
        tc._handle_input("d 1")
        callback.assert_not_called()
        assert "not awaiting a verdict" in capsys.readouterr().out

    def test_action_must_be_offered(self) -> None:
        """A pending row cannot dispatch an action absent from its notification."""
        tc = _TerminalClearance()
        callback = tc._notifier._callbacks[1] = Mock()
        tc._pending[1] = _make_notification(actions=[("deny", "Deny")])
        tc._handle_input("a 1")
        callback.assert_not_called()

    def test_allow_long_form(self) -> None:
        """'allow <N>' also works."""
        tc = _TerminalClearance()
        cb = Mock()
        tc._notifier._callbacks[1] = cb
        tc._pending[1] = _make_notification()
        tc._handle_input("allow 1")
        cb.assert_called_once_with("allow")

    def test_handle_input_emits_hub_vocabulary(self) -> None:
        """The string handed to the callback must be one the hub accepts.

        Locks the terminal CLI to [`VERDICT_ACTIONS`][terok_clearance.domain.events.VERDICT_ACTIONS]
        so any future vocabulary drift (``accept`` / ``permit`` / ``yes``…)
        surfaces here rather than at the hub's `InvalidAction` refusal.
        """
        tc = _TerminalClearance()
        captured: list[str] = []
        tc._notifier._callbacks[1] = captured.append
        tc._notifier._callbacks[2] = captured.append
        tc._pending[1] = _make_notification()
        tc._pending[2] = _make_notification(nid=2)
        tc._handle_input("a 1")
        tc._handle_input("d 2")
        assert captured == ["allow", "deny"]
        assert all(action in VERDICT_ACTIONS for action in captured)

    def test_deny(self) -> None:
        """'d <N>' invokes the callback with 'deny'."""
        tc = _TerminalClearance()
        cb = Mock()
        tc._notifier._callbacks[2] = cb
        tc._pending[2] = _make_notification(nid=2)
        tc._handle_input("d 2")
        cb.assert_called_once_with("deny")

    def test_deny_long_form(self) -> None:
        """'deny <N>' also works."""
        tc = _TerminalClearance()
        cb = Mock()
        tc._notifier._callbacks[2] = cb
        tc._pending[2] = _make_notification(nid=2)
        tc._handle_input("deny 2")
        cb.assert_called_once_with("deny")

    def test_unknown_nid(self, capsys) -> None:
        """Attempting to allow a non-existent request prints an error."""
        tc = _TerminalClearance()
        tc._handle_input("a 99")
        assert "No pending" in capsys.readouterr().out

    def test_missing_nid_argument(self, capsys) -> None:
        """'a' without a number shows usage."""
        tc = _TerminalClearance()
        tc._handle_input("a")
        assert "Usage" in capsys.readouterr().out

    def test_invalid_nid(self, capsys) -> None:
        """Non-numeric request number prints an error."""
        tc = _TerminalClearance()
        tc._handle_input("a abc")
        assert "Invalid" in capsys.readouterr().out

    def test_list(self, capsys) -> None:
        """'l' lists pending requests."""
        tc = _TerminalClearance()
        tc._pending[1] = _make_notification(summary="foo", body="bar")
        tc._handle_input("l")
        out = capsys.readouterr().out
        assert "[1]" in out
        assert "foo" in out

    def test_list_long_form(self, capsys) -> None:
        """'list' also works."""
        tc = _TerminalClearance()
        tc._handle_input("list")
        assert "no pending" in capsys.readouterr().out

    def test_list_empty(self, capsys) -> None:
        """'l' with no pending shows a message."""
        tc = _TerminalClearance()
        tc._handle_input("l")
        assert "no pending" in capsys.readouterr().out

    def test_help(self, capsys) -> None:
        """'h' shows help text."""
        tc = _TerminalClearance()
        tc._handle_input("h")
        out = capsys.readouterr().out
        assert "allow" in out
        assert "deny" in out

    def test_help_question_mark(self, capsys) -> None:
        """'?' also shows help."""
        tc = _TerminalClearance()
        tc._handle_input("?")
        assert "allow" in capsys.readouterr().out

    def test_quit_sets_stop_event(self) -> None:
        """'q' sets the stop event instead of raising."""
        tc = _TerminalClearance()
        tc._stop = asyncio.Event()
        tc._handle_input("q")
        assert tc._stop.is_set()

    def test_quit_without_stop_event(self) -> None:
        """'q' before run() is a no-op (stop is None)."""
        tc = _TerminalClearance()
        tc._handle_input("q")  # should not raise

    def test_exit_sets_stop(self) -> None:
        """'exit' also sets the stop event."""
        tc = _TerminalClearance()
        tc._stop = asyncio.Event()
        tc._handle_input("exit")
        assert tc._stop.is_set()

    def test_empty_input(self) -> None:
        """Empty lines are silently ignored."""
        tc = _TerminalClearance()
        tc._handle_input("")  # should not raise
        tc._handle_input("   ")  # should not raise

    def test_unknown_command(self, capsys) -> None:
        """Unknown commands print an error."""
        tc = _TerminalClearance()
        tc._handle_input("xyz")
        assert "Unknown" in capsys.readouterr().out


class TestClearanceRegistryEntry:
    """The clearance command must be in the COMMANDS registry."""

    def test_clearance_in_commands(self) -> None:
        """COMMANDS includes a 'clearance' entry."""
        names = {cmd.name for cmd in COMMANDS}
        assert "clearance" in names

    def test_clearance_resolves_to_a_handler(self) -> None:
        """The clearance lazy root resolves to a CommandDef with a handler."""
        cmd = next(c for c in COMMANDS if c.name == "clearance")
        assert cmd.resolve().handler is not None

    def test_clearance_has_no_args(self) -> None:
        """The resolved clearance command takes no CLI arguments."""
        cmd = next(c for c in COMMANDS if c.name == "clearance")
        assert cmd.resolve().args == ()


class TestRunLifecycle:
    """Tests for the async run() lifecycle with mocked D-Bus."""

    async def test_run_exits_on_quit(self, capsys) -> None:
        """run() completes when 'q' is typed on stdin."""
        tc = _TerminalClearance()
        mock_subscriber = AsyncMock()

        # Simulate stdin producing "q\n" then EOF
        fake_stdin = io.StringIO("q\n")

        with (
            patch(
                "terok_clearance.client.subscriber.MultiSocketSubscriber",
                return_value=mock_subscriber,
            ),
            patch.object(sys, "stdin", fake_stdin),
        ):
            await tc.run()

        mock_subscriber.start.assert_awaited_once()
        mock_subscriber.stop.assert_awaited_once()
        out = capsys.readouterr().out
        assert "per-container" in out.lower()

    async def test_run_exits_on_eof(self, capsys) -> None:
        """run() completes when stdin hits EOF."""
        tc = _TerminalClearance()
        mock_subscriber = AsyncMock()

        fake_stdin = io.StringIO("")  # immediate EOF

        with (
            patch(
                "terok_clearance.client.subscriber.MultiSocketSubscriber",
                return_value=mock_subscriber,
            ),
            patch.object(sys, "stdin", fake_stdin),
        ):
            await tc.run()

        mock_subscriber.stop.assert_awaited_once()

    async def test_run_hub_unavailable(self, capsys) -> None:
        """run() exits with error when the clearance hub can't be reached."""
        tc = _TerminalClearance()
        mock_subscriber = AsyncMock()
        mock_subscriber.start.side_effect = OSError("no hub socket")

        with (
            patch(
                "terok_clearance.client.subscriber.MultiSocketSubscriber",
                return_value=mock_subscriber,
            ),
            pytest.raises(SystemExit) as exc_info,
        ):
            await tc.run()

        assert exc_info.value.code == 1
        assert "clearance hub unavailable" in capsys.readouterr().err

    async def test_run_clearance_entry_point(self) -> None:
        """run_clearance() creates and runs a _TerminalClearance."""
        mock_subscriber = AsyncMock()
        fake_stdin = io.StringIO("q\n")

        with (
            patch(
                "terok_clearance.client.subscriber.MultiSocketSubscriber",
                return_value=mock_subscriber,
            ),
            patch.object(sys, "stdin", fake_stdin),
        ):
            await run_clearance()
