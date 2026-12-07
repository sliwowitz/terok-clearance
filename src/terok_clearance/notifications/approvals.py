# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Present current approval snapshots without owning their source or retrying effects."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass, replace
from typing import Any

from dbus_fast import Variant

from terok_clearance.domain.approvals import (
    ApprovalRequest,
    ApprovalSnapshot,
    ApprovalState,
    DecisionOutcome,
)
from terok_clearance.domain.events import VERDICT_ACTIONS, VerdictAction
from terok_clearance.notifications.protocol import Notifier

_logger = logging.getLogger(__name__)
_ATTENTION = {"urgency": Variant("y", 2), "resident": Variant("b", True)}
_CONFIRMATION = {"urgency": Variant("y", 1), "transient": Variant("b", True)}
_ACTIONS = (("allow", "Allow"), ("deny", "Deny"))
_UNKNOWN_WARNING = "The action may have taken effect; check the source before proceeding."
type _View = tuple[ApprovalState, str, str, bool, str]


@dataclass(frozen=True)
class ApprovalPrompt:
    """Trusted display labels, supplied by the source-specific adapter."""

    title: str
    body: str = ""
    container_id: str = ""
    container_name: str = ""
    project: str = ""
    task_id: str = ""
    task_name: str = ""


@dataclass(eq=False)
class _Row[T]:
    """One captured binding and its local presentation, never a new authority."""

    binding: ApprovalRequest[T]
    request: ApprovalRequest[T]
    prompt: ApprovalPrompt
    notification_id: int = 0
    rendered: _View | None = None


class ApprovalPresenter[T]:
    """Render snapshots through any notifier, claiming each displayed binding once.

    The caller owns polling or watching the source. Notification I/O is serialized
    independently of snapshot admission, so a slow desktop cannot keep stale
    actions live. Source labels must already be safe for the selected notifier.
    Closing the presenter retires its handles, not the caller-owned notifier.
    """

    def __init__(
        self,
        notifier: Notifier,
        *,
        describe: Callable[[T], ApprovalPrompt],
        decide: Callable[[ApprovalRequest[T], VerdictAction], Awaitable[DecisionOutcome]],
        notify_applied: bool = True,
    ) -> None:
        """Bind presentation and one trusted decision callback to this event loop."""
        self._notifier = notifier
        self._describe = describe
        self._decide = decide
        self._notify_applied = notify_applied
        self._rows: dict[tuple[str, int], _Row[T]] = {}
        self._retired: set[int] = set()
        self._available = False
        self._reason = ""
        self._dirty = False
        self._closed = False
        self._tasks: set[asyncio.Task[None]] = set()
        self._render_task: asyncio.Task[None] | None = None
        self._close_task: asyncio.Task[None] | None = None

    @property
    def has_unconfirmed(self) -> bool:
        """Whether closing this view would discard an Applying/Unknown warning."""
        return any(
            row.request.state in (ApprovalState.APPLYING, ApprovalState.UNKNOWN)
            for row in self._rows.values()
        )

    async def update(self, snapshot: ApprovalSnapshot[T]) -> None:
        """Admit complete current state without waiting for notification delivery."""
        if self._closed:
            return
        self._available, self._reason = snapshot.available, snapshot.reason
        incoming = {(r.request_id, r.revision): r for r in snapshot.requests}
        for key in self._rows.keys() - incoming.keys():
            row = self._rows[key]
            if row.request.state in (ApprovalState.PENDING, ApprovalState.APPLIED):
                del self._rows[key]
                if row.notification_id:
                    self._retired.add(row.notification_id)
            else:
                row.request = replace(row.request, state=ApprovalState.UNKNOWN)
        for key, request in incoming.items():
            existing = self._rows.get(key)
            if existing is None:
                if request.state == ApprovalState.APPLIED:
                    continue
                existing = _Row(request, request, self._describe(request.subject))
                self._rows[key] = existing
            self._observe(existing, request)
        self._schedule_render()

    async def close(self) -> None:
        """Cancel owned work and close handles, even if this caller is cancelled."""
        if self._close_task is None:
            self._closed = True
            self._close_task = asyncio.create_task(self._finish_close())
        await asyncio.shield(self._close_task)

    def _observe(self, row: _Row[T], request: ApprovalRequest[T]) -> None:
        """Accept forward progress only; stale snapshots cannot unclaim a binding."""
        current = row.request.state
        if current == ApprovalState.APPLIED:
            return
        if request.state == ApprovalState.APPLIED or current == ApprovalState.PENDING:
            row.request = replace(
                row.binding, state=request.state, action=request.action, detail=request.detail
            )
        elif request.state == ApprovalState.UNKNOWN:
            row.request = replace(
                row.request,
                state=ApprovalState.UNKNOWN,
                detail=request.detail or row.request.detail,
            )
        if not self._available and row.request.state == ApprovalState.APPLYING:
            row.request = replace(row.request, state=ApprovalState.UNKNOWN)

    def _owns(self, row: _Row[T]) -> bool:
        """Check captured identity rather than a mutable display label."""
        return self._rows.get((row.binding.request_id, row.binding.revision)) is row

    def _view(self, row: _Row[T]) -> _View:
        """Capture only fields which affect the visible notification."""
        request = row.request
        pending = request.state == ApprovalState.PENDING
        return (
            request.state,
            request.action,
            request.detail,
            self._available if pending else False,
            self._reason if pending and not self._available else "",
        )

    def _schedule_render(self) -> asyncio.Task[None]:
        """Coalesce desired views while one owned worker performs notifier I/O."""
        self._dirty = True
        if self._render_task is None or self._render_task.done():
            self._render_task = self._own(self._render())
        return self._render_task

    def _own(self, coroutine: Coroutine[Any, Any, None]) -> asyncio.Task[None]:
        """Track background work and consume failures without hiding caller errors."""
        task = asyncio.create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._finished)
        return task

    def _finished(self, task: asyncio.Task[None]) -> None:
        """Release completed ownership and report background presentation failures."""
        self._tasks.discard(task)
        if not task.cancelled() and (error := task.exception()):
            _logger.error("Approval presentation failed", exc_info=error)

    async def _render(self) -> None:
        """Serialize notifier mutations, revisiting views changed during any await."""
        while self._dirty and not self._closed:
            self._dirty = False
            for notification_id in tuple(self._retired):
                await self._close_notification(notification_id)
            for row in tuple(self._rows.values()):
                if not self._closed and self._owns(row) and row.rendered != self._view(row):
                    await self._render_row(row)

    async def _render_row(self, row: _Row[T]) -> None:
        """Render a captured view; never attach an action to a superseded binding."""
        view = self._view(row)
        state, action, detail, available, reason = view
        applied = state == ApprovalState.APPLIED
        if applied and not self._notify_applied:
            await self._close_notification(row.notification_id)
            row.notification_id = 0
            row.rendered = view
            return
        label = {"allow": "Allowed", "deny": "Denied"}.get(action, "Unknown")
        title = label if applied else state.value.capitalize()
        actionable = state == ApprovalState.PENDING and available
        prompt = row.prompt
        warning = _UNKNOWN_WARNING if state == ApprovalState.UNKNOWN else ""
        notification_id = await self._notifier.notify(
            f"{title}: {prompt.title}",
            "\n\n".join(part for part in (prompt.body, warning, detail, reason) if part),
            actions=_ACTIONS if actionable else (),
            timeout_ms=-1 if applied else 0,
            hints=_CONFIRMATION if applied else _ATTENTION,
            replaces_id=row.notification_id,
            container_id=prompt.container_id,
            container_name=prompt.container_name,
            project=prompt.project,
            task_id=prompt.task_id,
            task_name=prompt.task_name,
            state=label.lower() if applied else state.value,
        )
        if self._closed or not self._owns(row):
            await self._close_notification(notification_id)
            return
        row.notification_id = notification_id
        if actionable and view == self._view(row):
            await self._notifier.on_action(notification_id, lambda action: self._claim(row, action))
        row.rendered = view

    async def _close_notification(self, notification_id: int) -> None:
        """Keep a handle owned through cancellation of its close operation."""
        if notification_id:
            self._retired.add(notification_id)
            await self._notifier.close(notification_id)
            self._retired.discard(notification_id)

    def _claim(self, row: _Row[T], action: str) -> None:
        """Consume the local action synchronously, before scheduling any effect."""
        if (
            self._closed
            or not self._available
            or not self._owns(row)
            or row.request.state != ApprovalState.PENDING
            or action not in VERDICT_ACTIONS
        ):
            return
        row.request = replace(row.request, state=ApprovalState.APPLYING, action=action, detail="")
        self._schedule_render()
        self._own(self._dispatch(row, action))

    async def _dispatch(self, row: _Row[T], action: VerdictAction) -> None:
        """Dispatch once; an authoritative Applied observation outranks late uncertainty."""
        request = row.request
        if self._closed or not self._owns(row) or request.state != ApprovalState.APPLYING:
            return
        outcome = DecisionOutcome(False, "Decision did not complete; outcome unknown")
        try:
            outcome = await self._decide(row.binding, action)
        except Exception as exc:
            outcome = DecisionOutcome(False, f"Decision failed; outcome unknown: {exc}")
        finally:
            if self._owns(row) and row.request.state != ApprovalState.APPLIED:
                detail = outcome.detail
                if not outcome.ok and row.request.state == ApprovalState.UNKNOWN:
                    detail = row.request.detail or detail
                row.request = replace(
                    row.request,
                    state=ApprovalState.APPLIED if outcome.ok else ApprovalState.UNKNOWN,
                    detail=detail,
                )
                if not self._closed:
                    self._schedule_render()

    async def _finish_close(self) -> None:
        """Drain owned work before closing every known presentation handle."""
        tasks = tuple(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        handles = self._retired | {row.notification_id for row in self._rows.values()}
        self._rows.clear()
        self._retired.clear()
        results = await asyncio.gather(
            *(self._close_notification(nid) for nid in handles), return_exceptions=True
        )
        for result in results:
            if isinstance(result, BaseException):
                raise result
