# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""An in-memory approval inbox with atomic claims and current-state observers.

Adapters supply immutable subjects and the trusted effect callback. The inbox
owns neither transports nor retries: an unconfirmed effect stays Unknown until
the adapter explicitly invalidates its request. All access belongs to one event
loop; neither claims nor observations survive replacement of this instance.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable
from dataclasses import dataclass, replace
from enum import StrEnum
from time import monotonic

from terok_clearance.domain.events import VERDICT_ACTIONS, VerdictAction


class ApprovalState(StrEnum):
    """Whether an offered request can still claim its one effect dispatch."""

    PENDING = "pending"
    APPLYING = "applying"
    APPLIED = "applied"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ApprovalRequest[T]:
    """One immutable binding; its subject must itself be immutable."""

    request_id: str
    subject: T
    deadline: float | None
    revision: int
    state: ApprovalState = ApprovalState.PENDING
    action: str = ""
    detail: str = ""


@dataclass(frozen=True)
class DecisionOutcome:
    """A confirmed effect, or an unconfirmed outcome that must not be retried."""

    ok: bool
    detail: str = ""


@dataclass(frozen=True)
class ApprovalSnapshot[T]:
    """The complete retained inbox, independently of its source availability."""

    requests: tuple[ApprovalRequest[T], ...]
    available: bool
    reason: str


class ApprovalRefused(ValueError):
    """The requested decision is not currently actionable."""


class ApprovalConflict(ValueError):
    """An existing request ID cannot be rebound to a different subject."""


class InboxFull(ValueError):
    """Capacity has been reached; existing requests are never silently evicted."""


class ApprovalInbox[T]:
    """Retain typed requests and dispatch each live binding at most once.

    ``deadline`` uses the injected monotonic clock. Availability gates new
    decisions without erasing retained state. Expiry removes only Pending and
    Applied records: Applying and Unknown remain until explicit invalidation.
    """

    def __init__(
        self,
        apply: Callable[[T, VerdictAction], Awaitable[DecisionOutcome]],
        *,
        clock: Callable[[], float] = monotonic,
        capacity: int = 1024,
    ) -> None:
        """Bind one trusted effect callback to an independent, available inbox."""
        if capacity < 1:
            raise ValueError("Inbox capacity must be positive")
        self._apply = apply
        self._clock = clock
        self._capacity = capacity
        self._requests: dict[str, ApprovalRequest[T]] = {}
        self._observers: set[asyncio.Event] = set()
        self._revision = 0
        self._available = True
        self._reason = ""

    def offer(self, request_id: str, subject: T, deadline: float | None) -> ApprovalRequest[T]:
        """Bind a new ID, or return its unchanged record for the same subject."""
        if existing := self.get(request_id):
            if existing.subject != subject:
                raise ApprovalConflict(f"Request {request_id!r} has a different subject")
            return existing
        if len(self._requests) >= self._capacity:
            raise InboxFull("Approval inbox is full")
        self._revision += 1
        request = ApprovalRequest(request_id, subject, deadline, self._revision)
        self._requests[request_id] = request
        self._publish()
        return request

    def get(self, request_id: str) -> ApprovalRequest[T] | None:
        """Return the current immutable record, if it is still retained."""
        return self._requests.get(request_id)

    def snapshot(self) -> ApprovalSnapshot[T]:
        """Capture complete current state without registering an observer."""
        return ApprovalSnapshot(tuple(self._requests.values()), self._available, self._reason)

    def invalidate(self, request_ids: Iterable[str]) -> int:
        """Retire bindings, also revoking any outstanding completion's ownership."""
        removed = 0
        for request_id in request_ids:
            if self._requests.pop(request_id, None) is not None:
                removed += 1
        if removed:
            self._publish()
        return removed

    def expire(self) -> int:
        """Retire expired Pending/Applied records, never uncertain effects."""
        now = self._clock()
        expired = [
            request.request_id
            for request in self._requests.values()
            if request.state in (ApprovalState.PENDING, ApprovalState.APPLIED)
            and request.deadline is not None
            and request.deadline <= now
        ]
        return self.invalidate(expired)

    def set_available(self, available: bool, reason: str = "") -> None:
        """Gate new decisions while retaining all requests for observers."""
        if (available, reason) != (self._available, self._reason):
            self._available, self._reason = available, reason
            self._publish()

    async def decide(
        self, request_id: str, action: VerdictAction, *, revision: int
    ) -> DecisionOutcome:
        """Claim before dispatch; uncertainty consumes the claim, never retries.

        Cancellation propagates after recording Unknown. A completion cannot
        modify an invalidated or subsequently rebound request with the same ID.
        """
        request = self.get(request_id)
        if action not in VERDICT_ACTIONS:
            raise ApprovalRefused("Invalid approval action")
        if not self._available:
            raise ApprovalRefused(self._reason or "Approval source unavailable")
        if request is None or request.revision != revision:
            raise ApprovalRefused("Approval request is missing or stale")
        if request.state != ApprovalState.PENDING:
            raise ApprovalRefused("Approval request has already been claimed")
        if request.deadline is not None and request.deadline <= self._clock():
            raise ApprovalRefused("Approval request has expired")

        claim = replace(request, state=ApprovalState.APPLYING, action=action)
        self._requests[request_id] = claim
        self._publish()
        outcome = DecisionOutcome(False, "Decision did not complete; outcome unknown")
        try:
            outcome = await self._apply(claim.subject, action)
        except Exception as exc:
            outcome = DecisionOutcome(False, f"Decision failed; outcome unknown: {exc}")
        finally:
            if self.get(request_id) is claim:
                state = ApprovalState.APPLIED if outcome.ok else ApprovalState.UNKNOWN
                self._requests[request_id] = replace(claim, state=state, detail=outcome.detail)
                self._publish()
        return outcome

    async def watch(self) -> AsyncGenerator[ApprovalSnapshot[T]]:
        """Yield an initial snapshot and coalesced current state until closed.

        Each observer retains one wakeup flag, not a queue of historical events.
        Registration and each snapshot capture have no intervening await, so a
        slow or reconnecting observer always receives complete state. Consumers
        must close the iterator when they stop watching.
        """
        changed = asyncio.Event()
        self._observers.add(changed)
        try:
            while True:
                changed.clear()
                snapshot = self.snapshot()
                yield snapshot
                await changed.wait()
        finally:
            self._observers.discard(changed)

    def _publish(self) -> None:
        """Wake every observer without waiting for or retaining their snapshots."""
        for changed in self._observers:
            changed.set()
