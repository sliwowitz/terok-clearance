# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Complete Shield approval views, scoped to one hub instance rather than a kernel run.

Concrete annotations are required by asyncvarlink's dataclass schema converter.
The event is immutable authority's presentation payload, not a second decision source.
"""

from dataclasses import dataclass

from terok_clearance.domain.events import ClearanceEvent


@dataclass(frozen=True)
class ShieldApproval:
    """One retained decision with its original observation and current outcome."""

    event: ClearanceEvent
    revision: int
    state: str
    action: str
    detail: str


@dataclass(frozen=True)
class ShieldApprovalSnapshot:
    """The whole approval view; epoch prevents stale clients addressing a replacement hub."""

    epoch: str
    requests: list[ShieldApproval]
    available: bool
    reason: str
