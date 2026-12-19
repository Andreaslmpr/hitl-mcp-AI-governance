"""Core value types shared by the engine and its hosts.

Moved unchanged from ``app/detectors/base.py``, with two exceptions:

* ``ToolEvent.timestamp`` no longer defaults to the wall clock (the engine
  must not read it). Hosts always set it; the default is a fixed sentinel
  (:data:`EPOCH`) so tests can still build events tersely and deterministically.
* :class:`ToolResult` is new: the argument type of
  :meth:`hitl_engine.detectors.Detector.observe_result`.

Design rule: **observed data only.** :class:`ToolEvent` has no field for
anything the agent says about itself (intent, priority, context message).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any

SENSITIVITY_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")

#: Default ``ToolEvent.timestamp``. Never the wall clock; hosts set the real time.
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    BLOCK = "block"


class Outcome(str, Enum):
    """What finally happened to a call (stored in ``agent_events.outcome``)."""

    FORWARDED = "forwarded"  # allowed and sent downstream
    APPROVED = "approved"  # a human approved it, then it was sent downstream
    REJECTED = "rejected"  # a human rejected it; not executed
    TIMEOUT = "timeout"  # no human answered in time; not executed
    BLOCKED = "blocked"  # the detector blocked it; not executed
    ERROR = "error"  # the gateway could not execute it (unknown tool, transport failure)


@dataclass(frozen=True)
class ToolEvent:
    """A tool call as observed by the host (the gateway, or a replay)."""

    agent_id: str
    session_id: str
    seq: int
    tool_name: str
    arguments: Mapping[str, Any]
    sensitivity: str
    downstream_server: str | None = None
    target: str | None = None
    volume: float | None = None
    timestamp: datetime = EPOCH


@dataclass(frozen=True)
class Verdict:
    """A detector's answer for one event: ``(decision, z, g)`` plus a short reason."""

    decision: Decision
    z: float = 0.0
    g: float = 0.0
    reason: str = ""

    def as_tuple(self) -> tuple[Decision, float, float]:
        return (self.decision, self.z, self.g)


@dataclass(frozen=True)
class ToolResult:
    """What the downstream server returned for a forwarded call.

    Provisional shape: the fields a result-aware signal needs are decided with
    that signal. Raw values in a result are transient input and must never be
    stored as they are.
    """

    is_error: bool
    text: tuple[str, ...] = ()
