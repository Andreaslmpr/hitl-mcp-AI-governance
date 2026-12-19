"""Core value types shared by the engine and its hosts.

Moved from ``app/detectors/base.py``, with these changes:

* ``ToolEvent.session_id`` is now ``conversation_id``. The MCP specification
  of 2026-07-28 is stateless and has no protocol sessions, so the engine
  speaks of *conversations*: the caller decides what one conversation is and
  supplies its id (the current SSE gateway uses one id per connection).
* ``ToolEvent.timestamp`` is required and keyword-only. The engine never reads
  the wall clock; the host always says when the call happened.
* :class:`ToolResult` is new: the argument type of
  :meth:`hitl_engine.detectors.Detector.observe_result`.
* ``ToolEvent`` gained ``tool_fingerprint`` and ``pinned_fingerprint``
  (observed by the host from the downstream tool definitions), and
  ``Verdict`` gained ``signals`` and ``explanation`` (for the reviewer only).
* :class:`SignalValue` and :class:`Explanation` are defined here so that
  ``Verdict`` can carry them; they are re-exported by ``signals`` and
  ``explain``.

Design rule: **observed data only.** :class:`ToolEvent` has no field for
anything the agent says about itself (intent, priority, context message).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

SENSITIVITY_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")


class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        """Severity order: allow < ask < block."""
        return _RANK[self]

    @staticmethod
    def max(*decisions: Decision) -> Decision:
        """The most severe of *decisions*."""
        return max(decisions, key=lambda d: _RANK[d])


_RANK = {Decision.ALLOW: 0, Decision.ASK: 1, Decision.BLOCK: 2}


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
    """A tool call as observed by the host (the gateway, or a replay).

    ``timestamp`` is required (keyword-only): it is the only source of time
    for the engine.
    """

    agent_id: str
    conversation_id: str
    seq: int
    tool_name: str
    arguments: Mapping[str, Any]
    sensitivity: str
    downstream_server: str | None = None
    target: str | None = None
    volume: float | None = None
    #: Fingerprint of the tool definition as the downstream server describes it
    #: now, and as it was pinned when first seen (see ``signals.tool_fingerprint``).
    tool_fingerprint: str | None = None
    pinned_fingerprint: str | None = None
    timestamp: datetime = field(kw_only=True)

    def __post_init__(self) -> None:
        if not isinstance(self.timestamp, datetime):
            raise TypeError(
                f"ToolEvent.timestamp must be a datetime, got {type(self.timestamp).__name__}"
            )


@dataclass(frozen=True)
class SignalValue:
    """The value of one signal for one event (``value >= 0``).

    ``details`` carries what an explanation needs (e.g. which argument was
    out of range). It is for the reviewer only and never reaches the agent,
    and it never contains raw values taken from tool results.
    """

    name: str
    value: float
    details: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Explanation:
    """A structured explanation for the human reviewer.

    Explanations go only to the reviewer. Refusals sent to the agent never
    contain scores, thresholds or reasons.
    """

    summary: str
    details: Mapping[str, Any] = field(default_factory=dict)
    lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class Verdict:
    """A detector's answer for one event: ``(decision, z, g)`` plus a short reason.

    ``signals`` and ``explanation`` are for the reviewer and for the event
    log; they are never sent to the agent.
    """

    decision: Decision
    z: float = 0.0
    g: float = 0.0
    reason: str = ""
    signals: tuple[SignalValue, ...] = ()
    explanation: Explanation | None = None

    def as_tuple(self) -> tuple[Decision, float, float]:
        return (self.decision, self.z, self.g)


@dataclass(frozen=True)
class ToolResult:
    """What the downstream server returned for a forwarded call.

    ``text`` holds the text parts of the result and ``structured`` its
    structured content, if any. Raw values in a result are transient input:
    components may keep only derived data (such as keyed hashes), never the
    values themselves.
    """

    is_error: bool
    text: tuple[str, ...] = ()
    structured: Any = None
