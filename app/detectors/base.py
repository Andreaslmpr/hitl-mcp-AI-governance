"""Detector interface shared by the live gateway and offline replay.

A detector sees one :class:`ToolEvent` at a time — built by the gateway from
the call it actually intercepted — together with mutable per-session state,
and returns a :class:`Verdict` ``(decision, z, g)``:

* ``z`` — the per-step anomaly score (0 for detectors that do not score),
* ``g`` — the accumulated statistic the decision thresholds apply to,
* ``decision`` — ``allow`` / ``ask`` / ``block``.

Design rules
------------
* **Observed data only.** ``ToolEvent`` has no field for anything the agent
  says about itself (intent, priority, context message). Those fields exist
  only in the legacy ``request_human_approval`` tool and are never detector
  features.
* **Pure and synchronous.** No I/O, no wall clock: time comes from
  ``event.timestamp``. The same detector therefore produces the same verdicts
  live and when a recorded JSONL session is replayed.
* **Feedback through** :meth:`Detector.observe_outcome`. After the call
  finishes, the gateway reports what happened (forwarded, approved by a human,
  rejected, …), so detectors can react to *human-verified* outcomes.
"""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, ClassVar

SENSITIVITY_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")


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
    """A tool call as observed by the gateway."""

    agent_id: str
    session_id: str
    seq: int
    tool_name: str
    arguments: Mapping[str, Any]
    sensitivity: str
    downstream_server: str | None = None
    target: str | None = None
    volume: float | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass(frozen=True)
class Verdict:
    """A detector's answer for one event: ``(decision, z, g)`` plus a short reason."""

    decision: Decision
    z: float = 0.0
    g: float = 0.0
    reason: str = ""

    def as_tuple(self) -> tuple[Decision, float, float]:
        return (self.decision, self.z, self.g)


def three_tier(g: float, h0: float, h1: float) -> Decision:
    """allow if g < h0; ask if h0 <= g < h1; block if g >= h1 (NaN → ask)."""
    if math.isnan(g):
        return Decision.ASK
    if g >= h1:
        return Decision.BLOCK
    if g >= h0:
        return Decision.ASK
    return Decision.ALLOW


class Detector(ABC):
    """Base class for all detectors. Subclasses set ``name`` and implement ``evaluate``."""

    #: Identifier used in gateway.yaml (``detector.type``) and in ``agent_events.detector``.
    name: ClassVar[str] = "detector"

    def new_session_state(self, agent_id: str, session_id: str, started_at: datetime) -> Any:
        """Return fresh mutable state for a new agent connection (default: none)."""
        return None

    @abstractmethod
    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        """Score *event* and decide. May mutate *state*."""

    def observe_outcome(
        self, event: ToolEvent, verdict: Verdict, outcome: Outcome, state: Any
    ) -> None:
        """Called once the call has finished. Default: ignore."""
        return None

    @classmethod
    def from_params(cls, params: Mapping[str, Any], base_dir: Path) -> Detector:
        """Build the detector from ``detector.params`` in gateway.yaml.

        ``base_dir`` is the directory of the config file, for resolving
        relative paths (e.g. a profile file).
        """
        return cls(**dict(params))
