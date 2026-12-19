"""Baseline: a per-agent trust score moved by human decisions.

Each agent starts at ``initial`` (50). A human approval adds ``approve_delta``
(+3), a rejection adds ``reject_delta`` (-7); the score is clipped to
``[0, 100]``. The statistic is ``g = 100 - score`` and the decision is the same
three-tier rule as the thesis detector (``three_tier(g, h0, h1)``), with its
own thresholds because ``g`` lives on a 0-100 scale.

Optionally (``count_auto_allowed``, off by default) every call that was
forwarded without a human also counts as an approval.

The score is agent state (``StateHandle.agent``): it persists across that
agent's conversations for as long as the host's state store keeps it.
"""

from __future__ import annotations

from typing import Any

from hitl_engine import _check
from hitl_engine.config import ConfigError
from hitl_engine.detectors.base import Detector
from hitl_engine.policy import three_tier
from hitl_engine.state import StateHandle
from hitl_engine.types import Outcome, ToolEvent, Verdict

#: UNCALIBRATED defaults.
DEFAULT_H0 = 40.0
DEFAULT_H1 = 90.0
SCORE_MIN, SCORE_MAX = 0.0, 100.0


class TrustScoreDetector(Detector):
    name = "trust_score"

    def __init__(
        self,
        initial: float = 50.0,
        approve_delta: float = 3.0,
        reject_delta: float = -7.0,
        h0: float = DEFAULT_H0,
        h1: float = DEFAULT_H1,
        count_auto_allowed: bool = False,
    ) -> None:
        where = "detector trust_score"
        self.initial = _check.number(initial, f"{where}.initial", minimum=SCORE_MIN)
        if self.initial > SCORE_MAX:
            raise ConfigError(f"{where}.initial: must be <= {SCORE_MAX:g}")
        self.approve_delta = _check.number(approve_delta, f"{where}.approve_delta")
        self.reject_delta = _check.number(reject_delta, f"{where}.reject_delta")
        self.h0 = _check.number(h0, f"{where}.h0", minimum=0.0)
        self.h1 = _check.number(h1, f"{where}.h1", minimum=0.0)
        if not self.h0 < self.h1:
            raise ConfigError(f"{where}: h0 ({self.h0}) must be < h1 ({self.h1})")
        if not isinstance(count_auto_allowed, bool):
            raise ConfigError(f"{where}.count_auto_allowed: expected true or false")
        self.count_auto_allowed = count_auto_allowed

    def open_state(self, handle: StateHandle) -> StateHandle:
        return handle

    def score(self, state: StateHandle) -> float:
        return float(state.agent.setdefault(self.name, {"score": self.initial})["score"])

    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        score = self.score(state)
        g = SCORE_MAX - score
        decision = three_tier(g, self.h0, self.h1)
        return Verdict(decision, 0.0, g, f"trust={score:.0f} (g={g:.0f}) → {decision.value}")

    def observe_outcome(
        self, event: ToolEvent, verdict: Verdict, outcome: Outcome, state: Any
    ) -> None:
        if outcome is Outcome.APPROVED:
            delta = self.approve_delta
        elif outcome is Outcome.REJECTED:
            delta = self.reject_delta
        elif outcome is Outcome.FORWARDED and self.count_auto_allowed:
            delta = self.approve_delta
        else:
            return
        mine = state.agent.setdefault(self.name, {"score": self.initial})
        mine["score"] = min(SCORE_MAX, max(SCORE_MIN, float(mine["score"]) + delta))
