"""The three-tier rule, and the three-tier policy with floors."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import ClassVar

from hitl_engine import _check
from hitl_engine.config import ConfigError
from hitl_engine.policy.base import PolicyResult, Thresholds
from hitl_engine.state import StateHandle
from hitl_engine.types import Decision, SignalValue, ToolEvent

#: UNCALIBRATED defaults.
DEFAULT_H0 = 4.0
DEFAULT_H1 = 8.0


def three_tier(g: float, h0: float, h1: float) -> Decision:
    """allow if g < h0; ask if h0 <= g < h1; block if g >= h1 (NaN → ask)."""
    if math.isnan(g):
        return Decision.ASK
    if g >= h1:
        return Decision.BLOCK
    if g >= h0:
        return Decision.ASK
    return Decision.ALLOW


class ThreeTierPolicy:
    """Thresholds ``h0 < h1``, then floors that only raise the decision.

    * **Latch** (``block_rest_after_h1``): once ``g >= h1`` the rest of the
      conversation is blocked.
    * **Critical floor** (``critical_floor``): tools whose sensitivity is
      ``critical`` are at least ``ask``.
    * **Taint floor** (``taint_floor``): if the ``taint`` signal fired and the
      conversation has seen an untrusted source, at least ``ask``.
    """

    name: ClassVar[str] = "three_tier"

    def __init__(
        self,
        h0: float = DEFAULT_H0,
        h1: float = DEFAULT_H1,
        critical_floor: bool = True,
        taint_floor: bool = True,
        block_rest_after_h1: bool = True,
    ) -> None:
        where = "policy three_tier"
        self.h0 = _check.number(h0, f"{where}.h0", minimum=0.0)
        self.h1 = _check.number(h1, f"{where}.h1", minimum=0.0)
        if not self.h0 < self.h1:
            raise ConfigError(f"{where}: h0 ({self.h0}) must be < h1 ({self.h1})")
        for flag, value in (
            ("critical_floor", critical_floor),
            ("taint_floor", taint_floor),
            ("block_rest_after_h1", block_rest_after_h1),
        ):
            if not isinstance(value, bool):
                raise ConfigError(f"{where}.{flag}: expected true or false")
        self.critical_floor = critical_floor
        self.taint_floor = taint_floor
        self.block_rest_after_h1 = block_rest_after_h1

    @property
    def thresholds(self) -> Thresholds:
        return Thresholds(self.h0, self.h1)

    def decide(
        self, g: float, event: ToolEvent, signals: Sequence[SignalValue], state: StateHandle
    ) -> PolicyResult:
        mine = state.conversation.setdefault(self.name, {"latched": False})
        base = three_tier(g, self.h0, self.h1)
        if self.block_rest_after_h1:
            if mine["latched"]:
                return PolicyResult(Decision.BLOCK, base, latched=True)
            if base is Decision.BLOCK:
                mine["latched"] = True
        decision = base
        floors: list[str] = []
        if (
            self.critical_floor
            and event.sensitivity == "critical"
            and decision.rank < Decision.ASK.rank
        ):
            decision = Decision.ASK
            floors.append("critical")
        if self.taint_floor and decision.rank < Decision.ASK.rank:
            for s in signals:
                if s.name == "taint" and s.value > 0 and s.details.get("untrusted_seen"):
                    decision = Decision.ASK
                    floors.append("taint")
                    break
        return PolicyResult(decision, base, tuple(floors))
