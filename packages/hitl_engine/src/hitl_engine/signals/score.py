"""The per-step score zₜ: a weighted combination of signal values.

    zₜ = w(sₜ)·(w_M·markov + w_A·arguments) + w_τ·taint + w_P·tool_pinning

``w(s)`` is the sensitivity weight of the call's tool. Behavioural signals
(``markov``, ``arguments``) are scaled by it; ``taint`` and ``tool_pinning``
are not, because they are evidence on their own. Which signals are scaled is
configurable (``scaled``); every weight comes from config.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from hitl_engine import _check
from hitl_engine.config import ConfigError
from hitl_engine.types import SignalValue, ToolEvent

#: UNCALIBRATED defaults.
DEFAULT_SENSITIVITY_WEIGHTS: Mapping[str, float] = {
    "low": 0.5,
    "medium": 1.0,
    "high": 1.5,
    "critical": 2.0,
}
DEFAULT_SIGNAL_WEIGHTS: Mapping[str, float] = {
    "markov": 1.0,
    "arguments": 1.0,
    "taint": 4.0,
    "tool_pinning": 4.0,
}
DEFAULT_SCALED = ("markov", "arguments")
#: Weight for a sensitivity level missing from the table (unknown → as critical).
UNKNOWN_SENSITIVITY = "critical"


class WeightedScore:
    """Combines a step's signal values into ``zₜ``."""

    def __init__(
        self,
        signal_weights: Mapping[str, Any] | None = None,
        sensitivity_weights: Mapping[str, Any] | None = None,
        scaled: Iterable[str] | None = None,
    ) -> None:
        self.signal_weights = dict(DEFAULT_SIGNAL_WEIGHTS)
        self.signal_weights.update(_check.number_map(signal_weights, "score.signal_weights"))
        self.sensitivity_weights = _check.sensitivity_weights(
            sensitivity_weights, DEFAULT_SENSITIVITY_WEIGHTS, "score.sensitivity_weights"
        )
        self.scaled = (
            _check.names(scaled, "score.scaled")
            if scaled is not None
            else frozenset(DEFAULT_SCALED)
        )

    def check_signals(self, names: Iterable[str]) -> None:
        """Every configured signal needs a weight (a typo would silently weigh 0)."""
        missing = sorted(set(names) - set(self.signal_weights))
        if missing:
            raise ConfigError(f"score.signal_weights: no weight for signal(s) {missing}")

    def sensitivity_weight(self, sensitivity: str) -> float:
        return self.sensitivity_weights.get(
            sensitivity, self.sensitivity_weights[UNKNOWN_SENSITIVITY]
        )

    def contributions(self, event: ToolEvent, values: Sequence[SignalValue]) -> dict[str, float]:
        """Each signal's share of ``zₜ`` (they sum to ``zₜ``)."""
        ws = self.sensitivity_weight(event.sensitivity)
        out: dict[str, float] = {}
        for v in values:
            w = self.signal_weights.get(v.name, 0.0)
            out[v.name] = out.get(v.name, 0.0) + (
                ws * w * v.value if v.name in self.scaled else w * v.value
            )
        return out

    def score(self, event: ToolEvent, values: Sequence[SignalValue]) -> float:
        return sum(self.contributions(event, values).values())
