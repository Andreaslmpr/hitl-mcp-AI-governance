"""One-sided CUSUM per conversation, with asymmetric decay.

    gₜ = max(0, gₜ₋₁ + zₜ - kₜ)

``kₜ = k`` normally. For ``after_steps`` steps after a call whose sensitivity
is in ``slow_decay_levels`` (default: high, critical), ``kₜ = k_after < k``,
so suspicion drains more slowly right after sensitive actions.

After a human approval the detector calls :meth:`Cusum.reset`: ``full`` sets
``g ← 0``; ``partial`` sets ``g ← λ·g``. State lives in
``state.conversation["cusum"]``.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import ClassVar

from hitl_engine import _check
from hitl_engine.config import ConfigError
from hitl_engine.state import StateHandle
from hitl_engine.types import SENSITIVITY_LEVELS, ToolEvent

#: UNCALIBRATED defaults.
DEFAULT_K = 0.5
DEFAULT_K_AFTER = 0.1
DEFAULT_AFTER_STEPS = 3
DEFAULT_PARTIAL_LAMBDA = 0.5


class Cusum:
    name: ClassVar[str] = "cusum"

    def __init__(
        self,
        k: float = DEFAULT_K,
        k_after: float = DEFAULT_K_AFTER,
        after_steps: int = DEFAULT_AFTER_STEPS,
        slow_decay_levels: Iterable[str] | None = None,
        partial_lambda: float = DEFAULT_PARTIAL_LAMBDA,
    ) -> None:
        where = "accumulator cusum"
        self.k = _check.number(k, f"{where}.k", minimum=0.0)
        self.k_after = _check.number(k_after, f"{where}.k_after", minimum=0.0)
        if after_steps and not self.k_after < self.k:
            raise ConfigError(f"{where}: k_after ({self.k_after}) must be < k ({self.k})")
        self.after_steps = _check.integer(after_steps, f"{where}.after_steps")
        levels = (
            _check.names(slow_decay_levels, f"{where}.slow_decay_levels")
            if slow_decay_levels is not None
            else frozenset({"high", "critical"})
        )
        unknown = levels - set(SENSITIVITY_LEVELS)
        if unknown:
            raise ConfigError(f"{where}.slow_decay_levels: unknown levels {sorted(unknown)}")
        self.slow_decay_levels = levels
        self.partial_lambda = _check.number(partial_lambda, f"{where}.partial_lambda", minimum=0.0)
        if self.partial_lambda > 1.0:
            raise ConfigError(f"{where}.partial_lambda: must be in [0, 1]")

    def _mine(self, state: StateHandle) -> dict[str, float]:
        mine = state.conversation.setdefault(self.name, {"g": 0.0, "slow_left": 0})
        return mine  # type: ignore[no-any-return]

    def value(self, state: StateHandle) -> float:
        return float(self._mine(state)["g"])

    def update(self, z: float, event: ToolEvent, state: StateHandle) -> float:
        if math.isnan(z):
            raise ValueError("cusum: z is NaN")
        mine = self._mine(state)
        slow_left = int(mine["slow_left"])
        k = self.k_after if slow_left > 0 else self.k
        g = max(0.0, float(mine["g"]) + z - k)
        if slow_left > 0:
            slow_left -= 1
        if event.sensitivity in self.slow_decay_levels:
            slow_left = self.after_steps
        mine["g"], mine["slow_left"] = g, slow_left
        return g

    def reset(self, mode: str, state: StateHandle) -> None:
        mine = self._mine(state)
        if mode == "full":
            mine["g"] = 0.0
        elif mode == "partial":
            mine["g"] = self.partial_lambda * float(mine["g"])
        else:
            raise ValueError(f"cusum: unknown reset mode {mode!r}; expected 'full' or 'partial'")
