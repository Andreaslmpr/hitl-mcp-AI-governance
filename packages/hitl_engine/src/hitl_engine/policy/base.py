"""Policy interface: how the accumulated statistic becomes a decision."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import ClassVar, Protocol, runtime_checkable

from hitl_engine.signals.base import SignalValue
from hitl_engine.state import StateHandle
from hitl_engine.types import Decision, ToolEvent


@dataclass(frozen=True)
class Thresholds:
    """Decision thresholds: ask from ``h0``, block from ``h1``."""

    h0: float
    h1: float


@runtime_checkable
class Policy(Protocol):
    """Turns the accumulated statistic ``g`` into allow / ask / block.

    Planned implementations: the three-tier rule with a fixed floor for
    critical tools and a floor for tainted flows. Floors may only raise a
    decision, never lower it.
    """

    name: ClassVar[str]

    def decide(
        self,
        g: float,
        event: ToolEvent,
        signals: Sequence[SignalValue],
        state: StateHandle,
    ) -> Decision:
        """Return the decision for *event*, given ``g`` and this step's signal values."""
        ...
