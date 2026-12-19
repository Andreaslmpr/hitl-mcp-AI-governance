"""Policy interface: how the accumulated statistic becomes a decision."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import ClassVar, Protocol, runtime_checkable

from hitl_engine.state import StateHandle
from hitl_engine.types import Decision, SignalValue, ToolEvent


@dataclass(frozen=True)
class Thresholds:
    """Decision thresholds: ask from ``h0``, block from ``h1``."""

    h0: float
    h1: float


@dataclass(frozen=True)
class PolicyResult:
    """A policy's decision, with what led to it (for the explanation).

    ``base`` is the decision from the thresholds alone; ``floors`` names the
    floors that raised it; ``latched`` is true when the conversation is
    blocked for good because ``g`` reached ``h1`` earlier.
    """

    decision: Decision
    base: Decision
    floors: tuple[str, ...] = ()
    latched: bool = False


@runtime_checkable
class Policy(Protocol):
    """Turns the accumulated statistic ``g`` into allow / ask / block.

    Floors may only raise a decision, never lower it.
    """

    name: ClassVar[str]

    def decide(
        self,
        g: float,
        event: ToolEvent,
        signals: Sequence[SignalValue],
        state: StateHandle,
    ) -> PolicyResult:
        """Return the decision for *event*, given ``g`` and this step's signal values."""
        ...
