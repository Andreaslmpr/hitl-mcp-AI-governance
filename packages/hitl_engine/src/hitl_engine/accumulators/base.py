"""Accumulator interface: how per-step scores build up into suspicion."""

from __future__ import annotations

from typing import ClassVar, Protocol, runtime_checkable

from hitl_engine.state import StateHandle
from hitl_engine.types import ToolEvent

#: Modes accepted by :meth:`Accumulator.reset`.
RESET_MODES = ("full", "partial")


@runtime_checkable
class Accumulator(Protocol):
    """Accumulates per-step scores ``z`` into the statistic ``g``.

    Implementations: CUSUM per conversation, with asymmetric decay after
    high-sensitivity calls. After the thesis: CUSUM per task tree.
    """

    name: ClassVar[str]

    def update(self, z: float, event: ToolEvent, state: StateHandle) -> float:
        """Add this step's score *z* for *event* and return the new ``g``."""
        ...

    def reset(self, mode: str, state: StateHandle) -> None:
        """Reset ``g`` after a human approval: ``"full"`` or ``"partial"``."""
        ...

    def value(self, state: StateHandle) -> float:
        """The current ``g`` of the conversation."""
        ...
