"""Accumulator interface: how per-step scores build up into suspicion."""

from __future__ import annotations

from typing import ClassVar, Protocol, runtime_checkable

from hitl_engine.state import StateHandle


@runtime_checkable
class Accumulator(Protocol):
    """Accumulates per-step scores ``z`` into the statistic ``g``.

    Planned implementations: CUSUM per conversation, with asymmetric decay after
    high-sensitivity calls; after the thesis, CUSUM per task tree.
    """

    name: ClassVar[str]

    def update(self, z: float, state: StateHandle) -> float:
        """Add this step's score *z* and return the new value of ``g``."""
        ...

    def reset(self, mode: str, state: StateHandle) -> None:
        """Reset ``g`` after a human decision (e.g. ``"full"`` or ``"partial"``)."""
        ...
