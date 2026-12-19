"""Calibrator interface: how decision thresholds adapt."""

from __future__ import annotations

from typing import ClassVar, Protocol, runtime_checkable

from hitl_engine.learning.base import Label
from hitl_engine.policy.base import Thresholds
from hitl_engine.state import StateHandle


@runtime_checkable
class Calibrator(Protocol):
    """Adjusts the thresholds ``(h0, h1)`` from labelled outcomes.

    Planned implementations: adaptive conformal inference (ACI), a reviewer
    question budget, and thresholds derived from optimal stopping.
    """

    name: ClassVar[str]

    def update(self, label: Label, state: StateHandle) -> Thresholds:
        """Take one new label into account and return the thresholds to use from now on."""
        ...
