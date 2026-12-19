"""Explainer interface: what the reviewer is told about a decision."""

from __future__ import annotations

from typing import ClassVar, Protocol, runtime_checkable

from hitl_engine.state import StateHandle
from hitl_engine.types import Explanation, Verdict


@runtime_checkable
class Explainer(Protocol):
    """Builds the reviewer-facing explanation of a verdict."""

    name: ClassVar[str]

    def explain(self, verdict: Verdict, state: StateHandle) -> Explanation:
        """Return an explanation of *verdict* for the reviewer."""
        ...
