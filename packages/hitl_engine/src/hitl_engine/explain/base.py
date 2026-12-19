"""Explainer interface: what the reviewer is told about a decision."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol, runtime_checkable

from hitl_engine.state import StateHandle
from hitl_engine.types import Verdict


@dataclass(frozen=True)
class Explanation:
    """A structured explanation for the human reviewer. Provisional shape.

    Explanations go only to the reviewer. Refusals sent to the agent never
    contain scores, thresholds or reasons.
    """

    summary: str
    details: Mapping[str, Any] = field(default_factory=dict)


@runtime_checkable
class Explainer(Protocol):
    """Builds the reviewer-facing explanation of a verdict."""

    name: ClassVar[str]

    def explain(self, verdict: Verdict, state: StateHandle) -> Explanation:
        """Return an explanation of *verdict* for the reviewer."""
        ...
