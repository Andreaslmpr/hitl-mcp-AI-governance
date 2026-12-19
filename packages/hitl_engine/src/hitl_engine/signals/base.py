"""Signal interface: one measurement taken on each tool call."""

from __future__ import annotations

from typing import ClassVar, Protocol, runtime_checkable

from hitl_engine.state import StateHandle
from hitl_engine.types import SignalValue, ToolEvent, ToolResult

__all__ = ["ResultObserver", "Signal", "SignalValue"]


@runtime_checkable
class Signal(Protocol):
    """Measures one aspect of a tool call.

    Implementations: Markov transition surprise, argument anomaly, taint and
    tool pinning. After the thesis: semantic models and DLP.
    """

    name: ClassVar[str]

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        """Return this signal's value (``>= 0``) for *event*. May update its own state."""
        ...


@runtime_checkable
class ResultObserver(Protocol):
    """Optional second interface for signals that learn from tool results (e.g. taint)."""

    def observe_result(self, event: ToolEvent, result: ToolResult, state: StateHandle) -> None:
        """Take note of what the downstream server returned for *event*."""
        ...
