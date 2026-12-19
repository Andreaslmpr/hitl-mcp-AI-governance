"""Signal interface: one measurement taken on each tool call."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol, runtime_checkable

from hitl_engine.state import StateHandle
from hitl_engine.types import ToolEvent


@dataclass(frozen=True)
class SignalValue:
    """The value of one signal for one event.

    ``details`` carries what an explanation needs (e.g. which argument was
    out of range). It is for the reviewer only and never reaches the agent.
    """

    name: str
    value: float
    details: Mapping[str, Any] = field(default_factory=dict)


@runtime_checkable
class Signal(Protocol):
    """Measures one aspect of a tool call.

    Planned implementations: Markov transition surprise, argument anomaly,
    taint (data from an untrusted result flowing into an outbound call) and
    tool pinning (tool definition changed since first seen). After the thesis:
    semantic models and DLP.
    """

    name: ClassVar[str]

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        """Return this signal's value for *event*. May update the signal's own state."""
        ...
