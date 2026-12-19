"""Signals: WHAT is measured on each call.

``markov`` (transition surprise), ``arguments`` (volume and external
destination), ``taint`` (data read in the conversation leaving to an untrusted
destination) and ``tool_pinning`` (tool definition changed). To add one,
implement :class:`Signal` in a new module of this package and add the class to
``SIGNALS`` below. A signal that also needs tool results implements
:class:`ResultObserver`.
"""

from __future__ import annotations

from hitl_engine.registry import Registry
from hitl_engine.signals.arguments import ArgumentsSignal
from hitl_engine.signals.base import ResultObserver, Signal, SignalValue
from hitl_engine.signals.markov import MarkovSignal
from hitl_engine.signals.pinning import ToolPinningSignal, tool_fingerprint
from hitl_engine.signals.score import WeightedScore
from hitl_engine.signals.taint import TaintSignal

SIGNALS: Registry[Signal] = Registry(
    "signal",
    [
        MarkovSignal,
        ArgumentsSignal,
        TaintSignal,
        ToolPinningSignal,
    ],
)

__all__ = [
    "SIGNALS",
    "ArgumentsSignal",
    "MarkovSignal",
    "ResultObserver",
    "Signal",
    "SignalValue",
    "TaintSignal",
    "ToolPinningSignal",
    "WeightedScore",
    "tool_fingerprint",
]
