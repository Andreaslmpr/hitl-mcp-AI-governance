"""Signals: WHAT is measured on each call.

Planned: Markov transition surprise, argument anomaly, taint, tool pinning;
later semantic models and DLP. To add one, implement :class:`Signal` in a new
module of this package and add the class to ``SIGNALS`` below.
"""

from __future__ import annotations

from hitl_engine.registry import Registry
from hitl_engine.signals.base import Signal, SignalValue

SIGNALS: Registry[Signal] = Registry("signal", [])

__all__ = ["SIGNALS", "Signal", "SignalValue"]
