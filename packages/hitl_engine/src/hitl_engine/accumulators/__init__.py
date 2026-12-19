"""Accumulators: HOW suspicion builds up over a session.

Planned: CUSUM per session with asymmetric decay; later CUSUM per task tree.
To add one, implement :class:`Accumulator` in a new module of this package
and add the class to ``ACCUMULATORS`` below.
"""

from __future__ import annotations

from hitl_engine.accumulators.base import Accumulator
from hitl_engine.registry import Registry

ACCUMULATORS: Registry[Accumulator] = Registry("accumulator", [])

__all__ = ["ACCUMULATORS", "Accumulator"]
