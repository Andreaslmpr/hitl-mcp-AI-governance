"""Accumulators: HOW suspicion builds up over a conversation.

``Cusum``: one-sided CUSUM per conversation with asymmetric decay. Later:
CUSUM per task tree. To add one, implement :class:`Accumulator` in a new
module of this package and add the class to ``ACCUMULATORS`` below.
"""

from __future__ import annotations

from hitl_engine.accumulators.base import RESET_MODES, Accumulator
from hitl_engine.accumulators.cusum import Cusum
from hitl_engine.registry import Registry

ACCUMULATORS: Registry[Accumulator] = Registry("accumulator", [Cusum])

__all__ = ["ACCUMULATORS", "RESET_MODES", "Accumulator", "Cusum"]
