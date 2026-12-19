"""Explanations: WHY a decision was made, for the human reviewer only.

``SignalExplainer``: contributing signals, the steps that raised ``g`` the
most, and the taint path. Explanations never reach the agent. To add one,
implement :class:`Explainer` and add the class to ``EXPLAINERS`` below.
"""

from __future__ import annotations

from hitl_engine.explain.base import Explainer
from hitl_engine.explain.signals import SignalExplainer
from hitl_engine.registry import Registry
from hitl_engine.types import Explanation

EXPLAINERS: Registry[Explainer] = Registry("explainer", [SignalExplainer])

__all__ = ["EXPLAINERS", "Explainer", "Explanation", "SignalExplainer"]
