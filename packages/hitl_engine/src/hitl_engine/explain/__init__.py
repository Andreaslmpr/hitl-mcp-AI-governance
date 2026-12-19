"""Explanations: WHAT the reviewer sees about a decision.

To add an explainer, implement :class:`Explainer` in a new module of this
package and add the class to ``EXPLAINERS`` below. Explanations are for the
reviewer only and never reach the agent.
"""

from __future__ import annotations

from hitl_engine.explain.base import Explainer, Explanation
from hitl_engine.registry import Registry

EXPLAINERS: Registry[Explainer] = Registry("explainer", [])

__all__ = ["EXPLAINERS", "Explainer", "Explanation"]
