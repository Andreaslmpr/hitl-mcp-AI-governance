"""Policies: HOW a decision is made from the accumulated statistic.

Holds the three-tier rule (``three_tier``) and, later, policies that add
floors (critical tools, tainted flows). To add one, implement :class:`Policy`
in a new module and add the class to ``POLICIES`` below.
"""

from __future__ import annotations

from hitl_engine.policy.base import Policy, Thresholds
from hitl_engine.policy.three_tier import three_tier
from hitl_engine.registry import Registry

POLICIES: Registry[Policy] = Registry("policy", [])

__all__ = ["POLICIES", "Policy", "Thresholds", "three_tier"]
