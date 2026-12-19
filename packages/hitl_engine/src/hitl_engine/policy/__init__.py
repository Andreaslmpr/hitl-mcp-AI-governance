"""Policies: HOW a decision is made from the accumulated statistic.

``three_tier`` (the rule) and ``ThreeTierPolicy`` (thresholds, latch, critical
and taint floors). To add one, implement :class:`Policy` in a new module and
add the class to ``POLICIES`` below.
"""

from __future__ import annotations

from hitl_engine.policy.base import Policy, PolicyResult, Thresholds
from hitl_engine.policy.three_tier import ThreeTierPolicy, three_tier
from hitl_engine.registry import Registry

POLICIES: Registry[Policy] = Registry("policy", [ThreeTierPolicy])

__all__ = ["POLICIES", "Policy", "PolicyResult", "ThreeTierPolicy", "Thresholds", "three_tier"]
