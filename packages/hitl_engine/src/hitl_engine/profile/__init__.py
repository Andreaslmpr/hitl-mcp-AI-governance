"""Profiles: WHAT counts as normal.

``MarkovProfile`` (first order, Laplace smoothing) and its builder, plus the
state functions that turn a call into a profile state. To add a profile,
implement :class:`Profile` in a new module of this package and add the class
to ``PROFILES`` below; a new state function goes into ``STATE_FUNCTIONS``.
"""

from __future__ import annotations

from hitl_engine.profile.base import Profile
from hitl_engine.profile.markov import START, UNK, MarkovProfile, build_markov_profile
from hitl_engine.profile.states import StateFunction, ToolResourceState, ToolState
from hitl_engine.registry import Registry

PROFILES: Registry[Profile] = Registry("profile", [MarkovProfile])
STATE_FUNCTIONS: Registry[StateFunction] = Registry(
    "state function", [ToolState, ToolResourceState]
)

__all__ = [
    "PROFILES",
    "START",
    "STATE_FUNCTIONS",
    "UNK",
    "MarkovProfile",
    "Profile",
    "StateFunction",
    "ToolResourceState",
    "ToolState",
    "build_markov_profile",
]
