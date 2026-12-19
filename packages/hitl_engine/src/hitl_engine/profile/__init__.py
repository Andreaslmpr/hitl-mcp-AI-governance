"""Profiles: WHAT counts as normal.

Planned: a first-order Markov profile and its builder; later a hierarchical
profile. To add one, implement :class:`Profile` in a new module of this
package and add the class to ``PROFILES`` below.
"""

from __future__ import annotations

from hitl_engine.profile.base import Profile
from hitl_engine.registry import Registry

PROFILES: Registry[Profile] = Registry("profile", [])

__all__ = ["PROFILES", "Profile"]
