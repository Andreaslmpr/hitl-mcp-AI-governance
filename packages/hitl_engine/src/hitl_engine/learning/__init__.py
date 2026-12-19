"""Learning: HOW the engine learns safely from human decisions.

Planned: labels from reviewer decisions, a retraining decision based on
optimal stopping, bounded drift of the profile, TTL and rollback. To add a
component, implement :class:`LabelPolicy`, :class:`RetrainDecider` or
:class:`ProfileUpdater` in a new module of this package and add the class to
the matching registry below.
"""

from __future__ import annotations

from hitl_engine.learning.base import (
    Label,
    LabelKind,
    LabelPolicy,
    ProfileUpdater,
    RetrainDecider,
)
from hitl_engine.registry import Registry

LABEL_POLICIES: Registry[LabelPolicy] = Registry("label policy", [])
RETRAIN_DECIDERS: Registry[RetrainDecider] = Registry("retrain decider", [])
PROFILE_UPDATERS: Registry[ProfileUpdater] = Registry("profile updater", [])

__all__ = [
    "LABEL_POLICIES",
    "PROFILE_UPDATERS",
    "RETRAIN_DECIDERS",
    "Label",
    "LabelKind",
    "LabelPolicy",
    "ProfileUpdater",
    "RetrainDecider",
]
