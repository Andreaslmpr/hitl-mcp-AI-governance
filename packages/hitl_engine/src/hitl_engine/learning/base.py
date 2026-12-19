"""Learning interfaces: labels from human decisions, and safe profile updates."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import ClassVar, Protocol, runtime_checkable

from hitl_engine.profile.base import Profile
from hitl_engine.state import StateHandle
from hitl_engine.types import Outcome, ToolEvent, Verdict


class LabelKind(str, Enum):
    """Meaning of a human decision about a flagged call."""

    EXP = "EXP"  # expected: normal behaviour the profile should learn
    EXC = "EXC"  # exception: allowed once, but not normal
    MAL = "MAL"  # malicious


@dataclass(frozen=True)
class Label:
    """A label attached to one event. Provisional shape, completed with the learning step."""

    conversation_id: str
    seq: int
    kind: LabelKind
    weight: float = 1.0


@runtime_checkable
class LabelPolicy(Protocol):
    """Decides whether and how a finished call becomes a label."""

    name: ClassVar[str]

    def label(
        self, event: ToolEvent, verdict: Verdict, outcome: Outcome, state: StateHandle
    ) -> Label | None:
        """Return the label for this call, or ``None`` if it should not become one."""
        ...


@runtime_checkable
class RetrainDecider(Protocol):
    """Decides when enough labelled evidence exists to update the profile."""

    name: ClassVar[str]

    def should_retrain(self, labels: Sequence[Label], state: StateHandle) -> bool:
        """Return ``True`` when the profile should be updated now."""
        ...


@runtime_checkable
class ProfileUpdater(Protocol):
    """Produces an updated profile from labels, within safety bounds."""

    name: ClassVar[str]

    def update(self, profile: Profile, labels: Sequence[Label], state: StateHandle) -> Profile:
        """Return a new profile; the input profile is left unchanged so it can be restored."""
        ...
