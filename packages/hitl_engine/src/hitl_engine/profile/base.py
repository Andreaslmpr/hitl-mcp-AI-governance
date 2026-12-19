"""Profile interface: a model of normal behaviour."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar, Protocol, Self, runtime_checkable


@runtime_checkable
class Profile(Protocol):
    """What counts as normal: transition probabilities between observed states.

    States are strings chosen by the signal that uses the profile (for a
    Markov profile, a tool or tool/resource class, plus start and unknown
    markers). Planned implementations: a first-order Markov profile and its
    builder; after the thesis, a hierarchical profile.

    Profiles are plain data: the host loads and stores them, and the engine
    only converts to and from ``dict``.
    """

    name: ClassVar[str]

    def probability(self, prev: str, curr: str) -> float:
        """Return P(curr | prev) under this profile."""
        ...

    def to_dict(self) -> dict[str, Any]:
        """Serialise the profile to a JSON-compatible ``dict``."""
        ...

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        """Rebuild a profile from the output of :meth:`to_dict`."""
        ...
