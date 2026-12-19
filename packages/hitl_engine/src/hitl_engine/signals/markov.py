"""Markov signal: surprise of the transition from the previous call, -ln P(xₜ | xₜ₋₁)."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any, ClassVar

from hitl_engine.config import BuildContext, ConfigError
from hitl_engine.profile.markov import START, MarkovProfile
from hitl_engine.state import StateHandle
from hitl_engine.types import SignalValue, ToolEvent


class MarkovSignal:
    """``value = -ln P(state(eventₜ) | state(eventₜ₋₁))`` under the profile.

    The previous state of the conversation is kept in
    ``state.conversation["markov"]``. Every evaluated call advances it, whether
    or not it was then executed: the agent attempted it.
    """

    name: ClassVar[str] = "markov"

    def __init__(self, profile: MarkovProfile) -> None:
        self.profile = profile

    @classmethod
    def from_config(cls, params: Mapping[str, Any], context: BuildContext) -> MarkovSignal:
        unknown = set(params) - {"profile"}
        if unknown:
            raise ConfigError(f"signal markov: unknown parameter(s) {sorted(unknown)}")
        if "profile" not in params:
            raise ConfigError("signal markov: 'profile' is required (the profile dict)")
        return cls(MarkovProfile.from_dict(params["profile"]))

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        mine = state.conversation.setdefault(self.name, {})
        prev = str(mine.get("prev", START))
        curr = self.profile.state_of(event)
        p = self.profile.probability(prev, curr)
        mine["prev"] = curr
        return SignalValue(
            self.name,
            -math.log(p),
            {
                "from": prev,
                "to": curr,
                "probability": p,
                "seen_in_profile": self.profile.count(prev, curr) > 0,
            },
        )
