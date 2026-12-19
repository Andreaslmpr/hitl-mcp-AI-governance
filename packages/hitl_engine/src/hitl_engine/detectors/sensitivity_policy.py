"""Fixed sensitivity → tier policy (moved from ``app/detectors/sensitivity_policy.py``).

Not one of the thesis detectors. It maps each tool's configured sensitivity
to a tier (default: low/medium → allow, high → ask, critical → block) with no
state and no learning. It exists so the gateway's allow / ask / block paths can
be exercised end to end deterministically (tests, demos, smoke checks), and it
can serve as a simple static-policy reference point.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from hitl_engine.detectors.base import Detector
from hitl_engine.types import SENSITIVITY_LEVELS, Decision, ToolEvent, Verdict


class SensitivityPolicyDetector(Detector):
    name = "sensitivity_policy"

    DEFAULT_POLICY: Mapping[str, str] = {
        "low": "allow",
        "medium": "allow",
        "high": "ask",
        "critical": "block",
    }

    def __init__(self, policy: Mapping[str, str] | None = None) -> None:
        merged = dict(self.DEFAULT_POLICY)
        merged.update(policy or {})
        unknown = set(merged) - set(SENSITIVITY_LEVELS)
        if unknown:
            raise ValueError(f"unknown sensitivity levels in policy: {sorted(unknown)}")
        self.policy: dict[str, Decision] = {k: Decision(v) for k, v in merged.items()}

    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        # Unknown sensitivity → ask (fail towards human review).
        decision = self.policy.get(event.sensitivity, Decision.ASK)
        return Verdict(decision, 0.0, 0.0, f"sensitivity={event.sensitivity} → {decision.value}")
