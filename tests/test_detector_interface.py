"""Tests for the detector interface and the fixed sensitivity policy."""

from __future__ import annotations

import math
from datetime import datetime, timezone

import pytest

from app.detectors import (
    Decision,
    ToolEvent,
    Verdict,
    available_detectors,
    build_detector,
    three_tier,
)
from app.detectors.sensitivity_policy import SensitivityPolicyDetector


T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _event(sensitivity: str, tool: str = "t") -> ToolEvent:
    return ToolEvent(
        agent_id="a",
        conversation_id="s",
        seq=1,
        tool_name=tool,
        arguments={},
        sensitivity=sensitivity,
        timestamp=T0,
    )


def test_tool_event_has_no_agent_declared_fields():
    """Agent-declared fields must not be available as detector features."""
    fields = set(ToolEvent.__dataclass_fields__)
    assert not fields & {"intent", "priority", "context_message", "metadata_payload"}


@pytest.mark.parametrize(
    "g,expected",
    [(0.0, "allow"), (4.99, "allow"), (5.0, "ask"), (9.99, "ask"), (10.0, "block"), (1e9, "block")],
)
def test_three_tier_boundaries(g, expected):
    assert three_tier(g, h0=5.0, h1=10.0) == Decision(expected)


def test_three_tier_nan_asks():
    assert three_tier(math.nan, 5.0, 10.0) == Decision.ASK


def test_verdict_as_tuple():
    assert Verdict(Decision.ASK, 1.5, 6.0, "x").as_tuple() == (Decision.ASK, 1.5, 6.0)


def test_sensitivity_policy_defaults():
    det = SensitivityPolicyDetector()
    decisions = {lvl: det.evaluate(_event(lvl), None).decision for lvl in ("low", "medium", "high", "critical")}
    assert decisions == {
        "low": Decision.ALLOW,
        "medium": Decision.ALLOW,
        "high": Decision.ASK,
        "critical": Decision.BLOCK,
    }
    assert det.evaluate(_event("weird"), None).decision == Decision.ASK


def test_sensitivity_policy_override_and_validation():
    det = SensitivityPolicyDetector({"medium": "ask"})
    assert det.evaluate(_event("medium"), None).decision == Decision.ASK
    with pytest.raises(ValueError):
        SensitivityPolicyDetector({"extreme": "block"})
    with pytest.raises(ValueError):
        SensitivityPolicyDetector({"low": "maybe"})


def test_factory():
    assert "sensitivity_policy" in available_detectors()
    det = build_detector("sensitivity_policy", {"policy": {"critical": "ask"}})
    assert det.evaluate(_event("critical"), None).decision == Decision.ASK
    with pytest.raises(ValueError, match="unknown detector type"):
        build_detector("nope")
