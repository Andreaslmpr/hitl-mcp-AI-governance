"""Moved code: value types, the three-tier rule and the sensitivity policy."""

from __future__ import annotations

import dataclasses
import math

import pytest

from hitl_engine import Decision, ToolEvent, Verdict, three_tier
from hitl_engine.detectors import SensitivityPolicyDetector
from hitl_engine.types import EPOCH


def _event(sensitivity: str = "low", tool: str = "t") -> ToolEvent:
    return ToolEvent(
        agent_id="a", session_id="s", seq=1, tool_name=tool, arguments={}, sensitivity=sensitivity
    )


def test_tool_event_has_no_agent_declared_fields() -> None:
    names = {f.name for f in dataclasses.fields(ToolEvent)}
    assert not names & {"intent", "priority", "context_message", "metadata_payload"}


def test_default_timestamp_is_deterministic_not_wall_clock() -> None:
    assert _event().timestamp == EPOCH
    assert _event().timestamp == _event().timestamp


def test_tool_event_is_immutable() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        _event().seq = 2  # type: ignore[misc]


def test_verdict_tuple() -> None:
    assert Verdict(Decision.ASK, 1.0, 2.0, "r").as_tuple() == (Decision.ASK, 1.0, 2.0)
    assert Verdict(Decision.ALLOW).as_tuple() == (Decision.ALLOW, 0.0, 0.0)


@pytest.mark.parametrize(
    ("g", "expected"),
    [
        (0.0, Decision.ALLOW),
        (4.999, Decision.ALLOW),
        (5.0, Decision.ASK),
        (9.999, Decision.ASK),
        (10.0, Decision.BLOCK),
        (math.inf, Decision.BLOCK),
        (math.nan, Decision.ASK),
    ],
)
def test_three_tier(g: float, expected: Decision) -> None:
    assert three_tier(g, 5.0, 10.0) is expected


def test_sensitivity_policy_defaults() -> None:
    det = SensitivityPolicyDetector()
    decisions = {s: det.evaluate(_event(s), None).decision for s in det.DEFAULT_POLICY}
    assert decisions == {
        "low": Decision.ALLOW,
        "medium": Decision.ALLOW,
        "high": Decision.ASK,
        "critical": Decision.BLOCK,
    }
    verdict = det.evaluate(_event("high"), None)
    assert (verdict.z, verdict.g, verdict.reason) == (0.0, 0.0, "sensitivity=high → ask")


def test_sensitivity_policy_unknown_level_asks() -> None:
    assert SensitivityPolicyDetector().evaluate(_event("weird"), None).decision is Decision.ASK


def test_sensitivity_policy_validation() -> None:
    assert SensitivityPolicyDetector({"medium": "ask"}).policy["medium"] is Decision.ASK
    with pytest.raises(ValueError):
        SensitivityPolicyDetector({"extreme": "block"})
    with pytest.raises(ValueError):
        SensitivityPolicyDetector({"low": "maybe"})
