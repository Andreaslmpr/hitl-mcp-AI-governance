"""Property tests: g >= 0, floors never lower a decision, determinism."""

from __future__ import annotations

import json
import math

from hypothesis import given, settings
from hypothesis import strategies as st
from support import make_event, make_handle

from hitl_engine import Decision, Secret, SignalValue, ToolResult
from hitl_engine.accumulators import Cusum
from hitl_engine.policy import ThreeTierPolicy, three_tier
from hitl_engine.profile import START, MarkovProfile
from hitl_engine.signals import ArgumentsSignal, MarkovSignal, Signal, TaintSignal, WeightedScore

LEVELS = st.sampled_from(["low", "medium", "high", "critical"])
SCORES = st.floats(min_value=0.0, max_value=1e6, allow_nan=False, allow_infinity=False)
TOOLS = st.sampled_from(
    ["read_ticket", "search_kb", "lookup_customer", "send_email", "delete_record"]
)
TARGETS = st.sampled_from(
    [None, "T-1", "C-004", "customer001@example.com", "x@attacker.example", "*"]
)


@settings(max_examples=200, deadline=None)
@given(
    zs=st.lists(st.tuples(SCORES, LEVELS), max_size=40),
    k=st.floats(min_value=0.1, max_value=5),
    resets=st.lists(st.sampled_from(["full", "partial", None]), max_size=40),
)
def test_g_is_never_negative(
    zs: list[tuple[float, str]], k: float, resets: list[str | None]
) -> None:
    acc, h = Cusum(k=k, k_after=k / 2), make_handle()
    for i, (z, level) in enumerate(zs):
        g = acc.update(z, make_event(seq=i, sensitivity=level), h)
        assert g >= 0 and not math.isnan(g)
        if i < len(resets) and resets[i]:
            acc.reset(resets[i], h)  # type: ignore[arg-type]
            assert acc.value(h) >= 0


@settings(max_examples=300, deadline=None)
@given(
    g=st.one_of(SCORES, st.just(math.nan)),
    level=LEVELS,
    taint=st.floats(min_value=0, max_value=1),
    untrusted=st.booleans(),
    h0=st.floats(min_value=0, max_value=10),
    gap=st.floats(min_value=0.01, max_value=10),
)
def test_floors_never_lower_the_decision(
    g: float, level: str, taint: float, untrusted: bool, h0: float, gap: float
) -> None:
    pol = ThreeTierPolicy(h0=h0, h1=h0 + gap, block_rest_after_h1=False)
    signals = [SignalValue("taint", taint, {"untrusted_seen": untrusted})]
    result = pol.decide(g, make_event(sensitivity=level), signals, make_handle())
    assert result.decision.rank >= result.base.rank
    assert result.base is three_tier(g, pol.h0, pol.h1)
    if level == "critical" or (taint > 0 and untrusted):
        assert result.decision.rank >= Decision.ASK.rank


PROFILE = MarkovProfile({START: {"read_ticket:id": 5}, "read_ticket:id": {"lookup_customer:id": 4}})
CALL = st.tuples(TOOLS, TARGETS, st.one_of(st.none(), st.integers(0, 500)), LEVELS)


def _run(calls: list[tuple[str, str | None, int | None, str]]) -> list[tuple[str, float, float]]:
    """A full signals → score → cusum → policy pipeline over *calls*."""
    taint = TaintSignal(
        Secret("k", b"key"),
        sinks={"send_email": {"recipients": ["to", "cc", "bcc"], "content": ["subject", "body"]}},
        untrusted_sources=["read_ticket"],
        sensitive_fields=["email"],
    )
    signals: list[Signal] = [
        MarkovSignal(PROFILE),
        ArgumentsSignal(volume_limits={"lookup_customer": 10}, internal_domains=["example.com"]),
        taint,
    ]
    score, acc, pol, h = WeightedScore(), Cusum(), ThreeTierPolicy(), make_handle()
    out = []
    for i, (tool, target, volume, level) in enumerate(calls):
        ev = make_event(
            tool,
            i,
            sensitivity=level,
            target=target,
            volume=volume,
            arguments={"to": target or "", "body": "customer001@example.com"},
        )
        values = [s.compute(ev, h) for s in signals]
        z = score.score(ev, values)
        g = acc.update(z, ev, h)
        d = pol.decide(g, ev, values, h).decision
        out.append((d.value, z, g))
        res = ToolResult(False, (json.dumps({"email": "customer001@example.com"}),))
        taint.observe_result(ev, res, h)
    return out


@settings(max_examples=100, deadline=None)
@given(calls=st.lists(CALL, max_size=15))
def test_pipeline_is_deterministic(calls: list[tuple[str, str | None, int | None, str]]) -> None:
    first = _run(calls)
    assert first == _run(calls)
    assert all(z >= 0 and g >= 0 for _, z, g in first)
