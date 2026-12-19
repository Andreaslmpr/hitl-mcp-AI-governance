"""Cusum (decay, resets), ThreeTierPolicy (thresholds, latch, floors), SignalExplainer."""

from __future__ import annotations

import math

import pytest
from support import EventFactory, HandleFactory

from hitl_engine import ConfigError, Decision, SignalValue, Verdict
from hitl_engine.accumulators import ACCUMULATORS, Accumulator, Cusum
from hitl_engine.explain import EXPLAINERS, Explainer, SignalExplainer
from hitl_engine.policy import POLICIES, Policy, ThreeTierPolicy

# ── CUSUM ───────────────────────────────────────────────────────────────────


def test_cusum_recursion(event: EventFactory, handle: HandleFactory) -> None:
    acc, h = Cusum(k=0.5, k_after=0.1, after_steps=0), handle()
    assert acc.update(2.0, event(), h) == pytest.approx(1.5)
    assert acc.update(0.0, event(), h) == pytest.approx(1.0)
    assert acc.update(0.0, event(), h) == pytest.approx(0.5)
    assert acc.update(0.0, event(), h) == 0.0
    assert acc.update(0.0, event(), h) == 0.0  # never negative
    assert acc.value(h) == 0.0


def test_cusum_asymmetric_decay_after_high_sensitivity(
    event: EventFactory, handle: HandleFactory
) -> None:
    acc, h = Cusum(k=1.0, k_after=0.25, after_steps=2), handle()
    acc.update(5.0, event(sensitivity="high"), h)  # uses k (no high call before it)
    assert acc.value(h) == pytest.approx(4.0)
    acc.update(0.0, event(sensitivity="low"), h)  # k_after
    acc.update(0.0, event(sensitivity="low"), h)  # k_after
    assert acc.value(h) == pytest.approx(3.5)
    acc.update(0.0, event(sensitivity="low"), h)  # back to k
    assert acc.value(h) == pytest.approx(2.5)
    acc.update(0.0, event(sensitivity="critical"), h)  # k, then arms the slow window again
    acc.update(0.0, event(sensitivity="low"), h)
    assert acc.value(h) == pytest.approx(1.25)


def test_cusum_resets(event: EventFactory, handle: HandleFactory) -> None:
    acc = Cusum(k=0.0, k_after=0.0, after_steps=0, partial_lambda=0.25)
    h = handle()
    acc.update(8.0, event(), h)
    acc.reset("partial", h)
    assert acc.value(h) == pytest.approx(2.0)
    acc.reset("full", h)
    assert acc.value(h) == 0.0
    with pytest.raises(ValueError):
        acc.reset("half", h)


def test_cusum_rejects_nan_and_bad_params(event: EventFactory, handle: HandleFactory) -> None:
    with pytest.raises(ValueError):
        Cusum().update(math.nan, event(), handle())
    for bad in (
        {"k": -1},
        {"k": 0.1, "k_after": 0.5},
        {"partial_lambda": 2},
        {"after_steps": -1},
        {"slow_decay_levels": ["extreme"]},
    ):
        with pytest.raises(ConfigError):
            Cusum(**bad)


def test_cusum_registered() -> None:
    acc = ACCUMULATORS.build("cusum", {"k": 0.3, "k_after": 0.1})
    assert isinstance(acc, Cusum) and isinstance(acc, Accumulator)


# ── Policy ──────────────────────────────────────────────────────────────────

TAINT_UNTRUSTED = SignalValue("taint", 1.0, {"untrusted_seen": True})
TAINT_TRUSTED_ONLY = SignalValue("taint", 1.0, {"untrusted_seen": False})


def test_thresholds(event: EventFactory, handle: HandleFactory) -> None:
    pol = ThreeTierPolicy(h0=2, h1=5, block_rest_after_h1=False)
    assert pol.decide(1.99, event(), [], handle()).decision is Decision.ALLOW
    assert pol.decide(2.0, event(), [], handle()).decision is Decision.ASK
    assert pol.decide(5.0, event(), [], handle()).decision is Decision.BLOCK
    assert pol.decide(math.nan, event(), [], handle()).decision is Decision.ASK


def test_h0_must_be_below_h1() -> None:
    with pytest.raises(ConfigError, match="h0"):
        ThreeTierPolicy(h0=5, h1=5)
    with pytest.raises(ConfigError):
        POLICIES.build("three_tier", {"h0": 6, "h1": 2})


def test_block_rest_of_conversation_after_h1(event: EventFactory, handle: HandleFactory) -> None:
    pol, h = ThreeTierPolicy(h0=2, h1=5), handle()
    assert pol.decide(6, event(seq=1), [], h).decision is Decision.BLOCK
    r = pol.decide(0, event(seq=2), [], h)
    assert r.decision is Decision.BLOCK and r.latched and r.base is Decision.ALLOW
    assert pol.decide(0, event(seq=1), [], handle("other")).decision is Decision.ALLOW


def test_critical_floor(event: EventFactory, handle: HandleFactory) -> None:
    pol = ThreeTierPolicy(h0=2, h1=5)
    r = pol.decide(0, event(sensitivity="critical"), [], handle())
    assert r.decision is Decision.ASK and r.floors == ("critical",)
    assert pol.decide(9, event(sensitivity="critical"), [], handle()).decision is Decision.BLOCK
    off = ThreeTierPolicy(h0=2, h1=5, critical_floor=False)
    assert off.decide(0, event(sensitivity="critical"), [], handle()).decision is Decision.ALLOW


def test_taint_floor_needs_untrusted_source(event: EventFactory, handle: HandleFactory) -> None:
    pol = ThreeTierPolicy(h0=2, h1=5)
    r = pol.decide(0, event("send_email"), [TAINT_UNTRUSTED], handle())
    assert r.decision is Decision.ASK and r.floors == ("taint",)
    assert (
        pol.decide(0, event("send_email"), [TAINT_TRUSTED_ONLY], handle()).decision
        is Decision.ALLOW
    )
    assert (
        pol.decide(6, event("send_email"), [TAINT_UNTRUSTED], handle()).decision is Decision.BLOCK
    )
    off = ThreeTierPolicy(h0=2, h1=5, taint_floor=False)
    assert (
        off.decide(0, event("send_email"), [TAINT_UNTRUSTED], handle()).decision is Decision.ALLOW
    )


def test_policy_registered() -> None:
    assert isinstance(POLICIES.build("three_tier", {}), Policy)


# ── Explainer ───────────────────────────────────────────────────────────────


def test_explainer_lists_signals_top_steps_and_taint_path(
    event: EventFactory, handle: HandleFactory
) -> None:
    ex, h = SignalExplainer(top_steps=2), handle()
    assert isinstance(ex, Explainer) and isinstance(
        EXPLAINERS.build("signals", {}), SignalExplainer
    )
    ex.record(event("read_ticket", 1), {"markov": 0.2}, 0.0, 0.0, h)
    ex.record(event("lookup_customer", 2), {"markov": 2.0, "arguments": 3.0}, 0.0, 4.5, h)
    ex.record(event("search_kb", 3), {"markov": 1.0}, 4.5, 5.0, h)
    path = [
        {
            "kind": "field:email",
            "read_at_seq": 2,
            "read_by": "lookup_customer",
            "matched_as": "dlp:email",
            "sent_at_seq": 4,
            "sent_by": "send_email",
            "destination": "attacker.example",
        }
    ]
    signals = (
        SignalValue(
            "markov",
            3.0,
            {"from": "lookup_customer:none", "to": "send_email:external", "probability": 0.05},
        ),
        SignalValue("arguments", 1.0, {"destination": "external"}),
        SignalValue("taint", 1.0, {"untrusted_seen": True, "path": path}),
        SignalValue("tool_pinning", 0.0),
    )
    ex.record(event("send_email", 4), {"markov": 4.5, "arguments": 1.5, "taint": 4.0}, 5.0, 14.5, h)
    e = ex.explain(Verdict(Decision.BLOCK, z=10.0, g=14.5, signals=signals), h)
    assert e.summary.startswith("Suspicion g=14.50")
    assert [c["name"] for c in e.details["contributing"]] == ["markov", "taint", "arguments"]
    assert [s["seq"] for s in e.details["top_steps"]] == [4, 2]
    assert e.details["taint_path"] == path
    text = "\n".join(e.lines)
    assert "#2 lookup_customer" in text and "read at #2 (lookup_customer)" in text
    assert "attacker.example" in text and "external destination" in text


def test_explainer_history_is_bounded(event: EventFactory, handle: HandleFactory) -> None:
    ex, h = SignalExplainer(history=3), handle()
    for i in range(10):
        ex.record(event(seq=i), {"markov": 1.0}, float(i), float(i + 1), h)
    assert [s["seq"] for s in h.conversation["explain"]] == [7, 8, 9]
