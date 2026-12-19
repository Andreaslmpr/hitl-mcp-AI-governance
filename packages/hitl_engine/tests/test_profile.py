"""MarkovProfile: smoothing, <START>, <UNK>, state functions, serialisation, builder."""

from __future__ import annotations

import json
import math

import pytest
from support import EventFactory

from hitl_engine import ConfigError
from hitl_engine.profile import (
    PROFILES,
    START,
    STATE_FUNCTIONS,
    UNK,
    MarkovProfile,
    ToolResourceState,
    ToolState,
    build_markov_profile,
)

COUNTS = {START: {"a": 3, "b": 1}, "a": {"b": 2}, "b": {}}


def test_laplace_smoothing_formula() -> None:
    p = MarkovProfile(COUNTS, alpha=0.5)
    v = len(p.vocabulary)  # successors {a, b} + <UNK>
    assert v == 3
    assert p.probability(START, "a") == pytest.approx((3 + 0.5) / (4 + 0.5 * v))
    assert p.probability("a", "b") == pytest.approx((2 + 0.5) / (2 + 0.5 * v))
    assert p.probability("a", "a") == pytest.approx(0.5 / (2 + 0.5 * v))


def test_rows_sum_to_one_over_vocabulary() -> None:
    p = MarkovProfile(COUNTS, alpha=1.0)
    for prev in (START, "a", "b", UNK, "never-seen"):
        assert sum(p.probability(prev, curr) for curr in p.vocabulary) == pytest.approx(1.0)


def test_start_state_is_used_for_first_call() -> None:
    p = MarkovProfile(COUNTS, alpha=1.0)
    assert p.probability(START, "a") > p.probability(START, "b")


def test_unknown_states_map_to_unk() -> None:
    p = MarkovProfile(COUNTS, alpha=1.0)
    assert p.probability("a", "zzz") == p.probability("a", UNK)
    assert p.probability("zzz", "a") == p.probability(UNK, "a")
    # <UNK> as predecessor has no counts: uniform over the vocabulary
    assert p.probability(UNK, "a") == pytest.approx(1 / len(p.vocabulary))
    assert not p.known("zzz") and p.known("a") and p.known("b")


def test_alpha_must_be_positive() -> None:
    with pytest.raises(ConfigError):
        MarkovProfile(COUNTS, alpha=0)


@pytest.mark.parametrize(
    "bad", [{UNK: {"a": 1}}, {"a": {START: 1}}, {"a": {UNK: 1}}, {"a": {"b": -1}}]
)
def test_rejects_invalid_counts(bad: dict[str, dict[str, int]]) -> None:
    with pytest.raises(ConfigError):
        MarkovProfile(bad)


def test_state_functions(event: EventFactory) -> None:
    fn = ToolResourceState(internal_domains=["example.com"])
    assert fn.state(event("send_email", target="customer001@example.com")) == "send_email:internal"
    assert fn.state(event("send_email", target="x@attacker.example")) == "send_email:external"
    assert fn.state(event("send_email", target="x@mail.example.com")) == "send_email:internal"
    assert fn.state(event("lookup_customer", target="C-004")) == "lookup_customer:id"
    assert fn.state(event("lookup_customer")) == "lookup_customer:none"
    assert fn.state(event("delete_record", target="*")) == "delete_record:wildcard"
    assert fn.state(event("http_post", target="https://evil.example/x")) == "http_post:external"
    assert (
        fn.state(event("send_email", target="a@example.com,b@evil.example"))
        == "send_email:external"
    )
    assert ToolState().state(event("send_email", target="x@attacker.example")) == "send_email"
    assert set(STATE_FUNCTIONS.names()) == {"tool", "tool_resource"}


def test_json_round_trip_keeps_metadata() -> None:
    p = MarkovProfile(
        COUNTS,
        alpha=0.25,
        state_function=ToolResourceState(["example.com"]),
        tenant_id="acme",
        role="support",
        provenance={"files": ["a.jsonl"], "conversations": 12},
    )
    data = json.loads(json.dumps(p.to_dict()))
    assert data["format"] == "hitl-markov-profile" and data["version"] == 1
    assert data["state_function"] == {
        "type": "tool_resource",
        "params": {"internal_domains": ["example.com"]},
    }
    q = MarkovProfile.from_dict(data)
    assert (q.alpha, q.tenant_id, q.role, q.provenance) == (0.25, "acme", "support", p.provenance)
    assert isinstance(q.state_function, ToolResourceState)
    for prev in (START, "a", "b", UNK):
        for curr in ("a", "b", UNK):
            assert q.probability(prev, curr) == p.probability(prev, curr)
    assert q.to_dict() == p.to_dict()


@pytest.mark.parametrize(
    "patch",
    [
        {"format": "other"},
        {"version": 2},
        {"extra": 1},
        {"transitions": []},
        {"alpha": -1},
        {"state_function": {"type": "nope"}},
    ],
)
def test_from_dict_rejects_bad_documents(patch: dict[str, object]) -> None:
    data = MarkovProfile(COUNTS).to_dict() | patch
    with pytest.raises((ConfigError, ValueError)):
        MarkovProfile.from_dict(data)


def test_builder_counts_transitions_and_records_provenance(event: EventFactory) -> None:
    convs = [
        [event("read_ticket", 1), event("lookup_customer", 2, target="C-1")],
        [
            event("lookup_customer", 2, target="C-2"),
            event("read_ticket", 1),
        ],  # out of order: sorted by seq
    ]
    p = build_markov_profile(convs, alpha=1.0, provenance={"files": ["x.jsonl"]})
    assert p.count(START, "read_ticket:none") == 2
    assert p.count("read_ticket:none", "lookup_customer:id") == 2
    assert p.provenance == {"files": ["x.jsonl"], "conversations": 2, "events": 4}
    q = build_markov_profile(convs, state_function={"type": "tool"})
    assert q.count("read_ticket", "lookup_customer") == 2


def test_registered_and_buildable_from_config() -> None:
    p = PROFILES.build("markov", MarkovProfile(COUNTS).to_dict())
    assert isinstance(p, MarkovProfile)
    assert math.isclose(p.probability(START, "a"), MarkovProfile(COUNTS).probability(START, "a"))
