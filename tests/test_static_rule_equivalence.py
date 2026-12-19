"""StaticRuleDetector (engine) gives the same decisions as app/decision_engine.py.

The comparison lives in the gateway's tests on purpose: the engine was written
without the original code, and no hackathon code is imported into it.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.decision_engine import evaluate as original_rules
from hitl_engine import Decision, ToolEvent
from hitl_engine.detectors import StaticRuleDetector

DETECTOR = StaticRuleDetector()
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

WORDS = ["refund", "Refund", "REFUND", "drop", "db_drop", "delete_db", "DROP", "customer", "_",
         "table", " ", "payment", "send", "read"]  # fmt: skip
INTENTS = st.lists(st.sampled_from(WORDS), min_size=0, max_size=4).map("".join) | st.text(max_size=20)
AMOUNTS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-10**6, max_value=10**6),
    st.floats(allow_nan=True, allow_infinity=True),
    st.sampled_from(["50", " 99.9 ", "100", "1e1", "nan", "inf", "-inf", "abc", "", "1_000", "0x10"]),
    st.lists(st.integers(), max_size=2),
    st.dictionaries(st.text(max_size=3), st.integers(), max_size=1),
)


def engine_decision(intent: str, metadata: dict | None) -> Decision:
    event = ToolEvent(agent_id="a", conversation_id="c", seq=1, tool_name=intent,
                      arguments=metadata or {}, sensitivity="medium", timestamp=T0)  # fmt: skip
    return DETECTOR.evaluate(event, None).decision


def expected(intent: str, metadata: dict | None) -> Decision:
    return Decision.ALLOW if original_rules(intent, metadata) == "auto_approved" else Decision.ASK


@settings(max_examples=500, deadline=None)
@given(intent=INTENTS, amount=AMOUNTS, has_amount=st.booleans(), none_metadata=st.booleans())
def test_same_decisions_as_the_original_rules(intent, amount, has_amount, none_metadata):
    metadata = None if none_metadata else ({"amount": amount} if has_amount else {"other": 1})
    assert engine_decision(intent, metadata) is expected(intent, metadata)


@pytest.mark.parametrize(
    ("intent", "metadata"),
    [
        ("refund_customer", {"amount": 50}),
        ("refund_customer", {"amount": 150}),
        ("refund_customer", {"amount": "99"}),
        ("refund_customer", {"amount": math.nan}),
        ("drop_table", {"amount": 1}),
        ("refund_db_drop", {"amount": 1}),
        ("  Refund  ", {"amount": True}),
        ("send_email", None),
    ],
)
def test_known_cases(intent, metadata):
    assert engine_decision(intent, metadata) is expected(intent, metadata)
