"""The Engine facade: conversations, state and the fail-safe moved from the gateway."""

from __future__ import annotations

import logging
import math
from datetime import UTC, datetime
from typing import Any

import pytest

from hitl_engine import (
    Decision,
    Detector,
    Engine,
    EngineConfig,
    InMemoryStateStore,
    Outcome,
    Scope,
    StateHandle,
    ToolEvent,
    ToolResult,
    Verdict,
)
from hitl_engine.detectors import SensitivityPolicyDetector

T0 = datetime(2026, 1, 1, tzinfo=UTC)
SCOPE = Scope(agent_id="a", conversation_id="s", started_at=T0)


def _event(tool: str = "t", sensitivity: str = "low") -> ToolEvent:
    return ToolEvent(
        agent_id="a",
        conversation_id="s",
        seq=1,
        tool_name=tool,
        arguments={},
        sensitivity=sensitivity,
        timestamp=T0,
    )


class Exploding(Detector):
    name = "exploding"

    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        raise RuntimeError("boom")

    def observe_outcome(
        self, event: ToolEvent, verdict: Verdict, outcome: Outcome, state: Any
    ) -> None:
        raise RuntimeError("boom")

    def observe_result(self, event: ToolEvent, result: ToolResult, state: Any) -> None:
        raise RuntimeError("boom")


class WrongType(Detector):
    name = "wrong_type"

    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        return "allow"  # type: ignore[return-value]


class Legacy(Detector):
    """Written against the earlier contract: state from new_conversation_state()."""

    name = "legacy"

    def new_conversation_state(
        self, agent_id: str, conversation_id: str, started_at: datetime
    ) -> Any:
        return {"agent": agent_id, "conversation": conversation_id, "started": started_at, "n": 0}

    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        state["n"] += 1
        return Verdict(Decision.ALLOW, 0.0, float(state["n"]))


class Stateful(Detector):
    """Written for the engine: keeps its data in the StateStore via the handle."""

    name = "stateful"

    def open_state(self, handle: StateHandle) -> Any:
        return handle

    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        state.conversation["n"] = state.conversation.get("n", 0) + 1
        state.agent["total"] = state.agent.get("total", 0) + 1
        return Verdict(Decision.ALLOW, 0.0, float(state.conversation["n"]))


def test_from_config() -> None:
    engine = Engine.from_config(
        EngineConfig.from_dict({"detector": {"type": "sensitivity_policy"}})
    )
    assert isinstance(engine.detector, SensitivityPolicyDetector)
    assert isinstance(engine.store, InMemoryStateStore)
    conversation = engine.open_conversation(SCOPE)
    assert engine.evaluate(conversation, _event(sensitivity="critical")).decision is Decision.BLOCK


def test_detector_error_fails_towards_ask() -> None:
    calls: list[tuple[str, str, str]] = []
    engine = Engine(Exploding(), on_error=lambda p, d, e: calls.append((p, d, e.tool_name)))
    verdict = engine.evaluate(engine.open_conversation(SCOPE), _event("send_email"))
    assert verdict.decision is Decision.ASK
    assert math.isnan(verdict.z) and math.isnan(verdict.g)
    assert verdict.reason == "detector error (RuntimeError); routed to human review"
    assert calls == [("evaluate", "exploding", "send_email")]


def test_non_verdict_fails_towards_ask() -> None:
    engine = Engine(WrongType(), on_error=lambda *_: None)
    verdict = engine.evaluate(engine.open_conversation(SCOPE), _event())
    assert verdict.decision is Decision.ASK
    assert verdict.reason == "detector error (TypeError); routed to human review"


def test_feedback_errors_are_reported_and_swallowed() -> None:
    phases: list[str] = []
    engine = Engine(Exploding(), on_error=lambda p, _d, _e: phases.append(p))
    conversation = engine.open_conversation(SCOPE)
    engine.observe_outcome(conversation, _event(), Verdict(Decision.ALLOW), Outcome.FORWARDED)
    engine.observe_result(conversation, _event(), ToolResult(is_error=False, text=("ok",)))
    assert phases == ["observe_outcome", "observe_result"]


def test_failing_error_hook_does_not_break_the_fail_safe() -> None:
    def hook(_phase: str, _name: str, _event: ToolEvent) -> None:
        raise RuntimeError("logging is down")

    engine = Engine(Exploding(), on_error=hook)
    assert engine.evaluate(engine.open_conversation(SCOPE), _event()).decision is Decision.ASK


def test_default_error_reporting_logs(caplog: pytest.LogCaptureFixture) -> None:
    engine = Engine(Exploding())
    conversation = engine.open_conversation(SCOPE)
    with caplog.at_level(logging.ERROR, logger="hitl_engine"):
        engine.evaluate(conversation, _event("send_email"))
        engine.observe_outcome(conversation, _event(), Verdict(Decision.ALLOW), Outcome.FORWARDED)
    messages = [r.getMessage() for r in caplog.records]
    assert messages == [
        "Detector exploding failed on send_email",
        "Detector exploding failed in observe_outcome",
    ]
    assert all(r.exc_info for r in caplog.records)


def test_feedback_hooks_default_to_no_op() -> None:
    engine = Engine(
        SensitivityPolicyDetector(), on_error=lambda *_: pytest.fail("no error expected")
    )
    conversation = engine.open_conversation(SCOPE)
    engine.observe_outcome(conversation, _event(), Verdict(Decision.ALLOW), Outcome.FORWARDED)
    engine.observe_result(conversation, _event(), ToolResult(is_error=False))


def test_legacy_detector_state() -> None:
    store = InMemoryStateStore()
    engine = Engine(Legacy(), store)
    conversation = engine.open_conversation(SCOPE)
    assert conversation.detector_state["conversation"] == "s"
    assert conversation.detector_state["started"] == T0
    assert engine.evaluate(conversation, _event()).g == 1.0
    assert engine.evaluate(conversation, _event()).g == 2.0
    assert len(store) == 0  # nothing went through the store


def test_state_through_store() -> None:
    store = InMemoryStateStore()
    engine = Engine(Stateful(), store)
    first = engine.open_conversation(SCOPE)
    assert isinstance(first.detector_state, StateHandle)
    engine.evaluate(first, _event())
    engine.evaluate(first, _event())
    engine.close_conversation(first)
    assert SCOPE.conversation_key not in store  # conversation state dropped on close
    assert store.get(SCOPE.agent_key) == {"total": 2}  # agent state kept

    second = engine.open_conversation(Scope(agent_id="a", conversation_id="s2", started_at=T0))
    assert engine.evaluate(second, _event()).g == 1.0  # fresh conversation counter
    assert store.get(SCOPE.agent_key) == {"total": 3}
