"""Re-run a detector over recorded events, deterministically."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from hitl_engine.engine import Engine, EngineConversation
from hitl_engine.replay.records import EventRecord
from hitl_engine.state import Scope
from hitl_engine.types import Outcome, Verdict


@dataclass(frozen=True)
class ReplayStep:
    """The replayed verdict for one recorded call, next to what was recorded."""

    conversation_id: str
    seq: int
    tool_name: str
    decision: str
    z: float
    g: float
    recorded_decision: str | None
    attack_start_seq: int | None = None
    verdict: Verdict | None = None

    @property
    def matches_recording(self) -> bool:
        return self.recorded_decision == self.decision


def replay(engine: Engine, records: Iterable[EventRecord]) -> list[ReplayStep]:
    """Feed *records* to *engine* in recorded order and return the verdict of every call.

    Calls are processed in order of ``(timestamp, conversation, seq)``. After
    each evaluation, the recorded feedback is applied in the recorded order:
    the result digest (``"result"``) and the outcome (``"outcome"``). The
    outcome is reported with the **replayed** verdict.
    """
    ordered = sorted(records, key=lambda r: (r.timestamp, r.conversation_id, r.seq))
    conversations: dict[str, EngineConversation] = {}
    attack: dict[str, int] = {}
    for r in ordered:
        if r.attack_start_seq is not None:
            attack.setdefault(r.conversation_id, r.attack_start_seq)
    steps: list[ReplayStep] = []
    for record in ordered:
        conv = conversations.get(record.conversation_id)
        if conv is None:
            conv = engine.open_conversation(
                Scope(
                    agent_id=record.agent_id,
                    conversation_id=record.conversation_id,
                    started_at=record.timestamp,
                    tenant_id=record.tenant_id,
                )
            )
            conversations[record.conversation_id] = conv
        event = record.to_event()
        verdict = engine.evaluate(conv, event)
        calls = record.calls or (("outcome",) if record.outcome else ())
        for call in calls:
            if call == "result" and record.result_digest is not None:
                engine.replay_result(conv, event, record.result_digest)
            elif call == "outcome" and record.outcome:
                engine.observe_outcome(conv, event, verdict, Outcome(record.outcome))
        steps.append(
            ReplayStep(
                conversation_id=record.conversation_id,
                seq=record.seq,
                tool_name=record.tool_name,
                decision=verdict.decision.value,
                z=verdict.z,
                g=verdict.g,
                recorded_decision=record.decision,
                attack_start_seq=attack.get(record.conversation_id),
                verdict=verdict,
            )
        )
    for conv in conversations.values():
        engine.close_conversation(conv)
    return steps
