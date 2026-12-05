"""Tests for the agent_events table."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from app.models import AgentEvent


def _event(**overrides) -> AgentEvent:
    fields = dict(
        session_id="s-1",
        seq=1,
        agent_id="agent-1",
        downstream_server="demo",
        tool_name="lookup_customer",
        arguments={"customer_id": "C-1", "limit": 500},
        target="C-1",
        volume=500.0,
        sensitivity="medium",
        detector="cusum",
        z_score=1.5,
        g_value=0.5,
        decision="allow",
        reason="g below h0",
        created_at=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
    )
    fields.update(overrides)
    return AgentEvent(**fields)


async def test_roundtrip_and_to_dict(sql_session_factory):
    async with sql_session_factory() as db:
        db.add(_event())
        await db.commit()
    async with sql_session_factory() as db:
        row = await db.get(AgentEvent, 1)
        data = row.to_dict()
    assert data["arguments"] == {"customer_id": "C-1", "limit": 500}
    assert data["outcome"] is None  # in flight until completed
    assert data["created_at"] == "2026-12-01T10:00:00+00:00"
    assert set(data) >= {
        "id", "session_id", "seq", "agent_id", "downstream_server", "tool_name",
        "arguments", "target", "volume", "sensitivity", "detector", "z_score",
        "g_value", "decision", "reason", "hitl_request_id", "outcome",
        "latency_ms", "created_at",
    }


async def test_seq_is_unique_within_a_session(sql_session_factory):
    async with sql_session_factory() as db:
        db.add(_event())
        db.add(_event(session_id="s-2"))  # same seq, other session: fine
        await db.commit()
        db.add(_event())
        with pytest.raises(IntegrityError):
            await db.commit()
