"""Tests for the shared human-approval flow (app/approval.py) and its race fixes."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone

import pytest

from app import approval
from app import events as event_store
from app.approval import (
    await_review,
    request_human_decision,
    resolve_request,
    submit_for_review,
)
from app.models import HitlRequest
from tests.conftest import REVIEWER_KEY, bearer

SUBMIT = dict(
    agent_id="agent-x",
    intent="delete_record",
    priority="critical",
    context_message="delete customer 42",
    metadata_payload={"record_id": "42"},
)


async def _status(factory, request_id: str) -> str:
    async with factory() as db:
        return (await db.get(HitlRequest, request_id)).status


async def _wait_for_row(factory, timeout: float = 5.0) -> HitlRequest:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        async with factory() as db:
            from sqlalchemy import select

            row = (await db.execute(select(HitlRequest))).scalars().first()
            if row is not None:
                return row
        await asyncio.sleep(0.02)
    raise AssertionError("request row never appeared")


async def test_resolution_during_notification_is_not_lost(sql_session_factory, monkeypatch):
    """Race 1: a human resolving *before* notifications return must wake the waiter.

    The old code registered the wait handle after notifying, so this approval
    was lost and the call timed out although the DB said 'human_approved'.
    """

    async def fast_human(request_id: str, _text: str):
        async with sql_session_factory() as other:
            assert await resolve_request(
                other, request_id, new_status="human_approved", handled_by="speedy", via="slack"
            )
        return "ts-1"

    monkeypatch.setattr(approval, "send_slack_message", fast_human)

    started = time.monotonic()
    async with sql_session_factory() as db:
        outcome = await request_human_decision(db, timeout=5, **SUBMIT)
    assert outcome.status == "human_approved"
    assert outcome.handled_by == "speedy"
    assert time.monotonic() - started < 2, "waiter was not woken by the early resolution"
    assert event_store.get(outcome.request_id) is None  # handle cleaned up


async def test_concurrent_resolutions_exactly_one_wins(sql_session_factory):
    """Race 2: two channels resolving at once — exactly one transition happens."""
    async with sql_session_factory() as db:
        db.add(
            HitlRequest(
                id="race-1",
                agent_id="a",
                intent="x",
                priority="low",
                status="pending",
                created_at=datetime.now(timezone.utc),
            )
        )
        await db.commit()

    async def attempt(status: str, via: str) -> bool:
        async with sql_session_factory() as db:
            return await resolve_request(db, "race-1", new_status=status, handled_by=via, via=via)

    results = await asyncio.gather(
        attempt("human_approved", "slack"),
        attempt("human_rejected", "telegram"),
        attempt("human_rejected", "dashboard"),
    )
    assert sorted(results) == [False, False, True]
    final = await _status(sql_session_factory, "race-1")
    winner = ["human_approved", "human_rejected", "human_rejected"][results.index(True)]
    assert final == winner


async def test_timeout_is_final_and_blocks_late_approval(sql_session_factory):
    async with sql_session_factory() as db:
        outcome = await request_human_decision(db, timeout=0.1, **SUBMIT)
    assert outcome.status == "timeout"
    async with sql_session_factory() as db:
        late = await resolve_request(
            db, outcome.request_id, new_status="human_approved", handled_by="late", via="dashboard"
        )
    assert late is False
    assert await _status(sql_session_factory, outcome.request_id) == "timeout"


async def test_escalated_request_is_resolvable(sql_session_factory):
    async with sql_session_factory() as db:
        db.add(
            HitlRequest(
                id="esc-1",
                agent_id="a",
                intent="x",
                priority="critical",
                status="escalated",
                created_at=datetime.now(timezone.utc),
            )
        )
        await db.commit()
        assert await resolve_request(
            db, "esc-1", new_status="human_rejected", handled_by="bob", via="telegram"
        )
    assert await _status(sql_session_factory, "esc-1") == "human_rejected"


@pytest.mark.parametrize("close_on_exit,expected", [(False, "escalated"), (True, "timeout")])
async def test_timeout_handling_of_escalated_requests(sql_session_factory, close_on_exit, expected):
    """Legacy semantics keep escalated requests open; the gateway closes them."""
    async with sql_session_factory() as db:
        record = await submit_for_review(db, **SUBMIT)
        record.status = "escalated"
        await db.commit()
        outcome = await await_review(db, record, timeout=0.05, close_on_exit=close_on_exit)
    assert outcome.status == expected


@pytest.mark.parametrize("close_on_exit,expected", [(False, "pending"), (True, "timeout")])
async def test_cancelled_wait(sql_session_factory, close_on_exit, expected):
    """If the waiter is cancelled (agent disconnected), the gateway closes the request."""

    async def run():
        async with sql_session_factory() as db:
            return await request_human_decision(
                db, timeout=30, close_on_exit=close_on_exit, **SUBMIT
            )

    task = asyncio.create_task(run())
    row = await _wait_for_row(sql_session_factory)
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await _status(sql_session_factory, row.id) == expected
    assert event_store.get(row.id) is None


async def test_dashboard_approval_wakes_waiting_request(sql_session_factory, api_client, api_keys):
    async def run():
        async with sql_session_factory() as db:
            return await request_human_decision(db, timeout=5, **SUBMIT)

    task = asyncio.create_task(run())
    row = await _wait_for_row(sql_session_factory)
    response = await api_client.patch(
        f"/api/v1/requests/{row.id}/resolve",
        json={"action": "approve", "handled_by": "alice"},
        headers=bearer(REVIEWER_KEY),
    )
    assert response.status_code == 200
    outcome = await asyncio.wait_for(task, timeout=5)
    assert outcome.approved and outcome.handled_by == "alice"

    # A second resolution attempt is rejected with 409, not silently applied.
    again = await api_client.patch(
        f"/api/v1/requests/{row.id}/resolve",
        json={"action": "reject"},
        headers=bearer(REVIEWER_KEY),
    )
    assert again.status_code == 409


async def test_failing_notification_channel_does_not_abort(sql_session_factory, monkeypatch):
    async def broken(*_a, **_k):
        raise ConnectionError("slack unreachable")

    monkeypatch.setattr(approval, "send_slack_message", broken)
    async with sql_session_factory() as db:
        outcome = await request_human_decision(db, timeout=0.05, **SUBMIT)
    assert outcome.status == "timeout"


# ── Legacy MCP tool still works on top of the shared flow ─────────────────────


@pytest.fixture
def legacy_db(sql_session_factory, monkeypatch):
    import app.mcp_tools as mcp_tools

    monkeypatch.setattr(mcp_tools, "AsyncSessionLocal", sql_session_factory)
    return sql_session_factory


async def test_legacy_tool_auto_approves_small_refund(legacy_db):
    from app.mcp_tools import _request_human_approval

    [content] = await _request_human_approval(
        agent_id="FinanceBot",
        intent="refund",
        priority="low",
        context_message="shipping fee",
        metadata_payload={"amount": 20},
    )
    result = json.loads(content.text)
    assert result["status"] == "auto_approved"
    assert await _status(legacy_db, result["request_id"]) == "auto_approved"


async def test_legacy_tool_times_out(legacy_db, monkeypatch):
    from app.config import settings
    from app.mcp_tools import _request_human_approval

    monkeypatch.setattr(settings, "approval_timeout_seconds", 0.1)
    [content] = await _request_human_approval(
        agent_id="DevOps", intent="drop_database", priority="critical", context_message="cleanup"
    )
    result = json.loads(content.text)
    assert result["status"] == "timeout"
    assert await _status(legacy_db, result["request_id"]) == "timeout"
