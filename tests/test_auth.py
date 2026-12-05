"""Tests for API-key authentication on the REST API."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.models import HitlRequest
from tests.conftest import REVIEWER_KEY, SUBMIT_KEY, bearer


async def _seed_pending(factory, request_id: str = "req-auth-1", **overrides) -> None:
    fields = dict(
        id=request_id,
        agent_id="agent-1",
        intent="db_drop",
        priority="critical",
        status="pending",
        created_at=datetime.now(timezone.utc),
    )
    fields.update(overrides)
    async with factory() as db:
        db.add(HitlRequest(**fields))
        await db.commit()


async def _status(factory, request_id: str) -> str:
    async with factory() as db:
        record = await db.get(HitlRequest, request_id)
        return record.status


# ── Fail closed when no key is configured ────────────────────────────────────


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("PATCH", "/api/v1/requests/req-auth-1/resolve", {"action": "approve"}),
        ("POST", "/api/v1/escalate", None),
        (
            "POST",
            "/api/v1/requests",
            {"agent_id": "a", "intent": "refund", "priority": "low", "context_message": "x"},
        ),
    ],
)
async def test_mutating_endpoints_fail_closed_without_configured_key(
    api_client, sql_session_factory, method, path, body
):
    await _seed_pending(sql_session_factory)
    response = await api_client.request(method, path, json=body)
    assert response.status_code == 503
    assert await _status(sql_session_factory, "req-auth-1") == "pending"


# ── Resolve ───────────────────────────────────────────────────────────────────


async def test_resolve_requires_key(api_client, sql_session_factory, api_keys):
    await _seed_pending(sql_session_factory)
    response = await api_client.patch(
        "/api/v1/requests/req-auth-1/resolve", json={"action": "approve"}
    )
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert await _status(sql_session_factory, "req-auth-1") == "pending"


async def test_resolve_rejects_wrong_key(api_client, sql_session_factory, api_keys):
    await _seed_pending(sql_session_factory)
    response = await api_client.patch(
        "/api/v1/requests/req-auth-1/resolve",
        json={"action": "approve"},
        headers=bearer("not-the-key"),
    )
    assert response.status_code == 401
    assert await _status(sql_session_factory, "req-auth-1") == "pending"


async def test_submit_key_cannot_resolve(api_client, sql_session_factory, api_keys):
    """An agent holding the submit-only key must not be able to approve its own request."""
    await _seed_pending(sql_session_factory)
    response = await api_client.patch(
        "/api/v1/requests/req-auth-1/resolve",
        json={"action": "approve"},
        headers=bearer(SUBMIT_KEY),
    )
    assert response.status_code == 401
    assert await _status(sql_session_factory, "req-auth-1") == "pending"


async def test_resolve_with_reviewer_key(api_client, sql_session_factory, api_keys):
    await _seed_pending(sql_session_factory)
    response = await api_client.patch(
        "/api/v1/requests/req-auth-1/resolve",
        json={"action": "approve", "handled_by": "alice"},
        headers=bearer(REVIEWER_KEY),
    )
    assert response.status_code == 200
    assert response.json()["status"] == "human_approved"
    assert await _status(sql_session_factory, "req-auth-1") == "human_approved"


async def test_x_api_key_header_is_accepted(api_client, sql_session_factory, api_keys):
    await _seed_pending(sql_session_factory)
    response = await api_client.patch(
        "/api/v1/requests/req-auth-1/resolve",
        json={"action": "reject"},
        headers={"X-API-Key": REVIEWER_KEY},
    )
    assert response.status_code == 200
    assert await _status(sql_session_factory, "req-auth-1") == "human_rejected"


# ── Escalate ─────────────────────────────────────────────────────────────────


async def test_escalate_requires_reviewer_key(api_client, api_keys):
    assert (await api_client.post("/api/v1/escalate")).status_code == 401
    assert (
        await api_client.post("/api/v1/escalate", headers=bearer(SUBMIT_KEY))
    ).status_code == 401
    response = await api_client.post("/api/v1/escalate", headers=bearer(REVIEWER_KEY))
    assert response.status_code == 200
    assert response.json()["count"] == 0


# ── Create ───────────────────────────────────────────────────────────────────

_CREATE_BODY = {
    "agent_id": "FinanceBot",
    "intent": "refund",
    "priority": "low",
    "context_message": "Refund shipping fee",
    "metadata_payload": {"amount": 10},
}


async def test_create_requires_key(api_client, api_keys):
    response = await api_client.post("/api/v1/requests", json=_CREATE_BODY)
    assert response.status_code == 401


@pytest.mark.parametrize("key", [SUBMIT_KEY, REVIEWER_KEY])
async def test_create_accepts_submit_or_reviewer_key(api_client, api_keys, key):
    response = await api_client.post(
        "/api/v1/requests", json=_CREATE_BODY, headers=bearer(key)
    )
    assert response.status_code == 200
    assert response.json()["status"] == "auto_approved"


# ── Reads ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "path", ["/api/v1/requests", "/api/v1/requests/req-auth-1", "/api/v1/trust-scores"]
)
async def test_reads_are_open_when_no_key_configured(api_client, sql_session_factory, path):
    await _seed_pending(sql_session_factory)
    assert (await api_client.get(path)).status_code == 200


@pytest.mark.parametrize(
    "path", ["/api/v1/requests", "/api/v1/requests/req-auth-1", "/api/v1/trust-scores"]
)
async def test_reads_are_protected_when_key_configured(
    api_client, sql_session_factory, api_keys, path
):
    """Reads leak pending request IDs and arguments, so they need the reviewer key."""
    await _seed_pending(sql_session_factory)
    assert (await api_client.get(path)).status_code == 401
    assert (await api_client.get(path, headers=bearer(SUBMIT_KEY))).status_code == 401
    assert (await api_client.get(path, headers=bearer(REVIEWER_KEY))).status_code == 200


async def test_health_and_dashboard_need_no_key(api_client, api_keys):
    assert (await api_client.get("/health")).status_code == 200
    assert (await api_client.get("/")).status_code == 200
