"""Tests for the Telegram webhook receiver (secret-token verification)."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest

from app.models import HitlRequest

SECRET = "tg-secret_123"


@pytest.fixture
def telegram_secret(monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "telegram_webhook_secret", SECRET)
    return SECRET


def _callback(request_id: str, action: str = "approve") -> dict:
    return {
        "update_id": 1,
        "callback_query": {
            "id": "cb-1",
            "data": f"{action}:{request_id}",
            "from": {"id": 42, "username": "carol"},
            "message": {"message_id": 7},
        },
    }


async def _seed(factory, request_id: str, status: str = "pending") -> None:
    async with factory() as db:
        db.add(
            HitlRequest(
                id=request_id,
                agent_id="agent-1",
                intent="delete_record",
                priority="critical",
                status=status,
                created_at=datetime.now(timezone.utc),
            )
        )
        await db.commit()


async def _get(factory, request_id: str) -> HitlRequest:
    async with factory() as db:
        return await db.get(HitlRequest, request_id)


@pytest.fixture
def no_telegram_api():
    with patch("app.routers.webhooks.answer_callback_query", new_callable=AsyncMock), patch(
        "app.routers.webhooks.update_telegram_message", new_callable=AsyncMock
    ):
        yield


async def test_telegram_fails_closed_without_configured_secret(
    api_client, sql_session_factory, no_telegram_api
):
    await _seed(sql_session_factory, "tg-1")
    response = await api_client.post("/api/v1/webhooks/telegram", json=_callback("tg-1"))
    assert response.status_code == 503
    assert (await _get(sql_session_factory, "tg-1")).status == "pending"


@pytest.mark.parametrize("header", [None, "wrong-secret"])
async def test_telegram_rejects_forged_callback(
    api_client, sql_session_factory, telegram_secret, no_telegram_api, header
):
    await _seed(sql_session_factory, "tg-2")
    headers = {"X-Telegram-Bot-Api-Secret-Token": header} if header else {}
    response = await api_client.post(
        "/api/v1/webhooks/telegram", json=_callback("tg-2"), headers=headers
    )
    assert response.status_code == 401
    assert (await _get(sql_session_factory, "tg-2")).status == "pending"


@pytest.mark.parametrize("path", ["/api/v1/webhooks/telegram", "/api/v1/webhooks/telegram/webhook"])
async def test_telegram_valid_secret_resolves(
    api_client, sql_session_factory, telegram_secret, no_telegram_api, path
):
    await _seed(sql_session_factory, "tg-3")
    response = await api_client.post(
        path,
        json=_callback("tg-3", "reject"),
        headers={"X-Telegram-Bot-Api-Secret-Token": SECRET},
    )
    assert response.status_code == 200
    record = await _get(sql_session_factory, "tg-3")
    assert record.status == "human_rejected"
    assert record.handled_by == "carol"
    assert record.resolved_via == "telegram"


async def test_telegram_duplicate_delivery_is_ignored(
    api_client, sql_session_factory, telegram_secret, no_telegram_api
):
    await _seed(sql_session_factory, "tg-4", status="human_approved")
    response = await api_client.post(
        "/api/v1/webhooks/telegram",
        json=_callback("tg-4", "reject"),
        headers={"X-Telegram-Bot-Api-Secret-Token": SECRET},
    )
    assert response.status_code == 200
    assert (await _get(sql_session_factory, "tg-4")).status == "human_approved"
