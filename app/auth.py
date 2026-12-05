"""API-key authentication for the REST API.

Two roles exist:

* **reviewer** (``HITL_API_KEY``) — humans using the dashboard. Required to
  resolve, escalate and (when configured) read requests.
* **submitter** (``HITL_SUBMIT_KEY``, optional) — REST-based agents. May only
  create requests.

Keys are sent as ``Authorization: Bearer <key>`` (``X-API-Key: <key>`` is also
accepted). Comparison is constant-time.

Mutating endpoints *fail closed*: if no reviewer key is configured they return
503 instead of silently accepting anonymous approvals. Read endpoints are open
when no key is configured (local development) and protected otherwise.

Slack and Telegram webhooks do not use these keys; they have their own
signature / secret-token checks in ``app/routers/webhooks.py``.
"""

from __future__ import annotations

import hmac

from fastapi import HTTPException, Request, status

from app.config import settings

_UNAUTHORIZED_HEADERS = {"WWW-Authenticate": "Bearer"}


def extract_token(request: Request) -> str | None:
    """Return the API key presented by the client, if any."""
    auth = request.headers.get("authorization", "")
    scheme, _, credentials = auth.partition(" ")
    if scheme.lower() == "bearer" and credentials.strip():
        return credentials.strip()
    api_key = request.headers.get("x-api-key", "").strip()
    return api_key or None


def _matches(token: str | None, expected: str) -> bool:
    if not token or not expected:
        return False
    return hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8"))


def _reviewer_key_not_configured() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=(
            "HITL_API_KEY is not configured on the server; endpoints that "
            "change request state are disabled."
        ),
    )


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid API key.",
        headers=_UNAUTHORIZED_HEADERS,
    )


async def require_reviewer(request: Request) -> None:
    """Dependency: reviewer key required; fails closed when not configured."""
    if not settings.hitl_api_key:
        raise _reviewer_key_not_configured()
    if not _matches(extract_token(request), settings.hitl_api_key):
        raise _unauthorized()


async def require_submitter(request: Request) -> None:
    """Dependency: reviewer *or* submit-only key; fails closed when neither is configured."""
    if not settings.hitl_api_key and not settings.hitl_submit_key:
        raise _reviewer_key_not_configured()
    token = extract_token(request)
    if _matches(token, settings.hitl_api_key) or _matches(token, settings.hitl_submit_key):
        return
    raise _unauthorized()


async def require_reader(request: Request) -> None:
    """Dependency for read endpoints: open if no reviewer key is configured."""
    if not settings.hitl_api_key:
        return
    if not _matches(extract_token(request), settings.hitl_api_key):
        raise _unauthorized()
