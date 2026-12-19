"""Shared human-approval flow.

Used by three callers:

* the legacy MCP tool ``request_human_approval`` (``app/mcp_tools.py``),
* the REST endpoint ``POST /api/v1/requests``,
* the MCP gateway's *ask* tier (``app/gateway``), with ``close_on_exit``.

The flow is: register a wait handle → persist a ``pending`` request →
advisory blast-radius analysis → notify Slack and Telegram → wait for a human
(or time out). Auto-approval rules are *not* part of this module: callers
decide whether a human is needed before calling it.

Concurrency guarantees
----------------------
* **No lost wake-ups.** The ``asyncio.Event`` is registered *before* the
  request is written to the database, i.e. before any reviewer can see it.
  Previously it was registered after the notifications were sent, so a fast
  click (or a dashboard approval while the LLM auditor was still running) set
  nothing and the agent timed out although the database said "approved".
* **Exactly one resolution wins.** Every state transition is a single
  conditional ``UPDATE … WHERE status IN (…)``. Slack, Telegram, the dashboard
  and the timeout path race through the same check, so a request can never be
  approved by one channel and then flipped by another, and a late approval
  can never overwrite a timeout.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import events as event_store
from app.auditor import calculate_blast_radius
from app.models import HitlRequest, Label
from app.slack import send_slack_message
from app.telegram import send_telegram_message

logger = logging.getLogger(__name__)

#: States from which a human may still approve or reject. ``escalated`` stays
#: resolvable on purpose: escalation flags a request, it does not close it.
RESOLVABLE_STATUSES: tuple[str, ...] = ("pending", "escalated")
#: States that are final.
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"human_approved", "human_rejected", "auto_approved", "timeout"}
)
HUMAN_DECISIONS: frozenset[str] = frozenset({"human_approved", "human_rejected"})


@dataclass(frozen=True)
class ApprovalOutcome:
    """Final state of a request after waiting for a human."""

    request_id: str
    status: str
    handled_by: str | None = None

    @property
    def approved(self) -> bool:
        return self.status == "human_approved"

    @property
    def rejected(self) -> bool:
        return self.status == "human_rejected"


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── Resolution (shared by dashboard, Slack and Telegram) ─────────────────────


async def resolve_request(
    db: AsyncSession,
    request_id: str,
    *,
    new_status: str,
    handled_by: str,
    via: str,
) -> bool:
    """Atomically record a human decision.

    Returns ``True`` if this call won (the request was still resolvable) and
    wakes any coroutine waiting on it; ``False`` if the request was already
    resolved, timed out, or does not exist.

    For requests created by the MCP gateway, the winning decision also writes a
    ``labels`` row (approve → EXP, reject → MAL) in the same transaction.
    """
    if new_status not in HUMAN_DECISIONS:
        raise ValueError(f"not a human decision: {new_status!r}")
    result = await db.execute(
        update(HitlRequest)
        .where(
            HitlRequest.id == request_id,
            HitlRequest.status.in_(RESOLVABLE_STATUSES),
        )
        .values(
            status=new_status,
            handled_by=handled_by,
            resolved_via=via,
            resolved_at=_now(),
        )
        .execution_options(synchronize_session=False)
    )
    won = result.rowcount == 1
    if won:
        await _add_label(db, request_id, new_status=new_status, handled_by=handled_by)
    await db.commit()
    if won:
        event_store.signal(request_id)
    return won


LABEL_BY_DECISION = {"human_approved": "EXP", "human_rejected": "MAL"}


async def _add_label(db: AsyncSession, request_id: str, *, new_status: str, handled_by: str) -> None:
    """Stage a label for a gateway request (committed with the resolution)."""
    row = (
        await db.execute(
            select(HitlRequest.metadata_payload, HitlRequest.created_at).where(
                HitlRequest.id == request_id
            )
        )
    ).first()
    if row is None:
        return
    meta, created_at = row
    if not isinstance(meta, dict) or meta.get("source") != "gateway" or meta.get("event_id") is None:
        return
    decision_ms = None
    if created_at is not None:
        created = created_at if created_at.tzinfo else created_at.replace(tzinfo=timezone.utc)
        decision_ms = (_now() - created).total_seconds() * 1000.0
    db.add(
        Label(
            event_id=int(meta["event_id"]),
            conversation_id=str(meta.get("session_id")),
            seq=int(meta.get("seq") or 0),
            window=meta.get("window"),
            kind=LABEL_BY_DECISION[new_status],
            reviewer_id=handled_by,  # as sent by the client; unauthenticated (S18)
            decision_ms=decision_ms,
            status="provisional",
            weight=1.0,
            created_at=_now(),
        )
    )


# ── Notification ──────────────────────────────────────────────────────────────


async def notify_reviewers(record: HitlRequest) -> tuple[str | None, int | None]:
    """Send the request to Slack and Telegram in parallel.

    A failing channel is logged and skipped; it never aborts the flow (the
    dashboard always shows the request).
    """
    context = record.context_message or ""
    blast = record.blast_radius or ""
    slack_text = f"{context}\n\n🧠 *Advisory risk assessment (LLM):* {blast}" if blast else context
    results = await asyncio.gather(
        send_slack_message(record.id, slack_text),
        send_telegram_message(
            record.id,
            context,
            agent_id=record.agent_id,
            intent=record.intent,
            priority=record.priority,
            blast_radius=blast,
        ),
        return_exceptions=True,
    )
    slack_ts, tg_msg_id = (None if isinstance(r, BaseException) else r for r in results)
    for channel, r in zip(("Slack", "Telegram"), results):
        if isinstance(r, BaseException):
            logger.warning("%s notification failed for %s: %s", channel, record.id, r)
    return slack_ts, tg_msg_id


# ── Submit / wait ─────────────────────────────────────────────────────────────


async def submit_for_review(
    db: AsyncSession,
    *,
    agent_id: str,
    intent: str,
    priority: str,
    context_message: str,
    metadata_payload: dict[str, Any] | None = None,
    trusted_facts: dict[str, Any] | None = None,
    untrusted_data: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> HitlRequest:
    """Persist a pending request, run the advisory auditor and notify humans.

    The wait handle is registered first, so the request can be resolved at any
    point after this function starts. The caller must eventually call
    :func:`await_review` (or ``events.unregister``) for the returned request.
    """
    request_id = request_id or str(uuid.uuid4())
    event_store.register(request_id)
    try:
        record = HitlRequest(
            id=request_id,
            agent_id=agent_id,
            intent=intent,
            priority=priority,
            metadata_payload=metadata_payload,
            context_message=context_message,
            status="pending",
            created_at=_now(),
        )
        db.add(record)
        await db.commit()

        # Advisory only: shown to humans, never used to decide.
        record.blast_radius = await calculate_blast_radius(
            intent=intent,
            metadata_payload=metadata_payload,
            context_message=context_message,
            agent_id=agent_id,
            trusted_facts=trusted_facts,
            untrusted_data=untrusted_data,
        )
        await db.commit()

        slack_ts, tg_msg_id = await notify_reviewers(record)
        if slack_ts:
            record.slack_message_ts = slack_ts
        if tg_msg_id:
            record.telegram_message_id = tg_msg_id
        if slack_ts or tg_msg_id:
            await db.commit()
        return record
    except BaseException:
        event_store.unregister(request_id)
        raise


async def _close_request(db: AsyncSession, request_id: str, statuses: tuple[str, ...]) -> None:
    await db.execute(
        update(HitlRequest)
        .where(HitlRequest.id == request_id, HitlRequest.status.in_(statuses))
        .values(status="timeout", resolved_at=_now())
        .execution_options(synchronize_session=False)
    )
    await db.commit()


async def await_review(
    db: AsyncSession,
    record: HitlRequest,
    *,
    timeout: float,
    close_on_exit: bool = False,
) -> ApprovalOutcome:
    """Wait until a human resolves *record* or *timeout* seconds pass.

    On timeout the request is atomically moved to ``timeout`` from
    ``pending`` (legacy behaviour: an ``escalated`` request stays open for
    asynchronous resolution). With ``close_on_exit`` — used by the gateway,
    whose tool call no longer exists once the wait ends — the request is
    closed from ``pending`` *or* ``escalated``, and also when the wait is
    cancelled (e.g. the agent disconnected). A late approval could otherwise
    be recorded for a call that never ran, mislabelling the event.

    If a human won the race against the timeout, their decision is returned.
    """
    request_id = record.id
    closable = RESOLVABLE_STATUSES if close_on_exit else ("pending",)
    event = event_store.get(request_id) or event_store.register(request_id)
    try:
        try:
            await asyncio.wait_for(event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            await _close_request(db, request_id, closable)
        except asyncio.CancelledError:
            if close_on_exit:
                # Shielded so the cleanup itself is not cancelled.
                await asyncio.shield(_close_request(db, request_id, closable))
            raise
    finally:
        event_store.unregister(request_id)

    await db.refresh(record)
    return ApprovalOutcome(request_id, record.status, record.handled_by)


async def request_human_decision(
    db: AsyncSession,
    *,
    timeout: float,
    close_on_exit: bool = False,
    on_submitted=None,
    **submit_kwargs: Any,
) -> ApprovalOutcome:
    """Submit a request and wait for the human decision (both steps together).

    ``on_submitted(record)`` is an optional coroutine called between the two
    steps (the gateway uses it to link its event row to the request).
    """
    record = await submit_for_review(db, **submit_kwargs)
    try:
        if on_submitted is not None:
            await on_submitted(record)
    except BaseException:
        event_store.unregister(record.id)
        raise
    return await await_review(db, record, timeout=timeout, close_on_exit=close_on_exit)
