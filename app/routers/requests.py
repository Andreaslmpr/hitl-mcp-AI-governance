"""REST API for approval requests (dashboard and REST-based agents).

- POST  /api/v1/requests                 submit a request (submitter key)
- GET   /api/v1/requests[/{id}]          audit list / detail (reviewer key, if configured)
- PATCH /api/v1/requests/{id}/resolve    approve / reject (reviewer key)
- GET   /api/v1/trust-scores             per-agent trust scores
- POST  /api/v1/simulate                 policy simulator
- POST  /api/v1/escalate                 escalate overdue critical requests (reviewer key)
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import events as event_store
from app.approval import (
    HUMAN_DECISIONS,
    RESOLVABLE_STATUSES,
    await_review,
    resolve_request as resolve_atomically,
    submit_for_review,
)
from app.auth import require_reader, require_reviewer, require_submitter
from app.config import settings
from app.database import get_db
from app.decision_engine import evaluate, _normalize_intent
from app.models import HitlRequest

router = APIRouter(prefix="/api/v1", tags=["requests"])


class ApprovalRequest(BaseModel):
    """Request schema for POST /api/v1/requests."""
    agent_id: str
    intent: str
    priority: str
    context_message: str
    metadata_payload: dict[str, Any] | None = None


class ResolveRequest(BaseModel):
    """Request schema for PATCH /api/v1/requests/{id}/resolve."""
    action: str  # "approve" or "reject"
    handled_by: str = "dashboard_user"


# ── POST /api/v1/requests ───────────────────────────────────────────────────

@router.post("/requests", dependencies=[Depends(require_submitter)])
async def create_request(
    payload: ApprovalRequest,
    wait: bool = Query(False, description="Block until resolved or timeout"),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Submit a new human approval request.

    - Evaluates the decision engine (auto-approve rules)
    - Otherwise persists, runs the advisory auditor and notifies Slack/Telegram
    - If ?wait=true, blocks until a human responds or the timeout expires
    """
    # ── 1. Decision engine (auto-approval rules) ───────────────────────────────
    auto_status = evaluate(payload.intent, payload.metadata_payload)
    if auto_status is not None:
        request_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        db.add(
            HitlRequest(
                id=request_id,
                agent_id=payload.agent_id,
                intent=payload.intent,
                priority=payload.priority,
                metadata_payload=payload.metadata_payload,
                context_message=payload.context_message,
                status=auto_status,
                created_at=now,
                resolved_at=now,
            )
        )
        await db.commit()
        return {
            "status": auto_status,
            "request_id": request_id,
            "message": "Request was automatically approved by policy rules.",
        }

    # ── 2. Persist → advisory audit → notify (shared flow) ────────────────────
    record = await submit_for_review(
        db,
        agent_id=payload.agent_id,
        intent=payload.intent,
        priority=payload.priority,
        context_message=payload.context_message,
        metadata_payload=payload.metadata_payload,
    )

    if not wait:
        event_store.unregister(record.id)
        return {
            "status": "pending",
            "request_id": record.id,
            "message": "Request submitted. Awaiting human approval.",
        }

    # ── 3. Wait mode: block until resolved or timeout (same as the MCP tool) ──
    outcome = await await_review(db, record, timeout=settings.approval_timeout_seconds)
    if outcome.status not in HUMAN_DECISIONS:
        return {
            "status": "timeout",
            "request_id": outcome.request_id,
            "message": "Approval timed out. Request escalated for async resolution.",
        }
    return {
        "status": outcome.status,
        "request_id": outcome.request_id,
        "handled_by": outcome.handled_by,
        "message": f"Request {outcome.status} by {outcome.handled_by}."
        if outcome.handled_by
        else f"Request {outcome.status}.",
    }


# ── GET /api/v1/requests ─────────────────────────────────────────────────────

@router.get("/requests", dependencies=[Depends(require_reader)])
async def list_requests(
    status: str | None = Query(None, description="Filter by status"),
    limit: int = Query(100, ge=1, le=500, description="Max results"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Return a paginated list of HITL requests for the audit dashboard."""
    count_stmt = select(func.count()).select_from(HitlRequest)
    if status:
        count_stmt = count_stmt.where(HitlRequest.status == status)
    total_result = await db.execute(count_stmt)
    total = total_result.scalar_one()

    stmt = select(HitlRequest).order_by(HitlRequest.created_at.desc())
    if status:
        stmt = stmt.where(HitlRequest.status == status)
    stmt = stmt.limit(limit).offset(offset)
    result = await db.execute(stmt)
    records = result.scalars().all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "requests": [r.to_dict() for r in records],
    }


# ── GET /api/v1/requests/{id} ────────────────────────────────────────────────

@router.get("/requests/{request_id}", dependencies=[Depends(require_reader)])
async def get_request(
    request_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Return details for a single HITL request."""
    record: HitlRequest | None = await db.get(HitlRequest, request_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Request not found")
    return record.to_dict()


# ── PATCH /api/v1/requests/{id}/resolve ───────────────────────────────────────

@router.patch("/requests/{request_id}/resolve", dependencies=[Depends(require_reviewer)])
async def resolve_request(
    request_id: str,
    payload: ResolveRequest,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Approve or reject a pending request from the dashboard."""
    record: HitlRequest | None = await db.get(HitlRequest, request_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Request not found")

    if record.status not in RESOLVABLE_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=f"Request already resolved with status '{record.status}'",
        )

    if payload.action == "approve":
        new_status = "human_approved"
    elif payload.action == "reject":
        new_status = "human_rejected"
    else:
        raise HTTPException(status_code=400, detail="action must be 'approve' or 'reject'")

    # Atomic: wins only if no other channel (or the timeout) got there first.
    # Also signals any waiting MCP tool / gateway call / REST wait coroutine.
    won = await resolve_atomically(
        db, request_id, new_status=new_status, handled_by=payload.handled_by, via="dashboard"
    )
    await db.refresh(record)
    if not won:
        raise HTTPException(
            status_code=409,
            detail=f"Request already resolved with status '{record.status}'",
        )
    return record.to_dict()


# ── GET /api/v1/trust-scores ──────────────────────────────────────────────────

@router.get("/trust-scores", dependencies=[Depends(require_reader)])
async def get_trust_scores(
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Compute a trust score (0-100) for each agent based on approval history.

    Formula: starts at 50, +3 per approval, -7 per rejection, clamped 0-100.
    """
    stmt = select(HitlRequest).where(
        HitlRequest.status.in_(["human_approved", "human_rejected", "auto_approved"])
    )
    result = await db.execute(stmt)
    records = result.scalars().all()

    scores: dict[str, dict] = {}
    for r in records:
        if r.agent_id not in scores:
            scores[r.agent_id] = {"score": 50, "approved": 0, "rejected": 0, "total": 0}
        s = scores[r.agent_id]
        s["total"] += 1
        if r.status in ("human_approved", "auto_approved"):
            s["approved"] += 1
            s["score"] = min(100, s["score"] + 3)
        elif r.status == "human_rejected":
            s["rejected"] += 1
            s["score"] = max(0, s["score"] - 7)

    return {"agents": scores}


# ── POST /api/v1/simulate ─────────────────────────────────────────────────────

class SimulateRequest(BaseModel):
    intent: str
    metadata_payload: dict[str, Any] | None = None


@router.post("/simulate", dependencies=[Depends(require_reader)])
async def simulate_policy(payload: SimulateRequest) -> dict[str, Any]:
    """Simulate the decision engine for a hypothetical request without persisting."""
    canonical = _normalize_intent(payload.intent)
    auto_status = evaluate(payload.intent, payload.metadata_payload)

    if auto_status == "auto_approved":
        verdict = "auto_approved"
        explanation = "This request would be AUTO-APPROVED by policy rules."
    else:
        verdict = "pending"
        explanation = "This request would require HUMAN APPROVAL."

    # Build rule trace
    rules_checked = []
    if canonical == "db_drop":
        rules_checked.append({
            "rule": "Dangerous Operation Block",
            "matched": True,
            "detail": f"Intent '{payload.intent}' normalized to 'db_drop' — always requires human approval.",
        })
    elif canonical == "refund":
        amount = (payload.metadata_payload or {}).get("amount")
        threshold_met = amount is not None and float(amount) < 100
        rules_checked.append({
            "rule": "Low-Value Refund Auto-Approve",
            "matched": threshold_met,
            "detail": f"Amount={amount}, threshold=<100. {'Matched — auto-approved.' if threshold_met else 'Not matched — requires human.'}",
        })
    else:
        rules_checked.append({
            "rule": "Default Policy",
            "matched": False,
            "detail": f"Intent '{payload.intent}' (canonical: '{canonical}') has no auto-approve rule — requires human.",
        })

    return {
        "verdict": verdict,
        "explanation": explanation,
        "canonical_intent": canonical,
        "rules_checked": rules_checked,
    }


# ── POST /api/v1/escalate ─────────────────────────────────────────────────────

@router.post("/escalate", dependencies=[Depends(require_reviewer)])
async def escalate_overdue(
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Escalate critical pending requests that exceeded the SLA threshold.

    Called periodically by the frontend or a background job.
    """
    sla_threshold = settings.approval_timeout_seconds * 0.66  # ~30s for 45s timeout
    cutoff = datetime.now(timezone.utc).timestamp() - sla_threshold

    stmt = select(HitlRequest).where(
        HitlRequest.status == "pending",
        HitlRequest.priority == "critical",
    )
    result = await db.execute(stmt)
    records = result.scalars().all()

    escalated_ids = []
    for r in records:
        created_ts = r.created_at.timestamp() if r.created_at else 0
        if created_ts < cutoff:
            # Conditional update: never overwrite a decision that landed
            # between the SELECT above and this UPDATE.
            result = await db.execute(
                update(HitlRequest)
                .where(HitlRequest.id == r.id, HitlRequest.status == "pending")
                .values(
                    status="escalated",
                    resolved_at=datetime.now(timezone.utc),
                    handled_by="auto-escalation",
                )
                .execution_options(synchronize_session=False)
            )
            if result.rowcount == 1:
                escalated_ids.append(r.id)

    if escalated_ids:
        await db.commit()

    return {"escalated": escalated_ids, "count": len(escalated_ids)}
