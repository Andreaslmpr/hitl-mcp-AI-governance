"""Read-only REST access to the gateway's event log and status.

- GET /api/v1/events    agent_events rows (filter by session / agent / decision)
- GET /api/v1/gateway   gateway status: detector, exposed tools, open sessions

Both require the reviewer key when HITL_API_KEY is configured.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import require_reader
from app.database import get_db
from app.models import AgentEvent

router = APIRouter(prefix="/api/v1", tags=["gateway"], dependencies=[Depends(require_reader)])


@router.get("/events")
async def list_events(
    session_id: str | None = Query(None),
    agent_id: str | None = Query(None),
    decision: str | None = Query(None, description="allow | ask | block"),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Events ordered by session and step (newest sessions first)."""
    filters = []
    if session_id:
        filters.append(AgentEvent.session_id == session_id)
    if agent_id:
        filters.append(AgentEvent.agent_id == agent_id)
    if decision:
        filters.append(AgentEvent.decision == decision)
    total = (
        await db.execute(select(func.count()).select_from(AgentEvent).where(*filters))
    ).scalar_one()
    rows = (
        await db.execute(
            select(AgentEvent)
            .where(*filters)
            .order_by(AgentEvent.id.desc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    return {"total": total, "limit": limit, "offset": offset, "events": [r.to_dict() for r in rows]}


@router.get("/gateway")
async def gateway_status(request: Request) -> dict[str, Any]:
    runtime = getattr(request.app.state, "gateway_runtime", None)
    if runtime is None:
        return {
            "running": False,
            "error": getattr(request.app.state, "gateway_error", None),
        }
    return {
        "running": True,
        "detector": runtime.detector.name,
        "agent_keys_required": runtime.requires_agent_key,
        "open_sessions": len(runtime.sessions),
        "tools": [
            {
                "name": route.exposed_name,
                "server": route.server,
                "downstream_name": route.downstream_name,
                "sensitivity": route.sensitivity,
            }
            for route in (runtime.downstream.route(t.name) for t in runtime.list_tools())
            if route is not None
        ],
    }
