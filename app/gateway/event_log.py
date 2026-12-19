"""Persistence of gateway events (``agent_events``)."""

from __future__ import annotations

import math
from typing import Any

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from hitl_engine import ToolEvent, Verdict
from app.models import AgentEvent

MAX_REASON_CHARS = 500


def _finite(value: float) -> float | None:
    return value if isinstance(value, (int, float)) and math.isfinite(value) else None


class EventLog:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def record_decision(
        self, event: ToolEvent, verdict: Verdict, detector: str, **extra: Any
    ) -> int:
        """Insert the event at decision time; returns the row id.

        ``extra`` sets further columns (tenant_id, trace ids, signals).
        """
        async with self._session_factory() as db:
            row = AgentEvent(
                session_id=event.conversation_id,  # column name kept
                seq=event.seq,
                agent_id=event.agent_id,
                downstream_server=event.downstream_server,
                tool_name=event.tool_name,
                arguments=dict(event.arguments),
                target=event.target,
                volume=event.volume,
                sensitivity=event.sensitivity,
                detector=detector,
                z_score=_finite(verdict.z),
                g_value=_finite(verdict.g),
                decision=verdict.decision.value,
                reason=(verdict.reason or "")[:MAX_REASON_CHARS] or None,
                created_at=event.timestamp,
                **extra,
            )
            db.add(row)
            await db.commit()
            return row.id

    async def update(self, row_id: int, **fields: Any) -> None:
        async with self._session_factory() as db:
            await db.execute(
                update(AgentEvent)
                .where(AgentEvent.id == row_id)
                .values(**fields)
                .execution_options(synchronize_session=False)
            )
            await db.commit()
