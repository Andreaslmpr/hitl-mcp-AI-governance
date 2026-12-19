"""Helpers shared by the component tests (importable: ``pythonpath`` includes tests/)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from hitl_engine import InMemoryStateStore, Scope, StateHandle, ToolEvent

T0 = datetime(2026, 1, 1, tzinfo=UTC)

EventFactory = Callable[..., ToolEvent]
HandleFactory = Callable[..., StateHandle]


def make_event(
    tool: str = "read_ticket",
    seq: int = 1,
    *,
    sensitivity: str = "low",
    target: str | None = None,
    volume: float | None = None,
    arguments: dict[str, Any] | None = None,
    conversation_id: str = "c1",
    **extra: Any,
) -> ToolEvent:
    return ToolEvent(
        agent_id="agent-1",
        conversation_id=conversation_id,
        seq=seq,
        tool_name=tool,
        arguments=arguments or {},
        sensitivity=sensitivity,
        target=target,
        volume=volume,
        timestamp=T0 + timedelta(seconds=seq),
        **extra,
    )


def make_handle(conversation_id: str = "c1", tenant_id: str = "default") -> StateHandle:
    scope = Scope(
        agent_id="agent-1", conversation_id=conversation_id, started_at=T0, tenant_id=tenant_id
    )
    return StateHandle(InMemoryStateStore(), scope)
