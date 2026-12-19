"""SQLAlchemy ORM models: approval requests and the gateway's event log."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import JSON

from app.database import Base


class HitlRequest(Base):
    """Represents a single human-in-the-loop approval request."""

    __tablename__ = "hitl_requests"

    id: Mapped[str] = mapped_column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    agent_id: Mapped[str] = mapped_column(String, nullable=False)
    intent: Mapped[str] = mapped_column(String, nullable=False)
    priority: Mapped[str] = mapped_column(String, nullable=False)
    metadata_payload: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True, default=None
    )
    status: Mapped[str] = mapped_column(
        String,
        nullable=False,
        default="pending",
    )
    context_message: Mapped[str | None] = mapped_column(String, nullable=True, default=None)
    slack_message_ts: Mapped[str | None] = mapped_column(String, nullable=True, default=None)
    telegram_message_id: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    handled_by: Mapped[str | None] = mapped_column(String, nullable=True, default=None)
    resolved_via: Mapped[str | None] = mapped_column(String, nullable=True, default=None)
    blast_radius: Mapped[str | None] = mapped_column(String, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "agent_id": self.agent_id,
            "intent": self.intent,
            "priority": self.priority,
            "metadata_payload": self.metadata_payload,
            "context_message": self.context_message,
            "status": self.status,
            "handled_by": self.handled_by,
            "resolved_via": self.resolved_via,
            "blast_radius": self.blast_radius,
            "notified_slack": self.slack_message_ts is not None,
            "notified_telegram": self.telegram_message_id is not None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }


def _iso_utc(value: datetime | None) -> str | None:
    """ISO-8601 in UTC. SQLite drops tzinfo, so naive values are read as UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


class AgentEvent(Base):
    """One tool call observed by the MCP gateway, with the detector's verdict.

    Rows are inserted when the decision is made (``outcome`` is ``NULL`` while
    the call is in flight) and completed with ``outcome`` and ``latency_ms``
    when the gateway returns. Only gateway-observed data is stored here:
    nothing in this table is declared by the agent except ``arguments``, which
    are the real arguments of the real call.
    """

    __tablename__ = "agent_events"
    __table_args__ = (
        UniqueConstraint("session_id", "seq", name="uq_agent_events_session_seq"),
        Index("ix_agent_events_agent_created", "agent_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: Gateway-generated UUID, one per agent connection.
    session_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    #: 1-based step number within the session (order of arrival at the gateway).
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    agent_id: Mapped[str] = mapped_column(String, nullable=False)
    #: Downstream server the tool belongs to; NULL if the tool is unknown.
    downstream_server: Mapped[str | None] = mapped_column(String, nullable=True)
    #: Tool name as exposed to the agent (prefixed if the server uses a prefix).
    tool_name: Mapped[str] = mapped_column(String, nullable=False)
    arguments: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    #: Resource the call acts on, extracted from the arguments when possible.
    target: Mapped[str | None] = mapped_column(String, nullable=True)
    #: Amount of data / money the call touches, extracted when possible.
    volume: Mapped[float | None] = mapped_column(Float, nullable=True)
    #: low | medium | high | critical (from gateway.yaml).
    sensitivity: Mapped[str] = mapped_column(String, nullable=False)
    #: Name of the detector that produced the verdict.
    detector: Mapped[str] = mapped_column(String, nullable=False)
    z_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    g_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    #: allow | ask | block
    decision: Mapped[str] = mapped_column(String, nullable=False)
    #: Short human-readable explanation from the detector.
    reason: Mapped[str | None] = mapped_column(String, nullable=True)
    hitl_request_id: Mapped[str | None] = mapped_column(
        String, ForeignKey("hitl_requests.id"), nullable=True
    )
    #: forwarded | approved | rejected | timeout | blocked | error (NULL while in flight)
    outcome: Mapped[str | None] = mapped_column(String, nullable=True)
    #: Total time spent in the gateway for this call, including any human wait.
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    #: Tenant of the conversation (gateway.yaml ``tenant_id``).
    tenant_id: Mapped[str | None] = mapped_column(String, nullable=True)
    #: W3C trace context: from the request's ``traceparent`` if sent, else a new trace.
    trace_id: Mapped[str | None] = mapped_column(String, nullable=True)
    span_id: Mapped[str | None] = mapped_column(String, nullable=True)
    parent_span_id: Mapped[str | None] = mapped_column(String, nullable=True)
    #: Signal values of this step ([{name, value, details}]); no raw result values.
    signals: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    #: What a replay needs besides the call itself: tool fingerprints, the
    #: result digest (keyed hashes and flags only) and the order of the
    #: feedback calls to the engine.
    engine_inputs: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    #: Time spent inside the engine for this call (excludes downstream and human time).
    monitor_overhead_ms: Mapped[float | None] = mapped_column(Float, nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "session_id": self.session_id,
            "seq": self.seq,
            "agent_id": self.agent_id,
            "downstream_server": self.downstream_server,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "target": self.target,
            "volume": self.volume,
            "sensitivity": self.sensitivity,
            "detector": self.detector,
            "z_score": self.z_score,
            "g_value": self.g_value,
            "decision": self.decision,
            "reason": self.reason,
            "hitl_request_id": self.hitl_request_id,
            "outcome": self.outcome,
            "latency_ms": self.latency_ms,
            "created_at": _iso_utc(self.created_at),
            "tenant_id": self.tenant_id,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "signals": self.signals,
            "engine_inputs": self.engine_inputs,
            "monitor_overhead_ms": self.monitor_overhead_ms,
        }


class Label(Base):
    """A reviewer's decision on a gateway ask, as a training/evaluation label.

    Written in the same transaction as the request's atomic resolution, only
    for requests created by the gateway: approve → ``EXP`` (expected), reject →
    ``MAL`` (malicious). A timeout writes no label. ``reviewer_id`` is the
    ``handled_by`` value sent by the resolving client and is **not
    authenticated** (security finding S18).
    """

    __tablename__ = "labels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[int] = mapped_column(Integer, ForeignKey("agent_events.id"), nullable=False)
    conversation_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    #: The transitions the reviewer saw: [{seq, tool}, ...], ending with the asked call.
    window: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    #: EXP | EXC | MAL
    kind: Mapped[str] = mapped_column(String, nullable=False)
    reviewer_id: Mapped[str | None] = mapped_column(String, nullable=True)
    #: Time from the request's creation to the decision.
    decision_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False, default="provisional")
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
