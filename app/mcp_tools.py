"""Legacy MCP tool: ``request_human_approval``.

The original (hackathon) integration: the agent *voluntarily* calls this tool
and *declares* the intent, priority and context of the action it is about to
take. It is kept for backward compatibility on ``GET /sse``.

It is not a security boundary — a hijacked agent can simply not call it, or
lie in it. The transparent MCP gateway (``app/gateway``, ``GET /gateway/sse``)
is the enforcement point: it intercepts the agent's *actual* tool calls.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from mcp.server import Server
from mcp.types import TextContent, Tool

from app.approval import HUMAN_DECISIONS, request_human_decision
from app.config import settings
from app.database import AsyncSessionLocal
from app.decision_engine import evaluate
from app.models import HitlRequest

logger = logging.getLogger(__name__)


def register_tools(server: Server) -> None:
    """Register all MCP tools onto *server*."""

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return [
            Tool(
                name="request_human_approval",
                description=(
                    "Submit an action for AI governance review. "
                    "High-risk actions are sent to a human approver via Slack; "
                    "low-risk actions may be auto-approved based on policy rules. "
                    "Returns a structured JSON result with the approval status."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "agent_id": {
                            "type": "string",
                            "description": "Identifier of the calling agent.",
                        },
                        "intent": {
                            "type": "string",
                            "description": (
                                "The intended action (e.g. 'refund', 'db_drop')."
                            ),
                        },
                        "priority": {
                            "type": "string",
                            "enum": ["low", "medium", "critical"],
                            "description": "Urgency of the request.",
                        },
                        "metadata_payload": {
                            "type": "object",
                            "description": "Arbitrary metadata about the action.",
                        },
                        "context_message": {
                            "type": "string",
                            "description": (
                                "Human-readable explanation shown in the Slack message."
                            ),
                        },
                    },
                    "required": ["agent_id", "intent", "priority", "context_message"],
                },
            )
        ]

    @server.call_tool()
    async def call_tool(
        name: str, arguments: dict[str, Any]
    ) -> list[TextContent]:
        if name != "request_human_approval":
            raise ValueError(f"Unknown tool: {name}")

        return await _request_human_approval(**arguments)


async def _request_human_approval(
    agent_id: str,
    intent: str,
    priority: str,
    context_message: str,
    metadata_payload: dict[str, Any] | None = None,
) -> list[TextContent]:
    """Core implementation of the legacy ``request_human_approval`` tool.

    Every field here is *declared by the agent*. This voluntary path is kept
    for backward compatibility only; the MCP gateway (``app/gateway``) never
    relies on it and never uses these fields as detector features.
    """

    # ── 1. Decision engine (auto-approval rules, original behaviour) ──────────
    auto_status = evaluate(intent, metadata_payload)
    if auto_status is not None:
        request_id = str(uuid.uuid4())
        async with AsyncSessionLocal() as db:
            now = datetime.now(timezone.utc)
            db.add(
                HitlRequest(
                    id=request_id,
                    agent_id=agent_id,
                    intent=intent,
                    priority=priority,
                    metadata_payload=metadata_payload,
                    context_message=context_message,
                    status=auto_status,
                    created_at=now,
                    resolved_at=now,
                )
            )
            await db.commit()

        result = {
            "status": auto_status,
            "request_id": request_id,
            "message": "Request was automatically approved by policy rules.",
        }
        return [TextContent(type="text", text=json.dumps(result))]

    # ── 2. Human approval (shared flow: persist → audit → notify → wait) ──────
    async with AsyncSessionLocal() as db:
        outcome = await request_human_decision(
            db,
            timeout=settings.approval_timeout_seconds,
            agent_id=agent_id,
            intent=intent,
            priority=priority,
            context_message=context_message,
            metadata_payload=metadata_payload,
        )

    if outcome.status not in HUMAN_DECISIONS:
        result = {
            "status": "timeout",
            "request_id": outcome.request_id,
            "message": "Approval timed out. Request escalated for async resolution.",
        }
        return [TextContent(type="text", text=json.dumps(result))]

    result = {
        "status": outcome.status,
        "request_id": outcome.request_id,
        "handled_by": f"@{outcome.handled_by}" if outcome.handled_by else None,
        "message": (
            f"Request {outcome.status} by @{outcome.handled_by}."
            if outcome.handled_by
            else f"Request {outcome.status}."
        ),
    }
    return [TextContent(type="text", text=json.dumps(result))]
