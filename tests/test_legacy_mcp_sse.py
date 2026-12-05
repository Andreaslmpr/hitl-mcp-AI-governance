"""The legacy MCP endpoint (GET /sse) must actually serve the MCP protocol."""

from __future__ import annotations

import json

import anyio
from mcp import ClientSession
from mcp.client.sse import sse_client


async def test_legacy_sse_endpoint_lists_and_calls_tool(live_server, sql_session_factory, monkeypatch):
    import app.mcp_tools as mcp_tools

    monkeypatch.setattr(mcp_tools, "AsyncSessionLocal", sql_session_factory)
    with anyio.fail_after(15):
        async with sse_client(f"{live_server}/sse") as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = [t.name for t in (await session.list_tools()).tools]
                assert tools == ["request_human_approval"]
                result = await session.call_tool(
                    "request_human_approval",
                    {
                        "agent_id": "FinanceBot",
                        "intent": "refund",
                        "priority": "low",
                        "context_message": "shipping fee",
                        "metadata_payload": {"amount": 5},
                    },
                )
    assert json.loads(result.content[0].text)["status"] == "auto_approved"
