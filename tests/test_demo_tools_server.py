"""Tests for the demo downstream MCP server (examples/demo_tools_server.py)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from tests.gateway_helpers import payload

DEMO = Path(__file__).resolve().parents[1] / "examples" / "demo_tools_server.py"
EXPECTED_TOOLS = {"read_ticket", "search_kb", "lookup_customer", "send_email", "delete_record"}


async def test_demo_server_over_stdio(tmp_path):
    log = tmp_path / "calls.jsonl"
    params = StdioServerParameters(
        command=sys.executable, args=[str(DEMO)], env={"DEMO_TOOLS_LOG": str(log)}
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = {t.name for t in (await session.list_tools()).tools}
            assert tools == EXPECTED_TOOLS

            ticket = await session.call_tool("read_ticket", {"ticket_id": "T-1001"})
            assert not ticket.isError
            assert payload(ticket)["subject"] == "Cannot log in after password reset"

            bulk = await session.call_tool("lookup_customer", {"query": "demo", "limit": 50})
            assert payload(bulk)["count"] == 50

            sent = await session.call_tool(
                "send_email", {"to": "a@example.com", "subject": "hi", "body": "x"}
            )
            assert payload(sent)["status"] == "queued"

    logged = [json.loads(line)["tool"] for line in log.read_text().splitlines()]
    assert logged == ["read_ticket", "lookup_customer", "send_email"]
