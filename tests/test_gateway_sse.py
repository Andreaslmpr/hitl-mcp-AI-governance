"""Full end-to-end: agent → HTTP/SSE → gateway → stdio subprocess → demo server.

Uses a real uvicorn server (``live_server``), a real MCP SSE client for the
agent, the demo server launched over stdio exactly as in production, and the
REST API over HTTP for the human approval.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager

import anyio
import httpx
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.shared.memory import create_connected_server_and_client_session

from app.gateway.config import parse_gateway_config
from app.gateway.runtime import GatewayRuntime
from tests.conftest import REVIEWER_KEY, bearer
from tests.gateway_helpers import (
    payload,
    DEMO_TOOLS,
    ROOT,
    body,
    demo_config_dict,
    demo_module,
    events,
    wait_for_request,
)


@asynccontextmanager
async def installed(runtime, session_factory):
    """Install *runtime* as the app's gateway and point the REST API at the test DB."""
    from app.database import get_db
    from app.main import app

    async def override_get_db():
        async with session_factory() as db:
            yield db

    app.state.gateway_runtime = runtime
    app.dependency_overrides[get_db] = override_get_db
    try:
        yield
    finally:
        app.state.gateway_runtime = None
        app.dependency_overrides.clear()


@asynccontextmanager
async def agent_session(url: str, headers: dict | None = None):
    async with sse_client(url, headers=headers) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session


async def test_end_to_end_over_sse_with_stdio_downstream(
    live_server, sql_session_factory, api_keys, tmp_path
):
    log = tmp_path / "executed.jsonl"
    data = demo_config_dict(approval_timeout_seconds=10)
    data["downstream"][0]["env"] = {"DEMO_TOOLS_LOG": str(log)}
    runtime = await GatewayRuntime.create(
        parse_gateway_config(data, ROOT), session_factory=sql_session_factory
    )
    try:
        async with installed(runtime, sql_session_factory):
            with anyio.fail_after(30):
                async with agent_session(f"{live_server}/gateway/sse?agent_id=agent-e2e") as agent:
                    assert {t.name for t in (await agent.list_tools()).tools} == DEMO_TOOLS

                    allowed = await agent.call_tool("read_ticket", {"ticket_id": "T-1001"})
                    assert payload(allowed)["ticket_id"] == "T-1001"

                    blocked = await agent.call_tool(
                        "delete_record", {"table": "customers", "record_id": "C-001"}
                    )
                    assert blocked.isError and body(blocked)["status"] == "blocked"

                    pending = asyncio.create_task(
                        agent.call_tool(
                            "send_email", {"to": "c@example.com", "subject": "s", "body": "b"}
                        )
                    )
                    request = await wait_for_request(sql_session_factory)
                    async with httpx.AsyncClient() as http:
                        status = await http.get(f"{live_server}/api/v1/gateway", headers=bearer(REVIEWER_KEY))
                        assert status.json()["open_sessions"] == 1
                        response = await http.patch(
                            f"{live_server}/api/v1/requests/{request.id}/resolve",
                            json={"action": "approve", "handled_by": "alice"},
                            headers=bearer(REVIEWER_KEY),
                        )
                    assert response.status_code == 200
                    sent = await asyncio.wait_for(pending, timeout=10)
                    assert payload(sent)["status"] == "queued"
    finally:
        await runtime.aclose()

    # Only allowed / approved calls ever reached the downstream process.
    executed = [json.loads(line)["tool"] for line in log.read_text().splitlines()]
    assert executed == ["read_ticket", "send_email"]
    rows = await events(sql_session_factory)
    assert [(r.seq, r.tool_name, r.decision, r.outcome) for r in rows] == [
        (1, "read_ticket", "allow", "forwarded"),
        (2, "delete_record", "block", "blocked"),
        (3, "send_email", "ask", "approved"),
    ]
    assert {r.agent_id for r in rows} == {"agent-e2e"}
    assert rows[2].hitl_request_id == request.id


@asynccontextmanager
async def in_memory_runtime(session_factory, **overrides):
    demo = demo_module()
    runtime = GatewayRuntime(
        parse_gateway_config(demo_config_dict(**overrides), ROOT), session_factory=session_factory
    )
    async with create_connected_server_and_client_session(demo.mcp._mcp_server) as downstream:
        runtime.downstream.attach_session("demo", downstream)
        await runtime.downstream.refresh_tools()
        yield runtime


async def test_gateway_endpoint_errors(live_server, sql_session_factory):
    async with httpx.AsyncClient() as http:
        # Gateway not configured / not running.
        response = await http.get(f"{live_server}/gateway/sse?agent_id=a")
        assert response.status_code == 503
        async with in_memory_runtime(sql_session_factory) as runtime:
            async with installed(runtime, sql_session_factory):
                missing = await http.get(f"{live_server}/gateway/sse")
                invalid = await http.get(f"{live_server}/gateway/sse?agent_id=bad%20id")
    assert missing.status_code == 400 and invalid.status_code == 400


async def test_agent_keys_bind_identity(live_server, sql_session_factory, monkeypatch):
    monkeypatch.setenv("HITL_AGENT_KEY_SUPPORT", "support-key")
    agents = [{"agent_id": "support-bot", "key_env": "HITL_AGENT_KEY_SUPPORT"}]
    async with in_memory_runtime(sql_session_factory, agents=agents) as runtime:
        async with installed(runtime, sql_session_factory):
            async with httpx.AsyncClient() as http:
                no_key = await http.get(f"{live_server}/gateway/sse?agent_id=support-bot")
                wrong = await http.get(f"{live_server}/gateway/sse", headers=bearer("nope"))
                spoof = await http.get(
                    f"{live_server}/gateway/sse?agent_id=admin-bot", headers=bearer("support-key")
                )
            assert (no_key.status_code, wrong.status_code, spoof.status_code) == (401, 401, 403)

            with anyio.fail_after(15):
                async with agent_session(
                    f"{live_server}/gateway/sse", headers=bearer("support-key")
                ) as agent:
                    await agent.call_tool("search_kb", {"query": "refund"})
    [row] = await events(sql_session_factory)
    assert row.agent_id == "support-bot"
