"""Shared helpers for gateway tests."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from mcp.shared.memory import create_connected_server_and_client_session
from sqlalchemy import select

from app.detectors.base import Detector
from app.gateway.config import parse_gateway_config
from app.gateway.runtime import GatewayRuntime
from app.gateway.server import build_gateway_server
from app.models import AgentEvent, HitlRequest

ROOT = Path(__file__).resolve().parents[1]
DEMO_PATH = ROOT / "examples" / "demo_tools_server.py"
DEMO_TOOLS = {"read_ticket", "search_kb", "lookup_customer", "send_email", "delete_record"}


def demo_module():
    """Import examples/demo_tools_server.py once (its in-memory state is inspected)."""
    name = "hitl_demo_tools_server"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, DEMO_PATH)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def demo_config_dict(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "default_sensitivity": "medium",
        "approval_timeout_seconds": 5,
        "detector": {"type": "sensitivity_policy", "params": {}},
        "downstream": [
            {
                "name": "demo",
                "transport": "stdio",
                "command": "{python}",
                "args": [str(DEMO_PATH)],
                "tools": {
                    "read_ticket": {"sensitivity": "low", "target_arg": "ticket_id"},
                    "search_kb": {"sensitivity": "low"},
                    "lookup_customer": {
                        "sensitivity": "medium",
                        "target_arg": "customer_id",
                        "volume_arg": "limit",
                    },
                    "send_email": {"sensitivity": "high", "target_arg": "to"},
                    "delete_record": {"sensitivity": "critical", "target_arg": "record_id"},
                },
            }
        ],
    }
    data.update(overrides)
    return data


@asynccontextmanager
async def gateway_harness(
    session_factory,
    *,
    detector: Detector | None = None,
    agent_id: str = "agent-test",
    **config_overrides: Any,
):
    """Gateway with the demo server attached in memory; yields (runtime, session, agent)."""
    demo = demo_module()
    demo.OUTBOX.clear()
    demo.DELETED.clear()
    config = parse_gateway_config(demo_config_dict(**config_overrides), ROOT)
    runtime = GatewayRuntime(config, session_factory=session_factory, detector=detector)
    async with create_connected_server_and_client_session(demo.mcp._mcp_server) as downstream:
        runtime.downstream.attach_session("demo", downstream)
        await runtime.downstream.refresh_tools()
        session = runtime.open_session(agent_id)
        server = build_gateway_server(runtime, session)
        async with create_connected_server_and_client_session(server) as agent:
            yield runtime, session, agent
        runtime.close_session(session)


def body(result) -> dict[str, Any]:
    return json.loads(result.content[0].text)


def payload(result) -> Any:
    """A tool result's payload on any mcp 1.x.

    ``structuredContent`` only exists from mcp 1.10 on; older FastMCP returns
    the same dict as JSON text content.
    """
    structured = getattr(result, "structuredContent", None)
    return structured if structured is not None else json.loads(result.content[0].text)


async def events(session_factory) -> list[AgentEvent]:
    async with session_factory() as db:
        return list((await db.execute(select(AgentEvent).order_by(AgentEvent.id))).scalars())


async def wait_for_request(session_factory, timeout: float = 5.0, status: str = "pending") -> HitlRequest:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        async with session_factory() as db:
            row = (
                await db.execute(select(HitlRequest).where(HitlRequest.status == status))
            ).scalars().first()
            if row is not None:
                return row
        await asyncio.sleep(0.02)
    raise AssertionError(f"no {status} HITL request appeared")
