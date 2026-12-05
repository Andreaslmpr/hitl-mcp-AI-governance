"""Tests for gateway.yaml parsing, tool routing / collisions and feature extraction."""

from __future__ import annotations

import sys

import pytest
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

from app.gateway.config import GatewayConfigError, load_gateway_config, parse_gateway_config
from app.gateway.downstream import DownstreamManager, ToolNameCollisionError
from app.gateway.features import extract_target, extract_volume
from app.gateway.runtime import GatewayRuntime
from app.gateway.server import build_gateway_server
from tests.gateway_helpers import ROOT, demo_config_dict, demo_module, events, payload


def _tool(name: str) -> types.Tool:
    return types.Tool(name=name, inputSchema={"type": "object"})


# ── Loading ───────────────────────────────────────────────────────────────────


def test_demo_config_loads_and_expands():
    config = load_gateway_config(ROOT / "examples" / "gateway.demo.yaml")
    [demo] = config.downstream
    assert demo.command == sys.executable
    assert demo.cwd == str(ROOT / "examples")
    assert demo.args == ["demo_tools_server.py"]
    assert demo.tools["delete_record"].sensitivity == "critical"
    assert config.detector.type == "sensitivity_policy"
    assert config.base_dir == ROOT / "examples"


def test_env_var_expansion(monkeypatch):
    monkeypatch.setenv("CRM_TOKEN", "s3cret")
    config = parse_gateway_config(
        {
            "downstream": [
                {
                    "name": "crm",
                    "transport": "sse",
                    "url": "http://localhost:1/sse",
                    "headers": {"Authorization": "Bearer ${CRM_TOKEN}"},
                }
            ]
        },
        ROOT,
    )
    assert config.downstream[0].headers["Authorization"] == "Bearer s3cret"


@pytest.mark.parametrize(
    "data,match",
    [
        ({"downstream": []}, "downstream"),
        ({"downstream": [{"name": "a", "transport": "stdio"}]}, "command"),
        ({"downstream": [{"name": "a", "transport": "sse"}]}, "url"),
        ({"downstream": [{"name": "a b", "transport": "sse", "url": "x"}]}, "name"),
        ({"bogus": 1, "downstream": [{"name": "a", "transport": "sse", "url": "x"}]}, "bogus"),
        (
            {"downstream": [{"name": "a", "transport": "sse", "url": "x"}] * 2},
            "duplicate downstream",
        ),
        (
            {
                "downstream": [
                    {"name": "a", "transport": "sse", "url": "x", "tools": {"t": {"sensitivity": "huge"}}}
                ]
            },
            "sensitivity",
        ),
    ],
)
def test_invalid_configs_are_rejected(data, match):
    with pytest.raises(GatewayConfigError, match=match):
        parse_gateway_config(data, ROOT)


def test_missing_agent_key_env_fails_closed(sql_session_factory, monkeypatch):
    monkeypatch.delenv("HITL_AGENT_KEY_X", raising=False)
    config = parse_gateway_config(
        demo_config_dict(agents=[{"agent_id": "x", "key_env": "HITL_AGENT_KEY_X"}]), ROOT
    )
    with pytest.raises(GatewayConfigError, match="HITL_AGENT_KEY_X"):
        GatewayRuntime(config, session_factory=sql_session_factory)


def test_agent_key_lookup(sql_session_factory, monkeypatch):
    monkeypatch.setenv("HITL_AGENT_KEY_X", "key-x")
    monkeypatch.setenv("HITL_AGENT_KEY_Y", "key-y")
    config = parse_gateway_config(
        demo_config_dict(
            agents=[
                {"agent_id": "x", "key_env": "HITL_AGENT_KEY_X"},
                {"agent_id": "y", "key_env": "HITL_AGENT_KEY_Y"},
            ]
        ),
        ROOT,
    )
    runtime = GatewayRuntime(config, session_factory=sql_session_factory)
    assert runtime.requires_agent_key
    assert runtime.agent_for_key("key-y") == "y"
    assert runtime.agent_for_key("key-z") is None
    assert runtime.agent_for_key(None) is None


# ── Routing and collisions ────────────────────────────────────────────────────


def _two_servers(prefix_b: str | None):
    server_b = {"name": "b", "transport": "sse", "url": "http://x/sse"}
    if prefix_b:
        server_b["prefix"] = prefix_b
    return parse_gateway_config(
        {
            "downstream": [
                {
                    "name": "a",
                    "transport": "sse",
                    "url": "http://x/sse",
                    "default_sensitivity": "low",
                    "tools": {"delete": {"sensitivity": "critical"}},
                },
                server_b,
            ]
        },
        ROOT,
    )


def test_collision_is_rejected_with_actionable_message():
    manager = DownstreamManager(_two_servers(prefix_b=None))
    with pytest.raises(ToolNameCollisionError, match="'read'.*'a' and 'b'.*prefix"):
        manager.build_routes({"a": [_tool("read")], "b": [_tool("read")]})


def test_prefix_resolves_collision_and_sensitivity_resolution():
    manager = DownstreamManager(_two_servers(prefix_b="crm"))
    routes = manager.build_routes(
        {"a": [_tool("read"), _tool("delete")], "b": [_tool("read"), _tool("other")]}
    )
    assert set(routes) == {"read", "delete", "crm__read", "crm__other"}
    assert routes["crm__read"].downstream_name == "read"
    assert routes["crm__read"].tool.name == "crm__read"
    assert routes["read"].sensitivity == "low"  # server default
    assert routes["delete"].sensitivity == "critical"  # per-tool
    assert routes["crm__other"].sensitivity == "medium"  # global default


async def test_prefixed_tool_is_routed_to_its_server(sql_session_factory):
    demo = demo_module()
    data = demo_config_dict()
    second = dict(data["downstream"][0], name="crm", prefix="crm")
    data["downstream"].append(second)
    config = parse_gateway_config(data, ROOT)
    runtime = GatewayRuntime(config, session_factory=sql_session_factory)
    async with create_connected_server_and_client_session(demo.mcp._mcp_server) as a, \
            create_connected_server_and_client_session(demo.mcp._mcp_server) as b:
        runtime.downstream.attach_session("demo", a)
        runtime.downstream.attach_session("crm", b)
        await runtime.downstream.refresh_tools()
        session = runtime.open_session("agent")
        async with create_connected_server_and_client_session(
            build_gateway_server(runtime, session)
        ) as agent:
            assert len((await agent.list_tools()).tools) == 10
            result = await agent.call_tool("crm__read_ticket", {"ticket_id": "T-1002"})
    assert payload(result)["ticket_id"] == "T-1002"
    [row] = await events(sql_session_factory)
    assert (row.tool_name, row.downstream_server, row.sensitivity) == ("crm__read_ticket", "crm", "low")


# ── Feature extraction ────────────────────────────────────────────────────────


def test_target_extraction():
    assert extract_target({"customer_id": "C-1", "limit": 5}) == "C-1"
    assert extract_target({"to": ["a@x", "b@x"]}) == "a@x,b@x"
    assert extract_target({"weird": "v", "path": "/etc"}, hint="weird") == "v"
    assert extract_target({"path": "/etc"}, hint="missing") == "/etc"  # falls back
    assert extract_target({"flag": True, "nested": {"id": 1}}) is None
    assert len(extract_target({"id": "x" * 1000})) == 256


def test_volume_extraction():
    assert extract_volume({"limit": 200}) == 200.0
    assert extract_volume({"amount": "99.5"}) == 99.5
    assert extract_volume({"ids": [1, 2, 3]}, hint="ids") == 3.0
    assert extract_volume({"limit": True}) is None
    assert extract_volume({"query": "x"}) is None
