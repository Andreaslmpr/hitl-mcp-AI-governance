"""Transparent MCP gateway.

The agent connects to HITL as if it were its MCP server (``GET /gateway/sse``);
HITL connects to the real downstream MCP servers as a client. Every
``tools/call`` is intercepted, scored by a detector, logged in
``agent_events`` and then forwarded (allow), sent to a human first (ask) or
refused (block).

Modules
-------
config       gateway.yaml models and loader
downstream   client sessions to the downstream servers, tool routing, collisions
features     target / volume extraction from arguments
event_log    agent_events persistence
runtime      per-call interception logic (GatewayRuntime, GatewaySession)
server       the per-connection low-level MCP server exposed to the agent
transport    SSE endpoints and agent identity
"""

from app.gateway.config import GatewayConfig, GatewayConfigError, load_gateway_config
from app.gateway.runtime import GatewayRuntime, GatewaySession

__all__ = [
    "GatewayConfig",
    "GatewayConfigError",
    "GatewayRuntime",
    "GatewaySession",
    "load_gateway_config",
]
