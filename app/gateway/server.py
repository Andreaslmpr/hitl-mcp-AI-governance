"""The MCP server the agent talks to (one instance per agent connection).

It exposes exactly the union of the downstream tools — nothing else. In
particular it has no tool to create, resolve or approve HITL requests: the
agent cannot reach the approval machinery through MCP at all.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from mcp import types
from mcp.server import Server

from app.gateway.runtime import REQUEST_META, GatewayRuntime, GatewaySession

CallToolHandler = Callable[[str, dict[str, Any]], Awaitable[types.CallToolResult]]

SERVER_NAME = "hitl-gateway"


def install_call_tool_handler(server: Server, handler: CallToolHandler) -> None:
    """Register *handler* as the server's ``tools/call`` handler.

    This is the ONLY place the gateway touches ``Server.request_handlers``
    directly; everything else uses the public decorators.

    Why not ``@server.call_tool()``? Within the pinned range ``mcp>=1.9,<2``
    the decorator does not let a proxy forward results verbatim:

    * newer 1.x versions validate the arguments against the tool's
      ``inputSchema`` and the result against its ``outputSchema`` (both
      re-advertised from the downstream server), and turn a content-only
      result for a tool with an ``outputSchema`` into an error;
    * returning a ready ``CallToolResult`` from the decorated function is only
      understood by newer 1.x versions — older ones would treat the model as
      an iterable of content blocks and mangle it.

    The decorator itself just stores a coroutine in
    ``server.request_handlers[types.CallToolRequest]`` that receives the
    ``CallToolRequest`` and returns a ``ServerResult``. Registering such a
    coroutine directly gives identical dispatch on every 1.x version and lets
    the downstream ``CallToolResult`` (content, structuredContent, isError)
    reach the agent unchanged. Validation still happens where it belongs: in
    the downstream server (inputs) and in the agent's client (outputs).

    ``tests/test_gateway_sdk_contract.py`` fails loudly if the SDK stops
    dispatching through this mapping or changes the handler contract.
    """

    async def _handle_call_tool(request: types.CallToolRequest) -> types.ServerResult:
        meta = getattr(request.params, "meta", None)
        token = REQUEST_META.set(meta.model_dump() if meta is not None else None)
        try:
            result = await handler(request.params.name, request.params.arguments or {})
        finally:
            REQUEST_META.reset(token)
        return types.ServerResult(result)

    server.request_handlers[types.CallToolRequest] = _handle_call_tool


def build_gateway_server(runtime: GatewayRuntime, session: GatewaySession) -> Server:
    """Create the low-level MCP server for one agent connection."""
    server: Server = Server(SERVER_NAME)

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        # Re-checks the downstream definitions at most every pinning.recheck_minutes;
        # the agent always gets the pinned definitions.
        await runtime.downstream.recheck_if_due()
        return runtime.list_tools()

    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        return await runtime.handle_call(session, name, arguments)

    install_call_tool_handler(server, call_tool)
    return server
