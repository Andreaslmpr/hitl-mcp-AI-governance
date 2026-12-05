"""Contract test for the one place the gateway relies on MCP SDK internals.

``app/gateway/server.py::install_call_tool_handler`` registers the gateway's
``tools/call`` handler directly in ``Server.request_handlers`` (see its
docstring for why). If an ``mcp`` upgrade changes how the low-level server
dispatches requests, these tests fail with an explicit message instead of the
gateway silently mangling or dropping forwarded results.
"""

from __future__ import annotations

import mcp
from mcp import types
from mcp.server import Server
from mcp.shared.memory import create_connected_server_and_client_session

from app.gateway.server import install_call_tool_handler

HINT = (
    "The MCP SDK ({version}) no longer behaves as app/gateway/server.py::"
    "install_call_tool_handler assumes: {what}. Re-check how the low-level Server "
    "dispatches tools/call before upgrading mcp."
)

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {"rows": {"type": "integer"}},
    "required": ["rows"],
}


def _fail(what: str) -> str:
    return HINT.format(version=getattr(mcp, "__version__", "unknown"), what=what)


def _server(results: dict[str, types.CallToolResult], seen: list) -> Server:
    server: Server = Server("contract")

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name=name,
                description="contract tool",
                inputSchema={"type": "object", "properties": {"n": {"type": "integer"}}},
                outputSchema=OUTPUT_SCHEMA,
            )
            for name in results
        ]

    async def handler(name: str, arguments: dict) -> types.CallToolResult:
        seen.append((name, arguments))
        return results[name]

    install_call_tool_handler(server, handler)
    return server


def test_request_handlers_mapping_is_still_the_dispatch_table():
    server: Server = Server("contract")
    assert isinstance(getattr(server, "request_handlers", None), dict), _fail(
        "Server.request_handlers is missing or not a dict"
    )
    install_call_tool_handler(server, None)  # type: ignore[arg-type]
    assert types.CallToolRequest in server.request_handlers, _fail(
        "tools/call handlers are no longer keyed by types.CallToolRequest"
    )


async def test_results_reach_the_client_verbatim():
    ok = types.CallToolResult(
        content=[types.TextContent(type="text", text='{"rows": 3}')],
        structuredContent={"rows": 3},
        isError=False,
    )
    # A refusal: isError with *no* structuredContent although the tool declares
    # an outputSchema. The decorator API would turn a content-only result into
    # an "Output validation error"; the gateway must pass it through as is.
    refused = types.CallToolResult(
        content=[types.TextContent(type="text", text='{"status": "blocked"}')],
        isError=True,
    )
    seen: list = []
    server = _server({"ok_tool": ok, "refused_tool": refused}, seen)
    async with create_connected_server_and_client_session(server) as client:
        await client.list_tools()
        got_ok = await client.call_tool("ok_tool", {"n": "not-an-int"})
        got_refused = await client.call_tool("refused_tool", {})

    assert seen == [("ok_tool", {"n": "not-an-int"}), ("refused_tool", {})], _fail(
        "the registered handler was not called with (name, arguments) for every tools/call, "
        "or the SDK validated/rejected the input before reaching it"
    )
    # getattr: CallToolResult.structuredContent is a declared field only from mcp 1.10.
    assert got_ok.isError is False and getattr(got_ok, "structuredContent", None) == {"rows": 3}, _fail(
        "structuredContent / isError of a successful result were altered"
    )
    assert got_ok.content[0].text == '{"rows": 3}', _fail("content was altered")
    assert got_refused.isError is True and getattr(got_refused, "structuredContent", None) is None, _fail(
        "an isError result without structuredContent was altered or rejected"
    )
    assert got_refused.content[0].text == '{"status": "blocked"}', _fail(
        "refusal content was altered"
    )
