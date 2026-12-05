"""Connections to the real (downstream) MCP servers.

One ``ClientSession`` per downstream server, opened once at startup and
shared by all agent sessions (``ClientSession`` multiplexes concurrent
requests). Tools are listed once at startup and indexed by the name the agent
sees.

Tool-name collisions are rejected at startup. Tool names are the states of
the behavioural profile, so they must be stable and unambiguous: silently
prefixing only on collision would rename existing tools whenever a server is
added (invalidating learned profiles), and always prefixing would change the
names the agent sees and thereby the behaviour being profiled. A server can
opt in to a prefix (``prefix: crm`` → ``crm__read_ticket``) to resolve a
collision explicitly.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Iterable
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.sse import sse_client
from mcp.client.stdio import get_default_environment, stdio_client

from app.gateway.config import DownstreamServerConfig, GatewayConfig, GatewayConfigError

logger = logging.getLogger(__name__)


class ToolNameCollisionError(GatewayConfigError):
    """Two downstream servers expose a tool under the same name."""


@dataclass(frozen=True)
class ToolRoute:
    """Where an exposed tool lives and how it is classified."""

    exposed_name: str
    server: str
    downstream_name: str
    tool: types.Tool  # definition as advertised to the agent (renamed if prefixed)
    sensitivity: str
    target_arg: str | None = None
    volume_arg: str | None = None


async def _list_all_tools(session: ClientSession) -> list[types.Tool]:
    """List every tool, following pagination cursors (works across mcp 1.x)."""
    result = await session.list_tools()
    tools = list(result.tools)
    supports_params = "params" in inspect.signature(session.list_tools).parameters
    while result.nextCursor:
        if supports_params:
            result = await session.list_tools(
                params=types.PaginatedRequestParams(cursor=result.nextCursor)
            )
        else:  # older 1.x
            result = await session.list_tools(result.nextCursor)
        tools.extend(result.tools)
    return tools


class DownstreamManager:
    def __init__(self, config: GatewayConfig) -> None:
        self._config = config
        self._servers: dict[str, DownstreamServerConfig] = {d.name: d for d in config.downstream}
        self._sessions: dict[str, ClientSession] = {}
        self._routes: dict[str, ToolRoute] = {}
        self._stack = AsyncExitStack()

    # ── Lifecycle ────────────────────────────────────────────────────────────

    async def start(self) -> None:
        """Connect to every configured downstream server and index their tools."""
        try:
            for server in self._config.downstream:
                if server.name not in self._sessions:
                    self._sessions[server.name] = await self._connect(server)
            await self.refresh_tools()
        except BaseException:
            await self.aclose()
            raise

    async def _connect(self, server: DownstreamServerConfig) -> ClientSession:
        logger.info("Connecting to downstream MCP server '%s' (%s)", server.name, server.transport)
        if server.transport == "stdio":
            # Only the SDK's safe default variables (PATH, HOME, …) plus what the
            # config sets explicitly: the gateway's own secrets (HITL_API_KEY,
            # bot tokens, …) are never inherited by downstream processes.
            env = {**get_default_environment(), **server.env}
            params = StdioServerParameters(
                command=server.command, args=server.args, env=env, cwd=server.cwd
            )
            read, write = await self._stack.enter_async_context(stdio_client(params))
        else:
            read, write = await self._stack.enter_async_context(
                sse_client(server.url, headers=server.headers or None)
            )
        session = await self._stack.enter_async_context(ClientSession(read, write))
        await session.initialize()
        return session

    def attach_session(self, server_name: str, session: ClientSession) -> None:
        """Use an already-initialised session for *server_name* (tests, embedding)."""
        if server_name not in self._servers:
            raise GatewayConfigError(f"unknown downstream server {server_name!r}")
        self._sessions[server_name] = session

    async def aclose(self) -> None:
        await self._stack.aclose()
        self._stack = AsyncExitStack()

    # ── Tool index ───────────────────────────────────────────────────────────

    async def refresh_tools(self) -> None:
        listings: dict[str, list[types.Tool]] = {}
        for name, session in self._sessions.items():
            listings[name] = await _list_all_tools(session)
        self._routes = self.build_routes(listings)

    def build_routes(self, listings: dict[str, Iterable[types.Tool]]) -> dict[str, ToolRoute]:
        routes: dict[str, ToolRoute] = {}
        for server_name, tools in listings.items():
            server = self._servers[server_name]
            seen: set[str] = set()
            for tool in tools:
                seen.add(tool.name)
                exposed = server.exposed_name(tool.name)
                if exposed in routes:
                    other = routes[exposed].server
                    raise ToolNameCollisionError(
                        f"tool name collision: '{exposed}' is exposed by both downstream "
                        f"servers '{other}' and '{server_name}'. Set `prefix:` on one of them "
                        "in gateway.yaml to namespace its tools."
                    )
                policy = server.tools.get(tool.name)
                sensitivity = (
                    (policy.sensitivity if policy else None)
                    or server.default_sensitivity
                    or self._config.default_sensitivity
                )
                advertised = tool if exposed == tool.name else tool.model_copy(update={"name": exposed})
                routes[exposed] = ToolRoute(
                    exposed_name=exposed,
                    server=server_name,
                    downstream_name=tool.name,
                    tool=advertised,
                    sensitivity=sensitivity,
                    target_arg=policy.target_arg if policy else None,
                    volume_arg=policy.volume_arg if policy else None,
                )
            missing = set(server.tools) - seen
            if missing:
                logger.warning(
                    "gateway.yaml lists tools %s for server '%s' that it does not expose "
                    "(typo? their sensitivity settings have no effect)",
                    sorted(missing),
                    server_name,
                )
        return routes

    def tools(self) -> list[types.Tool]:
        return [route.tool for route in self._routes.values()]

    def route(self, exposed_name: str) -> ToolRoute | None:
        return self._routes.get(exposed_name)

    # ── Forwarding ───────────────────────────────────────────────────────────

    async def call(self, route: ToolRoute, arguments: dict[str, Any]) -> types.CallToolResult:
        session = self._sessions[route.server]
        return await session.call_tool(
            route.downstream_name,
            arguments,
            read_timeout_seconds=timedelta(seconds=self._config.call_timeout_seconds),
        )
