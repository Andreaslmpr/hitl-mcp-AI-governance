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

Tool pinning
------------
Every tool definition (name, description, input schema) is fingerprinted
(``hitl_engine.signals.tool_fingerprint``) and **pinned** when first listed.
The agent always sees the pinned definitions. The downstream servers are
re-listed at most every ``pinning.recheck_minutes`` (default 5), not on every
``tools/list``; a changed definition is logged and its current fingerprint is
put on later ``ToolEvent``s of that tool, so the ``tool_pinning`` signal fires.
If a server cannot be reached during a re-check, the pinned list is served.
Tools that appear only after start-up are logged and not exposed until the
gateway restarts.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import time
from collections.abc import Callable, Iterable
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.sse import sse_client
from mcp.client.stdio import get_default_environment, stdio_client

from hitl_engine.signals import tool_fingerprint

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
    #: True if gateway.yaml declares this tool's sensitivity explicitly.
    sensitivity_declared: bool = True


def route_fingerprint(route: ToolRoute) -> str:
    """Fingerprint of the downstream definition (downstream name, description, schema)."""
    tool = route.tool
    return tool_fingerprint(route.downstream_name, tool.description, tool.inputSchema)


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
    def __init__(
        self, config: GatewayConfig, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._config = config
        self._servers: dict[str, DownstreamServerConfig] = {d.name: d for d in config.downstream}
        self._sessions: dict[str, ClientSession] = {}
        self._routes: dict[str, ToolRoute] = {}  # pinned routes, as served to agents
        self._pinned: dict[str, str] = {}  # exposed name -> pinned fingerprint
        self._current: dict[str, str] = {}  # exposed name -> latest fingerprint
        self._stack = AsyncExitStack()
        self._clock = clock
        self._last_check: float | None = None
        self._recheck_lock = asyncio.Lock()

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
        """List every downstream server's tools; pin new ones, track changed ones."""
        listings: dict[str, list[types.Tool]] = {}
        for name, session in self._sessions.items():
            listings[name] = await _list_all_tools(session)
        self.apply_listing(self.build_routes(listings))
        self._last_check = self._clock()

    def apply_listing(self, routes: dict[str, ToolRoute]) -> None:
        first = not self._routes
        for exposed, route in routes.items():
            fingerprint = route_fingerprint(route)
            if exposed not in self._routes:
                if not first:
                    logger.warning(
                        "Downstream server '%s' now exposes a new tool '%s'; it is not "
                        "offered to agents until the gateway restarts",
                        route.server,
                        exposed,
                    )
                    continue
                self._routes[exposed] = route
                self._pinned[exposed] = self._current[exposed] = fingerprint
                if not route.sensitivity_declared:
                    logger.warning(
                        "Tool '%s' (server '%s') has no declared sensitivity in gateway.yaml; "
                        "using the default '%s'",
                        exposed,
                        route.server,
                        route.sensitivity,
                    )
                continue
            if fingerprint != self._current.get(exposed):
                logger.warning(
                    "Tool definition of '%s' (server '%s') changed since it was pinned "
                    "(%s → %s); agents keep seeing the pinned definition",
                    exposed,
                    route.server,
                    self._pinned[exposed][:19],
                    fingerprint[:19],
                )
                self._current[exposed] = fingerprint

    async def recheck_if_due(self) -> None:
        """Re-list the downstream tools if the last check is older than the interval."""
        interval = self._config.pinning.recheck_minutes * 60.0
        if self._last_check is not None and self._clock() - self._last_check < interval:
            return
        async with self._recheck_lock:
            if self._last_check is not None and self._clock() - self._last_check < interval:
                return
            try:
                await self.refresh_tools()
            except Exception as exc:  # unreachable server, collision, …: keep the pins
                logger.warning("Re-checking downstream tools failed (%s); serving pinned list", exc)
                self._last_check = self._clock()

    def fingerprints(self, exposed_name: str) -> tuple[str | None, str | None]:
        """``(current, pinned)`` fingerprints of a tool."""
        return self._current.get(exposed_name), self._pinned.get(exposed_name)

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
                declared = policy.sensitivity if policy else None
                sensitivity = (
                    declared or server.default_sensitivity or self._config.default_sensitivity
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
                    sensitivity_declared=declared is not None,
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
