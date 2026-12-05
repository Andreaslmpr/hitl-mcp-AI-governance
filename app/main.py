"""FastAPI application entry point.

Exposes:
- MCP gateway (agent-facing, transparent proxy):
                      GET  /gateway/sse?agent_id=…
                      POST /gateway/messages
- Legacy MCP tool (request_human_approval):
                      GET  /sse
                      POST /messages
- REST API:           /api/v1/…  (requests, events, webhooks; see /docs)
- Dashboard:          GET  /
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from starlette.types import Receive, Scope, Send

from mcp.server import Server
from mcp.server.sse import SseServerTransport

from app.config import settings
from app.database import AsyncSessionLocal, init_db
from app.gateway import GatewayRuntime, load_gateway_config
from app.gateway.transport import GatewaySseTransport
from app.mcp_tools import register_tools
from app.routers import events as events_router
from app.routers import requests as requests_router
from app.routers import webhooks as webhooks_router

logger = logging.getLogger(__name__)
BASE_DIR = Path(__file__).resolve().parent

# ── MCP Server ────────────────────────────────────────────────────────────────

mcp_server = Server("hitl")
register_tools(mcp_server)

sse_transport = SseServerTransport("/messages")


# ── FastAPI lifespan ──────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: ANN001
    """Initialise the database and, if GATEWAY_CONFIG is set, start the gateway.

    A gateway that fails to start (bad config, unreachable downstream server,
    tool-name collision) is logged and left disabled — /gateway/* then answers
    503 — while the dashboard, REST API and webhooks keep working.
    """
    await init_db()
    logger.info("Database initialised.")
    runtime: GatewayRuntime | None = None
    if settings.gateway_config:
        try:
            config = load_gateway_config(settings.gateway_config)
            runtime = await GatewayRuntime.create(config, session_factory=AsyncSessionLocal)
            app.state.gateway_runtime = runtime
            app.state.gateway_error = None
        except Exception as exc:
            logger.exception("MCP gateway failed to start; /gateway/* will return 503")
            app.state.gateway_error = f"{type(exc).__name__}: {exc}"
    try:
        yield
    finally:
        if runtime is not None:
            await runtime.aclose()
            app.state.gateway_runtime = None


# ── FastAPI app ───────────────────────────────────────────────────────────────

app = FastAPI(
    title="HITL",
    description=(
        "Human-in-the-loop runtime monitor for LLM agents: a transparent MCP "
        "gateway that scores every tool call and allows it, asks a human, or blocks it."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

# REST API routers
app.include_router(webhooks_router.router)
app.include_router(requests_router.router)
app.include_router(events_router.router)
app.state.gateway_runtime = None
app.state.gateway_error = None


# ── MCP SSE endpoints ─────────────────────────────────────────────────────────
# These are implemented as pure ASGI handlers so the transport's `connect_sse`
# and `handle_post_message` receive the raw (scope, receive, send) triple
# without needing to access any private attributes on Starlette's Request.


class RawASGIEndpoint:
    """Mount a raw ``(scope, receive, send)`` coroutine as a Starlette route.

    Starlette treats a plain *function* endpoint as ``func(request) ->
    response``; passing a 3-argument ASGI function therefore failed with
    ``TypeError: missing 2 required positional arguments`` (HTTP 500) on every
    ``GET /sse``. Any non-function callable is treated as an ASGI app, so this
    thin wrapper makes the route behave as intended.
    """

    def __init__(self, handler) -> None:  # noqa: ANN001
        self._handler = handler

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self._handler(scope, receive, send)


async def _handle_sse(scope: Scope, receive: Receive, send: Send) -> None:
    """MCP SSE connection endpoint (GET /sse).

    Clients connect here to establish an SSE stream; the server sends back the
    URL they should POST messages to.
    """
    async with sse_transport.connect_sse(scope, receive, send) as streams:
        await mcp_server.run(
            streams[0],
            streams[1],
            mcp_server.create_initialization_options(),
        )
    # No extra response here: the SSE stream *is* the response, and sending a
    # second http.response.start after it completed violates the ASGI contract.


async def _handle_messages(scope: Scope, receive: Receive, send: Send) -> None:
    """MCP message POST endpoint (POST /messages).

    Clients POST JSON-RPC messages here after establishing an SSE connection.
    The transport writes its own response directly into the ASGI send callable.
    """
    await sse_transport.handle_post_message(scope, receive, send)


# Register MCP routes directly on the underlying Starlette router so they
# participate in the FastAPI routing table (and show up in /docs).
# ── MCP gateway endpoints (agent-facing) ─────────────────────────────────────
gateway_transport = GatewaySseTransport("/gateway/messages")
app.add_route(
    "/gateway/sse", RawASGIEndpoint(gateway_transport.handle_sse), methods=["GET"]
)
app.add_route(
    "/gateway/messages", RawASGIEndpoint(gateway_transport.handle_messages), methods=["POST"]
)

# ── Legacy MCP endpoints (request_human_approval) ────────────────────────────
app.add_route("/sse", RawASGIEndpoint(_handle_sse), methods=["GET"], include_in_schema=True)
app.add_route(
    "/messages", RawASGIEndpoint(_handle_messages), methods=["POST"], include_in_schema=True
)


# ── Health check ─────────────────────────────────────────────────────────────

@app.get("/health")
async def health() -> dict[str, Any]:
    """Simple health-check endpoint (no secrets, no error details)."""
    if app.state.gateway_runtime is not None:
        gateway = "running"
    elif app.state.gateway_error:
        gateway = "error"
    else:
        gateway = "disabled"
    return {"status": "ok", "service": "hitl", "gateway": gateway}


@app.get("/")
async def dashboard() -> HTMLResponse:
    """Serve the dashboard UI."""
    html = (BASE_DIR / "index.html").read_text(encoding="utf-8")
    return HTMLResponse(content=html)

