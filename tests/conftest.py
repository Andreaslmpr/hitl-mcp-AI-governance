"""Pytest configuration: set environment variables before any module imports."""

from __future__ import annotations

import os

# Skip Slack signature verification during tests
os.environ.setdefault("SLACK_SKIP_SIGNATURE_VERIFICATION", "true")

# Make the suite hermetic: environment variables take precedence over a
# developer's local `.env`, so real tokens or keys there can never leak into
# (or change the behaviour of) the tests. Individual tests opt in via
# monkeypatching `app.config.settings`.
for _var in (
    "HITL_API_KEY",
    "HITL_SUBMIT_KEY",
    "SLACK_BOT_TOKEN",
    "SLACK_CHANNEL_ID",
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
    "TELEGRAM_WEBHOOK_SECRET",
    "OPENAI_API_KEY",
    "GATEWAY_CONFIG",
):
    os.environ[_var] = ""
# Never touch a real governance.db from the test suite.
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"

import pytest  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

REVIEWER_KEY = "test-reviewer-key"
SUBMIT_KEY = "test-submit-key"


@pytest.fixture
async def sql_session_factory(tmp_path):
    """A file-backed SQLite database shared by every session of one test.

    File-backed (not :memory:) because the approval flow and the gateway open
    several independent sessions that must all see the same data.
    """
    from app.database import Base

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    yield factory
    await engine.dispose()


@pytest.fixture
async def api_client(sql_session_factory):
    """HTTP client for the FastAPI app, wired to `sql_session_factory`."""
    from app.database import get_db
    from app.main import app

    async def override_get_db():
        async with sql_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
    app.dependency_overrides.clear()


@pytest.fixture
def api_keys(monkeypatch):
    """Configure reviewer and submit keys for the duration of one test."""
    from app.config import settings

    monkeypatch.setattr(settings, "hitl_api_key", REVIEWER_KEY)
    monkeypatch.setattr(settings, "hitl_submit_key", SUBMIT_KEY)
    return {"reviewer": REVIEWER_KEY, "submit": SUBMIT_KEY}


def bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
async def live_server():
    """Run the FastAPI app on a real (in-process) uvicorn server on a free port.

    Needed for MCP-over-SSE tests: httpx's ASGI transport buffers responses,
    so it cannot carry an SSE stream. The server shares the test's event loop,
    so in-memory approval signals work between the HTTP side and the test.
    The FastAPI lifespan is disabled; tests set up whatever state they need.
    """
    import asyncio

    import uvicorn

    from app.main import app

    config = uvicorn.Config(
        app, host="127.0.0.1", port=0, lifespan="off", log_level="warning",
        timeout_graceful_shutdown=1,
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    for _ in range(200):
        if server.started:
            break
        await asyncio.sleep(0.02)
    assert server.started, "uvicorn did not start"
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    await asyncio.wait_for(task, timeout=10)
