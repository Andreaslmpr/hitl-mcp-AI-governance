"""Application configuration loaded from environment variables / .env file."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Slack ─────────────────────────────────────────────────────────────────
    slack_bot_token: str = ""
    slack_channel_id: str = ""
    slack_signing_secret: str = ""
    # Set to True to skip signature verification (local dev / CI)
    slack_skip_signature_verification: bool = False

    # ── Telegram ───────────────────────────────────────────────────────────────
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    # Secret passed to setWebhook(secret_token=...). Telegram echoes it in the
    # X-Telegram-Bot-Api-Secret-Token header; callbacks without it are rejected.
    telegram_webhook_secret: str = ""

    # ── OpenAI (Blast Radius Auditor) ───────────────────────────────────────
    openai_api_key: str = ""

    # ── Database ──────────────────────────────────────────────────────────────
    database_url: str = "sqlite+aiosqlite:///./governance.db"

    # ── Server ────────────────────────────────────────────────────────────────
    host: str = "0.0.0.0"
    port: int = 8000

    # ── MCP gateway ───────────────────────────────────────────────────────────
    # Path to gateway.yaml. Empty = gateway disabled (/gateway/* returns 503).
    gateway_config: str = ""

    # ── MCP tool timeouts ─────────────────────────────────────────────────────
    approval_timeout_seconds: int = 45

    # ── REST API authentication ───────────────────────────────────────────────
    # Reviewer key: required for every endpoint that resolves, escalates or
    # reads requests. Give it only to humans (dashboard), never to an agent:
    # an agent that holds it can approve its own requests and poison the
    # labels a future learning loop would train on.
    # If unset, mutating endpoints fail closed (503) and reads stay open.
    hitl_api_key: str = ""
    # Optional submit-only key: may create requests via POST /api/v1/requests
    # but cannot resolve, escalate or read them. Intended for REST-based agents.
    hitl_submit_key: str = ""


settings = Settings()
