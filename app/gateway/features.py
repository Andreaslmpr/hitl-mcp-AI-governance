"""Extract ``target`` and ``volume`` from a tool call's arguments.

Both are logged in ``agent_events`` for later analysis (e.g. blast radius,
richer detectors). They are best-effort: a per-tool hint from gateway.yaml
(``target_arg`` / ``volume_arg``) wins, otherwise a list of common argument
names is tried, otherwise the value is ``None``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

DEFAULT_TARGET_KEYS: tuple[str, ...] = (
    "target", "record_id", "customer_id", "ticket_id", "user_id", "account_id", "id",
    "to", "recipient", "recipients", "email", "path", "file", "url", "table", "resource",
)
DEFAULT_VOLUME_KEYS: tuple[str, ...] = (
    "limit", "count", "amount", "n", "size", "max_results", "top_k", "page_size", "quantity",
)
MAX_TARGET_CHARS = 256


def _keys(hint: str | None, defaults: tuple[str, ...]) -> tuple[str, ...]:
    return (hint, *defaults) if hint else defaults


def extract_target(arguments: Mapping[str, Any], hint: str | None = None) -> str | None:
    for key in _keys(hint, DEFAULT_TARGET_KEYS):
        value = arguments.get(key)
        if value is None or isinstance(value, (dict, bool)):
            continue
        if isinstance(value, (list, tuple)):
            if not value:
                continue
            value = ",".join(str(v) for v in value[:5]) + (",…" if len(value) > 5 else "")
        text = str(value)
        return text if len(text) <= MAX_TARGET_CHARS else text[: MAX_TARGET_CHARS - 1] + "…"
    return None


def extract_volume(arguments: Mapping[str, Any], hint: str | None = None) -> float | None:
    for key in _keys(hint, DEFAULT_VOLUME_KEYS):
        value = arguments.get(key)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str):
            try:
                return float(value)
            except ValueError:
                continue
        if isinstance(value, (list, tuple)):
            return float(len(value))
    return None
