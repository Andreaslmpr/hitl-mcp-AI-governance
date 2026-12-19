"""Tool pinning: the downstream tool definition changed since it was pinned.

:func:`tool_fingerprint` hashes a tool definition (name, description, input
schema) canonically. The host fingerprints every tool at start-up (the pin),
re-checks the downstream servers periodically, and puts both fingerprints on
each :class:`~hitl_engine.types.ToolEvent`. The agent keeps seeing the pinned
definition; this signal makes the change count against the calls of that tool.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any, ClassVar

from hitl_engine.state import StateHandle
from hitl_engine.types import SignalValue, ToolEvent

FINGERPRINT_PREFIX = "sha256:"


def tool_fingerprint(
    name: str, description: str | None, input_schema: Mapping[str, Any] | None
) -> str:
    """``sha256:<hex>`` over the canonical JSON of the tool definition."""
    canonical = json.dumps(
        {"name": name, "description": description or "", "input_schema": input_schema or {}},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return FINGERPRINT_PREFIX + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ToolPinningSignal:
    """``value = 1`` when the call's tool fingerprint differs from the pinned one, else 0."""

    name: ClassVar[str] = "tool_pinning"

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        pinned, current = event.pinned_fingerprint, event.tool_fingerprint
        if pinned is None or current is None or pinned == current:
            return SignalValue(self.name, 0.0, {})
        return SignalValue(self.name, 1.0, {"pinned": pinned[:19], "current": current[:19]})
