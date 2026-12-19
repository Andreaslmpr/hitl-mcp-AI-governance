"""Baseline: fixed keyword rules on the tool name (stateless).

Reproduces the decisions of the gateway's original static auto-approval rules
as an engine detector, written independently:

* a tool whose name contains any of ``always_ask`` (default ``drop``,
  ``delete_db``, ``db_drop``) always goes to a human;
* a tool whose name contains ``auto_allow.keyword`` (default ``refund``) is
  allowed when its ``auto_allow.field`` argument (default ``amount``) is a
  number below ``auto_allow.below`` (default 100);
* everything else goes to a human.

Matching is case-insensitive on the stripped tool name. The detector never
blocks: the original rules only distinguish "auto-approve" from "ask".
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from hitl_engine import _check
from hitl_engine.config import ConfigError
from hitl_engine.detectors.base import Detector
from hitl_engine.types import Decision, ToolEvent, Verdict

DEFAULT_ALWAYS_ASK = ("drop", "delete_db", "db_drop")
DEFAULT_AUTO_ALLOW: Mapping[str, Any] = {"keyword": "refund", "field": "amount", "below": 100}


def _as_number(value: Any) -> float | None:
    """``value`` as a float the way Python's ``float()`` reads it, else ``None``."""
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return None


class StaticRuleDetector(Detector):
    name = "static_rule"

    def __init__(
        self,
        always_ask: Iterable[str] | None = None,
        auto_allow: Mapping[str, Any] | None = None,
    ) -> None:
        words = DEFAULT_ALWAYS_ASK if always_ask is None else always_ask
        self.always_ask = tuple(
            sorted(w.lower() for w in _check.names(words, "static_rule.always_ask"))
        )
        rule = dict(DEFAULT_AUTO_ALLOW)
        rule.update(auto_allow or {})
        unknown = set(rule) - set(DEFAULT_AUTO_ALLOW)
        if unknown:
            raise ConfigError(f"static_rule.auto_allow: unknown key(s) {sorted(unknown)}")
        if not isinstance(rule["keyword"], str) or not rule["keyword"]:
            raise ConfigError("static_rule.auto_allow.keyword: expected a non-empty string")
        if not isinstance(rule["field"], str) or not rule["field"]:
            raise ConfigError("static_rule.auto_allow.field: expected a non-empty string")
        self.keyword = rule["keyword"].lower()
        self.field = rule["field"]
        self.below = _check.number(rule["below"], "static_rule.auto_allow.below")

    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        tool = event.tool_name.lower().strip()
        if any(word in tool for word in self.always_ask):
            return Verdict(Decision.ASK, 0.0, 0.0, "static rule: destructive operation → ask")
        if self.keyword in tool:
            amount = _as_number(event.arguments.get(self.field))
            if amount is not None and amount < self.below:
                return Verdict(
                    Decision.ALLOW, 0.0, 0.0, f"static rule: {self.keyword} below {self.below:g}"
                )
        return Verdict(Decision.ASK, 0.0, 0.0, "static rule: no auto-approval rule matched → ask")
