"""Arguments signal: volume above a per-tool limit, and external destinations."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from typing import Any, ClassVar

from hitl_engine import _check
from hitl_engine.resources import classify_target
from hitl_engine.state import StateHandle
from hitl_engine.types import SignalValue, ToolEvent

#: UNCALIBRATED defaults.
DEFAULT_EXTERNAL_SCORE = 1.0


class ArgumentsSignal:
    """``value = volume_part + external_part``.

    * ``volume_part = ln(volume / limit)`` when the call's observed volume
      (``limit``, ``count``, ... as extracted by the host) exceeds the tool's
      limit from ``volume_limits``, else 0. Tools without a limit use
      ``default_volume_limit`` (``None``: no volume check).
    * ``external_part = external_score`` when the target is an e-mail address or
      URL outside ``internal_domains`` (optionally only for
      ``external_tools``), else 0.
    """

    name: ClassVar[str] = "arguments"

    def __init__(
        self,
        volume_limits: Mapping[str, Any] | None = None,
        default_volume_limit: float | None = None,
        internal_domains: Iterable[str] | None = None,
        external_score: float = DEFAULT_EXTERNAL_SCORE,
        external_tools: Iterable[str] | None = None,
    ) -> None:
        where = "signal arguments"
        self.volume_limits = _check.number_map(volume_limits, f"{where}.volume_limits")
        for tool, limit in self.volume_limits.items():
            _check.number(limit, f"{where}.volume_limits.{tool}", minimum=0.0, strict=True)
        self.default_volume_limit = (
            None
            if default_volume_limit is None
            else _check.number(
                default_volume_limit, f"{where}.default_volume_limit", minimum=0.0, strict=True
            )
        )
        self.internal_domains = _check.domains(internal_domains, f"{where}.internal_domains")
        self.external_score = _check.number(external_score, f"{where}.external_score", minimum=0.0)
        self.external_tools = _check.names(external_tools, f"{where}.external_tools") or None

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        details: dict[str, Any] = {}
        volume_part = 0.0
        limit = self.volume_limits.get(event.tool_name, self.default_volume_limit)
        if limit is not None and event.volume is not None and event.volume > limit:
            volume_part = math.log(event.volume / limit)
            details.update({"volume": event.volume, "volume_limit": limit})
        external_part = 0.0
        resource = classify_target(event.target, self.internal_domains)
        applies = self.external_tools is None or event.tool_name in self.external_tools
        if applies and resource == "external":
            external_part = self.external_score
            details["destination"] = "external"
        details["resource"] = resource
        return SignalValue(self.name, volume_part + external_part, details)
