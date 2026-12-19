"""Compatibility shim: the detector interface now lives in ``hitl_engine``.

Kept so existing imports (``from app.detectors.base import ...``) keep working.
New code imports from ``hitl_engine`` directly.
"""

from hitl_engine import (
    SENSITIVITY_LEVELS,
    Decision,
    Detector,
    Outcome,
    ToolEvent,
    ToolResult,
    Verdict,
    three_tier,
)

__all__ = [
    "SENSITIVITY_LEVELS",
    "Decision",
    "Detector",
    "Outcome",
    "ToolEvent",
    "ToolResult",
    "Verdict",
    "three_tier",
]
