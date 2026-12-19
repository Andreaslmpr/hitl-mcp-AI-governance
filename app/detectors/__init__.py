"""Compatibility shim: detectors now live in the ``hitl_engine`` package.

Kept so existing imports (``from app.detectors import ...``) keep working.
New code imports from ``hitl_engine`` directly, and new detectors are added in
``packages/hitl_engine/src/hitl_engine/detectors/`` (see docs/ADDING_FEATURES.md).
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from hitl_engine import (
    SENSITIVITY_LEVELS,
    Decision,
    Detector,
    Outcome,
    ToolEvent,
    Verdict,
    available_detectors,
    three_tier,
)
from hitl_engine import build_detector as _build_detector


def build_detector(
    type_name: str, params: Mapping[str, Any] | None = None, base_dir: Path | None = None
) -> Detector:
    """Instantiate the detector registered under *type_name*.

    As before, ``base_dir`` defaults to the current directory here, at the
    application edge; the engine itself never consults the file system.
    """
    return _build_detector(type_name, params, base_dir or Path.cwd())


__all__ = [
    "SENSITIVITY_LEVELS",
    "Decision",
    "Detector",
    "Outcome",
    "ToolEvent",
    "Verdict",
    "available_detectors",
    "build_detector",
    "three_tier",
]
