"""Detectors: score each observed tool call and decide allow / ask / block.

Select one in gateway.yaml::

    detector:
      type: sensitivity_policy      # see available_detectors()
      params: {...}                 # passed to <Detector>.from_params

To add a detector, subclass :class:`app.detectors.base.Detector`, give it a
unique ``name`` and add it to ``_DETECTORS`` below.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from app.detectors.base import (
    SENSITIVITY_LEVELS,
    Decision,
    Detector,
    Outcome,
    ToolEvent,
    Verdict,
    three_tier,
)
from app.detectors.sensitivity_policy import SensitivityPolicyDetector

_DETECTORS: dict[str, type[Detector]] = {
    cls.name: cls
    for cls in (SensitivityPolicyDetector,)
}


def available_detectors() -> list[str]:
    return sorted(_DETECTORS)


def build_detector(
    type_name: str, params: Mapping[str, Any] | None = None, base_dir: Path | None = None
) -> Detector:
    """Instantiate the detector registered under *type_name*."""
    try:
        cls = _DETECTORS[type_name]
    except KeyError:
        raise ValueError(
            f"unknown detector type {type_name!r}; available: {available_detectors()}"
        ) from None
    return cls.from_params(params or {}, base_dir or Path.cwd())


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
