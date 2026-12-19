"""Detectors: compose signals, a profile, an accumulator and a policy into one verdict.

Select one in the config::

    detector:
      type: sensitivity_policy      # see available_detectors()
      params: {...}                 # passed to <Detector>.from_params

To add a detector, subclass :class:`Detector` in a new module of this package,
give it a unique ``name`` and add the class to ``DETECTORS`` below.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from hitl_engine.config import BuildContext
from hitl_engine.detectors.base import Detector
from hitl_engine.detectors.cusum import CusumDetector
from hitl_engine.detectors.sensitivity_policy import SensitivityPolicyDetector
from hitl_engine.detectors.static_rule import StaticRuleDetector
from hitl_engine.detectors.trust_score import TrustScoreDetector
from hitl_engine.registry import Registry

DETECTORS: Registry[Detector] = Registry(
    "detector",
    [
        SensitivityPolicyDetector,
        CusumDetector,
        StaticRuleDetector,
        TrustScoreDetector,
    ],
)


def available_detectors() -> list[str]:
    return DETECTORS.names()


def build_detector(
    type_name: str,
    params: Mapping[str, Any] | None = None,
    base_dir: Path | None = None,
    context: BuildContext | None = None,
) -> Detector:
    """Instantiate the detector registered under *type_name*."""
    return DETECTORS.get(type_name).from_params(params or {}, base_dir, context)


__all__ = [
    "DETECTORS",
    "CusumDetector",
    "Detector",
    "SensitivityPolicyDetector",
    "StaticRuleDetector",
    "TrustScoreDetector",
    "available_detectors",
    "build_detector",
]
