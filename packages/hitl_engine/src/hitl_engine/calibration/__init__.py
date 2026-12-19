"""Calibration: HOW the thresholds adapt.

Planned: adaptive conformal inference (ACI), a reviewer question budget and
thresholds from optimal stopping. To add one, implement :class:`Calibrator`
in a new module of this package and add the class to ``CALIBRATORS`` below.
"""

from __future__ import annotations

from hitl_engine.calibration.base import Calibrator
from hitl_engine.registry import Registry

CALIBRATORS: Registry[Calibrator] = Registry("calibrator", [])

__all__ = ["CALIBRATORS", "Calibrator"]
