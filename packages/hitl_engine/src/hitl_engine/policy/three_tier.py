"""The three-tier decision rule (moved from ``app/detectors/base.py``)."""

from __future__ import annotations

import math

from hitl_engine.types import Decision


def three_tier(g: float, h0: float, h1: float) -> Decision:
    """allow if g < h0; ask if h0 <= g < h1; block if g >= h1 (NaN → ask)."""
    if math.isnan(g):
        return Decision.ASK
    if g >= h1:
        return Decision.BLOCK
    if g >= h0:
        return Decision.ASK
    return Decision.ALLOW
