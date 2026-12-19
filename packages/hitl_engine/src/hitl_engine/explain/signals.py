"""Explainer for score-based detectors: contributing signals, top steps, taint path."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, ClassVar

from hitl_engine import _check
from hitl_engine.state import StateHandle
from hitl_engine.types import Explanation, SignalValue, ToolEvent, Verdict

#: Defaults (presentation only).
DEFAULT_TOP_STEPS = 3
DEFAULT_HISTORY = 50


class SignalExplainer:
    """Keeps a short per-conversation history of steps and explains a verdict from it.

    The detector calls :meth:`record` after each evaluated step and
    :meth:`explain` when a human is asked. The explanation lists the signals
    that contributed to this step's ``z``, the steps that raised ``g`` the
    most, and for taint the path (where the value was read, where it goes).
    It contains only observed metadata: tool names, sequence numbers, profile
    states, destinations' domains; never raw values from tool results.
    """

    name: ClassVar[str] = "signals"

    def __init__(self, top_steps: int = DEFAULT_TOP_STEPS, history: int = DEFAULT_HISTORY) -> None:
        self.top_steps = _check.integer(top_steps, "explainer.top_steps", minimum=1)
        self.history = _check.integer(history, "explainer.history", minimum=1)

    def record(
        self,
        event: ToolEvent,
        contributions: Mapping[str, float],
        g_before: float,
        g_after: float,
        state: StateHandle,
    ) -> None:
        steps: list[dict[str, Any]] = state.conversation.setdefault("explain", [])
        steps.append(
            {
                "seq": event.seq,
                "tool": event.tool_name,
                "delta_g": g_after - g_before,
                "z": sum(contributions.values()),
                "contributions": {k: v for k, v in contributions.items() if v > 0},
            }
        )
        if len(steps) > self.history:
            del steps[: len(steps) - self.history]

    def explain(self, verdict: Verdict, state: StateHandle) -> Explanation:
        steps: list[dict[str, Any]] = list(state.conversation.get("explain") or [])
        current = steps[-1] if steps else None
        contributing = _contributing(verdict.signals, current)
        top = sorted(
            (s for s in steps if s["delta_g"] > 0), key=lambda s: (-s["delta_g"], s["seq"])
        )
        top = top[: self.top_steps]
        taint_path = next(
            (
                list(s.details.get("path", []))
                for s in verdict.signals
                if s.name == "taint" and s.value > 0
            ),
            [],
        )
        lines = [f"Suspicion g={verdict.g:.2f} (this step z={verdict.z:.2f})."]
        if contributing:
            lines.append(
                "Signals this step: "
                + ", ".join(
                    f"{c['name']} {c['contribution']:+.2f}"
                    + (f" ({c['note']})" if c["note"] else "")
                    for c in contributing
                )
            )
        if top:
            lines.append(
                "Steps that raised suspicion most: "
                + ", ".join(f"#{s['seq']} {s['tool']} (+{s['delta_g']:.2f})" for s in top)
            )
        for hop in taint_path:
            lines.append(
                f"Taint: {hop['kind']} read at #{hop['read_at_seq']} ({hop['read_by']}) "
                f"→ sent at #{hop['sent_at_seq']} ({hop['sent_by']}) to {hop['destination']}"
            )
        return Explanation(
            summary=lines[0],
            details={"contributing": contributing, "top_steps": top, "taint_path": taint_path},
            lines=tuple(lines),
        )


def _note(signal: SignalValue) -> str:
    d = signal.details
    if signal.name == "markov":
        return f"{d.get('from')} → {d.get('to')}, p={float(d.get('probability', 0.0)):.3f}"
    if signal.name == "arguments":
        parts = []
        if "volume" in d:
            parts.append(f"volume {d['volume']:g} > {d['volume_limit']:g}")
        if d.get("destination") == "external":
            parts.append("external destination")
        return ", ".join(parts)
    if signal.name == "tool_pinning":
        return "tool definition changed since it was pinned"
    if signal.name == "taint":
        return "data read earlier in this conversation" + (
            ", after an untrusted source" if d.get("untrusted_seen") else ""
        )
    return ""


def _contributing(
    signals: Sequence[SignalValue], current: Mapping[str, Any] | None
) -> list[dict[str, Any]]:
    shares: Mapping[str, float] = (current or {}).get("contributions", {})
    out = [
        {
            "name": s.name,
            "value": s.value,
            "contribution": shares.get(s.name, 0.0),
            "note": _note(s),
        }
        for s in signals
        if s.value > 0
    ]
    return sorted(out, key=lambda c: -c["contribution"])
