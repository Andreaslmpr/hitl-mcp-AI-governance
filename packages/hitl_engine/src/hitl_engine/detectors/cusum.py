"""The thesis detector: signals → weighted score zₜ → CUSUM → three-tier policy.

Composed entirely from config::

    detector:
      type: cusum
      params:
        signals:
          - {type: markov, params: {profile: <profile dict>}}
          - {type: arguments, params: {volume_limits: {lookup_customer: 10}}}
          - {type: taint, params: {sinks: {...}, untrusted_sources: [read_ticket]}}
          - {type: tool_pinning}
        score: {signal_weights: {...}, sensitivity_weights: {...}}
        accumulator: {type: cusum, params: {k: 0.5, k_after: 0.1, after_steps: 3}}
        policy: {type: three_tier, params: {h0: 4, h1: 8}}
        explainer: {type: signals}
        reset_on_approval: full          # or partial

The conversation is the unit of accumulation: all state lives in the
conversation namespace of the :class:`~hitl_engine.state.StateHandle`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from hitl_engine import _check
from hitl_engine.accumulators import ACCUMULATORS, RESET_MODES, Accumulator, Cusum
from hitl_engine.config import BuildContext, ComponentConfig, ConfigError
from hitl_engine.detectors.base import Detector
from hitl_engine.explain import EXPLAINERS, SignalExplainer
from hitl_engine.policy import POLICIES, Policy, ThreeTierPolicy
from hitl_engine.signals import SIGNALS, ResultObserver, Signal, WeightedScore
from hitl_engine.state import StateHandle
from hitl_engine.types import Decision, Outcome, SignalValue, ToolEvent, ToolResult, Verdict

PARAMS = {"signals", "score", "accumulator", "policy", "explainer", "reset_on_approval"}


def _component(value: Any, default: str, where: str) -> ComponentConfig:
    if value is None:
        return ComponentConfig(default)
    return ComponentConfig.from_dict(value, where)


class CusumDetector(Detector):
    name = "cusum"

    def __init__(
        self,
        signals: Sequence[Signal],
        score: WeightedScore | None = None,
        accumulator: Accumulator | None = None,
        policy: Policy | None = None,
        explainer: SignalExplainer | None = None,
        reset_on_approval: str = "full",
    ) -> None:
        if not signals:
            raise ConfigError("detector cusum: at least one signal is required")
        names = [s.name for s in signals]
        if len(names) != len(set(names)):
            raise ConfigError(f"detector cusum: duplicate signals {names}")
        self.signals = list(signals)
        self.score = score or WeightedScore()
        self.score.check_signals(names)
        self.accumulator: Accumulator = accumulator or Cusum()
        self.policy: Policy = policy or ThreeTierPolicy()
        self.explainer = explainer or SignalExplainer()
        self.reset_on_approval = _check.choice(
            reset_on_approval, RESET_MODES, "detector cusum.reset_on_approval"
        )
        self._observers: list[tuple[str, ResultObserver]] = [
            (s.name, s) for s in self.signals if isinstance(s, ResultObserver)
        ]

    @classmethod
    def from_params(
        cls,
        params: Mapping[str, Any],
        base_dir: Path | None = None,
        context: BuildContext | None = None,
    ) -> CusumDetector:
        context = context or BuildContext()
        unknown = set(params) - PARAMS
        if unknown:
            raise ConfigError(f"detector cusum: unknown parameter(s) {sorted(unknown)}")
        raw_signals = params.get("signals")
        if not isinstance(raw_signals, Sequence) or isinstance(raw_signals, (str, bytes)):
            raise ConfigError("detector cusum.signals: expected a list of {type, params}")
        signals = [
            SIGNALS.build(spec.type, spec.params, context)
            for spec in (
                ComponentConfig.from_dict(item, f"detector cusum.signals[{i}]")
                for i, item in enumerate(raw_signals)
            )
        ]
        score_params = params.get("score") or {}
        if not isinstance(score_params, Mapping):
            raise ConfigError("detector cusum.score: expected a mapping")
        try:
            score = WeightedScore(**dict(score_params))
        except TypeError as exc:
            raise ConfigError(f"detector cusum.score: {exc}") from None
        acc = _component(params.get("accumulator"), "cusum", "detector cusum.accumulator")
        pol = _component(params.get("policy"), "three_tier", "detector cusum.policy")
        exp = _component(params.get("explainer"), "signals", "detector cusum.explainer")
        try:
            explainer = EXPLAINERS.build(exp.type, exp.params, context)
            if not isinstance(explainer, SignalExplainer):
                raise ConfigError("detector cusum.explainer: must record steps (type: signals)")
            return cls(
                signals,
                score=score,
                accumulator=ACCUMULATORS.build(acc.type, acc.params, context),
                policy=POLICIES.build(pol.type, pol.params, context),
                explainer=explainer,
                reset_on_approval=params.get("reset_on_approval", "full"),
            )
        except TypeError as exc:
            raise ConfigError(f"detector cusum: {exc}") from None

    # ── State ───────────────────────────────────────────────────────────────

    def open_state(self, handle: StateHandle) -> StateHandle:
        return handle

    # ── Calls ───────────────────────────────────────────────────────────────

    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        handle: StateHandle = state
        values: list[SignalValue] = []
        for signal in self.signals:
            value = signal.compute(event, handle)
            if not value.value >= 0:  # also rejects NaN
                raise ValueError(f"signal {signal.name} returned {value.value!r}")
            values.append(value)
        contributions = self.score.contributions(event, values)
        z = sum(contributions.values())
        g_before = self.accumulator.value(handle)
        g = self.accumulator.update(z, event, handle)
        result = self.policy.decide(g, event, values, handle)
        self.explainer.record(event, contributions, g_before, g, handle)
        reason = f"g={g:.2f} → {result.base.value}"
        if result.latched:
            reason = f"g={g:.2f}; conversation blocked after reaching h1"
        if result.floors:
            reason += f"; floor ({', '.join(result.floors)}) → {result.decision.value}"
        verdict = Verdict(result.decision, z, g, reason, tuple(values))
        if result.decision is not Decision.ALLOW:
            verdict = Verdict(
                verdict.decision,
                z,
                g,
                reason,
                verdict.signals,
                self.explainer.explain(verdict, handle),
            )
        return verdict

    def observe_outcome(
        self, event: ToolEvent, verdict: Verdict, outcome: Outcome, state: Any
    ) -> None:
        if outcome is Outcome.APPROVED:
            self.accumulator.reset(self.reset_on_approval, state)

    def digest_result(
        self, event: ToolEvent, result: ToolResult, state: Any
    ) -> Mapping[str, Any] | None:
        if not self._observers:
            return None
        return {
            name: dict(obs.digest_result(event, result, state)) for name, obs in self._observers
        }

    def replay_result(self, event: ToolEvent, digest: Mapping[str, Any], state: Any) -> None:
        for name, obs in self._observers:
            part = digest.get(name)
            if isinstance(part, Mapping):
                obs.observe_digest(event, part, state)
