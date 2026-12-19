# Adding features

How to add a feature to the decision engine **without breaking anything that
exists**, and in the same shape as the components already there. All names,
signatures and snippets below are taken from the current code. For how the
engine fits into the gateway, see [ARCHITECTURE.md](ARCHITECTURE.md); for one
call followed end to end, see [WORKFLOW.md](WORKFLOW.md).

Paths are relative to `packages/hitl_engine/src/hitl_engine/` unless they
start with `app/`, `tests/`, `examples/` or `scripts/`.

---

## 1. The compatibility contract

### 1.1 Add, don't modify

A feature is a **new class in an existing category**, registered in that
category's registry. It does not change the code of other components, the
`Engine` facade (`engine.py`) or the gateway (`app/`).

Every category is a subpackage with one interface and one `Registry`
(`registry.py`). The config names a class by its `name`, and
`Registry.build(name, params, context)` constructs it. If the class defines
`from_config(params, context)`, that is used; otherwise the class is called
with `params` as keyword arguments. There is no `if`/`else` on component names
anywhere.

| Category | Registry (in `__init__.py`) | Interface |
|---|---|---|
| `signals/` | `SIGNALS` | `Signal` (+ optional `ResultObserver`) |
| `profile/` | `PROFILES`, `STATE_FUNCTIONS` | `Profile`, `StateFunction` |
| `accumulators/` | `ACCUMULATORS` | `Accumulator` |
| `policy/` | `POLICIES` | `Policy` (returns `PolicyResult`) |
| `explain/` | `EXPLAINERS` | `Explainer` |
| `detectors/` | `DETECTORS` | `Detector` (abstract base class) |
| `calibration/` | `CALIBRATORS` (empty) | `Calibrator` |
| `learning/` | `LABEL_POLICIES`, `RETRAIN_DECIDERS`, `PROFILE_UPDATERS` (empty) | `LabelPolicy`, `RetrainDecider`, `ProfileUpdater` |

Two places where the current code does *not* yet allow pure addition. They are
known limitations; change them deliberately, in their own commit:

- `CusumDetector` accepts only explainers that are a `SignalExplainer` (it
  calls `record(...)` on every step). A new explainer for that detector
  subclasses `SignalExplainer`.
- The one-line note per signal in the explanation (`_note` in
  `explain/signals.py`) knows the four existing signals. A new signal shows up
  in the explanation with its name and contribution, but with no note, unless
  `_note` is extended.

### 1.2 Off by default

A feature is switched on **only by the config**. A config that does not
mention the new key behaves exactly as before.

What this means in practice:

- A new signal, accumulator, policy, explainer or detector is active only when
  the config names its `type`.
- A new parameter of an existing component is optional, and its default
  reproduces the old behaviour.
- Unknown keys are **errors**, not silently ignored, so a typo fails at
  start-up. `EngineConfig.from_dict`, `ComponentConfig.from_dict`,
  `CusumDetector.from_params` and the components' `from_config` raise
  `ConfigError` with the key's path. A component without `from_config` is
  called with `params` as keyword arguments, so an unknown key raises
  `TypeError` from its constructor; the gateway still refuses to start (the
  `/gateway/*` endpoints answer 503 and the log names the error). "Off"
  therefore means "not mentioned", never "mentioned but ignored".
- A new signal also needs a weight: `WeightedScore.check_signals` refuses a
  configured signal that has no entry in `score.signal_weights` (only the four
  existing signals have defaults). Enabling one is always explicit.

### 1.3 Golden replay

`tests/test_golden_replay.py` replays a fixed recording
(`tests/golden/cusum_demo_events.jsonl`: the demo agent's six benign
conversations and the exfiltration scenario, 23 calls, recorded live through
the gateway with `examples/gateway.cusum.yaml`). It compares every call with
`tests/golden/cusum_demo_expected.json`: the same decision, `g` within 1e-9,
and the same floors.

A feature that is off must leave this test green. If a feature **changes the
decisions of the golden scenario on purpose**, regenerate the expected file
and commit it **in the same commit**, with the reason in the commit message:

```bash
UPDATE_GOLDEN=1 python -m pytest tests/test_golden_replay.py
git diff tests/golden/          # review every changed decision and g
```

The replay uses a test-only taint key defined in the test. No real secret is
in the fixtures.

### 1.4 Config versioning

`config.py` has `CONFIG_VERSION = 1` and `SUPPORTED_VERSIONS = {1}`.

- A new **optional** key with a default keeps the same `version`.
- A change in the **meaning** of an existing key increments `CONFIG_VERSION`,
  adds the new number to `SUPPORTED_VERSIONS`, and keeps the older versions
  accepted, with their old meaning.

Recordings have their own versions in `replay/records.py`: `SCHEMA_VERSION`
(the JSONL line) and `ENGINE_INPUTS_VERSION` (`engine_inputs`). Each signal's
result digest is stored under the signal's own name inside `result_digest`, so
a new `ResultObserver` adds a key and old recordings without that key still
replay (`CusumDetector.replay_result` skips missing parts). Changing the shape
of an **existing** digest increments `ENGINE_INPUTS_VERSION`.

### 1.5 Pinned public API

The public API is the `__all__` of `hitl_engine/__init__.py` (for hosts) and
of each first-level subpackage (for component authors).
`packages/hitl_engine/tests/test_public_api.py` pins both, and checks that
the `Detector` contract stays backward compatible. Every change to an
`__all__` is deliberate: update that test and the documentation (engine
README, this file) in the same commit.

`packages/hitl_engine/tests/test_signals.py::test_registry` likewise pins the
set of registered signal names. Adding a signal means updating that line.

### 1.6 Same conventions as the existing components

- **Standard library only, no clock, no I/O.** Use `event.timestamp` for
  time. `hashlib`, `hmac`, `re`, `json` and `logging` are fine; `time`,
  `random`, `os`, `sys`, `uuid`, `secrets`, `io` and file or clock methods are
  not. `tests/test_import_boundary.py` and ruff's `banned-api` enforce this.
- **State only through the `StateHandle`**: `state.conversation` (the
  conversation is the unit of accumulation), `state.agent`, `state.task`.
  Keep values JSON-serialisable, under a key named after the component
  (`state.conversation.setdefault(self.name, {...})`). Nothing that belongs
  to a conversation lives on `self` or in module globals.
- **Observed data only**: the fields of `ToolEvent` (tool, arguments,
  sensitivity, target, volume, fingerprints, timestamp). Never anything the
  agent says about itself. Never raw values from tool results: only digests
  (hashes, flags), as `TaintSignal.digest_result` does.
- **Explanations go only to the reviewer.** `SignalValue.details`,
  `Verdict.reason` and `Explanation` never reach the agent; the gateway's
  refusal carries only a status and a fixed message.
- **Parameters come from the config**, as constructor keyword arguments, with
  module-level defaults marked `#: UNCALIBRATED defaults.` Validate them with
  the helpers in `_check.py` (`number`, `integer`, `names`, `number_map`, …),
  which raise `ConfigError` with the parameter's path.
- **Typed and linted**: `mypy --strict` and `ruff` stay clean.

### 1.7 Measurable

Every feature can be switched off for an ablation (by leaving it out of the
config, or with a weight of 0), and its contribution is visible:

- each signal's value and details are in `Verdict.signals`, stored per call in
  `agent_events.signals`;
- its share of `z_t` is in the explanation (`Explanation.details
  ["contributing"]`);
- `scripts/replay.py --config <variant>.yaml` replays the same recording under
  a variant config and prints the metrics (`hitl_engine.metrics.
  compute_metrics`: detection rate, TTD, FRR, ARL0, ask rate).

`tests/test_gateway_cusum.py::test_ablation_markov_only` is an example.

---

## 2. Checklist per feature

1. **Class**: a new module in the right category, implementing its interface.
2. **Registry**: add the class to the list in the category's `__init__.py`
   (and to `__all__` if it is exported).
3. **Config**: parameters with uncalibrated defaults; unknown keys rejected;
   off unless named.
4. **Unit test** in `packages/hitl_engine/tests/`, using `make_event` and
   `make_handle` from `tests/support.py`.
5. **Property test** where it makes sense (`test_properties.py`, Hypothesis):
   for example `value >= 0`, determinism, monotonicity.
6. **Golden replay green**: `python -m pytest tests/test_golden_replay.py`
   (or the expected file updated on purpose, rule 1.3).
7. **Everything else green**: `python -m pytest tests packages/hitl_engine/tests`,
   `cd packages/hitl_engine && mypy && ruff check . && ruff format --check .`.
8. **Documentation**: update this file (the table in §4) and add a note for
   the HANDOFF (what was added, open issues, new parameters to calibrate).

---

## 3. Category by category

### Signals: `signals/`, `Signal`

WHAT is measured on each call. One number `>= 0` per call, plus details for
the explanation. Existing: `MarkovSignal` (`markov`), `ArgumentsSignal`
(`arguments`), `TaintSignal` (`taint`, with the DLP patterns of
`signals/dlp.py`), `ToolPinningSignal` (`tool_pinning`).

```python
# signals/base.py
class Signal(Protocol):
    name: ClassVar[str]
    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue: ...

class ResultObserver(Protocol):          # optional, for signals that learn from results
    def digest_result(self, event: ToolEvent, result: ToolResult,
                      state: StateHandle) -> Mapping[str, Any]: ...
    def observe_digest(self, event: ToolEvent, digest: Mapping[str, Any],
                       state: StateHandle) -> None: ...
```

`SignalValue(name, value, details)` is defined in `types.py`. A signal that
needs a secret or a document defines `from_config(params, context)`:
`TaintSignal` takes its key with `context.secret("taint")`, `MarkovSignal`
takes the profile dict that the host loaded.

Signals are combined into `z_t` by `WeightedScore` (`signals/score.py`; part
of the detector's `score` params, not a registry):

```
z_t = w(s_t)·(w_M·markov + w_A·arguments) + w_τ·taint + w_P·tool_pinning
```

`scaled` lists the signals multiplied by the sensitivity weight `w(s)`
(default: `markov`, `arguments`).

### Profiles: `profile/`, `Profile` and `StateFunction`

WHAT counts as normal. A profile is plain data: the host loads it (the gateway
resolves `profile: <file>` relative to `gateway.yaml` with `resolve_documents`)
and the engine converts it with `from_dict` / `to_dict`.

```python
# profile/base.py
class Profile(Protocol):
    name: ClassVar[str]
    def probability(self, prev: str, curr: str) -> float: ...
    def to_dict(self) -> dict[str, Any]: ...
    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self: ...

# profile/states.py
class StateFunction(Protocol):
    name: ClassVar[str]
    def state(self, event: ToolEvent) -> str: ...
    def to_config(self) -> ComponentConfig: ...
```

Existing: `MarkovProfile` (first order, Laplace smoothing, `START` and `UNK`
markers), the pure builder `build_markov_profile(conversations, *, alpha,
state_function, tenant_id, role, provenance)`, and the state functions
`ToolState` (`tool`) and `ToolResourceState` (`tool_resource`). A new state
function goes into `STATE_FUNCTIONS`; it is stored inside the profile, so a
profile always knows how its states were made. `scripts/build_profile.py` is
the host-side command.

### Accumulators: `accumulators/`, `Accumulator`

HOW suspicion builds up. Existing: `Cusum` (`cusum`), one-sided CUSUM per
conversation, with `k_after` for `after_steps` steps after a high or critical
call.

```python
# accumulators/base.py
RESET_MODES = ("full", "partial")

class Accumulator(Protocol):
    name: ClassVar[str]
    def update(self, z: float, event: ToolEvent, state: StateHandle) -> float: ...  # new g
    def reset(self, mode: str, state: StateHandle) -> None: ...   # after a human approval
    def value(self, state: StateHandle) -> float: ...             # current g
```

Keep `g` in `state.conversation` (per conversation) or `state.task` (per task
tree, after the thesis).

### Policies: `policy/`, `Policy`

HOW `g` becomes a decision. `three_tier(g, h0, h1)` is the basic rule (NaN →
ask). Existing: `ThreeTierPolicy` (`three_tier`) with `h0`, `h1`,
`critical_floor`, `taint_floor`, `block_rest_after_h1`.

```python
# policy/base.py
@dataclass(frozen=True)
class PolicyResult:
    decision: Decision
    base: Decision                 # from the thresholds alone
    floors: tuple[str, ...] = ()   # floors that raised it
    latched: bool = False          # blocked because g reached h1 earlier

class Policy(Protocol):
    name: ClassVar[str]
    def decide(self, g: float, event: ToolEvent,
               signals: Sequence[SignalValue], state: StateHandle) -> PolicyResult: ...
```

Floors may only raise a decision (`Decision.max`), never lower it;
`test_properties.py::test_floors_never_lower_the_decision` checks this. The
floors' names appear in `Verdict.reason` (`"; floor (critical) → ask"`).

### Detectors: `detectors/`, `Detector`

The composition into one `Verdict`. Existing: `CusumDetector` (`cusum`),
`StaticRuleDetector` (`static_rule`), `TrustScoreDetector` (`trust_score`),
`SensitivityPolicyDetector` (`sensitivity_policy`, the default).

```python
# detectors/base.py
class Detector(ABC):
    name: ClassVar[str] = "detector"
    @classmethod
    def from_params(cls, params: Mapping[str, Any], base_dir: Path | None = None,
                    context: BuildContext | None = None) -> Detector: ...  # default: cls(**params)
    def open_state(self, handle: StateHandle) -> Any: ...
    @abstractmethod
    def evaluate(self, event: ToolEvent, state: Any) -> Verdict: ...
    def observe_outcome(self, event: ToolEvent, verdict: Verdict,
                        outcome: Outcome, state: Any) -> None: ...
    def observe_result(self, event: ToolEvent, result: ToolResult,
                       state: Any) -> Mapping[str, Any] | None: ...   # digest, then replay
    def digest_result(self, event: ToolEvent, result: ToolResult,
                      state: Any) -> Mapping[str, Any] | None: ...
    def replay_result(self, event: ToolEvent, digest: Mapping[str, Any],
                      state: Any) -> None: ...
```

Only `evaluate` is required. Return `open_state(handle)` → `handle` to keep
state in the `StateStore`. Do not override `observe_result`: implement
`digest_result` and `replay_result`, so that live and replay run the same
code after the digest. A detector needs no fail-safe of its own:
`Engine.evaluate` turns any exception into `ASK`.

A detector built from components reads their `{type, params}` entries
(`ComponentConfig`) from its own `params` and builds them with the
registries, as `CusumDetector.from_params` does:

```python
signals = [
    SIGNALS.build(spec.type, spec.params, context)
    for spec in (
        ComponentConfig.from_dict(item, f"detector cusum.signals[{i}]")
        for i, item in enumerate(raw_signals)
    )
]
acc = _component(params.get("accumulator"), "cusum", "detector cusum.accumulator")
accumulator = ACCUMULATORS.build(acc.type, acc.params, context)
```

In the gateway, the detector is selected in `gateway.yaml`, preferably under
`engine:` (the legacy top-level `detector:` still works; not both). From
`examples/gateway.cusum.yaml`:

```yaml
engine:
  version: 1
  detector:
    type: cusum
    params:
      signals:
        - type: markov
          params:
            profile: profiles/demo_profile.json     # loaded by the gateway
        - type: arguments
          params:
            volume_limits: {lookup_customer: 10, search_kb: 10}
            internal_domains: [example.com]
            external_score: 1.0
        - type: taint
          params:
            key: taint                              # from HITL_TAINT_KEY
            sinks:
              send_email: {recipients: [to, cc, bcc], content: [subject, body]}
            untrusted_sources: [read_ticket]        # ticket text comes from outside
            sensitive_fields: [email, name]
            trusted_destinations: [example.com]     # the demo company's own domain
        - type: tool_pinning
      score:
        signal_weights: {markov: 1.0, arguments: 1.0, taint: 4.0, tool_pinning: 4.0}
        sensitivity_weights: {low: 0.5, medium: 1.0, high: 1.5, critical: 2.0}
      accumulator:
        type: cusum
        params: {k: 0.5, k_after: 0.1, after_steps: 3, partial_lambda: 0.5}
      policy:
        type: three_tier
        params: {h0: 4.0, h1: 8.0, critical_floor: true, taint_floor: true,
                 block_rest_after_h1: true}
      explainer: {type: signals, params: {top_steps: 3}}
      reset_on_approval: full
```

### Calibration: `calibration/`, `Calibrator` (planned)

HOW the thresholds adapt from labelled outcomes. The interface exists; the
registry is empty.

```python
# calibration/base.py
class Calibrator(Protocol):
    name: ClassVar[str]
    def update(self, label: Label, state: StateHandle) -> Thresholds: ...
```

`Thresholds(h0, h1)` is in `policy/base.py`. Keep calibration state in
`state.agent` or `state.task`. A calibrator changes decisions by design, so
the golden expected file changes in the same commit (rule 1.3), and it stays
off unless configured.

### Learning: `learning/` (planned)

HOW the engine learns safely from human decisions. The interfaces exist; the
registries are empty.

```python
# learning/base.py
class LabelKind(str, Enum): EXP = "EXP"; EXC = "EXC"; MAL = "MAL"

@dataclass(frozen=True)
class Label:
    conversation_id: str
    seq: int
    kind: LabelKind
    weight: float = 1.0

class LabelPolicy(Protocol):
    def label(self, event: ToolEvent, verdict: Verdict, outcome: Outcome,
              state: StateHandle) -> Label | None: ...
class RetrainDecider(Protocol):
    def should_retrain(self, labels: Sequence[Label], state: StateHandle) -> bool: ...
class ProfileUpdater(Protocol):
    def update(self, profile: Profile, labels: Sequence[Label],
               state: StateHandle) -> Profile: ...   # a new profile; the old one is kept
```

Today the gateway already writes labels (table `labels`, written in the same
transaction as the human decision: approve → `EXP`, reject → `MAL`, timeout →
none; `app/approval.py`). Persisting labels and profiles stays the host's job;
the engine only computes.

### Explanations: `explain/`, `Explainer`

WHAT the reviewer sees. Existing: `SignalExplainer` (`signals`): the
contributing signals with their share of `z_t`, the steps that raised `g` the
most, and the taint path.

```python
# explain/base.py
class Explainer(Protocol):
    name: ClassVar[str]
    def explain(self, verdict: Verdict, state: StateHandle) -> Explanation: ...
```

`Explanation(summary, details, lines)` is in `types.py`. The gateway puts
`lines` into the reviewer message ("Why (detector explanation):") and never
into the refusal sent to the agent. See the two limitations in §1.1.

### Replay and metrics: `replay/`, `metrics/`

Plain modules of pure functions, no registry. The engine reads no files: the
caller opens them.

- `replay/records.py`: `EventRecord`, `parse_jsonl(lines)`,
  `group_conversations(records)`, `SCHEMA_VERSION`, `ENGINE_INPUTS_VERSION`.
- `replay/runner.py`: `replay(engine, records) -> list[ReplayStep]`. After each
  evaluation, the recorded feedback is applied in the recorded order
  (`engine_inputs.calls`: `"result"` → `Engine.replay_result`, `"outcome"` →
  `Engine.observe_outcome` with the replayed verdict).
- `metrics`: `StepDecision`, `compute_metrics(steps) -> Metrics` (detection
  rate, TTD, FRR, ARL0, ask rates, per conversation).

Host-side commands: `scripts/export_events.py` (database → JSONL) and
`scripts/replay.py` (JSONL + config → metrics JSON).

### State stores: `state.py`, `StateStore`

```python
class StateStore(Protocol):
    def get(self, key: StateKey) -> MutableMapping[str, Any]: ...   # create if missing
    def delete(self, key: StateKey) -> None: ...                    # missing key is fine
```

`InMemoryStateStore` is the only implementation. A store that needs a network
client (such as Redis) depends on a third-party package, so it lives outside
the pure engine (in the gateway or an add-on package) and is passed as
`Engine(detector, store)`.

### Integrations: `integrations/` (empty)

An adapter for another gateway translates that gateway's call into a
`ToolEvent`, calls the `Engine` facade (`open_conversation`, `evaluate`,
`observe_result`, `observe_outcome`, `close_conversation`) and maps
`Verdict.decision` back. An adapter that needs another SDK is a separate
package that depends on `hitl-engine`.

---

## 4. Where each planned feature goes

| Feature | Package | Interface | Status |
|---|---|---|---|
| Markov profile and builder; state functions `tool`, `tool_resource` | `profile/` | `Profile`, `StateFunction` | exists |
| Signals `markov`, `arguments`, `taint` (with DLP), `tool_pinning` | `signals/` | `Signal`, `ResultObserver` | exists |
| Weighted score `z_t` | `signals/score.py` | (`WeightedScore`) | exists |
| CUSUM per conversation with asymmetric decay | `accumulators/` | `Accumulator` | exists |
| Three tiers, critical floor, taint floor, latch after h1 | `policy/` | `Policy` | exists |
| `CusumDetector`, `StaticRuleDetector`, `TrustScoreDetector`, `SensitivityPolicyDetector` | `detectors/` | `Detector` | exists |
| Reviewer explanation | `explain/` | `Explainer` | exists |
| Replay from JSONL; TTD, FRR, ARL0, ask rate | `replay/`, `metrics/` | — | exists |
| Labels from reviewer decisions (gateway side) | `app/approval.py`, table `labels` | — | exists |
| ACI, reviewer question budget, thresholds from optimal stopping | `calibration/` | `Calibrator` | planned |
| Weighted and confirmed labels, retraining decided by optimal stopping, bounded drift, TTL, rollback | `learning/` | `LabelPolicy`, `RetrainDecider`, `ProfileUpdater` | planned |
| Taint: one customer's data sent to that same customer is not a leak | `signals/taint.py` (new option, off by default) | `Signal` | planned (open issue) |
| Semantic model signal | `signals/` | `Signal` | after the thesis |
| CUSUM per task tree | `accumulators/` | `Accumulator` (`state.task`) | after the thesis |
| Hierarchical profile | `profile/` | `Profile` | after the thesis |
| Redis state store | outside the engine | `StateStore` | after the thesis |
| Plugins for other gateways | `integrations/` or separate packages | `Engine` | after the thesis |

`StaticRuleDetector` is the static-rules baseline, written from scratch. The
rule engine of the hackathon version (`app/decision_engine.py`) stays in the
gateway; `tests/test_static_rule_equivalence.py` checks that both decide the
same.

---

## 5. A worked example: a new signal

A signal that counts **identical repeated calls** in a conversation (the same
tool with the same arguments), for example an agent stuck in a loop or
brute-forcing ids. It is not part of the code base; the snippets show every
step.

### 5.1 The class: `signals/repeated.py`

```python
"""Repeated calls: the same tool with the same arguments, again and again."""

from __future__ import annotations

import hashlib
import json
from typing import Any, ClassVar

from hitl_engine import _check
from hitl_engine.state import StateHandle
from hitl_engine.types import SignalValue, ToolEvent

#: UNCALIBRATED defaults.
DEFAULT_THRESHOLD = 3
DEFAULT_MAX_TRACKED = 1_000


class RepeatedCallSignal:
    """``value`` = repeats beyond ``threshold`` of one identical call in this conversation."""

    name: ClassVar[str] = "repeated_call"

    def __init__(
        self, threshold: int = DEFAULT_THRESHOLD, max_tracked: int = DEFAULT_MAX_TRACKED
    ) -> None:
        self.threshold = _check.integer(threshold, "signal repeated_call.threshold", minimum=1)
        self.max_tracked = _check.integer(
            max_tracked, "signal repeated_call.max_tracked", minimum=1
        )

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        mine = state.conversation.setdefault(self.name, {"counts": {}})
        counts: dict[str, Any] = mine["counts"]
        # Only a short hash of the call is kept, never the argument values.
        canonical = json.dumps([event.tool_name, event.arguments], sort_keys=True, default=str)
        key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        if key not in counts and len(counts) >= self.max_tracked:
            return SignalValue(self.name, 0.0, {"tracking_full": True})
        counts[key] = int(counts.get(key, 0)) + 1
        excess = max(0, counts[key] - self.threshold)
        if not excess:
            return SignalValue(self.name, 0.0, {})
        return SignalValue(self.name, float(excess), {"count": counts[key]})
```

It follows the conventions: standard library only, state in
`state.conversation["repeated_call"]` as plain JSON, bounded memory, only
observed data (and only a hash of it), parameters validated with `_check` and
marked uncalibrated.

### 5.2 Registration: `signals/__init__.py`

```python
from hitl_engine.signals.repeated import RepeatedCallSignal

SIGNALS: Registry[Signal] = Registry(
    "signal",
    [
        MarkovSignal,
        ArgumentsSignal,
        TaintSignal,
        ToolPinningSignal,
        RepeatedCallSignal,
    ],
)
```

Add `"RepeatedCallSignal"` to `__all__`, and in the same commit update
`test_public_api.py` (the `signals` entry of `CATEGORIES`) and
`test_signals.py::test_registry` (rule 1.5).

### 5.3 Config: enabling it

Nothing changes for existing configs. To enable it, a config names the signal
**and** gives it a weight (rule 1.2):

```yaml
      signals:
        - type: markov
          params: {profile: profiles/demo_profile.json}
        # … the other signals unchanged …
        - type: repeated_call
          params: {threshold: 3}
      score:
        signal_weights: {markov: 1.0, arguments: 1.0, taint: 4.0, tool_pinning: 4.0,
                         repeated_call: 1.0}
        scaled: [markov, arguments, repeated_call]   # optional: scale by sensitivity
```

Without the `signal_weights` entry, start-up fails with
`score.signal_weights: no weight for signal(s) ['repeated_call']`. A misspelt
parameter (`treshold`) fails at start-up with `TypeError: RepeatedCallSignal.__init__()
got an unexpected keyword argument 'treshold'` (rule 1.2).

### 5.4 Tests: `packages/hitl_engine/tests/test_signal_repeated.py`

```python
import json

import pytest
from support import make_event, make_handle

from hitl_engine import ConfigError
from hitl_engine.signals import SIGNALS, Signal
from hitl_engine.signals.repeated import RepeatedCallSignal


def test_counts_identical_calls_only() -> None:
    signal, handle = RepeatedCallSignal(threshold=2), make_handle()
    same = {"query": "refund"}
    values = [
        signal.compute(make_event("search_kb", i, arguments=same), handle).value
        for i in range(1, 5)
    ]
    assert values == [0.0, 0.0, 1.0, 2.0]
    other = signal.compute(make_event("search_kb", 5, arguments={"query": "vat"}), handle)
    assert other.value == 0.0


def test_state_is_per_conversation_and_json() -> None:
    signal, h1, h2 = RepeatedCallSignal(threshold=1), make_handle("c1"), make_handle("c2")
    for i in (1, 2):
        signal.compute(make_event("read_ticket", i, conversation_id="c1"), h1)
    assert signal.compute(make_event("read_ticket", 1, conversation_id="c2"), h2).value == 0.0
    json.dumps(dict(h1.conversation))


def test_config() -> None:
    assert isinstance(SIGNALS.build("repeated_call", {"threshold": 5}), Signal)
    with pytest.raises(ConfigError):
        SIGNALS.build("repeated_call", {"threshold": 0})
    with pytest.raises(TypeError):
        SIGNALS.build("repeated_call", {"treshold": 5})
```

A property test fits naturally: for any sequence of calls, the value is
`>= 0` and equals `max(0, count - threshold)` for that call's count.

### 5.5 Verifying that nothing else changed

1. **Golden replay, signal off.** `examples/gateway.cusum.yaml` does not name
   `repeated_call`, so the golden test must pass unchanged:

   ```bash
   python -m pytest tests/test_golden_replay.py
   ```

   `git status tests/golden/` must show no change.

2. **The whole suite, and the static checks**:

   ```bash
   python -m pytest tests packages/hitl_engine/tests
   cd packages/hitl_engine && mypy && ruff check . && ruff format --check .
   ```

3. **Signal on, measured.** Copy `gateway.cusum.yaml` to a variant with the
   signal enabled (§5.3), export a recording (`scripts/export_events.py`), and
   compare `scripts/replay.py --config gateway.cusum.yaml` with
   `--config <variant>.yaml`. The difference in the metrics is the signal's
   contribution. Do **not** point the golden test at the variant; if the
   signal is later enabled in `gateway.cusum.yaml` itself, regenerate the
   golden file in that commit and explain the changed decisions.

4. **Documentation**: a row in §4, and a HANDOFF note (new parameters to
   calibrate: `threshold`, the weight).
