# Extending the engine

Every feature of the decision engine belongs to one **category**. Each
category is a subpackage of `packages/hitl_engine/src/hitl_engine/` with one
interface and one registry. Adding a feature therefore always takes the same
four steps:

1. **Write one class** that implements the category's interface, in a new
   module of that subpackage.
2. **Register it**: add the class to the list in the subpackage's
   `__init__.py`.
3. **Select it in the configuration** by its `name`.
4. **Test it** in `packages/hitl_engine/tests/`.

Nothing else changes: no `if`/`else` on component names, no edits to the
facade, no edits to the gateway. For how the engine fits into the gateway,
see [ARCHITECTURE.md](ARCHITECTURE.md).

## Where each planned feature goes

| Feature | Package | Interface |
|---|---|---|
| Markov profile, profile builder | `profile/` | `Profile` |
| Signals: Markov, arguments, taint, tool-definition hash (pinning) | `signals/` | `Signal` |
| CUSUM per conversation, asymmetric decay | `accumulators/` | `Accumulator` |
| Three tiers, fixed floor, taint floor | `policy/` | `Policy` |
| `CusumDetector`, `StaticRule`, `TrustScore` | `detectors/` | `Detector` |
| ACI, reviewer question budget, thresholds from optimal stopping | `calibration/` | `Calibrator` |
| Labels, retraining decided by optimal stopping, bounded drift, TTL, rollback | `learning/` | `LabelPolicy`, `RetrainDecider`, `ProfileUpdater` |
| Explanation message for the reviewer | `explain/` | `Explainer` |
| Replay from JSONL | `replay/` | — |
| TTD, FRR, ARL₀, ask rate | `metrics/` | — |
| *After the thesis:* semantic model, DLP | `signals/` | `Signal` |
| *After the thesis:* CUSUM per task tree | `accumulators/` | `Accumulator` |
| *After the thesis:* hierarchical profile | `profile/` | `Profile` |
| *After the thesis:* Redis | `state.py` | `StateStore` |
| *After the thesis:* plugins for other gateways | `integrations/` | `Engine` |

`StaticRule` is the thesis's static-rules baseline. It is written as a new
detector; the rule engine of the hackathon version (`app/decision_engine.py`)
stays in the gateway, where the legacy approval tool uses it.

## Rules every component follows

- **Pure.** Standard library only, no I/O, no wall clock (use
  `event.timestamp`), no randomness without a seed taken from the
  configuration. The import-boundary test fails otherwise.
- **State only through the `StateHandle`** (`state.conversation`, `state.agent`,
  `state.task`), never in module globals or on `self` when it belongs to a
  conversation. Keep namespace values JSON-serialisable, so a shared store can
  hold them.
- **Observed data only.** Use the fields of `ToolEvent`; never anything the
  agent declares about itself.
- **Explanations are for the reviewer.** `SignalValue.details`,
  `Verdict.reason` and `Explanation` never reach the agent.
- **Parameters come from the configuration**, as constructor keyword
  arguments. No hard-coded thresholds; mark uncalibrated defaults as such.
- **Typed.** `mypy --strict` and `ruff` stay clean.

## How the configuration selects components

The top level selects the detector. A detector that is composed of other
components reads their selections from its own `params`, using the same
`{type, params}` shape (`ComponentConfig`). For example, once the components
exist, a sequential detector could be configured like this (illustrative
names):

```yaml
detector:
  type: cusum
  params:
    signals:
      - {type: markov, params: {alpha: 1.0}}
      - {type: arguments, params: {}}
    accumulator: {type: cusum, params: {k: 0.5}}
    policy: {type: three_tier_floor, params: {h0: 4.0, h1: 9.0}}
```

and would build its parts with the registries:

```python
from hitl_engine import ComponentConfig
from hitl_engine.accumulators import ACCUMULATORS
from hitl_engine.signals import SIGNALS

spec = ComponentConfig.from_dict(params["accumulator"], "detector.params.accumulator")
accumulator = ACCUMULATORS.create(spec.type, spec.params)
signals = [SIGNALS.create(s["type"], s.get("params")) for s in params["signals"]]
```

In the gateway, the `detector:` block of `gateway.yaml` is the engine's
detector section. Engine-wide sections are added to `EngineConfig` as
optional fields with defaults, which keeps `version: 1` configurations valid.
A change that alters the meaning of an existing key increments
`CONFIG_VERSION`, and `EngineConfig.from_dict` keeps accepting the older
versions.

## Category by category

The code below shows the shape of each interface. The method bodies are
placeholders: they are not implementations.

### Signals: `signals/`, `Signal`

WHAT is measured on each call. A signal returns one number per event, plus
details for the explanation.

```python
# signals/my_signal.py
from typing import ClassVar
from hitl_engine import StateHandle, ToolEvent
from hitl_engine.signals import SignalValue

class MySignal:
    name: ClassVar[str] = "my_signal"

    def __init__(self, weight: float = 1.0) -> None: ...

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        return SignalValue(self.name, value=..., details={...})
```

Register: add `MySignal` to `SIGNALS` in `signals/__init__.py`.
Configure: `{type: my_signal, params: {weight: 1.0}}` in the detector's
`signals` list. Test: `tests/test_signal_my_signal.py`.

### Profiles: `profile/`, `Profile`

WHAT counts as normal. A profile is plain data: the host loads it (for the
gateway, from a file next to `gateway.yaml`) and the engine converts it with
`from_dict` / `to_dict`. A profile builder is a pure function from recorded
events to a profile, in the same subpackage.

```python
class MyProfile:
    name: ClassVar[str] = "my_profile"
    def probability(self, prev: str, curr: str) -> float: ...
    def to_dict(self) -> dict[str, Any]: ...
    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "MyProfile": ...
```

Register: `PROFILES` in `profile/__init__.py`. Test: round-trip
`from_dict(to_dict())` plus the probabilities.

### Accumulators: `accumulators/`, `Accumulator`

HOW suspicion builds up. `update` folds one step's score `z` into `g`;
`reset` is called after a human decision.

```python
class MyAccumulator:
    name: ClassVar[str] = "my_accumulator"
    def update(self, z: float, state: StateHandle) -> float: ...       # returns g
    def reset(self, mode: str, state: StateHandle) -> None: ...        # e.g. "full", "partial"
```

Keep `g` in `state.conversation` (per conversation) or `state.task` (per task tree).
Register: `ACCUMULATORS` in `accumulators/__init__.py`.

### Policies: `policy/`, `Policy`

HOW the decision is made from `g`. `three_tier(g, h0, h1)` is the basic rule;
a policy class can add floors, which may only raise a decision.

```python
class MyPolicy:
    name: ClassVar[str] = "my_policy"
    def __init__(self, h0: float, h1: float) -> None: ...
    def decide(self, g: float, event: ToolEvent,
               signals: Sequence[SignalValue], state: StateHandle) -> Decision: ...
```

Register: `POLICIES` in `policy/__init__.py`.

### Detectors: `detectors/`, `Detector`

Composition of the above into one verdict. Subclass the `Detector` ABC; only
`evaluate` is required.

```python
from hitl_engine import Detector, Outcome, StateHandle, ToolEvent, ToolResult, Verdict

class MyDetector(Detector):
    name = "my_detector"                                   # detector.type in the config

    def __init__(self, signals: list[dict], accumulator: dict, policy: dict) -> None:
        ...                                                # build parts from the registries

    def open_state(self, handle: StateHandle) -> StateHandle:
        return handle                                      # keep state in the StateStore

    def evaluate(self, event: ToolEvent, state: StateHandle) -> Verdict: ...
    def observe_outcome(self, event, verdict, outcome: Outcome, state) -> None: ...   # optional
    def observe_result(self, event, result: ToolResult, state) -> None: ...           # optional
```

Register: add the class to `DETECTORS` in `detectors/__init__.py`.
Configure: `detector: {type: my_detector, params: {...}}` in `gateway.yaml`.
The `params` reach `from_params(params, base_dir)`, which by default calls the
constructor with them as keyword arguments. If the detector throws, the
engine routes the call to a human; the detector does not need its own
fail-safe.

### Calibration: `calibration/`, `Calibrator`

HOW the thresholds adapt from labelled outcomes.

```python
class MyCalibrator:
    name: ClassVar[str] = "my_calibrator"
    def update(self, label: Label, state: StateHandle) -> Thresholds: ...
```

Register: `CALIBRATORS` in `calibration/__init__.py`. Keep calibration state
in `state.agent` or `state.task`, depending on what is being calibrated.

### Learning: `learning/`, `LabelPolicy`, `RetrainDecider`, `ProfileUpdater`

HOW the engine learns safely from human decisions:

- `LabelPolicy.label(event, verdict, outcome, state) -> Label | None` turns a
  finished call into a label (`EXP`, `EXC` or `MAL`), or into nothing.
- `RetrainDecider.should_retrain(labels, state) -> bool` decides when to
  update the profile.
- `ProfileUpdater.update(profile, labels, state) -> Profile` returns a *new*
  profile within the drift bounds; the old one is kept so it can be restored.

Register each in its registry in `learning/__init__.py` (`LABEL_POLICIES`,
`RETRAIN_DECIDERS`, `PROFILE_UPDATERS`). Persisting labels and profiles is
the host's job; the engine only computes.

### Explanations: `explain/`, `Explainer`

WHAT the reviewer sees.

```python
class MyExplainer:
    name: ClassVar[str] = "my_explainer"
    def explain(self, verdict: Verdict, state: StateHandle) -> Explanation: ...
```

Register: `EXPLAINERS` in `explain/__init__.py`. The gateway shows
explanations only in the reviewer message.

### Replay and metrics: `replay/`, `metrics/`

Plain modules of pure functions; no interface and no registry. The engine
reads no files: replay takes lines or a stream that the caller opened, and
metrics take sequences of verdicts and labels. Tests go in
`tests/test_replay.py` and `tests/test_metrics.py`.

### State stores: `state.py`, `StateStore`

A new store implements two methods:

```python
class MyStore:
    def get(self, key: StateKey) -> MutableMapping[str, Any]: ...   # create if missing
    def delete(self, key: StateKey) -> None: ...                    # missing key is fine
```

A store that needs a network client (such as Redis) depends on a third-party
package, so it lives outside the pure engine: in the gateway, or in a
separate add-on package. The host passes it as `Engine(detector, store)`.

### Integrations: `integrations/`

An adapter for another gateway translates that gateway's call representation
into `ToolEvent`, calls the `Engine` facade, and maps `Verdict.decision` back.
If an adapter needs that gateway's SDK, it is published as a separate package
that depends on `hitl-engine`, so the engine itself stays dependency-free.

## Changing the public API

The public API is the `__all__` of `hitl_engine/__init__.py` (for hosts) and
of each first-level subpackage (for component authors).
`tests/test_public_api.py` pins both. Changing them is deliberate: update the
test and the engine README in the same commit.
