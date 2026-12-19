# hitl-engine

The decision engine of [HITL](../../README.md): it receives one observed tool
call at a time from an LLM agent and decides **allow**, **ask** (route to a
human) or **block**.

It is a standalone library. The HITL gateway (`app/` in this repository) is
one host; other gateways can embed the same engine through the same facade.

> **Status.** This package currently contains the structure the thesis
> algorithms will be added to: the facade, configuration, state, registries
> and the interface of every component category, plus the code moved from the
> gateway (detector interface, `sensitivity_policy`, the three-tier rule and
> the fail-safe). The sequential detector (Markov profile, signals, CUSUM),
> calibration and learning are added in later steps.

## Install

The package is installed from this repository, together with the gateway,
with one command from the repository root:

```bash
pip install -r requirements-dev.txt
```

On its own, with its development tools:

```bash
pip install -e "packages/hitl_engine[dev]"
```

`hitl-engine` is **not published on PyPI**. Do not install a package of that
name from PyPI: it would not be this code.

## Design rules

- **Pure library.** Standard library only. No I/O, no network, no wall clock:
  time comes only from `event.timestamp`. Nothing is imported from `app`.
  `tests/test_import_boundary.py` enforces this on every source file.
- **One interface per role.** Every component category (signal, profile,
  accumulator, policy, detector, calibrator, learning, explainer) has its own
  interface. A new component is a new class implementing it; nothing else
  changes.
- **Registries instead of `if`/`else`.** Each category has a registry
  (name → class). The configuration selects components by name, so a new
  component is one registry entry plus one line of configuration.
- **All state through a `StateStore`.** No globals. Keys carry the tenant
  and, for task trees, the task: `tenant/agent/conversation`, `tenant/agent`,
  `tenant/task`. In memory today; a shared store (e.g. Redis) implements the
  same protocol.
- **All parameters in the configuration**, which carries a `version` so
  later changes stay backward compatible.
- **The `Engine` facade is the only entry point** for a host.
- **Small public API.** See below; everything else is internal.
- **Typed.** `mypy --strict` and `ruff` are clean.

## Using the engine from a host

```python
from hitl_engine import Engine, EngineConfig, Outcome, Scope, ToolEvent

engine = Engine.from_config(
    EngineConfig.from_dict({"version": 1, "detector": {"type": "sensitivity_policy"}})
)

conv = engine.open_conversation(Scope(agent_id="agent-1", conversation_id="c-1", started_at=now))
event = ToolEvent(
    agent_id="agent-1",
    conversation_id="c-1",
    seq=1,
    tool_name="send_email",
    arguments={"to": "x@example.com"},
    sensitivity="high",
    timestamp=now,  # required: the engine never reads the clock
)
verdict = engine.evaluate(conv, event)  # never raises; detector error → ask
...  # act on verdict.decision
engine.observe_outcome(conv, event, verdict, Outcome.APPROVED)
engine.close_conversation(conv)
```

Calls are grouped into **conversations**, identified by the caller
(`conversation_id`); the MCP specification of 2026-07-28 has no protocol
sessions. The HITL gateway uses one conversation per SSE connection.

The engine is synchronous. A host that handles calls concurrently serialises
the calls of one conversation (the gateway holds a lock per connection), so a
detector sees each conversation's events in `seq` order. Errors inside the
detector are reported through the `on_error` hook (default: the
`hitl_engine` logger) and never propagate to the host.

## Public API

There are two audiences, and each has its own entry point:

| Who | Import from | What |
|---|---|---|
| A **host** (gateway, replay tool) | `hitl_engine` | `Engine`, `EngineConversation`, `EngineConfig`, `ComponentConfig`, `ConfigError`, `ToolEvent`, `ToolResult`, `Verdict`, `SignalValue`, `Explanation`, `Secret`, `BuildContext`, `Decision`, `Outcome`, `Scope`, `StateStore`, `InMemoryStateStore`, `StateHandle`, `StateKey`, `Registry`, `Detector`, `build_detector`, `three_tier`, … |
| A **component author** | the category's subpackage | its interface and its registry, e.g. `hitl_engine.signals.Signal` and `hitl_engine.signals.SIGNALS` |

The exact lists are the `__all__` of `hitl_engine/__init__.py` and of each
first-level subpackage; `tests/test_public_api.py` pins them. Module files
(`*/base.py` and so on) are internal and may change without notice.

## Layout

```
src/hitl_engine/
  __init__.py        public API for hosts (re-exports only)
  engine.py          Engine facade: detector + StateStore + fail-safe
  types.py           ToolEvent, Verdict, Decision, Outcome, ToolResult
  config.py          EngineConfig, ComponentConfig (frozen, validated, versioned)
  state.py           StateStore protocol, InMemoryStateStore, StateHandle
  registry.py        generic name → class registry
  signals/           WHAT is measured on each call          (Signal)
  profile/           WHAT counts as normal                  (Profile)
  accumulators/      HOW suspicion builds up                (Accumulator)
  policy/            HOW a decision is made                 (Policy, three_tier)
  detectors/         composition into one detector          (Detector)
  calibration/       HOW thresholds adapt                   (Calibrator)
  learning/          HOW the engine learns safely           (LabelPolicy, RetrainDecider, ProfileUpdater)
  explain/           WHAT the reviewer sees                 (Explainer)
  replay/            re-running recorded conversations         (planned)
  metrics/           evaluation metrics                     (planned)
  integrations/      adapters for other gateways            (planned)
```

## Adding a component

Write a class that implements the category's interface in a new module of
that subpackage, add it to the registry list in the subpackage's
`__init__.py`, select it by name in the configuration and add its tests under
`tests/`. The step-by-step guide for every category, and the map of which
planned feature goes where, is in [docs/ADDING_FEATURES.md](../../docs/ADDING_FEATURES.md).
How the engine fits into the gateway is described in
[docs/ARCHITECTURE.md](../../docs/ARCHITECTURE.md).

## Development

From the repository root:

```bash
pytest packages/hitl_engine/tests
cd packages/hitl_engine && mypy && ruff check && ruff format --check
```

## License

Apache License 2.0, as the rest of the repository; see [LICENSE](../../LICENSE).
