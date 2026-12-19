# Architecture

This document describes how the repository is divided between the decision
engine and the gateway, how a tool call flows through them, and where state
lives. For where a new feature goes, see [ADDING_FEATURES.md](ADDING_FEATURES.md).

## 1. Two packages

| Package | Location | Role | Dependencies |
|---|---|---|---|
| **`hitl_engine`** | `packages/hitl_engine/` | The decision engine: given an observed tool call, decide allow / ask / block. A standalone library that other gateways can embed. | Standard library only |
| **Gateway** | `app/` | The FastAPI application: MCP transport towards the agent and the downstream servers, routing, persistence, the human-approval flow, authentication, reviewer channels, dashboard. | FastAPI, MCP SDK, SQLAlchemy, … and `hitl_engine` |

```mermaid
flowchart LR
    agent([LLM agent]) -- "MCP over SSE" --> gw
    subgraph gw ["Gateway (app/)"]
        transport[transport.py / server.py] --> runtime[runtime.py]
        runtime --> eventlog[(agent_events)]
        runtime --> approval[approval.py]
        approval --> channels[Dashboard / Slack / Telegram]
        runtime --> downstream[downstream.py]
    end
    subgraph eng ["hitl_engine"]
        facade[Engine facade] --> detector[Detector]
        facade --> store[(StateStore)]
        detector -. composed of .-> parts[signals · profile · accumulator · policy]
        detector -. adapted by .-> adapt[calibration · learning · explain]
    end
    runtime -- "ToolEvent → Verdict" --> facade
    downstream -- "stdio / SSE" --> servers([Downstream MCP servers])
```

### The boundary

- **The engine never imports the gateway.** It imports nothing outside the
  standard library: no `fastapi`, `starlette`, `sqlalchemy`, `httpx`, `mcp`
  or `app`. It performs no I/O and never reads the clock; time comes only
  from `ToolEvent.timestamp`. `packages/hitl_engine/tests/test_import_boundary.py`
  checks every engine source file for forbidden imports and calls.
- **The gateway talks to the engine only through the `Engine` facade** (and
  the value types it exchanges: `ToolEvent`, `Verdict`, `Outcome`, `Scope`).
  Another gateway would integrate the same way (`hitl_engine/integrations/`).
- **Public API.** A host imports from `hitl_engine`; a component author
  imports the interface and registry of one category from its subpackage
  (for example `hitl_engine.signals`). Module files such as `*/base.py` are
  internal.

### What stays in the gateway

Everything that touches the outside world: the MCP protocol, transports,
tool routing and collision checks, the `agent_events` table, the approval
flow and its atomic state transitions, authentication, notifications, and the
dashboard. The legacy `request_human_approval` tool and its rule engine
(`app/decision_engine.py`, from the hackathon version) also stay in `app/`;
the static-rules baseline of the thesis will be written as a new engine
detector rather than moved.

## 2. How a tool call flows

```mermaid
sequenceDiagram
    participant A as Agent
    participant R as GatewayRuntime
    participant E as Engine
    participant D as Detector
    participant H as Human reviewer
    participant S as Downstream server

    A->>R: tools/call (name, arguments)
    Note over R: per-connection lock
    R->>R: build ToolEvent (seq, route, sensitivity,<br/>target, volume, timestamp)
    R->>E: evaluate(conversation, event)
    E->>D: evaluate(event, state)
    D-->>E: Verdict(decision, z, g, reason)
    E-->>R: Verdict (detector error → ask, z = g = NaN)
    R->>R: insert agent_events row
    alt allow
        R->>S: forward call
        S-->>R: result
    else ask
        R->>H: approval request (gateway-generated context)
        H-->>R: approve / reject / timeout
        R->>S: forward only if approved
    else block
        R->>R: refusal, not forwarded
    end
    Note over R: per-connection lock
    R->>E: observe_outcome(conversation, event, verdict, outcome)
    R->>R: complete agent_events row
    R-->>A: result or refusal (no scores, thresholds or reasons)
```

1. The gateway builds a `ToolEvent` from the call it actually intercepted.
   `ToolEvent` has no field for anything the agent says about itself.
2. Under the connection's lock, it asks the engine for a verdict and records it,
   so `seq` order equals the order in which the detector sees events.
3. It acts on the decision. Refusals returned to the agent never contain the
   detector's score, thresholds or reason; those go only to the reviewer.
4. It reports the outcome back to the engine (again under the connection's lock)
   and completes the event row.

`Engine.observe_result` (what the downstream server returned) exists in the
interface but is not called by the gateway yet; it will be wired together with
the first signal that needs results.

## 3. Conversations and state

The engine groups calls into **conversations**, not sessions: the MCP
specification of 2026-07-28 is stateless and has no protocol sessions. The
caller decides what one conversation is and supplies its `conversation_id`.
The current gateway (SSE) uses one conversation per agent connection, with
the connection's id, so its behaviour is the same as before. The database
column is still called `session_id`.

```python
conv = engine.open_conversation(
    Scope(agent_id, conversation_id, started_at, tenant_id="default", task_id=None)
)
engine.evaluate(conv, event)
engine.observe_outcome(conv, event, verdict, outcome)
engine.close_conversation(conv)
```

All engine state lives in a `StateStore`. There are no module-level globals.
A `StateHandle` gives a detector the three namespaces of its conversation:

| View | Key | Lifetime |
|---|---|---|
| `state.conversation` | `tenant/agent/conversation` | One conversation; dropped by `close_conversation` |
| `state.agent` | `tenant/agent` | Across all conversations of one agent |
| `state.task` | `tenant/task` | Across every conversation of a task tree (requires `task_id`) |

`InMemoryStateStore` is the implementation today. A shared store (for
example Redis) implements the same two-method protocol (`get`, `delete`), so
nothing else changes; values in a namespace should therefore be
JSON-serialisable. The gateway currently uses the tenant `"default"` and no
task id.

**Concurrency.** The engine is synchronous and not thread-safe by design. The
gateway runs on one event loop and holds an `asyncio.Lock` per connection
around `evaluate` and `observe_outcome`, so a detector never sees two calls
of the same conversation at once. Calls of different conversations can
interleave; state shared across conversations (`agent`, `task`) must
tolerate that.

**Backward compatibility.** `Detector.open_state(handle)` decides what the
detector receives as `state`. Its default calls
`new_conversation_state(agent_id, conversation_id, started_at)`, so simple
detectors can keep their state in a plain object; detectors written for the
engine return the handle.

## 4. Configuration

The engine is configured by `EngineConfig`, a frozen, validated and versioned
dataclass built from a plain mapping:

```python
EngineConfig.from_dict({"version": 1, "detector": {"type": "sensitivity_policy", "params": {}}})
```

Unknown keys are errors, and components are selected by registry name. The
gateway builds this configuration from the existing `detector:` block of
`gateway.yaml`, which is unchanged. When engine parameters beyond the detector
are added, `gateway.yaml` gains an `engine:` section with the same structure.

## 5. Fail-safe and error reporting

The fail-safe lives in `Engine.evaluate`:

- if the detector raises, or returns something other than a `Verdict`, the
  verdict is `ask` with `z = g = NaN` and the reason
  `detector error (<ExceptionType>); routed to human review`;
- it never fails towards `allow`;
- exceptions in `observe_outcome` and `observe_result` are swallowed.

Every such error is passed to the `on_error(phase, detector_name, event)`
hook from inside the `except` block. By default the engine logs it on the
`hitl_engine` logger. The gateway installs its own hook, so the log lines are
the same as before the engine was separated. A failing hook does not affect
the fail-safe.

## 6. Determinism and replay

Because the engine reads time only from `event.timestamp`, uses no
randomness and keeps all state in the store, the same sequence of events
produces the same verdicts live and in replay. `ToolEvent.timestamp` is
required: constructing an event without it is an error, and the gateway
always sets it. The replay tooling (`hitl_engine/replay/`) and the
evaluation metrics (`hitl_engine/metrics/`) build on this property.

## 7. Compatibility shims

`app/detectors/__init__.py`, `app/detectors/base.py` and
`app/detectors/sensitivity_policy.py` re-export the moved names from
`hitl_engine`, so existing imports keep working. New code imports from
`hitl_engine` directly. `app.detectors.build_detector` still defaults
`base_dir` to the current directory; the engine itself never consults the
file system.
