"""hitl_engine: decision engine for human-in-the-loop monitoring of LLM agent tool calls.

A pure library (standard library only, no I/O, no wall clock). A host such as
the HITL gateway builds a :class:`ToolEvent` for every intercepted call and
asks the :class:`Engine` for a :class:`Verdict` (allow / ask / block).

Public API
----------
* This module exports what a **host** needs: the facade, configuration,
  value types and state.
* Each first-level subpackage (``detectors``, ``signals``, ``profile``,
  ``accumulators``, ``policy``, ``calibration``, ``learning``, ``explain``)
  exports, in its own ``__all__``, what a **component author** needs: the
  interface and the registry of that category.

Everything else (module files such as ``*/base.py``) is internal.
"""

from __future__ import annotations

from hitl_engine.config import (
    CONFIG_VERSION,
    BuildContext,
    ComponentConfig,
    ConfigError,
    EngineConfig,
    Secret,
    resolve_documents,
)
from hitl_engine.detectors import Detector, available_detectors, build_detector
from hitl_engine.engine import Engine, EngineConversation, ErrorHook
from hitl_engine.policy import three_tier
from hitl_engine.registry import Registry, UnknownComponentError
from hitl_engine.state import (
    DEFAULT_TENANT,
    InMemoryStateStore,
    Scope,
    StateHandle,
    StateKey,
    StateKind,
    StateStore,
)
from hitl_engine.types import (
    SENSITIVITY_LEVELS,
    Decision,
    Explanation,
    Outcome,
    SignalValue,
    ToolEvent,
    ToolResult,
    Verdict,
)

__version__ = "0.1.0"

__all__ = [
    "CONFIG_VERSION",
    "DEFAULT_TENANT",
    "SENSITIVITY_LEVELS",
    "BuildContext",
    "ComponentConfig",
    "ConfigError",
    "Decision",
    "Detector",
    "Engine",
    "EngineConfig",
    "EngineConversation",
    "ErrorHook",
    "Explanation",
    "InMemoryStateStore",
    "Outcome",
    "Registry",
    "Scope",
    "Secret",
    "SignalValue",
    "StateHandle",
    "StateKey",
    "StateKind",
    "StateStore",
    "ToolEvent",
    "ToolResult",
    "UnknownComponentError",
    "Verdict",
    "__version__",
    "available_detectors",
    "build_detector",
    "resolve_documents",
    "three_tier",
]
