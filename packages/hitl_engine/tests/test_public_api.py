"""The public API is exactly what the package ``__init__`` files export.

Changing it is a deliberate act: update the expected sets below together with
the engine README.
"""

from __future__ import annotations

import importlib
import inspect
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import hitl_engine
from hitl_engine import Registry

HOST_API = {
    "CONFIG_VERSION", "DEFAULT_TENANT", "SENSITIVITY_LEVELS", "BuildContext", "ComponentConfig",
    "ConfigError", "Decision", "Detector", "Engine", "EngineConfig", "EngineConversation",
    "ErrorHook", "Explanation", "InMemoryStateStore", "Outcome", "Registry", "Scope", "Secret",
    "SignalValue", "StateHandle", "StateKey", "StateKind", "StateStore", "ToolEvent", "ToolResult",
    "UnknownComponentError", "Verdict", "__version__", "available_detectors",
    "build_detector", "resolve_documents", "three_tier",
}  # fmt: skip

#: subpackage → (registries, interfaces, other exports)
CATEGORIES: dict[str, tuple[set[str], set[str], set[str]]] = {
    "signals": (
        {"SIGNALS"},
        {"Signal", "ResultObserver"},
        {
            "SignalValue",
            "ArgumentsSignal",
            "MarkovSignal",
            "TaintSignal",
            "ToolPinningSignal",
            "WeightedScore",
            "tool_fingerprint",
        },
    ),
    "profile": (
        {"PROFILES", "STATE_FUNCTIONS"},
        {"Profile", "StateFunction"},
        {"START", "UNK", "MarkovProfile", "ToolResourceState", "ToolState", "build_markov_profile"},
    ),
    "accumulators": ({"ACCUMULATORS"}, {"Accumulator"}, {"RESET_MODES", "Cusum"}),
    "policy": (
        {"POLICIES"},
        {"Policy"},
        {"PolicyResult", "Thresholds", "ThreeTierPolicy", "three_tier"},
    ),
    "detectors": (
        {"DETECTORS"},
        set(),
        {
            "Detector",
            "SensitivityPolicyDetector",
            "CusumDetector",
            "StaticRuleDetector",
            "TrustScoreDetector",
            "available_detectors",
            "build_detector",
        },
    ),
    "calibration": ({"CALIBRATORS"}, {"Calibrator"}, set()),
    "learning": (
        {"LABEL_POLICIES", "RETRAIN_DECIDERS", "PROFILE_UPDATERS"},
        {"LabelPolicy", "RetrainDecider", "ProfileUpdater"},
        {"Label", "LabelKind"},
    ),
    "explain": ({"EXPLAINERS"}, {"Explainer"}, {"Explanation", "SignalExplainer"}),
}
EMPTY_PACKAGES = ("integrations",)

#: Packages without a registry or interface: their exact exports.
PLAIN_PACKAGES: dict[str, set[str]] = {
    "replay": {
        "ENGINE_INPUTS_VERSION",
        "SCHEMA_VERSION",
        "EventRecord",
        "ReplayStep",
        "group_conversations",
        "parse_jsonl",
        "replay",
    },
    "metrics": {"ALARMS", "ConversationResult", "Metrics", "StepDecision", "compute_metrics"},
}


def _module(name: str) -> ModuleType:
    return importlib.import_module(f"hitl_engine.{name}")


def test_host_api() -> None:
    assert set(hitl_engine.__all__) == HOST_API
    for name in HOST_API:
        assert hasattr(hitl_engine, name), name


@pytest.mark.parametrize("package", sorted(CATEGORIES))
def test_category_api(package: str) -> None:
    registries, interfaces, others = CATEGORIES[package]
    module = _module(package)
    assert set(module.__all__) == registries | interfaces | others
    for name in registries:
        assert isinstance(getattr(module, name), Registry)
    for name in interfaces:
        assert getattr(getattr(module, name), "_is_protocol", False), f"{name} is not a Protocol"


@pytest.mark.parametrize("package", sorted(PLAIN_PACKAGES))
def test_plain_package_api(package: str) -> None:
    assert set(_module(package).__all__) == PLAIN_PACKAGES[package]


@pytest.mark.parametrize("package", EMPTY_PACKAGES)
def test_planned_packages_are_empty(package: str) -> None:
    module = _module(package)
    assert module.__all__ == []
    assert module.__doc__


def test_interfaces_have_no_implementation() -> None:
    """Protocol methods are signatures with a docstring and ``...`` only."""
    for package, (_registries, interfaces, _others) in CATEGORIES.items():
        for name in interfaces:
            proto = getattr(_module(package), name)
            for attr, member in vars(proto).items():
                func: Any = member.__func__ if isinstance(member, classmethod) else member
                if attr.startswith("_") or not inspect.isfunction(func):
                    continue
                body = inspect.getsource(func).split('"""')[-1].strip()
                assert body == "...", f"{package}.{name}.{attr} has an implementation"


def test_detector_contract_is_backward_compatible() -> None:
    class OnlyEvaluate(hitl_engine.Detector):
        name = "only_evaluate"

        def evaluate(self, event: hitl_engine.ToolEvent, state: Any) -> hitl_engine.Verdict:
            return hitl_engine.Verdict(hitl_engine.Decision.ALLOW)

    assert inspect.isabstract(hitl_engine.Detector)
    detector = OnlyEvaluate()  # a subclass implementing only evaluate() is complete
    for hook in ("new_conversation_state", "open_state", "observe_outcome", "observe_result"):
        assert callable(getattr(detector, hook))


def test_package_is_typed() -> None:
    assert (Path(hitl_engine.__file__).parent / "py.typed").is_file()
