"""The registry pattern and the engine configuration."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar

import pytest

from hitl_engine import (
    CONFIG_VERSION,
    ComponentConfig,
    ConfigError,
    EngineConfig,
    Registry,
    UnknownComponentError,
    available_detectors,
    build_detector,
)
from hitl_engine.detectors import DETECTORS, SensitivityPolicyDetector


class Widget:
    name: ClassVar[str] = "widget"

    def __init__(self, size: int = 1) -> None:
        self.size = size


class Gadget:
    name: ClassVar[str] = "gadget"


# ── Registry ──────────────────────────────────────────────────────────────────


def test_registry_lookup_and_create() -> None:
    reg: Registry[Any] = Registry("thing", [Widget])
    reg.add(Gadget)
    assert reg.names() == ["gadget", "widget"]
    assert list(reg) == ["gadget", "widget"]
    assert len(reg) == 2 and "widget" in reg and "nope" not in reg
    assert reg.get("widget") is Widget
    assert reg.create("widget", {"size": 3}).size == 3


def test_registry_unknown_name_message() -> None:
    reg: Registry[Any] = Registry("thing", [Widget])
    with pytest.raises(
        UnknownComponentError, match=r"unknown thing type 'nope'; available: \['widget'\]"
    ):
        reg.get("nope")
    assert issubclass(UnknownComponentError, ValueError)


def test_registry_rejects_duplicates_and_nameless_classes() -> None:
    reg: Registry[Any] = Registry("thing", [Widget])
    reg.add(Widget)  # re-adding the same class is harmless

    class OtherWidget:
        name: ClassVar[str] = "widget"

    class Nameless:
        pass

    with pytest.raises(ValueError, match="duplicate"):
        reg.add(OtherWidget)
    with pytest.raises(TypeError):
        reg.add(Nameless)
    assert reg.add(Nameless, name="explicit") is Nameless


def test_detector_registry() -> None:
    assert DETECTORS.get("sensitivity_policy") is SensitivityPolicyDetector
    assert "sensitivity_policy" in available_detectors()
    det = build_detector("sensitivity_policy", {"policy": {"critical": "ask"}})
    assert isinstance(det, SensitivityPolicyDetector)
    with pytest.raises(ValueError, match="unknown detector type"):
        build_detector("nope")


# ── Config ────────────────────────────────────────────────────────────────────


def test_config_defaults() -> None:
    config = EngineConfig.from_dict()
    assert config == EngineConfig()
    assert config.version == CONFIG_VERSION == 1
    assert config.detector.type == "sensitivity_policy"
    assert dict(config.detector.params) == {}


def test_config_round_trip() -> None:
    data = {"version": 1, "detector": {"type": "x", "params": {"h0": 4, "nested": {"a": 1}}}}
    config = EngineConfig.from_dict(data)
    assert config.to_dict() == data
    assert EngineConfig.from_dict(config.to_dict()) == config


def test_config_params_are_read_only() -> None:
    params: Mapping[str, Any] = ComponentConfig("x", {"a": 1}).params
    with pytest.raises(TypeError):
        params["a"] = 2  # type: ignore[index]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"detectr": {}}, "unknown key"),
        ({"version": 2}, "unsupported version"),
        ({"version": "1"}, "expected an integer"),
        ({"version": True}, "expected an integer"),
        ({"detector": "sensitivity_policy"}, "expected a mapping"),
        ({"detector": {}}, "detector.type"),
        ({"detector": {"type": ""}}, "detector.type"),
        ({"detector": {"type": "x", "params": [1]}}, "detector.params"),
        ({"detector": {"type": "x", "extra": 1}}, "unknown key"),
    ],
)
def test_config_validation(data: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        EngineConfig.from_dict(data)
