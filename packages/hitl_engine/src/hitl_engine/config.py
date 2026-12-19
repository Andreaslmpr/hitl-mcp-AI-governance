"""Engine configuration: frozen dataclasses built from a plain ``dict``.

Every engine parameter lives here, never in code. A host passes a mapping
(for the gateway, built from ``gateway.yaml``) to :meth:`EngineConfig.from_dict`,
which validates it and rejects unknown keys, so typos fail at start-up.

Components are selected by name::

    {"version": 1, "detector": {"type": "sensitivity_policy", "params": {}}}

``type`` is looked up in the category's registry and ``params`` go to the
component's constructor. A component that is built from other components
(for example a detector made of signals, an accumulator and a policy) reads
their :class:`ComponentConfig` entries from its own ``params``.

Versioning: ``version`` defaults to :data:`CONFIG_VERSION`. A new optional
section with a default keeps the version; a change that alters the meaning of
an existing key increments it, and :meth:`EngineConfig.from_dict` keeps
accepting every version listed in :data:`SUPPORTED_VERSIONS`.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

CONFIG_VERSION = 1
SUPPORTED_VERSIONS: frozenset[int] = frozenset({1})


class ConfigError(ValueError):
    """The engine configuration is invalid."""


def _frozen(params: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(dict(params))


def _check_keys(data: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {sorted(unknown)}; allowed: {sorted(allowed)}")


@dataclass(frozen=True)
class ComponentConfig:
    """Selects one registered component by name, with its parameters."""

    type: str
    params: Mapping[str, Any] = field(default_factory=lambda: _frozen({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "params", _frozen(self.params))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], where: str = "component") -> ComponentConfig:
        if not isinstance(data, Mapping):
            raise ConfigError(f"{where}: expected a mapping, got {type(data).__name__}")
        _check_keys(data, {"type", "params"}, where)
        type_name = data.get("type")
        if not isinstance(type_name, str) or not type_name:
            raise ConfigError(f"{where}.type: expected a non-empty string")
        params = data.get("params") or {}
        if not isinstance(params, Mapping):
            raise ConfigError(f"{where}.params: expected a mapping, got {type(params).__name__}")
        return cls(type_name, params)

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "params": dict(self.params)}


DEFAULT_DETECTOR = ComponentConfig("sensitivity_policy")


@dataclass(frozen=True)
class EngineConfig:
    """Top-level engine configuration."""

    version: int = CONFIG_VERSION
    detector: ComponentConfig = DEFAULT_DETECTOR

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None = None) -> EngineConfig:
        data = data or {}
        if not isinstance(data, Mapping):
            raise ConfigError(f"engine: expected a mapping, got {type(data).__name__}")
        _check_keys(data, {"version", "detector"}, "engine")
        version = data.get("version", CONFIG_VERSION)
        if isinstance(version, bool) or not isinstance(version, int):
            raise ConfigError("engine.version: expected an integer")
        if version not in SUPPORTED_VERSIONS:
            raise ConfigError(
                f"engine.version: unsupported version {version}; "
                f"supported: {sorted(SUPPORTED_VERSIONS)}"
            )
        detector = (
            ComponentConfig.from_dict(data["detector"], "engine.detector")
            if "detector" in data
            else DEFAULT_DETECTOR
        )
        return cls(version=version, detector=detector)

    def to_dict(self) -> dict[str, Any]:
        return {"version": self.version, "detector": self.detector.to_dict()}


@dataclass(frozen=True)
class Secret:
    """A secret handed to the engine by the host (e.g. the taint HMAC key).

    The engine never reads environment variables; the host does and passes
    secrets through :class:`BuildContext`. ``key_id`` identifies the key
    version so that derived data (hashes) can be tied to it. The value is
    never shown in ``repr``.
    """

    key_id: str
    value: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not self.key_id:
            raise ConfigError("secret: key_id must not be empty")
        if not isinstance(self.value, bytes) or not self.value:
            raise ConfigError(f"secret {self.key_id!r}: value must be non-empty bytes")


@dataclass(frozen=True)
class BuildContext:
    """What components may need at build time besides their own ``params``."""

    secrets: Mapping[str, Secret] = field(default_factory=lambda: _frozen({}))

    def secret(self, name: str) -> Secret:
        try:
            return self.secrets[name]
        except KeyError:
            raise ConfigError(
                f"secret {name!r} is required by the configuration but was not provided"
            ) from None


#: Parameter names whose string value is a reference to a document the host
#: loads (e.g. ``profile: profiles/demo.json``).
DOCUMENT_KEYS: frozenset[str] = frozenset({"profile"})


def resolve_documents(
    params: Any, load: Callable[[str], Any], keys: frozenset[str] = DOCUMENT_KEYS
) -> Any:
    """Replace document references in nested *params* by what ``load(ref)`` returns.

    The engine never reads files. A host (gateway, replay tool) calls this with
    its own loader before building the engine, so a config may say
    ``profile: profiles/demo.json`` and the detector receives the profile itself.
    """
    if isinstance(params, Mapping):
        return {
            k: (load(v) if k in keys and isinstance(v, str) else resolve_documents(v, load, keys))
            for k, v in params.items()
        }
    if isinstance(params, (list, tuple)):
        return [resolve_documents(v, load, keys) for v in params]
    return params
