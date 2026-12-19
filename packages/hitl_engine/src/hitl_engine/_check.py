"""Small validation helpers for component parameters (internal).

Components validate their parameters when they are built, so a bad
configuration fails at start-up with a :class:`~hitl_engine.ConfigError`.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from typing import Any

from hitl_engine.config import ConfigError
from hitl_engine.types import SENSITIVITY_LEVELS


def number(value: Any, where: str, *, minimum: float | None = None, strict: bool = False) -> float:
    """A finite real number, optionally ``>= minimum`` (``> minimum`` if *strict*)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ConfigError(f"{where}: expected a finite number, got {value!r}")
    if minimum is not None and (value <= minimum if strict else value < minimum):
        op = ">" if strict else ">="
        raise ConfigError(f"{where}: must be {op} {minimum}, got {value!r}")
    return float(value)


def integer(value: Any, where: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ConfigError(f"{where}: expected an integer >= {minimum}, got {value!r}")
    return value


def names(value: Iterable[Any] | None, where: str) -> frozenset[str]:
    """A set of non-empty strings (tool names, domains, field names)."""
    if value is None:
        return frozenset()
    if isinstance(value, str) or not isinstance(value, Iterable):
        raise ConfigError(f"{where}: expected a list of strings, got {value!r}")
    out = set()
    for item in value:
        if not isinstance(item, str) or not item:
            raise ConfigError(f"{where}: expected non-empty strings, got {item!r}")
        out.add(item)
    return frozenset(out)


def domains(value: Iterable[Any] | None, where: str) -> frozenset[str]:
    return frozenset(d.lower().lstrip(".") for d in names(value, where))


def number_map(
    value: Mapping[str, Any] | None, where: str, *, minimum: float = 0.0
) -> dict[str, float]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"{where}: expected a mapping, got {value!r}")
    return {str(k): number(v, f"{where}.{k}", minimum=minimum) for k, v in value.items()}


def sensitivity_weights(
    value: Mapping[str, Any] | None, defaults: Mapping[str, float], where: str
) -> dict[str, float]:
    merged = dict(defaults)
    merged.update(number_map(value, where))
    unknown = set(merged) - set(SENSITIVITY_LEVELS)
    if unknown:
        raise ConfigError(f"{where}: unknown sensitivity levels {sorted(unknown)}")
    return merged


def choice(value: Any, allowed: Iterable[str], where: str) -> str:
    options = sorted(allowed)
    if value not in options:
        raise ConfigError(f"{where}: expected one of {options}, got {value!r}")
    return str(value)
