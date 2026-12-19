"""Generic name → class registry, one instance per component category.

Every category package (``detectors``, ``signals``, ``profile``, …) owns one
:class:`Registry` and lists its classes in its ``__init__.py``. The config
selects a class by name, so a new component is one class plus one entry in
that list, with no ``if``/``else`` anywhere else.

A registered class exposes its registry name as a ``name`` class attribute.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from typing import Any, Generic, TypeVar, cast

from hitl_engine.config import BuildContext

T = TypeVar("T")


class UnknownComponentError(ValueError):
    """Raised when a config names a component that is not registered."""


class Registry(Generic[T]):
    """A mapping from a component's ``name`` to its class."""

    def __init__(self, kind: str, classes: Iterable[type[T]] = ()) -> None:
        self.kind = kind
        self._classes: dict[str, type[T]] = {}
        for cls in classes:
            self.add(cls)

    def add(self, cls: type[T], name: str | None = None) -> type[T]:
        """Register *cls* under *name* (default: ``cls.name``); returns *cls*."""
        key = name if name is not None else getattr(cls, "name", None)
        if not isinstance(key, str) or not key:
            raise TypeError(f"{cls.__qualname__} has no usable 'name' for the {self.kind} registry")
        existing = self._classes.get(key)
        if existing is not None and existing is not cls:
            raise ValueError(f"duplicate {self.kind} name {key!r}")
        self._classes[key] = cls
        return cls

    def get(self, name: str) -> type[T]:
        try:
            return self._classes[name]
        except KeyError:
            raise UnknownComponentError(
                f"unknown {self.kind} type {name!r}; available: {self.names()}"
            ) from None

    def create(self, name: str, params: Mapping[str, Any] | None = None) -> T:
        """Instantiate the class registered under *name* with ``params`` as keyword arguments."""
        return self.get(name)(**dict(params or {}))

    def build(
        self,
        name: str,
        params: Mapping[str, Any] | None = None,
        context: BuildContext | None = None,
    ) -> T:
        """Instantiate a component from config.

        If the class defines ``from_config(params, context)``, that is used
        (for components that need secrets or nested components); otherwise
        the class is called with ``params`` as keyword arguments.
        """
        cls = self.get(name)
        factory = getattr(cls, "from_config", None)
        if factory is not None:
            return cast(T, factory(dict(params or {}), context or BuildContext()))
        return cls(**dict(params or {}))

    def names(self) -> list[str]:
        return sorted(self._classes)

    def __contains__(self, name: object) -> bool:
        return name in self._classes

    def __iter__(self) -> Iterator[str]:
        return iter(self.names())

    def __len__(self) -> int:
        return len(self._classes)

    def __repr__(self) -> str:
        return f"Registry({self.kind!r}, {self.names()})"
