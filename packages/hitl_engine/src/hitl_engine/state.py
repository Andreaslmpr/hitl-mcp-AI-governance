"""All engine state lives behind a :class:`StateStore`.

There are no module-level globals. A store maps a :class:`StateKey` to a
mutable namespace (a ``dict``-like mapping). Three key shapes exist:

====================  ===============================  ======================================
Kind                  Key                              Lifetime / typical use
====================  ===============================  ======================================
``session``           ``tenant/agent/session``         one agent connection; dropped on close
``agent``             ``tenant/agent``                 across sessions of one agent
``task``              ``tenant/task``                  shared by every session of a task tree
====================  ===============================  ======================================

Tenant is part of every key so several customers can share one store, and
``task`` lets a tree of agents share state. :class:`InMemoryStateStore` is the
only implementation today; a shared store (e.g. Redis) implements the same
protocol. Values put into a namespace should therefore be JSON-serialisable.

Detectors reach the store through a :class:`StateHandle`, which exposes the
three namespaces of one session as ``.session``, ``.agent`` and ``.task``.
"""

from __future__ import annotations

from collections.abc import MutableMapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Protocol, runtime_checkable

DEFAULT_TENANT = "default"


class StateKind(str, Enum):
    SESSION = "session"
    AGENT = "agent"
    TASK = "task"


@dataclass(frozen=True)
class StateKey:
    """Address of one namespace in a :class:`StateStore`."""

    kind: StateKind
    parts: tuple[str, ...]

    @classmethod
    def session(cls, tenant_id: str, agent_id: str, session_id: str) -> StateKey:
        return cls(StateKind.SESSION, (tenant_id, agent_id, session_id))

    @classmethod
    def agent(cls, tenant_id: str, agent_id: str) -> StateKey:
        return cls(StateKind.AGENT, (tenant_id, agent_id))

    @classmethod
    def task(cls, tenant_id: str, task_id: str) -> StateKey:
        return cls(StateKind.TASK, (tenant_id, task_id))

    def __str__(self) -> str:
        return "/".join(self.parts)


@runtime_checkable
class StateStore(Protocol):
    """Storage for engine state, addressed by :class:`StateKey`."""

    def get(self, key: StateKey) -> MutableMapping[str, Any]:
        """Return the namespace for *key*, creating an empty one if it does not exist.

        Changes made to the returned mapping are visible to later ``get`` calls
        for the same key.
        """
        ...

    def delete(self, key: StateKey) -> None:
        """Remove the namespace for *key*. Deleting a missing key is not an error."""
        ...


class InMemoryStateStore:
    """A :class:`StateStore` backed by a ``dict``; state ends with the process."""

    def __init__(self) -> None:
        self._data: dict[StateKey, dict[str, Any]] = {}

    def get(self, key: StateKey) -> MutableMapping[str, Any]:
        return self._data.setdefault(key, {})

    def delete(self, key: StateKey) -> None:
        self._data.pop(key, None)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __len__(self) -> int:
        return len(self._data)


@dataclass(frozen=True)
class Scope:
    """Who a session belongs to: the coordinates of its state keys."""

    agent_id: str
    session_id: str
    started_at: datetime
    tenant_id: str = DEFAULT_TENANT
    task_id: str | None = None

    @property
    def session_key(self) -> StateKey:
        return StateKey.session(self.tenant_id, self.agent_id, self.session_id)

    @property
    def agent_key(self) -> StateKey:
        return StateKey.agent(self.tenant_id, self.agent_id)

    @property
    def task_key(self) -> StateKey | None:
        return None if self.task_id is None else StateKey.task(self.tenant_id, self.task_id)


class StateHandle:
    """The three state namespaces of one session, read lazily from a store."""

    def __init__(self, store: StateStore, scope: Scope) -> None:
        self._store = store
        self._scope = scope

    @property
    def scope(self) -> Scope:
        return self._scope

    @property
    def session(self) -> MutableMapping[str, Any]:
        """State of this session only (``tenant/agent/session``)."""
        return self._store.get(self._scope.session_key)

    @property
    def agent(self) -> MutableMapping[str, Any]:
        """State shared by all sessions of this agent (``tenant/agent``)."""
        return self._store.get(self._scope.agent_key)

    @property
    def task(self) -> MutableMapping[str, Any]:
        """State shared by every session of this task tree (``tenant/task``).

        Raises :class:`LookupError` if the session has no ``task_id``.
        """
        key = self._scope.task_key
        if key is None:
            raise LookupError(f"session {self._scope.session_id!r} has no task_id")
        return self._store.get(key)
