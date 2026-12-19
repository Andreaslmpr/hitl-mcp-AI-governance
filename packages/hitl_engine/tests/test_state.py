"""StateStore, state keys and the per-conversation StateHandle."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from hitl_engine import InMemoryStateStore, Scope, StateHandle, StateKey, StateKind, StateStore

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _scope(
    conversation: str = "s1", agent: str = "a", tenant: str = "t", task: str | None = None
) -> Scope:
    return Scope(
        agent_id=agent, conversation_id=conversation, started_at=T0, tenant_id=tenant, task_id=task
    )


def test_keys() -> None:
    assert str(StateKey.conversation("t", "a", "s")) == "t/a/s"
    assert str(StateKey.agent("t", "a")) == "t/a"
    assert str(StateKey.task("t", "k")) == "t/k"
    assert StateKey.conversation("t", "a", "s").kind is StateKind.CONVERSATION
    # Same parts, different kind: different keys.
    assert StateKey.agent("t", "x") != StateKey.task("t", "x")


def test_scope_defaults() -> None:
    scope = Scope(agent_id="a", conversation_id="s", started_at=T0)
    assert scope.tenant_id == "default"
    assert scope.task_key is None


def test_in_memory_store() -> None:
    store = InMemoryStateStore()
    assert isinstance(store, StateStore)
    key = StateKey.agent("t", "a")
    store.get(key)["n"] = 1
    assert store.get(key) == {"n": 1}
    assert key in store and len(store) == 1
    store.delete(key)
    store.delete(key)  # deleting a missing key is not an error
    assert store.get(key) == {}


def test_handle_namespaces() -> None:
    store = InMemoryStateStore()
    first = StateHandle(store, _scope("s1", task="job"))
    second = StateHandle(store, _scope("s2", task="job"))
    first.conversation["x"] = 1
    first.agent["y"] = 2
    first.task["z"] = 3
    assert second.conversation == {}  # own conversation namespace
    assert second.agent == {"y": 2}  # shared across conversations of the agent
    assert second.task == {"z": 3}  # shared across the task tree


def test_handle_is_lazy() -> None:
    store = InMemoryStateStore()
    StateHandle(store, _scope())
    assert len(store) == 0


def test_tenants_are_isolated() -> None:
    store = InMemoryStateStore()
    StateHandle(store, _scope(tenant="t1")).agent["n"] = 1
    assert StateHandle(store, _scope(tenant="t2")).agent == {}


def test_task_without_task_id() -> None:
    with pytest.raises(LookupError, match="no task_id"):
        _ = StateHandle(InMemoryStateStore(), _scope()).task
