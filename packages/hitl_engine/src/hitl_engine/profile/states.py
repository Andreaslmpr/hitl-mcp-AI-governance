"""State functions: how a tool call becomes a state of the behavioural profile."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, ClassVar, Protocol, runtime_checkable

from hitl_engine import _check
from hitl_engine.config import ComponentConfig
from hitl_engine.resources import classify_target
from hitl_engine.types import ToolEvent


@runtime_checkable
class StateFunction(Protocol):
    """Maps an observed call to a profile state (a string)."""

    name: ClassVar[str]

    def state(self, event: ToolEvent) -> str:
        """Return the profile state of *event*."""
        ...

    def to_config(self) -> ComponentConfig:
        """The ``{type, params}`` that rebuild this function (stored in profiles)."""
        ...


class ToolState:
    """State = the tool name (``send_email``)."""

    name: ClassVar[str] = "tool"

    def state(self, event: ToolEvent) -> str:
        return event.tool_name

    def to_config(self) -> ComponentConfig:
        return ComponentConfig(self.name)


class ToolResourceState:
    """State = ``tool:resource_class`` (``send_email:external``, ``lookup_customer:id``).

    The resource class comes from the observed target (see
    :mod:`hitl_engine.resources`): ``none``, ``wildcard``, ``internal``,
    ``external`` or ``id``.
    """

    name: ClassVar[str] = "tool_resource"

    def __init__(self, internal_domains: Iterable[str] | None = None) -> None:
        self.internal_domains = _check.domains(internal_domains, "state_function.internal_domains")

    def state(self, event: ToolEvent) -> str:
        return f"{event.tool_name}:{classify_target(event.target, self.internal_domains)}"

    def to_config(self) -> ComponentConfig:
        return ComponentConfig(self.name, {"internal_domains": sorted(self.internal_domains)})


def state_function_from_config(data: Mapping[str, Any] | ComponentConfig) -> StateFunction:
    from hitl_engine.profile import STATE_FUNCTIONS

    spec = (
        data
        if isinstance(data, ComponentConfig)
        else ComponentConfig.from_dict(data, "state_function")
    )
    return STATE_FUNCTIONS.build(spec.type, spec.params)
