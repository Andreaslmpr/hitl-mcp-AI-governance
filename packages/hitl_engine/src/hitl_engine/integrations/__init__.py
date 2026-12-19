"""Adapters for hosts other than this repository's gateway (empty for now).

An integration translates a host's own call representation into
:class:`~hitl_engine.ToolEvent` and talks to the engine only through the
:class:`~hitl_engine.Engine` facade, exactly as ``app/gateway`` does. Each
integration lives in its own module and must not add dependencies to the
engine itself.
"""

__all__: list[str] = []
