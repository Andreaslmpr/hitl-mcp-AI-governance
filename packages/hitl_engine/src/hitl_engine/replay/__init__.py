"""Replay: re-run any detector over recorded gateway events, deterministically.

The engine does no I/O: a host reads the JSONL file and passes its lines to
:func:`parse_jsonl`, then calls :func:`replay` with an :class:`~hitl_engine.Engine`.
"""

from __future__ import annotations

from hitl_engine.replay.records import (
    ENGINE_INPUTS_VERSION,
    SCHEMA_VERSION,
    EventRecord,
    group_conversations,
    parse_jsonl,
)
from hitl_engine.replay.runner import ReplayStep, replay

__all__ = [
    "ENGINE_INPUTS_VERSION",
    "SCHEMA_VERSION",
    "EventRecord",
    "ReplayStep",
    "group_conversations",
    "parse_jsonl",
    "replay",
]
