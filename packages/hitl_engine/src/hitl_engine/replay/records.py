"""Recorded gateway events (JSONL) and their conversion back to engine inputs.

One JSON object per line; every line carries ``schema_version``. Fields::

    schema_version, event_id, tenant_id, agent_id, conversation_id, seq,
    timestamp (ISO-8601), tool_name, arguments, sensitivity, downstream_server,
    target, volume, detector, decision, z, g, outcome,
    engine_inputs: {version, tool_fingerprint, pinned_fingerprint,
                    result_digest, calls},
    attack_start_seq (optional; set on the lines of attack conversations)

``engine_inputs.calls`` is the order in which the host reported the call's
feedback to the engine after evaluating it (``"result"``, ``"outcome"``).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from hitl_engine.config import ConfigError
from hitl_engine.types import Outcome, ToolEvent

SCHEMA_VERSION = 1
ENGINE_INPUTS_VERSION = 1
CALL_KINDS = ("result", "outcome")


def _parse_time(value: Any, where: str) -> datetime:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: timestamp must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ConfigError(f"{where}: invalid timestamp {value!r}") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@dataclass(frozen=True)
class EventRecord:
    """One recorded call: what the engine saw, decided, and was told afterwards."""

    conversation_id: str
    seq: int
    agent_id: str
    tool_name: str
    arguments: Mapping[str, Any]
    sensitivity: str
    timestamp: datetime
    tenant_id: str = "default"
    downstream_server: str | None = None
    target: str | None = None
    volume: float | None = None
    decision: str | None = None
    outcome: str | None = None
    z: float | None = None
    g: float | None = None
    detector: str | None = None
    event_id: Any = None
    tool_fingerprint: str | None = None
    pinned_fingerprint: str | None = None
    result_digest: Mapping[str, Any] | None = None
    calls: tuple[str, ...] = ()
    attack_start_seq: int | None = None
    extra: Mapping[str, Any] = field(default_factory=dict)

    def to_event(self) -> ToolEvent:
        return ToolEvent(
            agent_id=self.agent_id,
            conversation_id=self.conversation_id,
            seq=self.seq,
            tool_name=self.tool_name,
            arguments=dict(self.arguments),
            sensitivity=self.sensitivity,
            downstream_server=self.downstream_server,
            target=self.target,
            volume=self.volume,
            tool_fingerprint=self.tool_fingerprint,
            pinned_fingerprint=self.pinned_fingerprint,
            timestamp=self.timestamp,
        )

    @property
    def outcome_enum(self) -> Outcome | None:
        return Outcome(self.outcome) if self.outcome else None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], where: str = "record") -> EventRecord:
        if not isinstance(data, Mapping):
            raise ConfigError(f"{where}: expected a JSON object")
        version = data.get("schema_version")
        if version != SCHEMA_VERSION:
            raise ConfigError(
                f"{where}: unsupported schema_version {version!r}; supported: [{SCHEMA_VERSION}]"
            )
        try:
            inputs = data.get("engine_inputs") or {}
            calls = tuple(inputs.get("calls") or ())
            bad = [c for c in calls if c not in CALL_KINDS]
            if bad:
                raise ConfigError(f"{where}: unknown engine_inputs.calls {bad}")
            attack = data.get("attack_start_seq")
            return cls(
                conversation_id=str(data["conversation_id"]),
                seq=int(data["seq"]),
                agent_id=str(data["agent_id"]),
                tool_name=str(data["tool_name"]),
                arguments=dict(data.get("arguments") or {}),
                sensitivity=str(data["sensitivity"]),
                timestamp=_parse_time(data.get("timestamp"), where),
                tenant_id=str(data.get("tenant_id") or "default"),
                downstream_server=data.get("downstream_server"),
                target=data.get("target"),
                volume=None if data.get("volume") is None else float(data["volume"]),
                decision=data.get("decision"),
                outcome=data.get("outcome"),
                z=data.get("z"),
                g=data.get("g"),
                detector=data.get("detector"),
                event_id=data.get("event_id"),
                tool_fingerprint=inputs.get("tool_fingerprint"),
                pinned_fingerprint=inputs.get("pinned_fingerprint"),
                result_digest=inputs.get("result_digest"),
                calls=calls,
                attack_start_seq=None if attack is None else int(attack),
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ConfigError):
                raise
            raise ConfigError(f"{where}: {type(exc).__name__}: {exc}") from None


def parse_jsonl(lines: Iterable[str]) -> list[EventRecord]:
    """Parse JSONL text lines (blank lines are skipped)."""
    records = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except ValueError as exc:
            raise ConfigError(f"line {number}: invalid JSON ({exc})") from None
        records.append(EventRecord.from_dict(data, f"line {number}"))
    return records


def group_conversations(records: Iterable[EventRecord]) -> dict[str, list[EventRecord]]:
    """Records by conversation, each sorted by ``seq``; conversations in order of first event."""
    groups: dict[str, list[EventRecord]] = {}
    for record in sorted(records, key=lambda r: (r.timestamp, r.conversation_id, r.seq)):
        groups.setdefault(record.conversation_id, []).append(record)
    return {cid: sorted(rs, key=lambda r: r.seq) for cid, rs in groups.items()}
