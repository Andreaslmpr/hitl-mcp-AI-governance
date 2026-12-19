"""Export ``agent_events`` to JSONL in the replay schema (one call per line).

    python scripts/export_events.py --database governance.db --output events.jsonl \\
        [--attack <conversation_id>:<seq> ...] [--attack-agent <agent_id>:<seq> ...]

``--attack`` marks a conversation as an attack starting at ``seq``
(``attack_start_seq``); ``--attack-agent`` marks every conversation of an agent.
Reads the SQLite file directly (standard library only).
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hitl_engine.replay import SCHEMA_VERSION  # noqa: E402

COLUMNS = (
    "id, session_id, seq, agent_id, tenant_id, downstream_server, tool_name, arguments, "
    "target, volume, sensitivity, detector, z_score, g_value, decision, outcome, "
    "engine_inputs, created_at"
)


def _json(value: Any) -> Any:
    if value is None or isinstance(value, (dict, list)):
        return value
    return json.loads(value)


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace(" ", "T"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.isoformat()


def _marks(values: list[str], option: str) -> dict[str, int]:
    out = {}
    for item in values:
        key, sep, seq = item.rpartition(":")
        if not sep or not key or not seq.isdigit():
            raise SystemExit(f"{option}: expected <id>:<seq>, got {item!r}")
        out[key] = int(seq)
    return out


def export(database: str, attack: dict[str, int], attack_agent: dict[str, int]) -> list[dict[str, Any]]:
    con = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        rows = con.execute(f"SELECT {COLUMNS} FROM agent_events ORDER BY created_at, session_id, seq")
        out = []
        for (event_id, conv, seq, agent, tenant, server, tool, args, target, volume, sens,
             detector, z, g, decision, outcome, inputs, created) in rows:  # fmt: skip
            record: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "event_id": event_id,
                "tenant_id": tenant or "default",
                "agent_id": agent,
                "conversation_id": conv,
                "seq": seq,
                "timestamp": _iso(created),
                "tool_name": tool,
                "arguments": _json(args) or {},
                "sensitivity": sens,
                "downstream_server": server,
                "target": target,
                "volume": volume,
                "detector": detector,
                "decision": decision,
                "z": z,
                "g": g,
                "outcome": outcome,
                "engine_inputs": _json(inputs),
            }
            start = attack.get(conv, attack_agent.get(agent))
            if start is not None:
                record["attack_start_seq"] = start
            out.append(record)
        return out
    finally:
        con.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--database", required=True, help="path of the SQLite file")
    parser.add_argument("--output", default="-")
    parser.add_argument("--attack", action="append", default=[])
    parser.add_argument("--attack-agent", action="append", default=[])
    args = parser.parse_args(argv)
    records = export(args.database, _marks(args.attack, "--attack"),
                     _marks(args.attack_agent, "--attack-agent"))  # fmt: skip
    text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records)
    if args.output == "-":
        sys.stdout.write(text)
    else:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"exported {len(records)} events -> {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
