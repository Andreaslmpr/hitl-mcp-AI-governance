"""Generate benign demo-agent conversations as event JSONL (for building a profile).

The conversations are the same synthetic support workflows that
``demo_agent.py --scenario benign`` sends through the gateway; target and
volume are extracted exactly as the gateway does, using the tool hints of the
given gateway.yaml. Seeded, so the output is reproducible:

    python examples/demo_benign_events.py --config examples/gateway.cusum.yaml \\
        --sessions 300 --seed 7 --output /tmp/benign.jsonl
    python scripts/build_profile.py --input /tmp/benign.jsonl \\
        --internal-domain example.com --role demo-support \\
        --provenance generator=examples/demo_benign_events.py \\
        --provenance sessions=300 --provenance seed=7 \\
        --output examples/profiles/demo_profile.json

The same profile can be built from a live run instead: run the gateway,
``demo_agent.py --scenario benign``, then ``scripts/export_events.py``.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from demo_agent import benign_session  # noqa: E402

from app.gateway.config import load_gateway_config  # noqa: E402
from app.gateway.features import extract_target, extract_volume  # noqa: E402
from hitl_engine.replay import SCHEMA_VERSION  # noqa: E402

START = datetime(2026, 1, 1, tzinfo=UTC)


def records(config_path: Path, sessions: int, seed: int, agent_id: str):  # noqa: ANN201
    config = load_gateway_config(config_path)
    server = config.downstream[0]
    rng = random.Random(seed)
    for n in range(sessions):
        conv = f"benign-{seed}-{n:04d}"
        for seq, (tool, args) in enumerate(benign_session(rng), start=1):
            policy = server.tools.get(tool)
            yield {
                "schema_version": SCHEMA_VERSION,
                "tenant_id": config.tenant_id,
                "agent_id": agent_id,
                "conversation_id": conv,
                "seq": seq,
                "timestamp": (START + timedelta(minutes=n, seconds=seq)).isoformat(),
                "tool_name": tool,
                "arguments": args,
                "sensitivity": (policy.sensitivity if policy else None)
                or server.default_sensitivity
                or config.default_sensitivity,
                "downstream_server": server.name,
                "target": extract_target(args, policy.target_arg if policy else None),
                "volume": extract_volume(args, policy.volume_arg if policy else None),
                "outcome": "forwarded",
            }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--config", type=Path, default=HERE / "gateway.cusum.yaml")
    parser.add_argument("--sessions", type=int, default=300)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--agent-id", default="demo-agent")
    parser.add_argument("--output", default="-")
    args = parser.parse_args()
    lines = "".join(
        json.dumps(r) + "\n" for r in records(args.config, args.sessions, args.seed, args.agent_id)
    )
    if args.output == "-":
        sys.stdout.write(lines)
    else:
        Path(args.output).write_text(lines, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
