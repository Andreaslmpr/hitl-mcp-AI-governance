"""Build a Markov behavioural profile from benign recorded conversations.

Input: JSONL in the event schema (``scripts/export_events.py`` output, or
``examples/demo_benign_events.py``). Conversations that carry
``attack_start_seq`` are skipped, and so (by default) are conversations in
which a human rejected a call.

    python scripts/build_profile.py --input events.jsonl --output profile.json \\
        [--alpha 1.0] [--state-function tool_resource|tool] \\
        [--internal-domain example.com ...] [--tenant default] [--role support]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import read_lines  # noqa: E402

from hitl_engine.profile import build_markov_profile  # noqa: E402
from hitl_engine.replay import group_conversations, parse_jsonl  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--input", action="append", required=True, help="JSONL file ('-' = stdin)")
    parser.add_argument("--output", required=True)
    parser.add_argument("--alpha", type=float, default=1.0, help="Laplace smoothing (uncalibrated)")
    parser.add_argument("--state-function", choices=["tool_resource", "tool"], default="tool_resource")
    parser.add_argument("--internal-domain", action="append", default=[])
    parser.add_argument("--tenant", default="default")
    parser.add_argument("--role", default=None)
    parser.add_argument("--provenance", action="append", default=[], metavar="KEY=VALUE",
                        help="extra provenance entry stored in the profile")
    parser.add_argument("--keep-rejected", action="store_true",
                        help="also learn from conversations where a human rejected a call")
    args = parser.parse_args(argv)

    records = parse_jsonl(read_lines(args.input))
    groups = group_conversations(r for r in records if r.tenant_id == args.tenant)
    benign = []
    skipped = 0
    for conv in groups.values():
        attack = any(r.attack_start_seq is not None for r in conv)
        rejected = any(r.outcome == "rejected" for r in conv)
        if attack or (rejected and not args.keep_rejected):
            skipped += 1
            continue
        benign.append([r.to_event() for r in conv])
    params = {"internal_domains": args.internal_domain} if args.state_function == "tool_resource" else {}
    profile = build_markov_profile(
        benign,
        alpha=args.alpha,
        state_function={"type": args.state_function, "params": params},
        tenant_id=args.tenant,
        role=args.role,
        provenance={
            "files": [Path(p).name for p in args.input],
            "skipped_conversations": skipped,
            **dict(item.split("=", 1) for item in args.provenance if "=" in item),
        },
    )
    Path(args.output).write_text(json.dumps(profile.to_dict(), indent=1) + "\n", encoding="utf-8")
    meta = profile.provenance
    print(f"profile: {meta['conversations']} conversations, {meta['events']} events, "
          f"{len(profile.vocabulary)} states (skipped {skipped}) -> {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
