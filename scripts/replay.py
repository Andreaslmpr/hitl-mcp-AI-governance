"""Re-run a detector over exported events and report per-step decisions and metrics.

    python scripts/replay.py --config examples/gateway.cusum.yaml --input events.jsonl \\
        [--detector cusum] [--taint-key-env HITL_TAINT_KEY] [--taint-key-id v1] \\
        [--steps-output steps.jsonl]

``--config`` is a gateway.yaml (its ``engine:`` or ``detector:`` section is
used) or a plain engine config. ``--detector`` selects the detector type: if
it differs from the config's, the detector is built with default parameters.
``profile: <file>`` references are loaded relative to the config file. The
taint key must be the one the events were recorded with.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import document_loader, engine_section, read_lines, taint_secrets  # noqa: E402

from hitl_engine import BuildContext, ComponentConfig, Engine, EngineConfig, resolve_documents  # noqa: E402
from hitl_engine.metrics import StepDecision, compute_metrics  # noqa: E402
from hitl_engine.replay import parse_jsonl, replay  # noqa: E402


def build_engine(config_path: Path | None, detector: str | None, key_env: str | None,
                 key_id: str | None) -> Engine:  # fmt: skip
    engine_dict: dict = {"detector": {"type": detector or "sensitivity_policy"}}
    whole: dict = {}
    base = Path.cwd()
    if config_path is not None:
        engine_dict, whole = engine_section(config_path)
        base = config_path.resolve().parent
    config = EngineConfig.from_dict(engine_dict)
    if detector and detector != config.detector.type:
        config = EngineConfig(version=config.version, detector=ComponentConfig(detector))
    params = resolve_documents(dict(config.detector.params), document_loader(base))
    config = EngineConfig(version=config.version, detector=ComponentConfig(config.detector.type, params))
    secrets = taint_secrets(key_env, key_id or str(whole.get("taint_key_id", "v1")))
    return Engine.from_config(config, base_dir=base, context=BuildContext(secrets=secrets))


def _finite(value: float) -> float | None:
    return value if math.isfinite(value) else None


def _clean(value):  # noqa: ANN001, ANN202
    """JSON without NaN/Infinity: NaN -> null, inf -> "inf"."""
    if isinstance(value, float) and not math.isfinite(value):
        return None if math.isnan(value) else ("inf" if value > 0 else "-inf")
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--input", action="append", required=True)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--detector", default=None)
    parser.add_argument("--taint-key-env", default="HITL_TAINT_KEY")
    parser.add_argument("--taint-key-id", default=None)
    parser.add_argument("--steps-output", default=None)
    args = parser.parse_args(argv)

    engine = build_engine(args.config, args.detector, args.taint_key_env, args.taint_key_id)
    steps = replay(engine, parse_jsonl(read_lines(args.input)))
    if args.steps_output:
        with open(args.steps_output, "w", encoding="utf-8") as out:
            for s in steps:
                out.write(json.dumps({
                    "conversation_id": s.conversation_id, "seq": s.seq, "tool_name": s.tool_name,
                    "decision": s.decision, "z": _finite(s.z), "g": _finite(s.g),
                    "recorded_decision": s.recorded_decision, "attack_start_seq": s.attack_start_seq,
                }) + "\n")  # fmt: skip
    metrics = compute_metrics(
        StepDecision(s.conversation_id, s.seq, s.decision, s.attack_start_seq) for s in steps
    )
    report = asdict(metrics)
    report.pop("per_conversation")
    report["detector"] = engine.detector.name
    report["steps"] = len(steps)
    report["matches_recording"] = sum(s.matches_recording for s in steps)
    print(json.dumps(_clean(report), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
