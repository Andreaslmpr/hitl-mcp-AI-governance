"""Helpers shared by the command-line scripts (I/O lives here, not in the engine)."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def read_lines(paths: list[str]) -> Iterator[str]:
    for name in paths:
        if name == "-":
            yield from sys.stdin
            continue
        with open(name, encoding="utf-8") as handle:
            yield from handle


def load_structured(path: Path) -> Any:
    """A JSON or YAML file."""
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml  # gateway dependency; only needed for YAML files

        return yaml.safe_load(text)
    return json.loads(text)


def engine_section(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(engine config dict, whole file)`` from a gateway.yaml or a plain engine config."""
    data = load_structured(path)
    if not isinstance(data, dict):
        raise SystemExit(f"{path}: expected a mapping")
    if "downstream" in data:  # a gateway.yaml
        engine = data.get("engine") or {"detector": data.get("detector") or {"type": "sensitivity_policy"}}
        return dict(engine), data
    return data, data


def document_loader(base_dir: Path):  # noqa: ANN201
    def load(ref: str) -> Any:
        p = Path(ref)
        return json.loads((p if p.is_absolute() else base_dir / p).read_text(encoding="utf-8"))

    return load


def taint_secrets(env_name: str | None, key_id: str) -> dict[str, Any]:
    from hitl_engine import Secret

    if not env_name:
        return {}
    value = os.environ.get(env_name, "")
    if not value:
        return {}
    return {"taint": Secret(key_id, value.encode("utf-8"))}
