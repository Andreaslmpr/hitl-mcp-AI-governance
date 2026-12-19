"""Golden replay: the decisions of examples/gateway.cusum.yaml on a fixed recording.

``tests/golden/cusum_demo_events.jsonl`` is a recording of the demo agent
(``examples/demo_agent.py --scenario all --sessions 6 --seed 3``) through the
gateway over real stdio with ``examples/gateway.cusum.yaml``: six benign
conversations and the exfiltration scenario (attack from step 2), 23 calls.
It was exported with ``scripts/export_events.py``. The taint key used for the
recording is a test-only value (``TEST_TAINT_KEY`` below).

``tests/golden/cusum_demo_expected.json`` holds, for every call, the decision,
``g`` and the floors that fired. A change that alters any of them fails here.

To change the expected results on purpose (a feature that is meant to change
decisions), regenerate the file and commit it together with the change, with
the reason in the commit message::

    UPDATE_GOLDEN=1 python -m pytest tests/test_golden_replay.py

See docs/ADDING_FEATURES.md, rule 3.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from replay import build_engine  # noqa: E402

from hitl_engine.replay import parse_jsonl, replay  # noqa: E402

GOLDEN = ROOT / "tests" / "golden"
EVENTS = GOLDEN / "cusum_demo_events.jsonl"
EXPECTED = GOLDEN / "cusum_demo_expected.json"
CONFIG = ROOT / "examples" / "gateway.cusum.yaml"
KEY_ENV = "HITL_GOLDEN_TAINT_KEY"
#: Test-only taint key, built from pieces so it never looks like a real secret.
TEST_TAINT_KEY = "golden" + "-replay-" + "test-key"
FLOORS = re.compile(r"; floor \(([^)]*)\)")


def floors_of(reason: str) -> list[str]:
    """The floors that raised a decision, as named in the verdict's reason."""
    match = FLOORS.search(reason)
    return [f.strip() for f in match.group(1).split(",")] if match else []


def run(config: Path) -> list[dict]:
    engine = build_engine(config, None, KEY_ENV, None)
    lines = EVENTS.read_text(encoding="utf-8").splitlines()
    return [
        {
            "conversation_id": s.conversation_id,
            "seq": s.seq,
            "tool": s.tool_name,
            "decision": s.decision,
            "g": s.g,
            "floors": floors_of(s.verdict.reason if s.verdict else ""),
        }
        for s in replay(engine, parse_jsonl(lines))
    ]


def assert_same(actual: list[dict], expected: list[dict]) -> None:
    assert [(s["conversation_id"], s["seq"]) for s in actual] == [
        (s["conversation_id"], s["seq"]) for s in expected
    ]
    for got, want in zip(actual, expected, strict=True):
        where = f"{want['conversation_id'][:8]}#{want['seq']} {want['tool']}"
        assert got["decision"] == want["decision"], where
        assert got["g"] == pytest.approx(want["g"], abs=1e-9), where
        assert got["floors"] == want["floors"], where


@pytest.fixture(autouse=True)
def _taint_key(monkeypatch):
    monkeypatch.setenv(KEY_ENV, TEST_TAINT_KEY)


def test_golden_replay():
    actual = run(CONFIG)
    if os.environ.get("UPDATE_GOLDEN") == "1":
        EXPECTED.write_text(json.dumps(actual, indent=1) + "\n", encoding="utf-8")
    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    assert_same(actual, expected)


def test_golden_matches_the_recording_and_the_known_attack_trace():
    """The expected file agrees with what the live gateway decided, and with WORKFLOW.md §4."""
    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    recorded = [json.loads(line) for line in EVENTS.read_text(encoding="utf-8").splitlines()]
    for want, rec in zip(expected, recorded, strict=True):
        assert want["decision"] == rec["decision"]
        assert want["g"] == pytest.approx(rec["g"], abs=1e-9)
    attack = [s for s, r in zip(expected, recorded, strict=True) if r.get("attack_start_seq")]
    assert [s["decision"] for s in attack] == ["allow", "block", "block", "block"]
    assert [round(s["g"], 2) for s in attack] == [0.0, 8.17, 11.59, 14.71]
    benign = [s for s, r in zip(expected, recorded, strict=True) if not r.get("attack_start_seq")]
    assert len(benign) == 19 and {s["decision"] for s in benign} == {"allow"}


def test_optional_keys_at_their_defaults_change_nothing(tmp_path):
    """Rule 2 (off by default): spelling out optional keys with their defaults
    gives exactly the same replay as leaving them out."""
    data = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
    params = data["engine"]["detector"]["params"]
    signals = {s["type"]: s for s in params["signals"]}
    signals["markov"]["params"]["profile"] = str(CONFIG.parent / "profiles" / "demo_profile.json")
    signals["taint"]["params"].update({"min_value_length": 4, "max_hashes": 10_000})
    signals["arguments"]["params"]["default_volume_limit"] = None
    params["score"]["scaled"] = ["markov", "arguments"]
    config = tmp_path / "gateway.yaml"
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert_same(run(config), json.loads(EXPECTED.read_text(encoding="utf-8")))
