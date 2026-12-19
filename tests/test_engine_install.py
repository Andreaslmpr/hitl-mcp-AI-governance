"""The gateway explains how to install the engine if it is missing."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_missing_engine_gives_install_command():
    # A None entry in sys.modules makes "import hitl_engine" fail as if it
    # were not installed.
    code = "import sys; sys.modules['hitl_engine'] = None; import app"
    proc = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True
    )
    assert proc.returncode != 0
    assert "hitl_engine) is not installed" in proc.stderr
    assert "pip install -r requirements-dev.txt" in proc.stderr


def test_requirements_dev_installs_both_packages():
    lines = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
    entries = [line.strip() for line in lines if line.strip() and not line.startswith("#")]
    assert entries == ["-e ./packages/hitl_engine", "-e .[dev]"]
