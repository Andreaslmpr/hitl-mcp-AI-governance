"""The engine is a pure library: standard library only, no I/O, no wall clock.

Static check (AST) of every source file, plus a runtime check that importing
the whole package loads none of the gateway's dependencies.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "hitl_engine"
SOURCES = sorted(SRC.rglob("*.py"))

#: Named explicitly in the design rules; anything outside the stdlib fails anyway.
GATEWAY_PACKAGES = {"fastapi", "starlette", "sqlalchemy", "httpx", "mcp", "app"}

#: Standard-library modules that give access to the clock, randomness, the
#: OS, the network, files or concurrency.
FORBIDDEN_STDLIB = {
    "asyncio", "concurrent", "ctypes", "dbm", "ftplib", "getpass", "glob", "http",
    "imaplib", "importlib", "io", "marshal", "multiprocessing", "os", "pickle",
    "platform", "poplib", "random", "secrets", "select", "selectors", "shelve",
    "shutil", "signal", "smtplib", "socket", "sqlite3", "ssl", "subprocess", "sys",
    "tempfile", "threading", "time", "urllib", "uuid", "webbrowser", "zoneinfo",
}  # fmt: skip

FORBIDDEN_BUILTINS = {
    "open",
    "print",
    "input",
    "eval",
    "exec",
    "compile",
    "__import__",
    "breakpoint",
}

#: Method names that read the clock or touch the file system (datetime.now,
#: Path.cwd, Path.read_text, ...). Path objects themselves are allowed.
FORBIDDEN_METHODS = {
    "now", "utcnow", "today", "cwd", "home", "open", "read_text", "read_bytes",
    "write_text", "write_bytes", "exists", "is_file", "is_dir", "iterdir", "glob",
    "rglob", "mkdir", "unlink", "rmdir", "touch", "rename", "stat", "resolve",
    "expanduser", "chmod", "samefile",
}  # fmt: skip


def _imports(tree: ast.AST) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((node.lineno, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.append((node.lineno, node.module))
    return found


def _violations(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    problems: list[str] = []
    for lineno, module in _imports(tree):
        top = module.split(".")[0]
        if top == "hitl_engine":
            continue
        if top in GATEWAY_PACKAGES:
            problems.append(f"{lineno}: imports gateway dependency {module!r}")
        elif top not in sys.stdlib_module_names:
            problems.append(f"{lineno}: imports non-stdlib module {module!r}")
        elif top in FORBIDDEN_STDLIB:
            problems.append(f"{lineno}: imports {module!r} (clock, randomness, OS or I/O)")
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in FORBIDDEN_BUILTINS:
            problems.append(f"{node.lineno}: calls {func.id}()")
        elif isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_METHODS:
            problems.append(f"{node.lineno}: calls .{func.attr}()")
    return problems


def test_sources_found() -> None:
    assert SRC / "__init__.py" in SOURCES
    assert len(SOURCES) > 10


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(SRC)))
def test_module_is_pure(path: Path) -> None:
    problems = _violations(path)
    assert not problems, f"{path.relative_to(SRC)}:\n  " + "\n  ".join(problems)


def test_checker_catches_violations(tmp_path: Path) -> None:
    bad = tmp_path / "bad.py"
    bad.write_text(
        "import time\n"
        "from mcp import types\n"
        "import numpy\n"
        "from datetime import datetime\n"
        "x = datetime.now()\n"
        "open('f')\n",
        encoding="utf-8",
    )
    problems = "\n".join(_violations(bad))
    for expected in ("'time'", "'mcp'", "'numpy'", ".now()", "open()"):
        assert expected in problems


def test_importing_the_engine_loads_no_gateway_dependency() -> None:
    code = (
        "import pkgutil, importlib, sys, hitl_engine\n"
        "for m in pkgutil.walk_packages(hitl_engine.__path__, 'hitl_engine.'):\n"
        "    importlib.import_module(m.name)\n"
        f"bad = sorted(n for n in sys.modules if n.split('.')[0] in {sorted(GATEWAY_PACKAGES)!r})\n"
        "print(','.join(bad))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    ).stdout.strip()
    assert out == "", f"importing hitl_engine loaded: {out}"
