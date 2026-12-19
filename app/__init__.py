"""HITL: MCP gateway with human-in-the-loop enforcement.

The gateway needs the decision engine (``packages/hitl_engine``), which is
installed from this repository, not from PyPI. Fail early with the install
command instead of an obscure ImportError deep inside the gateway.
"""

try:
    import hitl_engine  # noqa: F401
except ModuleNotFoundError as exc:  # pragma: no cover - exercised in a subprocess test
    if exc.name != "hitl_engine":
        raise
    raise ModuleNotFoundError(
        "The HITL decision engine (hitl_engine) is not installed. "
        "From the repository root, run:\n"
        "    pip install -r requirements-dev.txt\n"
        "or, equivalently:\n"
        '    pip install -e packages/hitl_engine -e ".[dev]"',
        name="hitl_engine",
    ) from exc
