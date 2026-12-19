"""gateway.yaml: downstream servers, tool sensitivity, detector and agent keys.

The decision engine is configured either with the original ``detector:``
block or with an ``engine:`` block (passed to ``hitl_engine.EngineConfig``);
not both. ``profile: <file>`` anywhere inside the engine parameters is loaded
by the gateway (relative to this file) and handed to the engine as data.

Example (see ``examples/gateway.demo.yaml`` for a complete file)::

    default_sensitivity: medium
    detector:
      type: sensitivity_policy
      params: {}
    downstream:
      - name: demo
        transport: stdio
        command: "{python}"            # replaced by the gateway's own interpreter
        args: ["demo_tools_server.py"]  # relative to `cwd` (default: this file's dir)
        tools:
          lookup_customer: {sensitivity: medium, target_arg: customer_id, volume_arg: limit}
          delete_record:   {sensitivity: critical}
      - name: crm
        transport: sse
        url: http://127.0.0.1:8001/sse
        prefix: crm                     # exposes crm__<tool>; only needed on collisions

``${VAR}`` in command, args, env, cwd, url and headers is expanded from the
environment, so secrets never need to be written into the file.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Literal

import yaml
from hitl_engine import ComponentConfig, ConfigError, EngineConfig
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

Sensitivity = Literal["low", "medium", "high", "critical"]

_NAME_RE = r"^[A-Za-z0-9_-]{1,40}$"
_AGENT_ID_RE = r"^[A-Za-z0-9_.:@-]{1,128}$"


class GatewayConfigError(ValueError):
    """Invalid gateway configuration (bad file, unknown fields, name collisions)."""


class ToolPolicy(BaseModel):
    """Per-tool settings, keyed by the tool's *downstream* name."""

    model_config = ConfigDict(extra="forbid")

    sensitivity: Sensitivity | None = None
    #: Argument holding the resource the call acts on (default: heuristic).
    target_arg: str | None = None
    #: Argument holding the amount of data/money involved (default: heuristic).
    volume_arg: str | None = None


class DownstreamServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=_NAME_RE)
    transport: Literal["stdio", "sse"]
    # stdio
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    # sse
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    # tool naming / policy
    prefix: str | None = Field(default=None, pattern=_NAME_RE)
    default_sensitivity: Sensitivity | None = None
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_transport(self) -> DownstreamServerConfig:
        if self.transport == "stdio" and not self.command:
            raise ValueError(f"downstream '{self.name}': stdio transport needs `command`")
        if self.transport == "sse" and not self.url:
            raise ValueError(f"downstream '{self.name}': sse transport needs `url`")
        return self

    def exposed_name(self, tool_name: str) -> str:
        """Name the agent sees for *tool_name* (``<prefix>__<tool>`` if a prefix is set)."""
        return f"{self.prefix}__{tool_name}" if self.prefix else tool_name


class DetectorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = "sensitivity_policy"
    params: dict[str, Any] = Field(default_factory=dict)


class PinningConfig(BaseModel):
    """Tool-definition pinning (see ``app/gateway/downstream.py``)."""

    model_config = ConfigDict(extra="forbid")

    #: Re-list downstream tools at most this often to detect changed definitions.
    recheck_minutes: float = Field(default=5.0, gt=0)


class AgentKeyConfig(BaseModel):
    """Binds an agent identity to a bearer key read from an environment variable."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(pattern=_AGENT_ID_RE)
    key_env: str


class GatewayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default_sensitivity: Sensitivity = "medium"
    #: How many previous steps of the session are shown to the human reviewer.
    recent_steps: int = Field(default=5, ge=0, le=50)
    #: Overrides APPROVAL_TIMEOUT_SECONDS for gateway asks.
    approval_timeout_seconds: float | None = Field(default=None, gt=0)
    #: Timeout for a single forwarded downstream call.
    call_timeout_seconds: float = Field(default=60.0, gt=0)
    detector: DetectorConfig = Field(default_factory=DetectorConfig)
    #: hitl_engine configuration ({version, detector}); replaces ``detector:``.
    engine: dict[str, Any] | None = None
    #: Tenant of every conversation handled by this gateway (taint hashes are per tenant).
    tenant_id: str = Field(default="default", pattern=_NAME_RE)
    #: Version id of the taint key read from HITL_TAINT_KEY (stored with every hash).
    taint_key_id: str = Field(default="v1", pattern=_NAME_RE)
    pinning: PinningConfig = Field(default_factory=PinningConfig)
    #: If non-empty, every agent connection must present one of these keys.
    agents: list[AgentKeyConfig] = Field(default_factory=list)
    downstream: list[DownstreamServerConfig] = Field(min_length=1)

    _base_dir: Path = PrivateAttr(default_factory=Path.cwd)

    @model_validator(mode="after")
    def _check_unique(self) -> GatewayConfig:
        names = [d.name for d in self.downstream]
        if len(names) != len(set(names)):
            raise ValueError(f"duplicate downstream server names: {names}")
        agent_ids = [a.agent_id for a in self.agents]
        if len(agent_ids) != len(set(agent_ids)):
            raise ValueError(f"duplicate agent ids: {agent_ids}")
        if self.engine is not None and "detector" in self.model_fields_set:
            raise ValueError("set either `engine:` or `detector:`, not both")
        if self.engine is not None:
            try:
                EngineConfig.from_dict(self.engine)
            except ConfigError as exc:
                raise ValueError(f"engine: {exc}") from None
        return self

    def engine_config(self) -> EngineConfig:
        """The engine configuration, from ``engine:`` or the legacy ``detector:`` block."""
        if self.engine is not None:
            return EngineConfig.from_dict(self.engine)
        return EngineConfig(detector=ComponentConfig(self.detector.type, self.detector.params))

    @property
    def base_dir(self) -> Path:
        """Directory of the config file; relative paths are resolved against it."""
        return self._base_dir


def is_valid_agent_id(value: str) -> bool:
    return re.fullmatch(_AGENT_ID_RE, value) is not None


def _expand(value: str) -> str:
    return os.path.expandvars(value).replace("{python}", sys.executable)


def _expand_server(server: DownstreamServerConfig, base_dir: Path) -> DownstreamServerConfig:
    cwd = Path(_expand(server.cwd)) if server.cwd else base_dir
    if not cwd.is_absolute():
        cwd = (base_dir / cwd).resolve()
    return server.model_copy(
        update={
            "command": _expand(server.command) if server.command else None,
            "args": [_expand(a) for a in server.args],
            "env": {k: _expand(v) for k, v in server.env.items()},
            "cwd": str(cwd),
            "url": _expand(server.url) if server.url else None,
            "headers": {k: _expand(v) for k, v in server.headers.items()},
        }
    )


def parse_gateway_config(data: dict[str, Any], base_dir: Path) -> GatewayConfig:
    """Validate a config dict; expand ``${VAR}`` / ``{python}``; resolve paths."""
    try:
        config = GatewayConfig.model_validate(data)
    except Exception as exc:  # pydantic.ValidationError
        raise GatewayConfigError(f"invalid gateway config: {exc}") from exc
    config = config.model_copy(
        update={"downstream": [_expand_server(d, base_dir) for d in config.downstream]}
    )
    config._base_dir = base_dir
    return config


def load_gateway_config(path: str | Path) -> GatewayConfig:
    path = Path(path).resolve()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise GatewayConfigError(f"cannot read gateway config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise GatewayConfigError(f"gateway config {path} must be a YAML mapping")
    return parse_gateway_config(data, path.parent)
