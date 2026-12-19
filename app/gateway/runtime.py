"""Gateway runtime: per-call interception logic.

For every ``tools/call`` from the agent the gateway:

1. builds a :class:`ToolEvent` from the *actual* call (tool, arguments,
   downstream server, configured sensitivity, extracted target/volume);
2. asks the decision engine (:class:`hitl_engine.Engine`) for a verdict and
   writes an ``agent_events`` row;
3. acts on the decision —
   * **allow**: forward to the downstream server and return its result verbatim,
   * **ask**: create a human-approval request whose content the gateway
     generates itself (tool, arguments, score, recent steps), wait, and
     forward only if a human approves,
   * **block**: return a structured refusal without forwarding;
4. reports the result (as a digest without raw values) and the outcome to
   the engine and completes the event row, including ``engine_inputs`` (what
   a replay needs) and ``monitor_overhead_ms`` (time spent inside the engine).

The detector's explanation goes into the reviewer's message only.

The gateway talks to the engine only through the ``Engine`` facade, which
also owns the fail-safe (a detector error routes the call to a human).

Refusals are returned as ``isError=True`` results with a small JSON body
(``status`` + ``message``). They deliberately do not include the detector's
score, reason or thresholds, so an adaptive attacker learns as little as
possible about the detector.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import math
import os
import re
import secrets
import time
import uuid
from collections import deque
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from datetime import datetime, timezone
from typing import Any

from mcp import types
from mcp.shared.exceptions import McpError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from hitl_engine import (
    BuildContext,
    ComponentConfig,
    ConfigError,
    Decision,
    Detector,
    Engine,
    EngineConfig,
    EngineConversation,
    Outcome,
    Scope,
    Secret,
    ToolEvent,
    ToolResult,
    Verdict,
    resolve_documents,
)
from hitl_engine.replay import ENGINE_INPUTS_VERSION

from app.approval import ApprovalOutcome, request_human_decision
from app.config import settings
from app.gateway.config import GatewayConfig, GatewayConfigError
from app.gateway.downstream import DownstreamManager, ToolRoute
from app.gateway.event_log import EventLog
from app.gateway.features import extract_target, extract_volume

logger = logging.getLogger(__name__)

#: Sensitivity → hitl_requests.priority (escalation applies to "critical").
PRIORITY_BY_SENSITIVITY = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}

REFUSAL_MESSAGES = {
    Outcome.BLOCKED: "The HITL gateway blocked this call. It was not executed.",
    Outcome.REJECTED: "A human reviewer rejected this call. It was not executed.",
    Outcome.TIMEOUT: "No human reviewer answered in time. The call was not executed.",
}
MAX_ARGS_CHARS_IN_REVIEW = 1500
#: Environment variable holding the HMAC key of the taint signal.
TAINT_KEY_ENV = "HITL_TAINT_KEY"

#: ``_meta`` of the MCP request being handled (set by app/gateway/server.py).
REQUEST_META: ContextVar[Mapping[str, Any] | None] = ContextVar("hitl_request_meta", default=None)
_TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")


def trace_context() -> tuple[str, str, str | None]:
    """``(trace_id, span_id, parent_span_id)`` for one gateway call.

    The trace and parent span come from a W3C ``traceparent`` in the request's
    ``_meta`` if the agent sent one; otherwise a new trace is started.
    """
    meta = REQUEST_META.get() or {}
    match = _TRACEPARENT.match(str(meta.get("traceparent", "")).strip().lower())
    span_id = secrets.token_hex(8)
    if match and set(match.group(1)) != {"0"} and set(match.group(2)) != {"0"}:
        return match.group(1), span_id, match.group(2)
    return secrets.token_hex(16), span_id, None


@dataclass
class CallTrace:
    """What the gateway reported to the engine for one call (for ``engine_inputs``)."""

    tool_fingerprint: str | None = None
    pinned_fingerprint: str | None = None
    result_digest: dict[str, Any] | None = None
    calls: list[str] = field(default_factory=list)
    engine_seconds: float = 0.0

    def engine_inputs(self) -> dict[str, Any]:
        return {
            "version": ENGINE_INPUTS_VERSION,
            "tool_fingerprint": self.tool_fingerprint,
            "pinned_fingerprint": self.pinned_fingerprint,
            "result_digest": self.result_digest,
            "calls": list(self.calls),
        }


def tool_result(result: types.CallToolResult) -> ToolResult:
    """The engine's view of a downstream result (transient: never stored as is)."""
    texts = tuple(
        block.text for block in result.content if isinstance(block, types.TextContent)
    )
    return ToolResult(
        is_error=bool(result.isError),
        text=texts,
        structured=getattr(result, "structuredContent", None),
    )


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


@dataclass(eq=False)
class GatewaySession:
    """State of one agent connection (one MCP session)."""

    agent_id: str
    session_id: str
    started_at: datetime
    engine_conversation: EngineConversation | None = None
    recent: deque = field(default_factory=deque)
    seq: int = 0
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq


def _now() -> datetime:
    return datetime.now(timezone.utc)


def refusal(outcome: Outcome, message: str | None = None) -> types.CallToolResult:
    body = {"status": outcome.value, "message": message or REFUSAL_MESSAGES.get(outcome, "")}
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(body))], isError=True
    )


def _short_json(value: Any, limit: int) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str, indent=1)
    return text if len(text) <= limit else text[: limit - 15] + "\n…[truncated]"


def _fmt(value: float | None) -> str:
    return "n/a" if value is None or not math.isfinite(value) else f"{value:.2f}"


class GatewayRuntime:
    """Everything the gateway needs at run time; shared by all agent sessions."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        detector: Detector | None = None,
        downstream: DownstreamManager | None = None,
    ) -> None:
        self.config = config
        if detector is None:
            self.engine = self._build_engine(config)
        else:
            self.engine = Engine(detector, on_error=self._detector_error)
        self.downstream = downstream or DownstreamManager(config)
        self.events = EventLog(session_factory)
        self._session_factory = session_factory
        self._agent_keys: dict[str, str] = {}  # key -> agent_id
        self.sessions: dict[str, GatewaySession] = {}
        self._load_agent_keys()

    @classmethod
    async def create(
        cls, config: GatewayConfig, *, session_factory: async_sessionmaker[AsyncSession]
    ) -> GatewayRuntime:
        """Build the runtime and connect to all downstream servers."""
        runtime = cls(config, session_factory=session_factory)
        await runtime.downstream.start()
        logger.info(
            "MCP gateway ready: detector=%s, %d tools from %d downstream server(s)",
            runtime.detector.name,
            len(runtime.downstream.tools()),
            len(config.downstream),
        )
        return runtime

    async def aclose(self) -> None:
        await self.downstream.aclose()

    @classmethod
    def _build_engine(cls, config: GatewayConfig) -> Engine:
        """Engine from gateway.yaml: documents loaded, secrets from the environment."""
        base = config.engine_config()

        def load(ref: str) -> Any:
            path = Path(ref)
            path = path if path.is_absolute() else config.base_dir / path
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise GatewayConfigError(f"cannot load engine document {path}: {exc}") from exc

        params = resolve_documents(dict(base.detector.params), load)
        engine_config = EngineConfig(
            version=base.version, detector=ComponentConfig(base.detector.type, params)
        )
        secrets_: dict[str, Secret] = {}
        key = os.environ.get(TAINT_KEY_ENV, "")
        if key:
            secrets_["taint"] = Secret(config.taint_key_id, key.encode("utf-8"))
        try:
            return Engine.from_config(
                engine_config,
                base_dir=config.base_dir,
                on_error=cls._detector_error,
                context=BuildContext(secrets=secrets_),
            )
        except ConfigError as exc:
            hint = f" (set {TAINT_KEY_ENV})" if "secret 'taint'" in str(exc) else ""
            raise GatewayConfigError(f"invalid engine configuration: {exc}{hint}") from exc

    @property
    def detector(self) -> Detector:
        return self.engine.detector

    @staticmethod
    def _detector_error(phase: str, detector_name: str, event: ToolEvent) -> None:
        """Engine error hook: called inside the ``except`` block, so the traceback is logged."""
        if phase == "evaluate":
            logger.exception("Detector %s failed on %s", detector_name, event.tool_name)
        else:
            logger.exception("Detector %s failed in %s", detector_name, phase)

    # ── Agent identity ───────────────────────────────────────────────────────

    def _load_agent_keys(self) -> None:
        for agent in self.config.agents:
            key = os.environ.get(agent.key_env, "")
            if not key:
                raise GatewayConfigError(
                    f"agent '{agent.agent_id}': environment variable {agent.key_env} is not set"
                )
            self._agent_keys[key] = agent.agent_id

    @property
    def requires_agent_key(self) -> bool:
        return bool(self.config.agents)

    def agent_for_key(self, token: str | None) -> str | None:
        if not token:
            return None
        match = None
        for key, agent_id in self._agent_keys.items():  # constant time per key
            if hmac.compare_digest(token.encode("utf-8"), key.encode("utf-8")):
                match = agent_id
        return match

    # ── Sessions ─────────────────────────────────────────────────────────────

    def open_session(self, agent_id: str) -> GatewaySession:
        started = _now()
        session_id = str(uuid.uuid4())
        session = GatewaySession(
            agent_id=agent_id,
            session_id=session_id,
            started_at=started,
            engine_conversation=self.engine.open_conversation(
                Scope(
                    agent_id=agent_id,
                    conversation_id=session_id,
                    started_at=started,
                    tenant_id=self.config.tenant_id,
                )
            ),
            recent=deque(maxlen=self.config.recent_steps),
        )
        self.sessions[session_id] = session
        logger.info("Gateway session %s opened for agent '%s'", session_id, agent_id)
        return session

    def close_session(self, session: GatewaySession) -> None:
        self.sessions.pop(session.session_id, None)
        if session.engine_conversation is not None:
            self.engine.close_conversation(session.engine_conversation)
        logger.info(
            "Gateway session %s closed (agent '%s', %d calls)",
            session.session_id,
            session.agent_id,
            session.seq,
        )

    @property
    def approval_timeout(self) -> float:
        return self.config.approval_timeout_seconds or float(settings.approval_timeout_seconds)

    # ── Tool calls ───────────────────────────────────────────────────────────

    def list_tools(self) -> list[types.Tool]:
        return self.downstream.tools()

    def _engine_conversation(self, session: GatewaySession) -> EngineConversation:
        if session.engine_conversation is None:  # a GatewaySession built outside open_session()
            session.engine_conversation = self.engine.open_conversation(
                Scope(
                    agent_id=session.agent_id,
                    conversation_id=session.session_id,
                    started_at=session.started_at,
                    tenant_id=self.config.tenant_id,
                )
            )
        return session.engine_conversation

    def _evaluate(
        self, event: ToolEvent, session: GatewaySession, trace: CallTrace | None = None
    ) -> Verdict:
        # The engine never raises here: on a detector error it returns "ask".
        started = time.perf_counter()
        try:
            return self.engine.evaluate(self._engine_conversation(session), event)
        finally:
            if trace is not None:
                trace.engine_seconds += time.perf_counter() - started

    async def handle_call(
        self, session: GatewaySession, name: str, arguments: dict[str, Any]
    ) -> types.CallToolResult:
        """Intercept one ``tools/call``. Never raises (except on cancellation)."""
        started = time.perf_counter()
        await self.downstream.recheck_if_due()  # at most every pinning.recheck_minutes
        route = self.downstream.route(name)
        sensitivity = route.sensitivity if route else self.config.default_sensitivity
        current_fp, pinned_fp = self.downstream.fingerprints(name) if route else (None, None)
        trace = CallTrace(tool_fingerprint=current_fp, pinned_fingerprint=pinned_fp)
        trace_id, span_id, parent_span_id = trace_context()

        # Steps 1–2 are serialised per session so seq order == detector order.
        async with session.lock:
            event = ToolEvent(
                agent_id=session.agent_id,
                conversation_id=session.session_id,  # one conversation per SSE connection
                seq=session.next_seq(),
                tool_name=name,
                arguments=arguments,
                sensitivity=sensitivity,
                downstream_server=route.server if route else None,
                target=extract_target(arguments, route.target_arg if route else None),
                volume=extract_volume(arguments, route.volume_arg if route else None),
                tool_fingerprint=current_fp,
                pinned_fingerprint=pinned_fp,
                timestamp=_now(),
            )
            verdict = self._evaluate(event, session, trace)
            row_id = await self.events.record_decision(
                event,
                verdict,
                self.detector.name,
                tenant_id=self.config.tenant_id,
                trace_id=trace_id,
                span_id=span_id,
                parent_span_id=parent_span_id,
                signals=_json_safe(
                    [{"name": v.name, "value": v.value, "details": dict(v.details)}
                     for v in verdict.signals]
                ),
            )
            history = list(session.recent)
            step = {
                "seq": event.seq,
                "tool": name,
                "decision": verdict.decision.value,
                "g": _fmt(verdict.g),
                "outcome": None,
            }
            session.recent.append(step)

        hitl_request_id: str | None = None
        outcome = Outcome.ERROR
        try:
            if route is None:
                outcome = Outcome.ERROR
                result = refusal(Outcome.ERROR, f"Unknown tool: {name!r}")
            elif verdict.decision is Decision.BLOCK:
                outcome, result = Outcome.BLOCKED, refusal(Outcome.BLOCKED)
            elif verdict.decision is Decision.ALLOW:
                outcome, result = await self._forward(route, arguments, Outcome.FORWARDED)
                await self._observe_result(session, event, outcome, result, trace)
            else:
                approval = await self._ask_human(session, event, verdict, route, history, row_id)
                hitl_request_id = approval.request_id
                if approval.approved:
                    outcome, result = await self._forward(route, arguments, Outcome.APPROVED)
                    await self._observe_result(session, event, outcome, result, trace)
                elif approval.rejected:
                    outcome, result = Outcome.REJECTED, refusal(Outcome.REJECTED)
                else:
                    outcome, result = Outcome.TIMEOUT, refusal(Outcome.TIMEOUT)
        except asyncio.CancelledError:
            # The agent went away mid-call; record it, then propagate.
            await asyncio.shield(
                self._finish(
                    session, event, verdict, step, row_id, Outcome.ERROR, started,
                    hitl_request_id, trace,
                )
            )
            raise
        except Exception:
            logger.exception("Gateway failed while handling %s", name)
            outcome, result = Outcome.ERROR, refusal(Outcome.ERROR, "Internal gateway error.")

        await self._finish(
            session, event, verdict, step, row_id, outcome, started, hitl_request_id, trace
        )
        return result

    async def _observe_result(
        self,
        session: GatewaySession,
        event: ToolEvent,
        outcome: Outcome,
        result: types.CallToolResult,
        trace: CallTrace,
    ) -> None:
        """Report every forwarded result to the engine; keep only its digest."""
        if outcome not in (Outcome.FORWARDED, Outcome.APPROVED):
            return  # not executed downstream (transport error): there is no result
        async with session.lock:
            started = time.perf_counter()
            digest = self.engine.observe_result(
                self._engine_conversation(session), event, tool_result(result)
            )
            trace.engine_seconds += time.perf_counter() - started
        trace.result_digest = None if digest is None else _json_safe(digest)
        trace.calls.append("result")

    async def _finish(
        self,
        session: GatewaySession,
        event: ToolEvent,
        verdict: Verdict,
        step: dict[str, Any],
        row_id: int,
        outcome: Outcome,
        started: float,
        hitl_request_id: str | None,
        trace: CallTrace | None = None,
    ) -> None:
        trace = trace or CallTrace()
        step["outcome"] = outcome.value
        async with session.lock:
            # Exceptions in the detector are reported and swallowed by the engine.
            engine_started = time.perf_counter()
            self.engine.observe_outcome(self._engine_conversation(session), event, verdict, outcome)
            trace.engine_seconds += time.perf_counter() - engine_started
        trace.calls.append("outcome")
        fields: dict[str, Any] = {
            "outcome": outcome.value,
            "latency_ms": (time.perf_counter() - started) * 1000.0,
            "monitor_overhead_ms": trace.engine_seconds * 1000.0,
            "engine_inputs": trace.engine_inputs(),
        }
        if hitl_request_id:
            fields["hitl_request_id"] = hitl_request_id
        await self.events.update(row_id, **fields)

    async def _forward(
        self, route: ToolRoute, arguments: dict[str, Any], success: Outcome
    ) -> tuple[Outcome, types.CallToolResult]:
        """Send the call downstream. Tool-level errors (isError) are passed through."""
        try:
            return success, await self.downstream.call(route, arguments)
        except McpError as exc:
            logger.warning("Downstream %s/%s error: %s", route.server, route.downstream_name, exc)
            return Outcome.ERROR, refusal(Outcome.ERROR, f"Downstream error: {exc}")
        except Exception as exc:
            logger.exception("Downstream %s/%s failed", route.server, route.downstream_name)
            return Outcome.ERROR, refusal(
                Outcome.ERROR, f"Downstream server failed ({type(exc).__name__})."
            )

    # ── Ask tier ─────────────────────────────────────────────────────────────

    def review_context(
        self,
        session: GatewaySession,
        event: ToolEvent,
        verdict: Verdict,
        route: ToolRoute,
        history: list[dict[str, Any]],
    ) -> str:
        """Text shown to the human reviewer — generated by the gateway, not the agent."""
        lines = [
            "HITL gateway: an observed tool call needs review.",
            f"Agent: {session.agent_id}   Session: {session.session_id[:8]}   Step: {event.seq}",
            f"Call: {route.server} / {route.exposed_name}   Sensitivity: {event.sensitivity}",
            f"Detector: {self.detector.name}   g = {_fmt(verdict.g)}   z = {_fmt(verdict.z)}",
        ]
        if verdict.reason:
            lines.append(f"Reason: {verdict.reason}")
        if verdict.explanation is not None and verdict.explanation.lines:
            lines.append("Why (detector explanation):")
            lines.extend(f"  {line}" for line in verdict.explanation.lines)
        if event.target or event.volume is not None:
            lines.append(f"Target: {event.target or 'n/a'}   Volume: {_fmt(event.volume)}")
        lines.append("Arguments (supplied by the agent, untrusted):")
        lines.append(_short_json(dict(event.arguments), MAX_ARGS_CHARS_IN_REVIEW))
        if history:
            lines.append(f"Previous {len(history)} step(s) in this session:")
            for h in history:
                lines.append(
                    f"  #{h['seq']} {h['tool']} → {h['decision']} / {h['outcome'] or 'in progress'}"
                    f" (g = {h['g']})"
                )
        else:
            lines.append("This is the first call of the session.")
        return "\n".join(lines)

    async def _ask_human(
        self,
        session: GatewaySession,
        event: ToolEvent,
        verdict: Verdict,
        route: ToolRoute,
        history: list[dict[str, Any]],
        row_id: int,
    ) -> ApprovalOutcome:
        context = self.review_context(session, event, verdict, route, history)
        explanation = list(verdict.explanation.lines) if verdict.explanation else []
        # The transitions the reviewer sees: previous steps, then this call.
        window = [{"seq": h["seq"], "tool": h["tool"]} for h in history]
        window.append({"seq": event.seq, "tool": event.tool_name})
        metadata = {
            "source": "gateway",
            "session_id": session.session_id,
            "seq": event.seq,
            "downstream_server": route.server,
            "tool": route.exposed_name,
            "sensitivity": event.sensitivity,
            "detector": self.detector.name,
            "z": _fmt(verdict.z),
            "g": _fmt(verdict.g),
            "reason": verdict.reason,
            "target": event.target,
            "volume": event.volume,
            "arguments": dict(event.arguments),
            "recent_steps": history,
            "explanation": explanation,
            "event_id": row_id,
            "window": window,
        }
        trusted = {
            "observed_by": "HITL gateway (not declared by the agent)",
            "agent_id": session.agent_id,
            "downstream_server": route.server,
            "tool": route.exposed_name,
            "sensitivity": event.sensitivity,
            "detector": self.detector.name,
            "detector_reason": verdict.reason,
            "detector_explanation": explanation,
            "previous_tools_in_session": [h["tool"] for h in history],
        }

        async def link(record) -> None:  # noqa: ANN001
            await self.events.update(row_id, hitl_request_id=record.id)

        async with self._session_factory() as db:
            return await request_human_decision(
                db,
                timeout=self.approval_timeout,
                close_on_exit=True,
                on_submitted=link,
                agent_id=session.agent_id,
                intent=route.exposed_name,
                priority=PRIORITY_BY_SENSITIVITY.get(event.sensitivity, "medium"),
                context_message=context,
                metadata_payload=metadata,
                trusted_facts=trusted,
                # Tool descriptions come from the downstream server and can be
                # poisoned (MCP tool poisoning), so they are untrusted too.
                untrusted_data={
                    "arguments": dict(event.arguments),
                    "tool_description": (route.tool.description or "")[:300],
                },
            )
