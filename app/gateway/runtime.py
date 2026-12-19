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
4. reports the outcome to the engine and completes the event row.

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
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from mcp import types
from mcp.shared.exceptions import McpError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from hitl_engine import (
    ComponentConfig,
    Decision,
    Detector,
    Engine,
    EngineConfig,
    EngineConversation,
    Outcome,
    Scope,
    ToolEvent,
    Verdict,
)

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
            engine_config = EngineConfig(
                detector=ComponentConfig(config.detector.type, config.detector.params)
            )
            self.engine = Engine.from_config(
                engine_config, base_dir=config.base_dir, on_error=self._detector_error
            )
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
                Scope(agent_id=agent_id, conversation_id=session_id, started_at=started)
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
                )
            )
        return session.engine_conversation

    def _evaluate(self, event: ToolEvent, session: GatewaySession) -> Verdict:
        # The engine never raises here: on a detector error it returns "ask".
        return self.engine.evaluate(self._engine_conversation(session), event)

    async def handle_call(
        self, session: GatewaySession, name: str, arguments: dict[str, Any]
    ) -> types.CallToolResult:
        """Intercept one ``tools/call``. Never raises (except on cancellation)."""
        started = time.perf_counter()
        route = self.downstream.route(name)
        sensitivity = route.sensitivity if route else self.config.default_sensitivity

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
                timestamp=_now(),
            )
            verdict = self._evaluate(event, session)
            row_id = await self.events.record_decision(event, verdict, self.detector.name)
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
            else:
                approval = await self._ask_human(session, event, verdict, route, history, row_id)
                hitl_request_id = approval.request_id
                if approval.approved:
                    outcome, result = await self._forward(route, arguments, Outcome.APPROVED)
                elif approval.rejected:
                    outcome, result = Outcome.REJECTED, refusal(Outcome.REJECTED)
                else:
                    outcome, result = Outcome.TIMEOUT, refusal(Outcome.TIMEOUT)
        except asyncio.CancelledError:
            # The agent went away mid-call; record it, then propagate.
            await asyncio.shield(
                self._finish(session, event, verdict, step, row_id, Outcome.ERROR, started, hitl_request_id)
            )
            raise
        except Exception:
            logger.exception("Gateway failed while handling %s", name)
            outcome, result = Outcome.ERROR, refusal(Outcome.ERROR, "Internal gateway error.")

        await self._finish(session, event, verdict, step, row_id, outcome, started, hitl_request_id)
        return result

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
    ) -> None:
        step["outcome"] = outcome.value
        async with session.lock:
            # Exceptions in the detector are reported and swallowed by the engine.
            self.engine.observe_outcome(self._engine_conversation(session), event, verdict, outcome)
        fields: dict[str, Any] = {
            "outcome": outcome.value,
            "latency_ms": (time.perf_counter() - started) * 1000.0,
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
        }
        trusted = {
            "observed_by": "HITL gateway (not declared by the agent)",
            "agent_id": session.agent_id,
            "downstream_server": route.server,
            "tool": route.exposed_name,
            "sensitivity": event.sensitivity,
            "detector": self.detector.name,
            "detector_reason": verdict.reason,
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
