"""The :class:`Engine` facade: the only entry point a host uses.

The engine owns the detector, the state store and the **fail-safe**: if the
detector raises, or returns something that is not a
:class:`~hitl_engine.types.Verdict`, the call is routed to a human (``ask``)
with ``z`` and ``g`` set to NaN. It never fails towards ``allow``.
Exceptions in the feedback hooks are reported and swallowed.

The engine is synchronous and does no I/O. A host that runs calls
concurrently serialises the calls of one conversation itself (the gateway
holds a lock per connection), so a detector sees each conversation's events
in ``seq`` order.
Errors are reported through ``on_error``; by default they are logged on the
``hitl_engine`` logger, and the host decides where that output goes.
"""

from __future__ import annotations

import contextlib
import logging
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hitl_engine.config import BuildContext, EngineConfig
from hitl_engine.detectors import Detector, build_detector
from hitl_engine.state import InMemoryStateStore, Scope, StateHandle, StateStore
from hitl_engine.types import Decision, Outcome, ToolEvent, ToolResult, Verdict

_logger = logging.getLogger("hitl_engine")
_logger.addHandler(logging.NullHandler())

#: ``on_error(phase, detector_name, event)``, called from inside the ``except``
#: block, so ``logging.exception`` in the hook records the traceback.
#: ``phase`` is ``"evaluate"``, ``"observe_outcome"`` or ``"observe_result"``.
ErrorHook = Callable[[str, str, ToolEvent], None]


def _log_error(phase: str, detector_name: str, event: ToolEvent) -> None:
    if phase == "evaluate":
        _logger.exception("Detector %s failed on %s", detector_name, event.tool_name)
    else:
        _logger.exception("Detector %s failed in %s", detector_name, phase)


def fail_safe_verdict(exc: BaseException) -> Verdict:
    """The verdict used when the detector fails: ask a human, scores unknown."""
    return Verdict(
        Decision.ASK,
        math.nan,
        math.nan,
        f"detector error ({type(exc).__name__}); routed to human review",
    )


@dataclass(eq=False)
class EngineConversation:
    """Engine-side state of one conversation, returned by :meth:`Engine.open_conversation`."""

    scope: Scope
    state: StateHandle
    detector_state: Any


class Engine:
    """Detector + state store + fail-safe, behind one small API."""

    def __init__(
        self,
        detector: Detector,
        store: StateStore | None = None,
        *,
        on_error: ErrorHook | None = None,
    ) -> None:
        self._detector = detector
        self._store: StateStore = store if store is not None else InMemoryStateStore()
        self._on_error: ErrorHook = on_error or _log_error

    @classmethod
    def from_config(
        cls,
        config: EngineConfig,
        *,
        store: StateStore | None = None,
        base_dir: Path | None = None,
        on_error: ErrorHook | None = None,
        context: BuildContext | None = None,
    ) -> Engine:
        """Build the engine described by *config* (components looked up by name).

        ``context`` carries secrets the host read (e.g. the taint key).
        """
        detector = build_detector(
            config.detector.type, config.detector.params, base_dir, context or BuildContext()
        )
        return cls(detector, store, on_error=on_error)

    @property
    def detector(self) -> Detector:
        return self._detector

    @property
    def store(self) -> StateStore:
        return self._store

    # ── Conversations ────────────────────────────────────────────────────────────

    def open_conversation(self, scope: Scope) -> EngineConversation:
        handle = StateHandle(self._store, scope)
        return EngineConversation(scope, handle, self._detector.open_state(handle))

    def close_conversation(self, conversation: EngineConversation) -> None:
        """Drop the conversation's own namespace; agent and task state are kept."""
        self._store.delete(conversation.scope.conversation_key)

    # ── Calls ───────────────────────────────────────────────────────────────

    def evaluate(self, conversation: EngineConversation, event: ToolEvent) -> Verdict:
        """Return the detector's verdict for *event*. Never raises: fails towards ``ask``."""
        try:
            verdict = self._detector.evaluate(event, conversation.detector_state)
            if not isinstance(verdict, Verdict):
                raise TypeError(f"detector returned {type(verdict).__name__}, not Verdict")
            return verdict
        except Exception as exc:
            # Fail towards human review, never towards silent execution.
            self._report("evaluate", event)
            return fail_safe_verdict(exc)

    def observe_outcome(
        self, conversation: EngineConversation, event: ToolEvent, verdict: Verdict, outcome: Outcome
    ) -> None:
        """Report what finally happened to a call. Never raises."""
        try:
            self._detector.observe_outcome(event, verdict, outcome, conversation.detector_state)
        except Exception:
            self._report("observe_outcome", event)

    def observe_result(
        self, conversation: EngineConversation, event: ToolEvent, result: ToolResult
    ) -> Mapping[str, Any] | None:
        """Report what the downstream server returned for a forwarded call. Never raises.

        Returns the detector's digest of the result (JSON-serialisable, no raw
        values) for the host to record, or ``None``.
        """
        try:
            digest = self._detector.observe_result(event, result, conversation.detector_state)
            return None if digest is None else dict(digest)
        except Exception:
            self._report("observe_result", event)
            return None

    def replay_result(
        self, conversation: EngineConversation, event: ToolEvent, digest: Mapping[str, Any]
    ) -> None:
        """Apply a recorded result digest (replay). Never raises."""
        try:
            self._detector.replay_result(event, digest, conversation.detector_state)
        except Exception:
            self._report("replay_result", event)

    def _report(self, phase: str, event: ToolEvent) -> None:
        # A failing error hook must not turn the fail-safe into a failure.
        with contextlib.suppress(Exception):
            self._on_error(phase, self._detector.name, event)
