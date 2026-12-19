"""Detector interface (moved from ``app/detectors/base.py``).

A detector sees one :class:`~hitl_engine.types.ToolEvent` at a time, built by
the host from the call it actually intercepted, together with per-conversation
state, and returns a :class:`~hitl_engine.types.Verdict` ``(decision, z, g)``:

* ``z``: the per-step anomaly score (0 for detectors that do not score),
* ``g``: the accumulated statistic the decision thresholds apply to,
* ``decision``: ``allow`` / ``ask`` / ``block``.

Design rules
------------
* **Observed data only.** ``ToolEvent`` has no field for anything the agent
  says about itself.
* **Pure and synchronous.** No I/O, no wall clock: time comes from
  ``event.timestamp``. The same detector therefore produces the same verdicts
  live and when a recorded conversation is replayed.
* **Feedback through** :meth:`Detector.observe_outcome` (what finally happened
  to the call, including human decisions) and :meth:`Detector.observe_result`
  (what the downstream server returned).

Results and replay
------------------
Raw tool results are never stored. :meth:`Detector.observe_result` turns a
result into a JSON-serialisable **digest** (:meth:`Detector.digest_result`:
for example keyed hashes and flags) and applies it
(:meth:`Detector.replay_result`). The host stores the digest; a replay feeds
the stored digest to :meth:`Detector.replay_result`. Live and replay therefore
run the same code after the digest is taken.

State
-----
At conversation start the engine calls :meth:`Detector.open_state` with a
:class:`~hitl_engine.state.StateHandle`; whatever it returns is the ``state``
argument of every later call for that conversation. Detectors written for the
engine return the handle itself and keep their data in its ``.conversation``,
``.agent`` and ``.task`` namespaces. The default delegates to
:meth:`Detector.new_conversation_state`, so detectors written against the earlier
contract keep working unchanged.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar

from hitl_engine.config import BuildContext
from hitl_engine.state import StateHandle
from hitl_engine.types import Outcome, ToolEvent, ToolResult, Verdict


class Detector(ABC):
    """Base class for all detectors. Subclasses set ``name`` and implement ``evaluate``."""

    #: Identifier used in the config (``detector.type``) and in ``agent_events.detector``.
    name: ClassVar[str] = "detector"

    def open_state(self, handle: StateHandle) -> Any:
        """Return the state object for a new conversation (see the module docstring)."""
        scope = handle.scope
        return self.new_conversation_state(scope.agent_id, scope.conversation_id, scope.started_at)

    def new_conversation_state(
        self, agent_id: str, conversation_id: str, started_at: datetime
    ) -> Any:
        """Return fresh mutable state for a new agent connection (default: none)."""
        return None

    @abstractmethod
    def evaluate(self, event: ToolEvent, state: Any) -> Verdict:
        """Score *event* and decide. May mutate *state*."""

    def observe_outcome(
        self, event: ToolEvent, verdict: Verdict, outcome: Outcome, state: Any
    ) -> None:
        """Called once the call has finished. Default: ignore."""
        return None

    def observe_result(
        self, event: ToolEvent, result: ToolResult, state: Any
    ) -> Mapping[str, Any] | None:
        """Called with what the downstream server returned for a forwarded call.

        Default: take the digest and apply it; returns the digest (``None`` if
        the detector does not use results) for the host to store.
        """
        digest = self.digest_result(event, result, state)
        if digest is not None:
            self.replay_result(event, digest, state)
        return digest

    def digest_result(
        self, event: ToolEvent, result: ToolResult, state: Any
    ) -> Mapping[str, Any] | None:
        """The JSON-serialisable part of *result* this detector needs. Default: none."""
        return None

    def replay_result(self, event: ToolEvent, digest: Mapping[str, Any], state: Any) -> None:
        """Apply a digest taken by :meth:`digest_result` (live or from a recording)."""
        return None

    @classmethod
    def from_params(
        cls,
        params: Mapping[str, Any],
        base_dir: Path | None = None,
        context: BuildContext | None = None,
    ) -> Detector:
        """Build the detector from ``detector.params`` in the config.

        ``base_dir`` is the directory of the host's config file. The engine
        never reads files; it is passed through for hosts that resolve
        relative paths before handing data to a detector. ``context`` carries
        secrets provided by the host.
        """
        return cls(**dict(params))
