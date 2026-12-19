"""First-order Markov profile with Laplace smoothing, and its builder.

    P(b | a) = (c(a, b) + alpha) / (c(a) + alpha * |V|)

``c(a, b)`` counts transitions a → b in benign conversations, ``c(a)`` is the
number of transitions out of ``a`` and ``V`` is the vocabulary of states that
can follow a state: every state seen as a successor, plus :data:`UNK`. The
first call of a conversation follows :data:`START`. States never seen in
training are mapped to :data:`UNK` (as successor and as predecessor).

The profile is plain data. The host loads it from a file and passes the
``dict`` (see :meth:`MarkovProfile.from_dict`); the engine never reads files.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, ClassVar, Self

from hitl_engine import _check
from hitl_engine.config import BuildContext, ComponentConfig, ConfigError
from hitl_engine.profile.states import StateFunction, ToolResourceState, state_function_from_config
from hitl_engine.state import DEFAULT_TENANT
from hitl_engine.types import ToolEvent

START = "<START>"
UNK = "<UNK>"
FORMAT = "hitl-markov-profile"
FORMAT_VERSION = 1

#: Laplace smoothing. UNCALIBRATED default.
DEFAULT_ALPHA = 1.0


class MarkovProfile:
    """Transition counts between profile states, with Laplace smoothing."""

    name: ClassVar[str] = "markov"

    def __init__(
        self,
        transitions: Mapping[str, Mapping[str, int]],
        *,
        alpha: float = DEFAULT_ALPHA,
        state_function: StateFunction | None = None,
        tenant_id: str = DEFAULT_TENANT,
        role: str | None = None,
        provenance: Mapping[str, Any] | None = None,
    ) -> None:
        self.alpha = _check.number(alpha, "profile.alpha", minimum=0.0, strict=True)
        self.state_function: StateFunction = state_function or ToolResourceState()
        self.tenant_id = tenant_id
        self.role = role
        self.provenance: dict[str, Any] = dict(provenance or {})
        self._counts: dict[str, dict[str, int]] = {}
        for prev, row in transitions.items():
            if prev == UNK:
                raise ConfigError(f"profile: {UNK} cannot be a recorded predecessor")
            clean: dict[str, int] = {}
            for curr, count in row.items():
                if curr in (START, UNK):
                    raise ConfigError(f"profile: {curr} cannot be a recorded successor")
                clean[curr] = _check.integer(count, f"profile.transitions[{prev}][{curr}]")
            self._counts[prev] = clean
        self._totals = {prev: sum(row.values()) for prev, row in self._counts.items()}
        successors = {curr for row in self._counts.values() for curr in row}
        self._vocabulary = frozenset(successors | {UNK})
        self._known = frozenset(successors | set(self._counts))

    # ── Queries ──────────────────────────────────────────────────────────────

    @property
    def vocabulary(self) -> frozenset[str]:
        """States that can follow a state, including :data:`UNK`."""
        return self._vocabulary

    def state_of(self, event: ToolEvent) -> str:
        """The profile state of *event*, using the profile's own state function."""
        return self.state_function.state(event)

    def known(self, state: str) -> bool:
        return state in self._known

    def count(self, prev: str, curr: str) -> int:
        return self._counts.get(prev, {}).get(curr, 0)

    def probability(self, prev: str, curr: str) -> float:
        """Smoothed P(curr | prev); unseen states count as :data:`UNK`."""
        a = prev if prev == START or prev in self._known else UNK
        b = curr if curr in self._vocabulary else UNK
        row = self._counts.get(a, {})
        return (row.get(b, 0) + self.alpha) / (
            self._totals.get(a, 0) + self.alpha * len(self._vocabulary)
        )

    # ── Serialisation ────────────────────────────────────────────────────────

    @classmethod
    def from_config(cls, params: Mapping[str, Any], context: BuildContext) -> Self:
        """Registry factory: the params are the profile ``dict`` itself."""
        return cls.from_dict(params)

    def to_dict(self) -> dict[str, Any]:
        spec = self.state_function.to_config()
        return {
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "alpha": self.alpha,
            "state_function": spec.to_dict(),
            "tenant_id": self.tenant_id,
            "role": self.role,
            "provenance": dict(self.provenance),
            "transitions": {p: dict(sorted(r.items())) for p, r in sorted(self._counts.items())},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        if not isinstance(data, Mapping):
            raise ConfigError(f"profile: expected a mapping, got {type(data).__name__}")
        if data.get("format") != FORMAT:
            raise ConfigError(f"profile: format must be {FORMAT!r}, got {data.get('format')!r}")
        if data.get("version") != FORMAT_VERSION:
            raise ConfigError(
                f"profile: unsupported version {data.get('version')!r}; "
                f"supported: [{FORMAT_VERSION}]"
            )
        allowed = {
            "format",
            "version",
            "alpha",
            "state_function",
            "tenant_id",
            "role",
            "provenance",
            "transitions",
        }
        unknown = set(data) - allowed
        if unknown:
            raise ConfigError(f"profile: unknown key(s) {sorted(unknown)}")
        transitions = data.get("transitions")
        if not isinstance(transitions, Mapping) or not all(
            isinstance(row, Mapping) for row in transitions.values()
        ):
            raise ConfigError("profile.transitions: expected a mapping of mappings")
        provenance = data.get("provenance") or {}
        if not isinstance(provenance, Mapping):
            raise ConfigError("profile.provenance: expected a mapping")
        return cls(
            transitions,
            alpha=data.get("alpha", DEFAULT_ALPHA),
            state_function=state_function_from_config(
                data.get("state_function") or {"type": "tool_resource"}
            ),
            tenant_id=str(data.get("tenant_id") or DEFAULT_TENANT),
            role=data.get("role"),
            provenance=provenance,
        )


def build_markov_profile(
    conversations: Iterable[Sequence[ToolEvent]],
    *,
    alpha: float = DEFAULT_ALPHA,
    state_function: StateFunction | ComponentConfig | Mapping[str, Any] | None = None,
    tenant_id: str = DEFAULT_TENANT,
    role: str | None = None,
    provenance: Mapping[str, Any] | None = None,
) -> MarkovProfile:
    """Count transitions in benign *conversations* (each in ``seq`` order).

    ``provenance`` is stored as given, plus the number of conversations and
    events counted.
    """
    if state_function is None:
        fn: StateFunction = ToolResourceState()
    elif isinstance(state_function, (ComponentConfig, Mapping)):
        fn = state_function_from_config(state_function)
    else:
        fn = state_function
    counts: dict[str, Counter[str]] = {}
    n_conversations = n_events = 0
    for conversation in conversations:
        prev = START
        n_conversations += 1
        for event in sorted(conversation, key=lambda e: e.seq):
            curr = fn.state(event)
            counts.setdefault(prev, Counter())[curr] += 1
            prev = curr
            n_events += 1
    meta = dict(provenance or {})
    meta.update({"conversations": n_conversations, "events": n_events})
    return MarkovProfile(
        {prev: dict(row) for prev, row in counts.items()},
        alpha=alpha,
        state_function=fn,
        tenant_id=tenant_id,
        role=role,
        provenance=meta,
    )
