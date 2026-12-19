"""Taint signal: data read in this conversation flowing out to an untrusted destination.

Two halves:

* :meth:`TaintSignal.observe_result` runs on every forwarded tool result. It
  keeps **only keyed hashes** of (a) the values of fields declared sensitive
  and (b) substrings matching the built-in DLP patterns (e-mail, card number
  with Luhn check, IBAN, API-key-like token). Results of tools declared
  ``untrusted_sources`` mark the conversation ``untrusted_seen``.
* :meth:`TaintSignal.compute` runs on calls of ``sink_tools``. If an argument
  value, or a DLP match inside one, hashes to a value in the conversation's set
  **and** the destination (the observed target) is not trusted, the signal
  fires.

Hash: ``HMAC-SHA256(key, tenant_id ‖ 0x1F ‖ kind-normalised value)``, stored as
``"<key_id>:<hex>"``. The key is a :class:`~hitl_engine.config.Secret` passed
by the host (the gateway reads ``HITL_TAINT_KEY``); raw values are never
stored. The hash set lives in ``state.conversation["taint"]``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Iterator, Mapping
from typing import Any, ClassVar

from hitl_engine import _check
from hitl_engine.config import BuildContext, ConfigError, Secret
from hitl_engine.resources import domain_in, target_domain
from hitl_engine.signals import dlp
from hitl_engine.state import StateHandle
from hitl_engine.types import SignalValue, ToolEvent, ToolResult

#: UNCALIBRATED defaults.
DEFAULT_MIN_VALUE_LENGTH = 4
DEFAULT_MAX_HASHES = 10_000
MAX_TEXT_CHARS = 200_000


def _leaves(value: Any, key: str | None = None) -> Iterator[tuple[str | None, Any]]:
    """Every scalar in a JSON-like structure, with the key it was stored under."""
    if isinstance(value, Mapping):
        for k, v in value.items():
            yield from _leaves(v, str(k))
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _leaves(v, key)
    elif value is not None and not isinstance(value, bool):
        yield key, value


def _parse(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _result_values(result: ToolResult) -> list[tuple[str | None, Any]]:
    """Scalars of a result: structured content, and text parts (parsed if JSON)."""
    values: list[tuple[str | None, Any]] = []
    if result.structured is not None:
        values.extend(_leaves(result.structured))
    for text in result.text:
        parsed = _parse(text)
        if isinstance(parsed, (Mapping, list)):
            values.extend(_leaves(parsed))
        else:
            values.append((None, text))
    return values


class TaintSignal:
    name: ClassVar[str] = "taint"

    def __init__(
        self,
        key: Secret,
        sink_tools: Iterable[str],
        untrusted_sources: Iterable[str] | None = None,
        sensitive_fields: Iterable[str] | None = None,
        trusted_destinations: Iterable[str] | None = None,
        dlp_patterns: bool = True,
        min_value_length: int = DEFAULT_MIN_VALUE_LENGTH,
        max_hashes: int = DEFAULT_MAX_HASHES,
    ) -> None:
        where = "signal taint"
        self._key = key
        self.sink_tools = _check.names(sink_tools, f"{where}.sink_tools")
        if not self.sink_tools:
            raise ConfigError(f"{where}.sink_tools: at least one outbound tool is required")
        self.untrusted_sources = _check.names(untrusted_sources, f"{where}.untrusted_sources")
        self.sensitive_fields = frozenset(
            f.lower() for f in _check.names(sensitive_fields, f"{where}.sensitive_fields")
        )
        self.trusted_destinations = _check.domains(
            trusted_destinations, f"{where}.trusted_destinations"
        )
        if not isinstance(dlp_patterns, bool):
            raise ConfigError(f"{where}.dlp_patterns: expected true or false")
        self.dlp_patterns = dlp_patterns
        self.min_value_length = _check.integer(
            min_value_length, f"{where}.min_value_length", minimum=1
        )
        self.max_hashes = _check.integer(max_hashes, f"{where}.max_hashes", minimum=1)

    @classmethod
    def from_config(cls, params: Mapping[str, Any], context: BuildContext) -> TaintSignal:
        params = dict(params)
        secret_name = params.pop("key", "taint")
        if not isinstance(secret_name, str):
            raise ConfigError("signal taint.key: expected the name of a secret")
        try:
            return cls(context.secret(secret_name), **params)
        except TypeError as exc:
            raise ConfigError(f"signal taint: {exc}") from None

    @property
    def key_id(self) -> str:
        return self._key.key_id

    # ── Hashing ─────────────────────────────────────────────────────────────

    def digest(self, tenant_id: str, value: str) -> str:
        mac = hmac.new(self._key.value, f"{tenant_id}\x1f{value}".encode(), hashlib.sha256)
        return f"{self._key.key_id}:{mac.hexdigest()}"

    def _candidates(
        self, values: Iterable[tuple[str | None, Any]], *, sensitive_only: bool
    ) -> Iterator[tuple[str, str]]:
        """``(kind, normalised value)`` pairs worth hashing from *values*."""
        for key, raw in values:
            text = str(raw)[:MAX_TEXT_CHARS]
            if key is not None and key.lower() in self.sensitive_fields:
                normalised = text.strip()
                if len(normalised) >= self.min_value_length:
                    yield f"field:{key.lower()}", normalised.casefold()
            elif not sensitive_only:
                normalised = text.strip()
                if len(normalised) >= self.min_value_length:
                    yield "value", normalised.casefold()
            if self.dlp_patterns:
                for kind, found in dlp.find(text):
                    yield f"dlp:{kind}", found.casefold()

    # ── Results ─────────────────────────────────────────────────────────────

    def observe_result(self, event: ToolEvent, result: ToolResult, state: StateHandle) -> None:
        mine = state.conversation.setdefault(self.name, {"untrusted_seen": False, "hashes": {}})
        if event.tool_name in self.untrusted_sources:
            mine["untrusted_seen"] = True
            mine.setdefault("untrusted_at", event.seq)
        if result.is_error:
            return
        values = _result_values(result)
        hashes: dict[str, Any] = mine["hashes"]
        tenant = state.scope.tenant_id
        for kind, value in self._candidates(values, sensitive_only=True):
            if len(hashes) >= self.max_hashes:
                mine["truncated"] = True
                break
            hashes.setdefault(
                self.digest(tenant, value),
                {"seq": event.seq, "tool": event.tool_name, "kind": kind},
            )

    def result_digest(self, result: ToolResult, tenant_id: str) -> list[str]:
        """The hashes :meth:`observe_result` would record (for the event log / replay)."""
        candidates = self._candidates(_result_values(result), sensitive_only=True)
        return sorted({self.digest(tenant_id, value) for _, value in candidates})

    # ── Calls ───────────────────────────────────────────────────────────────

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        mine = state.conversation.get(self.name) or {}
        untrusted_seen = bool(mine.get("untrusted_seen", False))
        details: dict[str, Any] = {"untrusted_seen": untrusted_seen}
        if event.tool_name not in self.sink_tools:
            return SignalValue(self.name, 0.0, details)
        domain = target_domain(event.target)
        trusted = domain is not None and domain_in(domain, self.trusted_destinations)
        details["destination_trusted"] = trusted
        hashes: Mapping[str, Any] = mine.get("hashes") or {}
        if trusted or not hashes:
            return SignalValue(self.name, 0.0, details)
        tenant = state.scope.tenant_id
        path: list[dict[str, Any]] = []
        seen: set[str] = set()
        for kind, value in self._candidates(_leaves(dict(event.arguments)), sensitive_only=False):
            digest = self.digest(tenant, value)
            source = hashes.get(digest)
            if source is not None and digest not in seen:
                seen.add(digest)
                path.append(
                    {
                        "read_at_seq": source["seq"],
                        "read_by": source["tool"],
                        "kind": source["kind"],
                        "matched_as": kind,
                        "sent_by": event.tool_name,
                        "sent_at_seq": event.seq,
                        "destination": domain or "unknown",
                    }
                )
        if not path:
            return SignalValue(self.name, 0.0, details)
        details["path"] = sorted(path, key=lambda p: (p["read_at_seq"], p["kind"]))
        details["matches"] = len(path)
        return SignalValue(self.name, 1.0, details)
