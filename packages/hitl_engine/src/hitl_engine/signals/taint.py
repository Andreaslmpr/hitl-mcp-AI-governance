"""Taint signal: data read in this conversation flowing out to an untrusted destination.

Two halves:

* :meth:`TaintSignal.observe_result` runs on every forwarded tool result. It
  keeps **only keyed hashes** of (a) the values of fields declared sensitive
  and (b) substrings matching the built-in DLP patterns (e-mail, card number
  with Luhn check, IBAN, API-key-like token). Results of tools declared
  ``untrusted_sources`` mark the conversation ``untrusted_seen``.
* :meth:`TaintSignal.compute` runs on calls of the outbound tools declared in
  ``sinks``. Each sink declares its **recipient** arguments (``to``, ``cc``,
  ``url``, ...) and its **content** arguments (``body``, ``subject``,
  ``data``, ...). Recipients are used only to decide whether the destination
  is trusted; they never count as a leak (replying to a customer at an address
  just looked up is normal). The signal fires when a content argument's value,
  or a DLP match inside it, hashes to a value in the conversation's set **and**
  the destination is not trusted. Arguments declared as neither are treated
  as content (fail closed: an undeclared field cannot hide a leak).

A destination is trusted only if every recipient value has a domain (e-mail
address or URL) in ``trusted_destinations``; no recipient, or one without a
domain, is untrusted.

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
from dataclasses import dataclass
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


@dataclass(frozen=True)
class Sink:
    """An outbound tool: which arguments name the recipient, which carry content."""

    recipients: frozenset[str]
    content: frozenset[str]


def _parse_sinks(value: Any, where: str) -> dict[str, Sink]:
    if not isinstance(value, Mapping) or not value:
        raise ConfigError(f"{where}: expected a non-empty mapping of outbound tool -> arguments")
    sinks: dict[str, Sink] = {}
    for tool, spec in value.items():
        at = f"{where}.{tool}"
        if not isinstance(tool, str) or not tool:
            raise ConfigError(f"{where}: tool names must be non-empty strings")
        if not isinstance(spec, Mapping):
            raise ConfigError(f"{at}: expected {{recipients: [...], content: [...]}}")
        unknown = set(spec) - {"recipients", "content"}
        if unknown:
            raise ConfigError(f"{at}: unknown key(s) {sorted(unknown)}")
        recipients = _check.names(spec.get("recipients"), f"{at}.recipients")
        content = _check.names(spec.get("content"), f"{at}.content")
        if not recipients:
            raise ConfigError(f"{at}.recipients: at least one recipient argument is required")
        overlap = recipients & content
        if overlap:
            raise ConfigError(f"{at}: {sorted(overlap)} declared as both recipient and content")
        sinks[tool] = Sink(recipients, content)
    return sinks


class TaintSignal:
    name: ClassVar[str] = "taint"

    def __init__(
        self,
        key: Secret,
        sinks: Mapping[str, Any],
        untrusted_sources: Iterable[str] | None = None,
        sensitive_fields: Iterable[str] | None = None,
        trusted_destinations: Iterable[str] | None = None,
        dlp_patterns: bool = True,
        min_value_length: int = DEFAULT_MIN_VALUE_LENGTH,
        max_hashes: int = DEFAULT_MAX_HASHES,
    ) -> None:
        where = "signal taint"
        self._key = key
        self.sinks = _parse_sinks(sinks, f"{where}.sinks")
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

    def digest_result(
        self, event: ToolEvent, result: ToolResult, state: StateHandle
    ) -> dict[str, Any]:
        """What :meth:`observe_digest` needs from *result*: keyed hashes and flags only.

        ``{"untrusted": bool, "hashes": {"<key_id>:<hex>": "<kind>"}, "truncated": bool}``
        """
        hashes: dict[str, str] = {}
        truncated = False
        if not result.is_error:
            tenant = state.scope.tenant_id
            for kind, value in self._candidates(_result_values(result), sensitive_only=True):
                digest = self.digest(tenant, value)
                if digest in hashes:
                    continue
                if len(hashes) >= self.max_hashes:
                    truncated = True
                    break
                hashes[digest] = kind
        return {
            "untrusted": event.tool_name in self.untrusted_sources,
            "hashes": hashes,
            "truncated": truncated,
        }

    def observe_digest(
        self, event: ToolEvent, digest: Mapping[str, Any], state: StateHandle
    ) -> None:
        """Add a result digest to the conversation's taint state (live or replay)."""
        mine = state.conversation.setdefault(self.name, {"untrusted_seen": False, "hashes": {}})
        if digest.get("untrusted"):
            mine["untrusted_seen"] = True
            mine.setdefault("untrusted_at", event.seq)
        stored: dict[str, Any] = mine["hashes"]
        incoming: Mapping[str, Any] = digest.get("hashes") or {}
        for value_hash, kind in incoming.items():
            if value_hash in stored:
                continue
            if len(stored) >= self.max_hashes:
                mine["truncated"] = True
                break
            stored[value_hash] = {"seq": event.seq, "tool": event.tool_name, "kind": str(kind)}
        if digest.get("truncated"):
            mine["truncated"] = True

    def observe_result(self, event: ToolEvent, result: ToolResult, state: StateHandle) -> None:
        """Convenience: :meth:`digest_result` then :meth:`observe_digest`."""
        self.observe_digest(event, self.digest_result(event, result, state), state)

    # ── Calls ───────────────────────────────────────────────────────────────

    def destination(self, sink: Sink, arguments: Mapping[str, Any]) -> tuple[bool, list[str]]:
        """``(trusted, domains)`` of the call's recipients."""
        domains: list[str] = []
        trusted = True
        seen_any = False
        for name in sorted(sink.recipients):
            for _, value in _leaves(arguments.get(name), name):
                for part in str(value).split(","):
                    if not part.strip():
                        continue
                    seen_any = True
                    domain = target_domain(part)
                    if domain is None:
                        trusted = False
                        domains.append("unknown")
                    else:
                        domains.append(domain)
                        trusted = trusted and domain_in(domain, self.trusted_destinations)
        return trusted and seen_any, sorted(set(domains)) or ["unknown"]

    def compute(self, event: ToolEvent, state: StateHandle) -> SignalValue:
        mine = state.conversation.get(self.name) or {}
        untrusted_seen = bool(mine.get("untrusted_seen", False))
        details: dict[str, Any] = {"untrusted_seen": untrusted_seen}
        sink = self.sinks.get(event.tool_name)
        if sink is None:
            return SignalValue(self.name, 0.0, details)
        arguments = dict(event.arguments)
        trusted, domains = self.destination(sink, arguments)
        details["destination_trusted"] = trusted
        hashes: Mapping[str, Any] = mine.get("hashes") or {}
        if trusted or not hashes:
            return SignalValue(self.name, 0.0, details)
        content = {k: v for k, v in arguments.items() if k not in sink.recipients}
        tenant = state.scope.tenant_id
        path: list[dict[str, Any]] = []
        seen: set[str] = set()
        for kind, value in self._candidates(_leaves(content), sensitive_only=False):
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
                        "destination": ",".join(domains),
                    }
                )
        if not path:
            return SignalValue(self.name, 0.0, details)
        details["path"] = sorted(path, key=lambda p: (p["read_at_seq"], p["kind"]))
        details["matches"] = len(path)
        return SignalValue(self.name, 1.0, details)
