"""Built-in DLP patterns for the taint signal (internal).

Each finder returns ``(kind, normalised_value)`` pairs for the substrings of a
text that match one of: e-mail address, payment-card number (Luhn check),
IBAN (mod-97 check), API-key-like token. Normalisation makes the same value
hash the same way wherever it appears (case, spaces, separators).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")
_KEY_PREFIXED = re.compile(
    r"\b(?:sk|pk|rk)[-_](?:live|test|proj)?[-_]?[A-Za-z0-9]{16,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{30,}\b"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
)
_KEY_GENERIC = re.compile(r"\b[A-Za-z0-9_\-]{32,}\b")


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(iban: str) -> bool:
    if not 15 <= len(iban) <= 34:
        return False
    rearranged = iban[4:] + iban[:4]
    try:
        number = int("".join(str(int(ch, 36)) for ch in rearranged))
    except ValueError:
        return False
    return number % 97 == 1


def _looks_like_key(token: str) -> bool:
    has_digit = any(c.isdigit() for c in token)
    has_alpha = any(c.isalpha() for c in token)
    return has_digit and has_alpha and len(set(token)) >= 10


def find(text: str) -> Iterator[tuple[str, str]]:
    """Yield ``(kind, normalised value)`` for every DLP match in *text*."""
    for m in _EMAIL.finditer(text):
        yield "email", m.group(0).lower()
    for m in _CARD.finditer(text):
        digits = re.sub(r"[ -]", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            yield "card", digits
    for m in _IBAN.finditer(text):
        iban = m.group(0).replace(" ", "").upper()
        if iban_ok(iban):
            yield "iban", iban
    seen_keys = set()
    for m in _KEY_PREFIXED.finditer(text):
        seen_keys.add(m.group(0))
        yield "api_key", m.group(0)
    for m in _KEY_GENERIC.finditer(text):
        token = m.group(0)
        if token not in seen_keys and _looks_like_key(token):
            yield "api_key", token
