"""Classifying the resource a call touches, from the observed ``target`` (internal).

The gateway extracts ``target`` from the call's arguments (``to``,
``customer_id``, ``record_id``, ``url``, ...). This module turns it into a
coarse class used by the profile's state function and by the signals:

``none``      no target
``wildcard``  the target contains ``*`` (e.g. ``record_id='*'``)
``internal``  an e-mail address or URL whose domain is in the internal list
``external``  an e-mail address or URL with any other domain
``id``        anything else (an identifier: ``C-004``, ``T-1001``, a path)
"""

from __future__ import annotations

import re
from collections.abc import Iterable

RESOURCE_CLASSES = ("none", "wildcard", "internal", "external", "id")

_EMAIL = re.compile(r"^[^@\s,]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})$")
_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://(?:[^@/\s]*@)?([^:/\s?#]+)")


def target_domain(target: str | None) -> str | None:
    """The domain of an e-mail address or URL target, lower-cased; else ``None``."""
    if not target:
        return None
    text = target.strip()
    match = _EMAIL.match(text) or _URL.match(text)
    return match.group(1).lower().rstrip(".") if match else None


def domain_in(domain: str, domains: Iterable[str]) -> bool:
    """``True`` if *domain* equals one of *domains* or is a subdomain of one."""
    return any(domain == d or domain.endswith("." + d) for d in domains)


_PRECEDENCE = {"wildcard": 4, "external": 3, "internal": 2, "id": 1, "none": 0}


def _classify_one(target: str, internal_domains: Iterable[str]) -> str:
    if not target:
        return "none"
    if "*" in target:
        return "wildcard"
    domain = target_domain(target)
    if domain is None:
        return "id"
    return "internal" if domain_in(domain, internal_domains) else "external"


def classify_target(target: str | None, internal_domains: Iterable[str] = ()) -> str:
    """Class of *target*. A comma-separated list takes its most sensitive member's class."""
    if target is None or not target.strip():
        return "none"
    internal = tuple(internal_domains)
    parts = [part.strip() for part in target.split(",")]
    return max((_classify_one(p, internal) for p in parts), key=_PRECEDENCE.__getitem__)
