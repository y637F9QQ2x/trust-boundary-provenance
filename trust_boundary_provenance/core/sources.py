"""Classify one input source into a graded trust tier.

A source is placed in one of four ordered tiers (plus ``UNKNOWN`` when its
provenance is not established), using exactly the signals the research workflow
can supply from Binary Ninja per source: an explicit ``tier`` the caller already
decided, a free-text ``origin`` descriptor (where the value came from: a wire
receive buffer, an authenticated-caller query, a local computation, a literal),
a type / NDR ``kind`` descriptor, the source ``name``, and whether a constant
``value`` is attached.

The four tiers, from least to most trusted:

* ``wire-untrusted`` - an ``[in]`` parameter, a request-buffer field, an
  unauthenticated remote or client-supplied value;
* ``authenticated-caller`` - a value established only after the caller is
  authenticated or impersonated (a token, a caller SID, an identity query);
* ``locally-derived`` - a value produced by a local, trusted computation;
* ``constant`` - a compile-time literal or immediate.

The classifier is total: hostile or oversized scalars fold to the empty string
(:mod:`.coerce`) and simply match nothing, so it never raises.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Tuple

from .coerce import fold_text
from .model import TrustTier

__all__ = [
    "AUTHENTICATED_HINTS",
    "CONSTANT_HINTS",
    "LOCAL_HINTS",
    "WIRE_HINTS",
    "classify_source",
    "normalize_tier",
]

#: Explicit tier spellings a caller may hand in, folded to a tier.
_TIER_ALIASES = MappingProxyType({
    "wire-untrusted": TrustTier.WIRE_UNTRUSTED,
    "wire": TrustTier.WIRE_UNTRUSTED,
    "untrusted": TrustTier.WIRE_UNTRUSTED,
    "anonymous": TrustTier.WIRE_UNTRUSTED,
    "authenticated-caller": TrustTier.AUTHENTICATED_CALLER,
    "authenticated": TrustTier.AUTHENTICATED_CALLER,
    "caller": TrustTier.AUTHENTICATED_CALLER,
    "locally-derived": TrustTier.LOCALLY_DERIVED,
    "local": TrustTier.LOCALLY_DERIVED,
    "derived": TrustTier.LOCALLY_DERIVED,
    "constant": TrustTier.CONSTANT,
    "const": TrustTier.CONSTANT,
    "literal": TrustTier.CONSTANT,
    "immediate": TrustTier.CONSTANT,
    "unknown": TrustTier.UNKNOWN,
})

#: Origin / kind substrings that mark a value as compile-time constant.
CONSTANT_HINTS: Tuple[str, ...] = (
    "constant", "const", "literal", "immediate", "imm", "hardcoded", "hard-coded",
)

#: Origin / kind substrings that mark a value as arriving from the wire / an [in] parameter.
WIRE_HINTS: Tuple[str, ...] = (
    "wire", "untrusted", "anonymous", "remote", "request", "recv", "received", "unmarshal",
    "deserial", "network", "inbound", "client-supplied", "client_supplied", "attacker",
    "in-param", "in_param", "[in]", "unauth",
)

#: Origin / kind substrings that mark a value as established after authentication.
AUTHENTICATED_HINTS: Tuple[str, ...] = (
    "authenticated", "authn", "impersonat", "token", "caller-sid", "caller_sid",
    "callersid", "identity", "principal", "logon", "session-token", "securitycontext",
    "security-context",
)

#: Origin / kind substrings that mark a value as locally derived by trusted code.
LOCAL_HINTS: Tuple[str, ...] = (
    "local", "derived", "computed", "internal", "server-side", "server_side",
    "config", "registry-read", "kernel", "trusted", "allocated",
)

#: NDR / type descriptors that denote an attacker-reachable wire argument.
_WIRE_KIND_TOKENS = frozenset({
    "in", "in_param", "conformant_string", "conformant_varying_string", "varying_string",
    "wchar_string", "lpwstr", "lpcwstr", "pwstr", "ref_wstr", "unique_wstr", "byte_array",
    "blob", "buffer", "stream", "payload",
})

_IDENT = re.compile(r"[^a-z0-9]+")

#: Short hints that only count as a whole token: as plain substrings they occur
#: inside unrelated words ("imm" in "trimmed", "const" in "constructed").
_WHOLE_TOKEN_HINTS = frozenset({"const", "imm"})

#: A negated authentication ("unauthenticated", "non-authenticated", "not
#: authenticated", "pre-auth") marks a wire value. It is tested before the
#: authenticated tier because "authenticated" is a substring of "unauthenticated".
_NEGATED_AUTH = re.compile(r" (?:un|(?:non|not|no|without|pre) )auth")


def _tokens(text: str) -> str:
    """Fold a descriptor to a lowercase token string for substring matching."""
    folded = _IDENT.sub(" ", text.lower())
    return f" {folded.strip()} "


def normalize_tier(raw: object) -> TrustTier:
    """Fold an explicit caller-supplied tier spelling to a :class:`.model.TrustTier`.

    Returns :attr:`TrustTier.UNKNOWN` for an unrecognized or absent value. Total:
    an oversized scalar folds to ``""`` and so maps to ``UNKNOWN``.
    """
    text = fold_text(raw).strip().lower()
    if not text:
        return TrustTier.UNKNOWN
    return _TIER_ALIASES.get(text, TrustTier.UNKNOWN)


def _hint_in(haystack: str, hint: str) -> bool:
    if hint in _WHOLE_TOKEN_HINTS:
        return f" {hint} " in haystack
    return hint in haystack


def _any_hint(haystack: str, hints: Tuple[str, ...]) -> bool:
    return any(_hint_in(haystack, hint) for hint in hints)


def _kind_is_wire(kind_text: str) -> bool:
    token = _IDENT.sub("_", kind_text.strip()).strip("_")
    if token.startswith("fc_"):
        token = token[3:]
    return token in _WIRE_KIND_TOKENS


def classify_source(name: object, kind: object = None, origin: object = None,
                    tier: object = None, has_value: bool = False) -> "tuple":
    """Classify one source, returning ``(TrustTier, reasons)``.

    An explicit ``tier`` that names a known tier wins. Otherwise the ``origin``
    and ``kind`` descriptors (and, weakly, the ``name``) are matched against the
    hint tables, most-specific first: a constant literal, then a negated
    authentication (``unauthenticated``, a wire value), then an authenticated
    identity, then a wire / ``[in]`` value, then a local derivation. The short
    hints ``const`` and ``imm`` match only as whole tokens. A source no
    signal resolves is :attr:`TrustTier.UNKNOWN`. ``has_value`` (a constant value
    was attached) is a constant hint of last resort.
    """
    reasons = []

    explicit = normalize_tier(tier) if tier is not None and fold_text(tier).strip() else TrustTier.UNKNOWN
    if explicit is not TrustTier.UNKNOWN:
        return explicit, (f"caller declared tier {explicit.value}",)

    name_text = fold_text(name)
    kind_text = fold_text(kind)
    origin_text = fold_text(origin)
    descriptor = _tokens(f"{origin_text} {kind_text}")
    name_tokens = _tokens(name_text)

    # Constant: a literal / immediate, or an attached constant value with nothing wire-ish.
    if _any_hint(descriptor, CONSTANT_HINTS):
        reasons.append("origin or kind marks a compile-time constant")
        return TrustTier.CONSTANT, tuple(reasons)

    # Negated authentication ("unauthenticated remote"): wire, never the authenticated tier.
    if _NEGATED_AUTH.search(descriptor):
        reasons.append("origin or kind marks an unauthenticated wire / [in] value")
        return TrustTier.WIRE_UNTRUSTED, tuple(reasons)

    # Authenticated caller: an identity established only after authentication.
    if _any_hint(descriptor, AUTHENTICATED_HINTS):
        reasons.append("origin or kind marks a value established after caller authentication")
        return TrustTier.AUTHENTICATED_CALLER, tuple(reasons)

    # Wire: an [in] parameter, a request buffer, an unauthenticated remote value.
    if _any_hint(descriptor, WIRE_HINTS) or _kind_is_wire(kind_text):
        reasons.append("origin or kind marks an unauthenticated wire / [in] value")
        return TrustTier.WIRE_UNTRUSTED, tuple(reasons)

    # Locally derived: produced by a local, trusted computation.
    if _any_hint(descriptor, LOCAL_HINTS):
        reasons.append("origin or kind marks a locally derived value")
        return TrustTier.LOCALLY_DERIVED, tuple(reasons)

    # Weak fallbacks from the name alone.
    if _NEGATED_AUTH.search(name_tokens):
        reasons.append("source name suggests an unauthenticated wire value")
        return TrustTier.WIRE_UNTRUSTED, tuple(reasons)
    if _any_hint(name_tokens, AUTHENTICATED_HINTS):
        reasons.append("source name suggests a caller-identity value")
        return TrustTier.AUTHENTICATED_CALLER, tuple(reasons)
    if _any_hint(name_tokens, WIRE_HINTS):
        reasons.append("source name suggests an unauthenticated wire value")
        return TrustTier.WIRE_UNTRUSTED, tuple(reasons)
    if has_value:
        reasons.append("a constant value is attached and no wire origin is given")
        return TrustTier.CONSTANT, tuple(reasons)

    reasons.append("no provenance signal; tier not established")
    return TrustTier.UNKNOWN, tuple(reasons)
