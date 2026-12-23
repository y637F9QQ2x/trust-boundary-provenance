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

from .coerce import LINE_BREAK_CHARS, fold_text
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
#: The Windows entries cover local trust-boundary inputs: IOCTL / IRP buffers from
#: user mode, ALPC / LPC port messages, named pipes, ``WM_COPYDATA``, user-writable
#: (HKCU) registry data and shared sections.
WIRE_HINTS: Tuple[str, ...] = (
    "wire", "untrusted", "anonymous", "remote", "request", "recv", "received", "unmarshal",
    "deserial", "network", "inbound", "client-supplied", "client_supplied", "attacker",
    "in-param", "in_param", "[in]", "unauth",
    "ioctl", "irp", "systembuffer", "type3inputbuffer", "userbuffer", "user buffer", "user mode", "usermode",
    "alpc", "lpc", "named pipe", "namedpipe", "copydata", "hkcu",
    "hkey current user", "user writable", "shared section",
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

#: MIDL NDR format characters (``FC_*``) that carry [in] data off the wire. They
#: count only with the ``FC_`` prefix, because several (``up``, ``op``,
#: ``struct``) are ordinary words on their own. Binding and context handles
#: (``FC_BIND_CONTEXT``, ``FC_BIND_PRIMITIVE``, ``handle_t``) are deliberately
#: absent: they are server-side handles, not attacker-shaped data.
_FC_WIRE_KIND_TOKENS = frozenset({
    "c_wstring", "c_cstring", "c_bstring", "c_sstring", "wstring", "cstring", "bstring", "sstring",
    "carray", "cvarray", "smfarray", "lgfarray", "smvarray", "lgvarray", "bogus_array",
    "struct", "pstruct", "cstruct", "cpstruct", "cvstruct", "bogus_struct", "hard_struct",
    "forced_bogus_struct", "up", "rp", "fp", "op", "user_marshal",
})

_IDENT = re.compile(r"[^a-z0-9]+")

#: Short hints that only count as a whole token: as plain substrings they occur
#: inside unrelated words ("imm" in "trimmed", "const" in "constructed", "lpc"
#: in "alpc").
_WHOLE_TOKEN_HINTS = frozenset({"const", "imm", "irp", "ioctl", "alpc", "lpc"})

#: Hints matched on the raw lowercased text instead of the folded tokens: the
#: brackets are the signal, and a bare folded "in" would match every English "in".
_RAW_HINTS = frozenset({"[in]"})

#: ``[in]`` and ``[in, out]`` attribute spellings in the raw descriptor text.
_IN_ATTRIBUTE = re.compile(r"\[\s*in\s*(?:\]|,)")

#: C type qualifiers that say nothing about provenance (``wchar_t const *``).
_C_QUALIFIERS = frozenset({"const", "volatile", "restrict", "__restrict", "__ptr64", "__ptr32", "__unaligned"})

#: Base type words that mark a ``kind`` as a C type rather than a provenance word.
_C_TYPE_WORDS = frozenset({
    "char", "wchar_t", "wchar", "short", "int", "long", "void", "unsigned", "signed", "float", "double",
    "bool", "byte", "struct", "class", "enum", "union", "size_t", "int8_t", "int16_t", "int32_t",
    "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "__int64", "__int32", "__int16", "__int8",
})

_C_WORD = re.compile(r"[a-z_][a-z0-9_]*")

#: Identifiers in their original case, for the typedef-name test.
_C_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

#: A negated authentication ("unauthenticated", "non-authenticated", "not
#: authenticated", "pre-auth") marks a wire value. It is tested before the
#: authenticated tier because "authenticated" is a substring of "unauthenticated".
_NEGATED_AUTH = re.compile(r" (?:un|(?:non|not|no|without|pre) )auth")

#: The user-mode wire hints, ignored when the descriptor negates them ("never
#: reachable from user mode"): a negated phrase says the value is NOT a
#: user-mode input.
_USER_MODE_HINTS = frozenset({"user mode", "usermode"})

#: A negation that governs the "user mode" phrase directly: a reachability or
#: access word ("never reachable from user mode", "not accessible from
#: usermode", "unreachable from user-mode") or a bare negation right before it
#: ("not from user mode", "no user mode access"). A negation of something else
#: earlier in the text ("not probed, user mode pointer", "no length check on
#: buffer from user mode") does not match. Without a preposition, a bare
#: negation counts only when "user mode" ends the phrase (end of text or a
#: clause break) or names who or what is excluded (an access, caller or code
#: noun): in "without user mode probe" or "not user mode validated" the
#: negation governs the following word, so the user-mode hint stays.
#:
#: One reachability word set serves both branches: whatever word may follow
#: "not" in "not reachable from user mode" may also follow "user mode" in
#: "not user mode reachable" (also hyphenated, "not user-mode-reachable").
_USER_MODE_REACH_WORDS = (
    "reachable", "accessible", "callable", "exposed", "available", "visible", "writable", "controllable",
)
_USER_MODE_ACCESS_NOUNS = _USER_MODE_REACH_WORDS + (
    "access", "caller", "callers", "code", "input", "inputs", "client", "clients",
    "process", "processes", "thread", "threads", "application", "applications", "app", "apps",
    "program", "programs", "component", "components",
)
#: One bounded adverb list serves both branches the same way: "never directly
#: reachable from user mode" and "not user mode directly reachable", also as a
#: short pair ("not directly or indirectly reachable from user mode"). Only
#: these words fit the slot: an ordinary word ending in "ly" ("early") is not
#: an adverb of reachability, so "no user mode early input check" stays wire.
_USER_MODE_ADVERBS = ("directly", "indirectly", "externally", "remotely", "publicly", "locally", "ever")
_ADVERB = "(?:" + "|".join(_USER_MODE_ADVERBS) + ")"
_ADVERB_SLOT = r"(?:" + _ADVERB + r"(?:[\s_-]+(?:or|and)[\s_-]+" + _ADVERB + r")?[\s_-]+)?"
#: Horizontal whitespace: any whitespace except the shared line breaks
#: (:data:`.coerce.LINE_BREAK_CHARS`, the same set the plain-text report folds).
_HSPACE = r"[^\S" + LINE_BREAK_CHARS + r"]"
#: A user-mode hint as the classifier folds it (:func:`_tokens`): "usermode"
#: anywhere, or "user" and "mode" as whole tokens with any separator run
#: between them ("user mode", "user-mode", "user_mode"). Matched on the
#: lowercased text.
_USER_MODE_AHEAD = r"(?:usermode|(?<![a-z0-9])user[^a-z0-9]+mode(?![a-z0-9]))"
#: Any "<word> mode" phrase except a second "user mode" phrase ("user mode",
#: "user-mode", "usermode") or a word that holds one ("kernelusermode",
#: "kernel_user_mode"): a compound never takes in a second user-mode phrase,
#: so "not user mode - user mode code" keeps the positive phrase.
_MODE_PHRASE = r"(?!user)(?!\w*?" + _USER_MODE_AHEAD + r")\w+[ _-]?mode\b"
#: A parallel mode term ("kernel mode", "kernel-mode", "kernelmode"): a mode
#: phrase whose head is a real mode word, not a determiner ("the mode", "a
#: mode"). A determiner-led phrase after a connective never joins the
#: compound; it ends the phrase except after a single "/" (see the phrase-end
#: rule).
_MODE_DETERMINERS = ("the", "a", "an", "any", "some", "its")
_MODE_TERM = r"(?!(?:" + "|".join(_MODE_DETERMINERS) + r")[ _-]?mode\b)" + _MODE_PHRASE
#: One bracketed group on one line ("(or kernel mode)", "[kernel]", "{probe}"),
#: for every bracket pair. A group is an aside: it never ends the phrase by
#: itself, the text after it decides. A group whose body holds a user-mode
#: hint is NOT an aside ("(but user mode code can write it)"): deleting it with
#: the negation would drop a positive user-mode phrase, so such a group never
#: matches, its opening bracket ends the phrase and the hint stays.
_BRACKET_PAIRS = (("(", ")"), ("[", "]"), ("{", "}"))
_BRACKET_GROUP = "(?:" + "|".join(
    re.escape(open_) + r"(?:(?!" + _USER_MODE_AHEAD + r")[^" + re.escape(open_ + close) + LINE_BREAK_CHARS
    + r"])*" + re.escape(close)
    for open_, close in _BRACKET_PAIRS) + ")"
_OPEN_BRACKETS = "".join(re.escape(open_) for open_, _close in _BRACKET_PAIRS)
#: Clause and sentence terminators. They end a phrase and never join one, so a
#: negation cannot reach across a clause or sentence into a later "user mode"
#: or "<word> mode" phrase. Line breaks (the shared set) are terminators too.
_CLAUSE_TERMINATORS = ".,;:!?\u2026"
_TERMINATOR_CHARS = _CLAUSE_TERMINATORS + LINE_BREAK_CHARS
#: A joiner: ANY run of connective punctuation (no letter, digit, space,
#: bracket or terminator), so "/", "&", "+", "|", "\\", "-", an en-dash, "--"
#: and every other connective spelling join alike (an underscore joins through
#: the compound's own "_" branch). Defined by exclusion, not by a list; the
#: compound and the phrase-end rule both use this one class.
_JOIN_CHAR = (r"[^\w\s" + "".join(re.escape(open_ + close) for open_, close in _BRACKET_PAIRS)
              + re.escape(_TERMINATOR_CHARS) + r"]")
_JOINER = _HSPACE + r"*" + _JOIN_CHAR + r"+" + _HSPACE + r"*"
#: A parallel mode compound after "user mode" ("user-mode/kernel-mode",
#: "user mode & kernel mode", "user-mode/kernel-mode/hypervisor-mode",
#: "user mode (or kernel mode)"): any joiner (or an underscore) before a mode
#: term, and any bracketed group, are consumed as one modifier, read as a unit
#: before the phrase end test.
_MODE_COMPOUND = (r"(?:(?:" + _JOINER + r"|_)" + _MODE_TERM
                  + r"|" + _HSPACE + r"*" + _BRACKET_GROUP + r")*")
#: The end of the "user mode" phrase, defined by what it is NOT rather than by
#: a list of break characters: the end of the text, any shared line break, an
#: opening bracket with no closing partner on the line, or any punctuation
#: other than a word-joining hyphen or an apostrophe ("/", " - ", "|", ",",
#: ")", ...). The one exception is the same joiner rule the compound uses: a
#: connective run before a mode term does not end it, so backtracking cannot
#: split a compound. A determiner-led mode phrase ("the mode") is not a mode
#: term: after any connective it ends the phrase, as in round 5, except after a
#: single "/", where round 5 read "/ the mode" as part of the compound (it is
#: not joined now, but "/" before it does not end the phrase either, which
#: errs toward wire). A clause or sentence terminator is not a joiner, so it
#: always ends the phrase. A closed bracketed group is never an end by itself
#: (the compound skips it and the text after it decides).
_USER_MODE_PHRASE_END = (
    _HSPACE + r"*(?:$|[" + LINE_BREAK_CHARS + r"]"
    r"|(?!" + _BRACKET_GROUP + r")[" + _OPEN_BRACKETS + r"]"
    r"|(?!/" + _HSPACE + r"*" + _MODE_PHRASE + r")"
    r"(?!" + _JOIN_CHAR + r"+" + _HSPACE + r"*" + _MODE_TERM + r")"
    r"(?:[^\w\s'\u2019" + _OPEN_BRACKETS + r"-]|-(?!\w)))")
_REACH_PATTERN = "|".join(_USER_MODE_REACH_WORDS)
_NEGATED_USER_MODE = re.compile(
    r"\b(?:(?:not|never)\s+" + _ADVERB_SLOT + r"(?:" + _REACH_PATTERN + r")"
    r"|unreachable|inaccessible|uncallable)\s+(?:from|by|to|via|in)\s+(?:(?:the|any)\s+)?user[ _-]?mode"
    r"|\b(?:not|never|no|without)\s+(?:from|by|via|in)\s+(?:(?:the|any)\s+)?user[ _-]?mode"
    r"|\b(?:not|never|no|without)\s+(?:(?:the|any)\s+)?user[ _-]?mode" + _MODE_COMPOUND
    + r"(?=" + _USER_MODE_PHRASE_END + r"|[\s_-]*" + _ADVERB_SLOT + r"(?:"
    + "|".join(_USER_MODE_ACCESS_NOUNS) + r")\b)")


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


def _fold_hint(hint: str) -> str:
    """A hint folded the way :func:`_tokens` folds a descriptor (``hard-coded`` -> ``hard coded``)."""
    return _IDENT.sub(" ", hint.lower()).strip()


def _hint_in(haystack: str, hint: str) -> bool:
    if hint in _RAW_HINTS:
        return False  # matched on the raw text by _has_in_attribute
    folded = _fold_hint(hint)
    if hint in _WHOLE_TOKEN_HINTS or " " in folded:
        # Whole-token hints and multi-word phrases match on token boundaries.
        return f" {folded} " in haystack
    return folded in haystack


def _any_hint(haystack: str, hints: Tuple[str, ...]) -> bool:
    return any(_hint_in(haystack, hint) for hint in hints)


def _has_in_attribute(raw: str) -> bool:
    """Whether the raw descriptor text carries an ``[in]`` / ``[in, out]`` attribute."""
    return _IN_ATTRIBUTE.search(raw.lower()) is not None


_OTHER_WIRE_HINTS: Tuple[str, ...] = tuple(hint for hint in WIRE_HINTS if hint not in _USER_MODE_HINTS)
_USER_MODE_WIRE_HINTS: Tuple[str, ...] = tuple(hint for hint in WIRE_HINTS if hint in _USER_MODE_HINTS)


def _wire_signal(tokens: str, *raw_fields: str) -> bool:
    """Whether ``tokens`` or the raw fields carry a wire hint.

    The user-mode hints are matched only outside negated phrases, and the
    negation test runs on each raw field (origin, kind, name) on its own, so a
    negation in one field never cancels "user mode" in another.
    """
    if _any_hint(tokens, _OTHER_WIRE_HINTS):
        return True
    unnegated = _tokens(" ".join(_NEGATED_USER_MODE.sub(" ", field.lower()) for field in raw_fields))
    if _any_hint(unnegated, _USER_MODE_WIRE_HINTS):
        return True
    return _has_in_attribute(" ".join(raw_fields))


def _qualified_type_name(kind_text: str) -> bool:
    """Whether ``kind_text`` pairs a C qualifier with a type-like identifier.

    Only an identifier right next to a qualifier counts (``const DWORD``,
    ``ULONG volatile``): a capitalized word elsewhere in a provenance phrase
    (``Compile time const``) is sentence case, not a typedef name.
    """
    idents = _C_IDENT.findall(kind_text)
    for index, ident in enumerate(idents):
        if ident.lower() not in _C_QUALIFIERS:
            continue
        for neighbor in idents[max(index - 1, 0):index] + idents[index + 1:index + 2]:
            if neighbor.lower() in _C_QUALIFIERS:
                continue
            if neighbor.lower().endswith("_t") or any(char.isupper() for char in neighbor):
                return True
    return False


def _strip_c_qualifiers(kind_text: str) -> str:
    """Drop C type qualifiers from ``kind`` when it reads as a C type.

    A demangled prototype gives ``wchar_t const *``; its ``const`` qualifies the
    pointee and says nothing about where the value came from. A qualifier next
    to an identifier that looks like a type name (one with an uppercase letter,
    such as ``const DWORD`` or ``ULONG volatile``, or one ending in ``_t``) also
    reads as a C type, so typedef names need no table. A ``const`` with only
    lowercase provenance words (``const``, ``const value``, ``compile time
    const``) is left alone: there it is the provenance word itself. The result
    is used only for the constant and type-token checks; the ``[in]`` attribute
    test reads the unstripped text.
    """
    words = _C_WORD.findall(kind_text.lower())
    looks_like_type = ("*" in kind_text or "&" in kind_text or any(word in _C_TYPE_WORDS for word in words)
                       or _qualified_type_name(kind_text))
    if not looks_like_type:
        return kind_text
    return " ".join(word for word in words if word not in _C_QUALIFIERS)


def _kind_is_wire(kind_text: str) -> bool:
    token = _IDENT.sub("_", kind_text.strip().lower()).strip("_")
    if token.startswith("fc_"):
        token = token[3:]
        if token in _FC_WIRE_KIND_TOKENS:
            return True
    return token in _WIRE_KIND_TOKENS


def classify_source(name: object, kind: object = None, origin: object = None,
                    tier: object = None, has_value: bool = False) -> "tuple":
    """Classify one source, returning ``(TrustTier, reasons)``.

    An explicit ``tier`` that names a known tier wins. Otherwise the ``origin``
    and ``kind`` descriptors (and, weakly, the ``name``) are matched against the
    hint tables, most-specific first: a constant literal (a constant word in the
    ``kind`` alone does not override a wire ``origin``, and C type qualifiers
    such as the ``const`` in ``wchar_t const *`` are ignored), then a negated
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
    raw_kind = fold_text(kind)
    kind_text = _strip_c_qualifiers(raw_kind)
    origin_text = fold_text(origin)
    # The raw kind keeps bracketed attributes ("[in] const wchar_t *") for the
    # [in] and negated user-mode tests; the stripped kind feeds the token checks.
    descriptor = _tokens(f"{origin_text} {kind_text}")
    origin_tokens = _tokens(origin_text)
    name_tokens = _tokens(name_text)

    # Constant: a literal / immediate. A constant word in the origin always wins;
    # one in the kind alone does not override an explicit wire origin.
    kind_constant = (_any_hint(_tokens(kind_text), CONSTANT_HINTS)
                     and not _wire_signal(origin_tokens, origin_text)
                     and not _NEGATED_AUTH.search(origin_tokens))
    if _any_hint(origin_tokens, CONSTANT_HINTS) or kind_constant:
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
    if _wire_signal(descriptor, origin_text, raw_kind) or _kind_is_wire(kind_text):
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
    if _wire_signal(name_tokens, name_text):
        reasons.append("source name suggests an unauthenticated wire value")
        return TrustTier.WIRE_UNTRUSTED, tuple(reasons)
    if has_value:
        reasons.append("a constant value is attached and no wire origin is given")
        return TrustTier.CONSTANT, tuple(reasons)

    reasons.append("no provenance signal; tier not established")
    return TrustTier.UNKNOWN, tuple(reasons)
