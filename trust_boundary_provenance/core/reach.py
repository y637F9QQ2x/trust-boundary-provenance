"""Forward-reach a classified source to its consuming operations and compose the map.

This module turns the facts the research workflow supplies per handler, the
input sources (classified by :mod:`.sources`) and the forward-reach edges from
each source to a consuming operation, into the per-handler provenance map: one
:class:`.model.HandlerRow` carrying every source with its trust tier and every
boundary read (a boundary-tier source consumed with no intervening
revalidation).

The reach edge records, per consumer, whether a *revalidation* dominates the
path from source to consumer. A revalidation is an access check, a
re-authentication, a sanitizer, or a bounds / canonicalization check. The caller
may state it directly (``revalidated: true``) or list the intervening guard
operations (``guards: [...]``) for the core to classify against the built-in
revalidation table.

The analysis is detection only: it maps where untrusted data is consumed without
revalidation. It emits no exploit and performs no action.
"""

from __future__ import annotations

import itertools
import re
from types import MappingProxyType
from typing import Any, Callable, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from .coerce import bounded_text, fold_text, opt_int
from .errors import LimitError, ParseError
from .model import (
    DEFAULT_LIMITS,
    BoundaryRead,
    Exposure,
    HandlerRow,
    Limits,
    OperationKind,
    Report,
    SourceInfo,
    TrustTier,
    tier_rank,
)
from .sources import classify_source

__all__ = [
    "OPERATION_KINDS",
    "REVALIDATION_OPS",
    "analyze_component",
    "analyze_handler",
    "classify_operation",
    "is_revalidation",
]

#: Canonical consuming-operation base names to their coarse family (for display).
OPERATION_KINDS: Mapping[str, OperationKind] = MappingProxyType({
    "cmp": OperationKind.COMPARISON,
    "compare": OperationKind.COMPARISON,
    "strcmp": OperationKind.COMPARISON,
    "memcmp": OperationKind.COMPARISON,
    "equals": OperationKind.COMPARISON,
    "test": OperationKind.COMPARISON,
    "add": OperationKind.ARITHMETIC,
    "sub": OperationKind.ARITHMETIC,
    "mul": OperationKind.ARITHMETIC,
    "arith": OperationKind.ARITHMETIC,
    "index": OperationKind.INDEX,
    "subscript": OperationKind.INDEX,
    "offset": OperationKind.INDEX,
    "arrayget": OperationKind.INDEX,
    "alloc": OperationKind.ALLOCATION,
    "malloc": OperationKind.ALLOCATION,
    "calloc": OperationKind.ALLOCATION,
    "allocatepool": OperationKind.ALLOCATION,
    "heapalloc": OperationKind.ALLOCATION,
    "memcpy": OperationKind.COPY,
    "memmove": OperationKind.COPY,
    "copy": OperationKind.COPY,
    "strcpy": OperationKind.COPY,
    "rtlcopymemory": OperationKind.COPY,
    "sprintf": OperationKind.FORMAT,
    "printf": OperationKind.FORMAT,
    "format": OperationKind.FORMAT,
    "wsprintf": OperationKind.FORMAT,
    "call": OperationKind.EXTERNAL_CALL,
    "invoke": OperationKind.EXTERNAL_CALL,
    "dispatch": OperationKind.EXTERNAL_CALL,
    "store": OperationKind.STORE,
    "write": OperationKind.STORE,
    "set": OperationKind.STORE,
    "assign": OperationKind.STORE,
    "return": OperationKind.RETURN,
    "ret": OperationKind.RETURN,
})

#: Canonical revalidation base names: an access check, re-auth, sanitizer or bounds check.
REVALIDATION_OPS = frozenset({
    "accesscheck", "accesscheckandauditalarm", "seaccesscheck", "privilegecheck",
    "ntaccesscheck", "authzaccesscheck", "checktokenmembership", "impersonate",
    "rpcimpersonateclient", "impersonateloggedonuser", "reauthenticate", "authenticate",
    "validate", "verify", "sanitize", "canonicalize", "getfullpathname", "pathcanonicalize",
    "rtldospathnametontpathname", "boundscheck", "checkbounds", "clamp", "isvalid",
    "validateinput", "checklength", "rangecheck",
})

#: Separator pattern used to split an operation name into tokens.
_OP_SEP = re.compile(r"[^a-z0-9]+")

#: Binary Ninja default names for unnamed code and data (``sub_401000``,
#: ``j_sub_401000``, ``data_404000``): never a known mnemonic, so they are not
#: matched against the operation table (``sub`` would read as arithmetic).
_AUTO_NAME = re.compile(r"(?:j_)*(?:sub|data)_[0-9a-f]*[0-9][0-9a-f]*")

#: Tokens that negate a following guard token: ``skip_verify``, ``no_validate``,
#: ``bypass_sanitize`` and ``copy_without_verify`` are not revalidations.
_NEGATION_TOKENS = frozenset({
    "skip", "skipped", "no", "not", "non", "bypass", "bypassed", "without", "disable", "disabled",
    "ignore", "ignored", "omit", "unchecked",
})


class _WorkBudget:
    """A per-analysis counter that bounds the aggregate scanning work.

    The per-list caps (``max_sources`` per handler, ``max_reaches`` per handler,
    guards per edge) each stay within a single list; none of them bounds their
    *product*. A single counter threaded through the whole component analysis
    does: every source classified, every forward-reach edge and every guard
    evaluated spends one unit, so a compact object graph that presents those
    lengths repeatedly (via list aliasing) or a max-cap component cannot
    multiply into unbounded work. Exceeding the budget raises
    :class:`.errors.LimitError` (never a silent truncation): the analysis
    refuses hostile or oversized input rather than hanging. The object is
    created per call, so the core keeps no module-level mutable state.
    """

    __slots__ = ("_remaining", "_total")

    def __init__(self, total: int) -> None:
        self._remaining = total
        self._total = total

    def spend(self, units: int, where: str) -> None:
        self._remaining -= units
        if self._remaining < 0:
            raise LimitError(
                f"analysis exceeded the work budget of {self._total} units "
                "(too many sources, forward-reach edges or guards in total)",
                where=where,
            )


def _fold_name(name: object) -> str:
    """Drop any namespace / module prefix and leading underscores, and lowercase."""
    text = fold_text(name).strip()
    for separator in ("!", "::", "."):
        if separator in text:
            text = text.rsplit(separator, 1)[-1]
    return text.lstrip("_").lower()


def _split_name(name: object) -> Tuple[str, List[str]]:
    """The alnum-only concatenation of an operation name and its separator-split tokens."""
    tokens = [token for token in _OP_SEP.split(_fold_name(name)) if token]
    return "".join(tokens), tokens


def _base_forms(base: str) -> Iterator[str]:
    """``base`` with its trailing ``A``/``W`` and ``Ex`` / digit trimmings."""
    forms = [base]
    if base[-1:] in ("a", "w") and len(base) > 1:
        forms.append(base[:-1])
    for form in forms:
        yield form
        yield form.rstrip("0123456789")
        if form.endswith("ex"):
            yield form[:-2]


def _keys_of(bases: Iterable[str]) -> Iterator[str]:
    """Candidate lookup keys for the given bases, in order, each yielded once.

    Deduplication uses a set (linear in the key count, never the quadratic
    list-membership scan a many-token name would otherwise cost), and the keys
    are produced lazily so a caller that finds a match stops early.
    """
    seen = set()
    for base in bases:
        for candidate in _base_forms(base):
            if candidate and candidate not in seen:
                seen.add(candidate)
                yield candidate


def _lookup_keys(name: object) -> List[str]:
    """Candidate lookup keys for an operation name.

    Drops any namespace / module prefix, lowercases, then yields the alnum-only
    concatenation of the remaining name and each separator-split token, each with
    its trailing ``A``/``W`` and ``Ex`` / digit trimmings. This matches a
    canonical mnemonic (``memcpy``, ``SeAccessCheck``) by its concatenated form
    and an underscored or spaced guard name (``sanitize_input``) by one of its
    tokens, without ever raising on hostile input.
    """
    concat, tokens = _split_name(name)
    return list(_keys_of([concat] + tokens))


def _name_cost(name: object) -> int:
    """Work units one operation or guard name costs: one per token, at least one."""
    return max(1, len(_split_name(name)[1]))


def classify_operation(name: object, declared_kind: object = None) -> OperationKind:
    """The coarse family of a consuming operation.

    ``declared_kind`` (the caller's own ``op_kind``) wins when it names a known
    family; otherwise the operation name is matched against the built-in table,
    and an unknown operation is :attr:`OperationKind.OTHER`. Total: a hostile
    scalar folds to ``""`` and so maps to ``OTHER``.
    """
    if declared_kind is not None:
        token = fold_text(declared_kind).strip().lower()
        for kind in OperationKind:
            if token == kind.value:
                return kind
    if _AUTO_NAME.fullmatch(_fold_name(name)):
        return OperationKind.OTHER
    concat, tokens = _split_name(name)
    for candidate in _keys_of([concat] + tokens):
        found = OPERATION_KINDS.get(candidate)
        if found is not None:
            return found
    return OperationKind.OTHER


def _unnegated_tokens(tokens: List[str]) -> Iterator[str]:
    """The tokens before the first negation token (``skip``, ``no``, ``without``, ...)."""
    for token in tokens:
        if token in _NEGATION_TOKENS:
            return
        yield token


def is_revalidation(name: object) -> bool:
    """Whether an operation name is a recognized revalidation (access check, re-auth, sanitizer, bounds check).

    The concatenated name always counts; a single token counts only when no
    negation token (``skip``, ``no``, ``bypass``, ``without``, ``disable``, ...)
    precedes it, so ``skip_verify`` or ``copy_without_verify`` is not a
    revalidation while ``verify_no_overflow`` still is.
    """
    concat, tokens = _split_name(name)
    for candidate in _keys_of(itertools.chain([concat], _unnegated_tokens(tokens))):
        if candidate in REVALIDATION_OPS:
            return True
    return False


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "y", "on")
    if isinstance(value, (int, float)):
        return bool(value)
    return False


def _require_mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ParseError(f"{where} must be an object", where=where)
    return value


def _sequence(value: Any, where: str) -> Sequence[Any]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or isinstance(value, Mapping):
        raise ParseError(f"{where} must be a list", where=where)
    if not isinstance(value, Sequence):
        raise ParseError(f"{where} must be a list", where=where)
    return value


def _classify_sources(raw_sources: Sequence[Any], limits: Limits, where: str,
                      budget: "_WorkBudget") -> Tuple[SourceInfo, ...]:
    if len(raw_sources) > limits.max_sources:
        raise LimitError(f"more than {limits.max_sources} sources", where=where)
    budget.spend(len(raw_sources), where)
    sources: List[SourceInfo] = []
    for index, entry in enumerate(raw_sources):
        item = _require_mapping(entry, f"{where} source {index}")
        name = bounded_text(item.get("name"), limits.max_name_len, f"{where} source {index}")
        kind = bounded_text(item.get("kind") or item.get("ndr_kind") or item.get("type"),
                            limits.max_name_len, f"{where} source {index}")
        origin = bounded_text(item.get("origin"), limits.max_name_len, f"{where} source {index}")
        tier_text = item.get("tier")
        has_value = "value" in item and item.get("value") is not None
        tier, reasons = classify_source(name, kind, origin, tier_text, has_value)
        sources.append(SourceInfo(name=name, kind=kind, origin=origin, tier=tier, reasons=reasons))
    return tuple(sources)


def _revalidated(item: Mapping[str, Any], limits: Limits, where: str,
                 budget: "_WorkBudget") -> Tuple[bool, str]:
    """Whether a revalidation intervenes on this edge, and the one that did.

    An explicit ``revalidated`` boolean wins. Otherwise any guard in ``guards``
    (or a single ``revalidation`` name) that the table recognizes counts.
    """
    if "revalidated" in item:
        flag = _as_bool(item.get("revalidated"))
        if flag and "revalidation" in item:
            return True, bounded_text(item.get("revalidation"), limits.max_name_len, where)
        return flag, ""
    single = item.get("revalidation")
    if single is not None and is_revalidation(single):
        return True, bounded_text(single, limits.max_name_len, where)
    guards = _sequence(item.get("guards"), f"{where} guards")
    if len(guards) > limits.max_reaches:
        raise LimitError(f"more than {limits.max_reaches} guards", where=where)
    budget.spend(len(guards), where)
    for guard in guards:
        # One unit per guard is already spent; a many-token name pays per token.
        budget.spend(_name_cost(guard) - 1, where)
        if is_revalidation(guard):
            return True, bounded_text(guard, limits.max_name_len, where)
    return False, ""


def _reach_edges(raw_reach: Sequence[Any], tiers: Mapping[str, TrustTier], limits: Limits,
                 where: str, budget: "_WorkBudget") -> Tuple[BoundaryRead, ...]:
    if len(raw_reach) > limits.max_reaches:
        raise LimitError(f"more than {limits.max_reaches} forward-reach edges", where=where)
    budget.spend(len(raw_reach), where)
    edges: List[BoundaryRead] = []
    for index, entry in enumerate(raw_reach):
        item = _require_mapping(entry, f"{where} reach {index}")
        source = bounded_text(item.get("source") or item.get("param"), limits.max_name_len,
                              f"{where} reach {index}")
        operation = bounded_text(item.get("operation") or item.get("op") or item.get("sink"),
                                 limits.max_name_len, f"{where} reach {index}")
        # One unit per edge is already spent; a many-token name pays per token.
        budget.spend(_name_cost(operation) - 1, f"{where} reach {index}")
        op_kind = classify_operation(operation, item.get("op_kind"))
        revalidated, revalidation = _revalidated(item, limits, f"{where} reach {index}", budget)
        tier = tiers.get(source, TrustTier.UNKNOWN)
        edges.append(BoundaryRead(source=source, tier=tier, operation=operation, op_kind=op_kind,
                                  revalidated=revalidated, revalidation=revalidation))
    return tuple(edges)


_SCORE = MappingProxyType({
    Exposure.UNVALIDATED_WIRE: 90,
    Exposure.UNVALIDATED_CALLER: 60,
    Exposure.UNRESOLVED: 30,
    Exposure.REVALIDATED: 15,
    Exposure.TRUSTED_ONLY: 5,
    Exposure.NO_SOURCE: 0,
})


def _source_tiers(sources: Tuple[SourceInfo, ...]) -> Tuple[Mapping[str, TrustTier], bool]:
    """Map each source name to the least-trusted tier any source of that name has.

    A forward-reach edge names its source by name, so when two sources share a
    name the lookup is ambiguous. Resolving it to the *least*-trusted tier (the
    lowest :func:`~.model.tier_rank`) is the only safe triage choice: a
    wire-untrusted source must never be masked by a same-named trusted one. It
    is also order-independent, where a last-writer-wins dict was not. The second
    return value is ``True`` when at least one name mapped to sources of
    differing tiers, so the caller can record the ambiguity instead of hiding
    it.
    """
    tiers: dict = {}
    ambiguous = False
    for source in sources:
        if not source.name:
            continue
        existing = tiers.get(source.name)
        if existing is None:
            tiers[source.name] = source.tier
        elif existing is not source.tier:
            ambiguous = True
            if tier_rank(source.tier) < tier_rank(existing):
                tiers[source.name] = source.tier
    return tiers, ambiguous


def _analyze_handler(entry: Mapping[str, Any], index: int, limits: Limits,
                     treat_unknown_as_untrusted: bool, budget: "_WorkBudget",
                     warnings: Optional[List[str]] = None) -> HandlerRow:
    where = f"handler {index}"
    name = bounded_text(entry.get("name") or entry.get("handler"), limits.max_name_len, where)
    raw_addr = entry.get("address") if "address" in entry else entry.get("addr")
    addr = opt_int(raw_addr, limits.max_name_len, where)
    address = f"0x{addr:x}" if addr is not None and addr >= 0 else ""
    notes: List[str] = []
    if not address and raw_addr is not None and not (isinstance(raw_addr, str) and not raw_addr.strip()):
        # A present but unusable address is surfaced, never silently blanked.
        notes.append(f"{where} ({name or 'unnamed'}): the address value ({type(raw_addr).__name__}) is not a "
                     "non-negative integer or 0x hex string, so no address is shown")
        if warnings is not None:
            warnings.extend(notes)

    sources = _classify_sources(_sequence(entry.get("sources"), f"{where} sources"), limits, where, budget)
    tiers, ambiguous_tiers = _source_tiers(sources)

    edges = _reach_edges(_sequence(entry.get("reaches") or entry.get("forward_reach")
                                   or entry.get("consumers"), f"{where} reaches"),
                         tiers, limits, where, budget)

    def is_boundary_tier(tier: TrustTier) -> bool:
        if tier is TrustTier.UNKNOWN:
            return treat_unknown_as_untrusted
        return tier in (TrustTier.WIRE_UNTRUSTED, TrustTier.AUTHENTICATED_CALLER)

    boundary: List[BoundaryRead] = []
    revalidated: List[BoundaryRead] = []
    trusted: List[BoundaryRead] = []
    for edge in edges:
        if is_boundary_tier(edge.tier):
            if edge.revalidated:
                revalidated.append(edge)
            else:
                boundary.append(edge)
        else:
            trusted.append(edge)

    consumed = {edge.source for edge in edges}
    unresolved = tuple(source.name for source in sources
                       if is_boundary_tier(source.tier) and source.name and source.name not in consumed)

    reasons: List[str] = []
    if boundary:
        worst = min((edge.tier for edge in boundary), key=tier_rank)
        if worst is TrustTier.AUTHENTICATED_CALLER:
            exposure = Exposure.UNVALIDATED_CALLER
            reasons.append("an authenticated-caller source is consumed with no intervening revalidation")
        else:
            exposure = Exposure.UNVALIDATED_WIRE
            if worst is TrustTier.UNKNOWN:
                reasons.append("a source of unestablished provenance is consumed with no revalidation "
                               "(treated conservatively as untrusted)")
            else:
                reasons.append("a wire-untrusted source is consumed with no intervening revalidation")
        ops = ", ".join(sorted({edge.operation or edge.op_kind.value for edge in boundary}))
        reasons.append(f"boundary read(s) at: {ops}")
        worst_tier = worst
    elif unresolved:
        # UNRESOLVED outranks REVALIDATED (see Exposure / _SCORE): an unresolved
        # boundary source is not known to be checked, so it is the more severe
        # verdict and must be tested before the revalidated bucket, even when
        # some other source on this handler was revalidated.
        exposure = Exposure.UNRESOLVED
        reasons.append("boundary-tier source(s) present, but no forward-reach was supplied to confirm a consumer")
        worst_tier = min((tiers[name] for name in unresolved), key=tier_rank)
    elif revalidated:
        exposure = Exposure.REVALIDATED
        reasons.append("every boundary-tier source is revalidated before it is consumed")
        worst_tier = min((edge.tier for edge in revalidated), key=tier_rank)
    elif sources:
        exposure = Exposure.TRUSTED_ONLY
        reasons.append("only locally-derived or constant sources")
        worst_tier = min((source.tier for source in sources), key=tier_rank)
    else:
        exposure = Exposure.NO_SOURCE
        reasons.append("no input sources enumerated for this handler")
        worst_tier = TrustTier.CONSTANT

    if ambiguous_tiers:
        reasons.append("note: two or more sources share a name with different trust tiers; "
                       "each forward-reach to that name was resolved to the least-trusted of them")
    reasons.extend(f"note: {note}" for note in notes)

    return HandlerRow(
        name=name,
        address=address,
        exposure=exposure,
        score=_SCORE[exposure],
        sources=sources,
        boundary_reads=tuple(boundary),
        revalidated_reads=tuple(revalidated),
        trusted_reads=tuple(trusted),
        unresolved_sources=unresolved,
        worst_tier=worst_tier,
        reasons=tuple(reasons),
    )


def analyze_handler(handler: Any, *, limits: Limits = DEFAULT_LIMITS,
                    treat_unknown_as_untrusted: bool = True) -> HandlerRow:
    """Analyze one handler mapping and return its :class:`.model.HandlerRow`."""
    item = _require_mapping(handler, "handler")
    return _analyze_handler(item, 0, limits, treat_unknown_as_untrusted, _WorkBudget(limits.max_work))


def analyze_component(component: Any, *, limits: Limits = DEFAULT_LIMITS,
                      treat_unknown_as_untrusted: bool = True,
                      progress: Optional[Callable[[int, int], None]] = None) -> Report:
    """Analyze one component and return its provenance :class:`.model.Report`.

    ``component`` is the structured Binary Ninja analysis data: a mapping with an
    optional ``name``/``binary`` and a ``handlers`` list, each handler carrying
    ``sources`` and ``reaches`` (the forward-reach edges to consuming
    operations). Malformed input raises :class:`.errors.ParseError`; an input
    larger than ``limits`` is truncated and the report records it (``truncated``
    and a warning naming "at least" how many handlers there were), never dropped
    silently.

    ``progress``, when given, is called as ``progress(done, total)`` before each
    handler is analyzed and once at the end. A caller running the analysis in a
    cancellable background task may raise its own exception from it to abort;
    that exception propagates unchanged.
    """
    data = _require_mapping(component, "component")
    name = bounded_text(data.get("name") or data.get("component"), limits.max_name_len, "component")
    binary = bounded_text(data.get("binary") or data.get("module"), limits.max_name_len, "component")

    raw_handlers = _sequence(data.get("handlers"), "handlers")
    warnings: List[str] = []
    truncated = False
    total = len(raw_handlers)
    processed = raw_handlers
    if total > limits.max_handlers:
        truncated = True
        processed = raw_handlers[: limits.max_handlers]
        warnings.append(f"input lists at least {total} handlers; only the first {limits.max_handlers} were analyzed")

    budget = _WorkBudget(limits.max_work)
    rows: List[HandlerRow] = []
    count = len(processed)
    for index, entry in enumerate(processed):
        if progress is not None:
            progress(index, count)
        item = _require_mapping(entry, f"handlers[{index}]")
        rows.append(_analyze_handler(item, index, limits, treat_unknown_as_untrusted, budget, warnings))

    if progress is not None:
        progress(count, count)

    return Report(component=name, binary=binary, rows=tuple(rows), warnings=tuple(warnings),
                  truncated=truncated, handlers_seen=total)
