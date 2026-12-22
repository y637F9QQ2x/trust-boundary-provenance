"""Immutable data model shared by the analysis stages.

Every value here is frozen and holds only plain data (strings, integers,
enumeration members and tuples), so a row can be compared, hashed and turned
into JSON without surprises, and nothing in the core keeps mutable state.

The central idea is a graded trust taxonomy. Each input source of a handler is
placed in one of four ordered trust tiers (plus an explicit ``UNKNOWN`` for a
source whose provenance the supplied analysis does not establish); a source
consumed at an operation with no intervening revalidation is a *boundary read*.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from types import MappingProxyType
from typing import Tuple

__all__ = [
    "DEFAULT_LIMITS",
    "BOUNDARY_TIERS",
    "BoundaryRead",
    "Exposure",
    "HandlerRow",
    "Limits",
    "OperationKind",
    "Report",
    "SourceInfo",
    "TrustTier",
    "tier_rank",
]


class TrustTier(enum.Enum):
    """How far a value may be trusted, from least (wire) to most (constant).

    The four named tiers are ordered by :func:`tier_rank`. ``UNKNOWN`` is a
    separate, unordered marker for a source whose provenance the supplied
    analysis did not establish; by default it is treated conservatively as a
    boundary tier (see :data:`BOUNDARY_TIERS` and the analysis options).
    """

    WIRE_UNTRUSTED = "wire-untrusted"
    AUTHENTICATED_CALLER = "authenticated-caller"
    LOCALLY_DERIVED = "locally-derived"
    CONSTANT = "constant"
    UNKNOWN = "unknown"


#: Ascending trust order of the four graded tiers (``UNKNOWN`` is unranked).
_TIER_ORDER = (
    TrustTier.WIRE_UNTRUSTED,
    TrustTier.AUTHENTICATED_CALLER,
    TrustTier.LOCALLY_DERIVED,
    TrustTier.CONSTANT,
)
_TIER_RANK = MappingProxyType({tier: rank for rank, tier in enumerate(_TIER_ORDER)})

#: Tiers at or below a trust boundary: a source here reaching a consumer with no
#: intervening revalidation is a boundary read worth a human look. ``UNKNOWN`` is
#: included because an unestablished provenance cannot be assumed trusted.
BOUNDARY_TIERS: Tuple[TrustTier, ...] = (
    TrustTier.WIRE_UNTRUSTED,
    TrustTier.AUTHENTICATED_CALLER,
    TrustTier.UNKNOWN,
)


def tier_rank(tier: TrustTier) -> int:
    """A comparable trust rank: lower is less trusted. ``UNKNOWN`` ranks below wire.

    This lets the analysis pick the least-trusted source reaching a consumer as
    the handler's worst exposure. ``UNKNOWN`` is ranked ``-1`` (below
    :attr:`TrustTier.WIRE_UNTRUSTED`) so the conservative, unestablished case is
    never treated as more trusted than a known wire source.
    """
    return _TIER_RANK.get(tier, -1)


class OperationKind(enum.Enum):
    """A coarse family for a consuming operation, for display and grouping.

    This is descriptive metadata on a boundary read, not the artifact's verdict:
    the verdict is driven by the source tier and whether a revalidation
    intervenes, not by the operation family. The families are deliberately
    generic (not a control-flow or path sink taxonomy) so the map stays a
    source-provenance substrate rather than a sink detector.
    """

    COMPARISON = "comparison"
    ARITHMETIC = "arithmetic"
    INDEX = "index"
    ALLOCATION = "allocation"
    COPY = "copy"
    FORMAT = "format"
    EXTERNAL_CALL = "external-call"
    STORE = "store"
    RETURN = "return"
    OTHER = "other"


class Exposure(enum.Enum):
    """The per-handler verdict, most to least severe."""

    UNVALIDATED_WIRE = "unvalidated-wire"
    UNVALIDATED_CALLER = "unvalidated-caller"
    UNRESOLVED = "unresolved"
    REVALIDATED = "revalidated"
    TRUSTED_ONLY = "trusted-only"
    NO_SOURCE = "no-source"


@dataclass(frozen=True)
class Limits:
    """Hard caps that keep the analysis bounded on hostile or oversized input.

    ``max_handlers``, ``max_sources`` and ``max_reaches`` cap each list on its
    own; ``max_work`` caps the *aggregate* scanning work (every source
    classified, every forward-reach edge, every guard evaluated) across the
    whole component, so a product of in-cap lists (many handlers, each with many
    edges, each carrying many guards) cannot multiply into unbounded work.
    Exceeding ``max_work`` raises :class:`~.errors.LimitError` (or, when the
    caller opts in, ends the analysis early with a truncated, warned report);
    nothing is silently truncated.
    """

    max_handlers: int = 65536
    max_sources: int = 4096
    max_reaches: int = 8192
    max_name_len: int = 4096
    max_work: int = 2_000_000


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class SourceInfo:
    """One classified input source of a handler."""

    name: str
    kind: str
    origin: str
    tier: TrustTier
    reasons: Tuple[str, ...] = ()

    @property
    def is_boundary(self) -> bool:
        """Whether this source sits at or below a trust boundary."""
        return self.tier in BOUNDARY_TIERS


@dataclass(frozen=True)
class BoundaryRead:
    """One forward-reach edge from a source to a consuming operation, classified."""

    source: str
    tier: TrustTier
    operation: str
    op_kind: OperationKind
    revalidated: bool
    revalidation: str = ""

    @property
    def is_boundary_read(self) -> bool:
        """A boundary-tier source consumed with no intervening revalidation."""
        return (self.tier in BOUNDARY_TIERS) and not self.revalidated


@dataclass(frozen=True)
class HandlerRow:
    """The provenance map computed for one handler."""

    name: str
    address: str
    exposure: Exposure
    score: int
    sources: Tuple[SourceInfo, ...] = ()
    boundary_reads: Tuple[BoundaryRead, ...] = ()
    revalidated_reads: Tuple[BoundaryRead, ...] = ()
    trusted_reads: Tuple[BoundaryRead, ...] = ()
    unresolved_sources: Tuple[str, ...] = ()
    worst_tier: TrustTier = TrustTier.CONSTANT
    reasons: Tuple[str, ...] = ()

    @property
    def is_exposed(self) -> bool:
        """Whether this handler has an unrevalidated boundary read worth a look."""
        return self.exposure in (Exposure.UNVALIDATED_WIRE, Exposure.UNVALIDATED_CALLER)


@dataclass(frozen=True)
class Report:
    """The full analysis of one component (a binary or module of handlers)."""

    component: str = ""
    binary: str = ""
    rows: Tuple[HandlerRow, ...] = ()
    warnings: Tuple[str, ...] = ()
    truncated: bool = False
    handlers_seen: int = 0
    #: The analysis option the rows were computed with: whether an ``UNKNOWN``
    #: source counts as a boundary tier. The renderers use it so the per-source
    #: and per-edge boundary flags agree with the verdict buckets.
    treat_unknown_as_untrusted: bool = True

    @property
    def exposed(self) -> Tuple[HandlerRow, ...]:
        return tuple(row for row in self.rows if row.is_exposed)
