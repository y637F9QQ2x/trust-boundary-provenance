"""Pure-Python core of Trust-Boundary Provenance Map (no Binary Ninja, no I/O, stdlib only).

The public surface is :func:`build_provenance_map` (the entry point
bn-orchestrator-mcp wraps) and :func:`analyze_component` (which returns the
structured :class:`~trust_boundary_provenance.core.model.Report`).
"""

from __future__ import annotations

from .errors import LimitError, ParseError, ProvenanceError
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
from .reach import analyze_component, analyze_handler
from .report import build_provenance_map, markdown_report, plaintext_report, report_to_dict
from .sources import classify_source

__all__ = [
    "DEFAULT_LIMITS",
    "BoundaryRead",
    "Exposure",
    "HandlerRow",
    "LimitError",
    "Limits",
    "OperationKind",
    "ParseError",
    "ProvenanceError",
    "Report",
    "SourceInfo",
    "TrustTier",
    "analyze_component",
    "analyze_handler",
    "build_provenance_map",
    "classify_source",
    "markdown_report",
    "plaintext_report",
    "report_to_dict",
    "tier_rank",
]
