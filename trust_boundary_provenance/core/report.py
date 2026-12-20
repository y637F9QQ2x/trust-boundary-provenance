"""Render a :class:`.model.Report` as JSON (for the orchestrator) and Markdown (for the UI).

:func:`build_provenance_map` is the single entry point the orchestrator wraps:
it takes the supplied Binary Ninja analysis data for one component and returns a
plain JSON-serializable dict, the reusable per-handler source-tiering and
boundary-read map. No bytes are parsed; the function is pure composition over the
facts the caller supplies.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, List

from .model import DEFAULT_LIMITS, BoundaryRead, Exposure, HandlerRow, Limits, Report, SourceInfo
from .reach import analyze_component

__all__ = ["build_provenance_map", "markdown_report", "plaintext_report", "report_to_dict"]

_EXPOSURE_LABEL = MappingProxyType({
    Exposure.UNVALIDATED_WIRE: "UNVALIDATED WIRE",
    Exposure.UNVALIDATED_CALLER: "unvalidated caller",
    Exposure.UNRESOLVED: "unresolved",
    Exposure.REVALIDATED: "revalidated",
    Exposure.TRUSTED_ONLY: "trusted only",
    Exposure.NO_SOURCE: "no source",
})


def _source_to_dict(source: SourceInfo) -> Dict[str, Any]:
    return {
        "name": source.name,
        "kind": source.kind,
        "origin": source.origin,
        "tier": source.tier.value,
        "is_boundary": source.is_boundary,
        "reasons": list(source.reasons),
    }


def _edge_to_dict(edge: BoundaryRead) -> Dict[str, Any]:
    return {
        "source": edge.source,
        "tier": edge.tier.value,
        "operation": edge.operation,
        "op_kind": edge.op_kind.value,
        "revalidated": edge.revalidated,
        "revalidation": edge.revalidation,
        "is_boundary_read": edge.is_boundary_read,
    }


def _row_to_dict(row: HandlerRow) -> Dict[str, Any]:
    return {
        "name": row.name,
        "address": row.address,
        "exposure": row.exposure.value,
        "score": row.score,
        "is_exposed": row.is_exposed,
        "worst_tier": row.worst_tier.value,
        "sources": [_source_to_dict(source) for source in row.sources],
        "boundary_reads": [_edge_to_dict(edge) for edge in row.boundary_reads],
        "revalidated_reads": [_edge_to_dict(edge) for edge in row.revalidated_reads],
        "trusted_reads": [_edge_to_dict(edge) for edge in row.trusted_reads],
        "unresolved_sources": list(row.unresolved_sources),
        "reasons": list(row.reasons),
    }


def report_to_dict(report: Report) -> Dict[str, Any]:
    """The full report as a JSON-serializable dict."""
    rows = [_row_to_dict(row) for row in report.rows]
    exposure_counts: Dict[str, int] = {exposure.value: 0 for exposure in Exposure}
    tier_counts: Dict[str, int] = {}
    for row in report.rows:
        exposure_counts[row.exposure.value] += 1
        for source in row.sources:
            tier_counts[source.tier.value] = tier_counts.get(source.tier.value, 0) + 1
    return {
        "component": report.component,
        "binary": report.binary,
        "handlers_seen": report.handlers_seen,
        "handlers_analyzed": len(report.rows),
        "truncated": report.truncated,
        "warnings": list(report.warnings),
        "exposure_counts": exposure_counts,
        "tier_counts": tier_counts,
        "exposed_handlers": [row.name or row.address or str(index)
                             for index, row in enumerate(report.rows) if row.is_exposed],
        "rows": rows,
    }


def build_provenance_map(component: Any, *, limits: Limits = DEFAULT_LIMITS,
                         treat_unknown_as_untrusted: bool = True) -> Dict[str, Any]:
    """Build the per-handler trust-tier and boundary-read map for one component.

    This is the orchestrator tool entry point (requirement ``bn_analysis``: the
    caller supplies the per-handler sources and forward-reach edges). Returns a
    JSON-serializable dict; raises :class:`.errors.ParseError` on malformed input.
    """
    report = analyze_component(component, limits=limits,
                               treat_unknown_as_untrusted=treat_unknown_as_untrusted)
    return report_to_dict(report)


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def markdown_report(report: Report, title: str, *, include_unexposed: bool = False) -> str:
    """A Markdown table of the handler rows, most exposed first."""
    lines: List[str] = [f"# {_escape(title)}", ""]
    meta = _escape(report.component or report.binary or "(unnamed component)")
    if report.binary and report.component:
        meta += f"  `{_escape(report.binary)}`"
    lines.append(meta)
    lines.append("")
    lines.append(f"Analyzed {len(report.rows)} handler(s); {len(report.exposed)} with an unrevalidated boundary read.")
    if report.truncated:
        lines.append("")
        lines.append(f"Note: input truncated; at least {report.handlers_seen} handlers were present.")
    for warning in report.warnings:
        lines.append(f"- Warning: {_escape(warning)}")
    lines.append("")
    shown = _ordered(report, include_unexposed)
    if not shown:
        lines.append("No handlers with an unrevalidated boundary read.")
        return "\n".join(lines) + "\n"
    lines.append("| Handler | Address | Exposure | Score | Worst tier | Boundary reads |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for row in shown:
        reads = ", ".join(sorted({edge.operation or edge.op_kind.value
                                  for edge in row.boundary_reads})) or "-"
        lines.append(
            f"| {_escape(row.name or '-')} | {row.address or '-'} | {_EXPOSURE_LABEL[row.exposure]} "
            f"| {row.score} | {row.worst_tier.value} | {_escape(reads)} |"
        )
    return "\n".join(lines) + "\n"


def plaintext_report(report: Report, title: str, *, include_unexposed: bool = False) -> str:
    """A plain-text rendering of the rows (shown beside the Markdown in the UI)."""
    lines: List[str] = [title, ""]
    shown = _ordered(report, include_unexposed)
    if not shown:
        lines.append("No handlers with an unrevalidated boundary read.")
    for row in shown:
        header = f"{row.name or '(unnamed)'} {row.address}".rstrip()
        lines.append(f"{header}: {_EXPOSURE_LABEL[row.exposure]} (score {row.score}, worst {row.worst_tier.value})")
        for reason in row.reasons:
            lines.append(f"    - {reason}")
    for warning in report.warnings:
        lines.append(f"warning: {warning}")
    return "\n".join(lines) + "\n"


def _ordered(report: Report, include_unexposed: bool) -> List[HandlerRow]:
    rows = list(report.rows)
    if not include_unexposed:
        rows = [row for row in rows if row.exposure not in (Exposure.TRUSTED_ONLY, Exposure.NO_SOURCE)]
    rows.sort(key=lambda row: (-row.score, row.name))
    return rows
