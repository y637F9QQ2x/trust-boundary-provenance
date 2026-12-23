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

from .model import DEFAULT_LIMITS, BoundaryRead, Exposure, HandlerRow, Limits, Report, SourceInfo, TrustTier
from .reach import analyze_component

__all__ = [
    "MAX_DETAIL_LINES_PER_HANDLER",
    "MAX_DETAIL_LINES_PER_REPORT",
    "build_provenance_map",
    "markdown_report",
    "omitted_detail_lines",
    "plaintext_report",
    "report_to_dict",
]

#: Detail lines rendered per handler in the human-readable reports. The JSON
#: export (:func:`report_to_dict`) always keeps every source and read.
MAX_DETAIL_LINES_PER_HANDLER = 64

#: Detail lines rendered per human-readable report, over all handlers.
MAX_DETAIL_LINES_PER_REPORT = 20_000

_EXPOSURE_LABEL = MappingProxyType({
    Exposure.UNVALIDATED_WIRE: "UNVALIDATED WIRE",
    Exposure.UNVALIDATED_CALLER: "unvalidated caller",
    Exposure.UNRESOLVED: "unresolved",
    Exposure.REVALIDATED: "revalidated",
    Exposure.TRUSTED_ONLY: "trusted only",
    Exposure.NO_SOURCE: "no source",
})


def _is_boundary_tier(tier: TrustTier, treat_unknown_as_untrusted: bool) -> bool:
    """Whether ``tier`` is a boundary tier under the analysis option the report used."""
    if tier is TrustTier.UNKNOWN:
        return treat_unknown_as_untrusted
    return tier in (TrustTier.WIRE_UNTRUSTED, TrustTier.AUTHENTICATED_CALLER)


def _source_to_dict(source: SourceInfo, treat_unknown_as_untrusted: bool = True) -> Dict[str, Any]:
    return {
        "name": source.name,
        "kind": source.kind,
        "origin": source.origin,
        "tier": source.tier.value,
        "is_boundary": _is_boundary_tier(source.tier, treat_unknown_as_untrusted),
        "reasons": list(source.reasons),
    }


def _edge_to_dict(edge: BoundaryRead, treat_unknown_as_untrusted: bool = True) -> Dict[str, Any]:
    return {
        "source": edge.source,
        "tier": edge.tier.value,
        "operation": edge.operation,
        "op_kind": edge.op_kind.value,
        "revalidated": edge.revalidated,
        "revalidation": edge.revalidation,
        "is_boundary_read": _is_boundary_tier(edge.tier, treat_unknown_as_untrusted) and not edge.revalidated,
    }


def _row_to_dict(row: HandlerRow, treat_unknown_as_untrusted: bool = True) -> Dict[str, Any]:
    unknown = treat_unknown_as_untrusted
    return {
        "name": row.name,
        "address": row.address,
        "exposure": row.exposure.value,
        "score": row.score,
        "is_exposed": row.is_exposed,
        "worst_tier": row.worst_tier.value,
        "sources": [_source_to_dict(source, unknown) for source in row.sources],
        "boundary_reads": [_edge_to_dict(edge, unknown) for edge in row.boundary_reads],
        "revalidated_reads": [_edge_to_dict(edge, unknown) for edge in row.revalidated_reads],
        "trusted_reads": [_edge_to_dict(edge, unknown) for edge in row.trusted_reads],
        "unresolved_sources": list(row.unresolved_sources),
        "reasons": list(row.reasons),
    }


def report_to_dict(report: Report) -> Dict[str, Any]:
    """The full report as a JSON-serializable dict.

    The per-source ``is_boundary`` and per-edge ``is_boundary_read`` flags follow
    the option the report was computed with (``treat_unknown_as_untrusted``),
    so they agree with the bucket each edge is listed in.
    """
    rows = [_row_to_dict(row, report.treat_unknown_as_untrusted) for row in report.rows]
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
        "options": {"treat_unknown_as_untrusted": report.treat_unknown_as_untrusted},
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


#: Every character ``str.splitlines`` treats as a line boundary (CR, LF, VT, FF,
#: FS, GS, RS, NEL, LINE SEPARATOR, PARAGRAPH SEPARATOR), mapped to a space.
_LINE_BREAKS = MappingProxyType(dict.fromkeys(map(ord, "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"), " "))


def _one_line(text: str) -> str:
    """``text`` with every line-break character folded to a space, so a name cannot start a new report line."""
    return text.translate(_LINE_BREAKS)


def _escape(text: str) -> str:
    return _one_line(text.replace("|", "\\|"))


def _settings_line(report: Report) -> str:
    if report.treat_unknown_as_untrusted:
        return "Sources of unestablished provenance (tier unknown) are treated as untrusted."
    return "Sources of unestablished provenance (tier unknown) are not treated as untrusted."


def _edge_text(edge: BoundaryRead) -> str:
    text = f"{edge.source or '(empty name)'} ({edge.tier.value}) -> {edge.operation or '(unnamed)'} [{edge.op_kind.value}]"
    if edge.revalidated:
        text += f", revalidated by {edge.revalidation}" if edge.revalidation else ", revalidated"
    return text


def _detail_lines(row: HandlerRow) -> List[str]:
    """One line per source, read, unresolved source and reason of a row (unescaped)."""
    lines: List[str] = []
    for source in row.sources:
        reason = "; ".join(source.reasons)
        lines.append(f"Source {source.name or '(empty name)'}: {source.tier.value}" + (f" ({reason})" if reason else ""))
    lines.extend(f"Boundary read: {_edge_text(edge)}" for edge in row.boundary_reads)
    lines.extend(f"Revalidated read: {_edge_text(edge)}" for edge in row.revalidated_reads)
    lines.extend(f"Unresolved source: {name}" for name in row.unresolved_sources)
    lines.extend(f"Reason: {reason}" for reason in row.reasons)
    return lines


def _capped_details(rows: List[HandlerRow]) -> "tuple":
    """Per-row detail lines under the per-handler and per-report caps, and the omitted count.

    A capped row ends with an ``and N more ... (see the JSON export)`` line, so
    no omission is silent.
    """
    budget = MAX_DETAIL_LINES_PER_REPORT
    capped: List[List[str]] = []
    omitted = 0
    for row in rows:
        lines = _detail_lines(row)
        keep = max(0, min(len(lines), MAX_DETAIL_LINES_PER_HANDLER, budget))
        budget -= keep
        dropped = len(lines) - keep
        kept = lines[:keep]
        if dropped:
            omitted += dropped
            kept.append(f"and {dropped} more detail line(s) (see the JSON export)")
        capped.append(kept)
    return capped, omitted


def omitted_detail_lines(report: Report, *, include_unexposed: bool = False) -> int:
    """How many detail lines the human-readable reports leave out under the caps (0 when none)."""
    return _capped_details(_ordered(report, include_unexposed))[1]


def markdown_report(report: Report, title: str, *, include_unexposed: bool = False) -> str:
    """A Markdown table of the handler rows, most exposed first, then a detail section per row.

    The detail section lists, per handler, every source with its tier and
    reason, each boundary read and revalidated read as ``source (tier) ->
    operation [family]``, the unresolved sources and the row's reasons and notes.
    """
    lines: List[str] = [f"# {_escape(title)}", ""]
    meta = _escape(report.component or report.binary or "(unnamed component)")
    if report.binary and report.component:
        meta += f"  `{_escape(report.binary)}`"
    lines.append(meta)
    lines.append("")
    lines.append(f"Analyzed {len(report.rows)} handler(s); {len(report.exposed)} with an unrevalidated boundary read.")
    lines.append(_settings_line(report))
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
    lines.append("")
    lines.append("## Handler details")
    details, _ = _capped_details(shown)
    for row, row_lines in zip(shown, details):
        lines.append("")
        heading = _escape(row.name or "(unnamed)")
        if row.address:
            heading += f" ({row.address})"
        lines.append(f"### {heading}")
        lines.append("")
        lines.extend(f"- {_escape(line)}" for line in row_lines)
    return "\n".join(lines) + "\n"


def plaintext_report(report: Report, title: str, *, include_unexposed: bool = False) -> str:
    """A plain-text rendering of the rows (shown beside the Markdown in the UI)."""
    lines: List[str] = [_one_line(title), "", _settings_line(report), ""]
    shown = _ordered(report, include_unexposed)
    if not shown:
        lines.append("No handlers with an unrevalidated boundary read.")
    details, _ = _capped_details(shown)
    for row, row_lines in zip(shown, details):
        header = _one_line(f"{row.name or '(unnamed)'} {row.address}".rstrip())
        lines.append(f"{header}: {_EXPOSURE_LABEL[row.exposure]} (score {row.score}, worst {row.worst_tier.value})")
        for line in row_lines:
            lines.append(f"    - {_one_line(line)}")
    for warning in report.warnings:
        lines.append(f"warning: {_one_line(warning)}")
    return "\n".join(lines) + "\n"


def _rank_key(row: HandlerRow) -> tuple:
    """Score first; within a score, more boundary reads, then a known tier before unknown, then the name."""
    return (-row.score, -len(row.boundary_reads), row.worst_tier is TrustTier.UNKNOWN, row.name)


def _ordered(report: Report, include_unexposed: bool) -> List[HandlerRow]:
    """The rows shown in the human-readable reports (the JSON keeps the input order)."""
    rows = list(report.rows)
    if not include_unexposed:
        rows = [row for row in rows if row.exposure not in (Exposure.TRUSTED_ONLY, Exposure.NO_SOURCE)]
    rows.sort(key=_rank_key)
    return rows
