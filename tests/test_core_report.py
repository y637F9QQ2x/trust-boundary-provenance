"""Tests for the JSON, Markdown and plain-text rendering."""

from __future__ import annotations

import json

from trust_boundary_provenance.core.model import Limits
from trust_boundary_provenance.core.reach import analyze_component
from trust_boundary_provenance.core.report import (
    build_provenance_map,
    markdown_report,
    plaintext_report,
    report_to_dict,
)

SMALL = Limits(max_handlers=8, max_sources=8, max_reaches=8, max_name_len=128)

COMPONENT = {
    "name": "svc", "binary": "svc.dll",
    "handlers": [
        {"name": "Hot", "address": "0x401000",
         "sources": [{"name": "Buf", "origin": "wire [in]"}],
         "reaches": [{"source": "Buf", "operation": "memcpy", "revalidated": False}]},
        {"name": "Safe",
         "sources": [{"name": "K", "origin": "constant", "value": 1}],
         "reaches": [{"source": "K", "operation": "memcpy"}]},
    ],
}


def test_build_provenance_map_is_json_serializable():
    result = build_provenance_map(COMPONENT, limits=SMALL)
    assert isinstance(result, dict)
    text = json.dumps(result)
    assert isinstance(json.loads(text), dict)


def test_report_to_dict_shape():
    report = analyze_component(COMPONENT, limits=SMALL)
    data = report_to_dict(report)
    assert data["component"] == "svc" and data["binary"] == "svc.dll"
    assert data["handlers_seen"] == 2 and data["handlers_analyzed"] == 2
    assert data["exposed_handlers"] == ["Hot"]
    assert data["exposure_counts"]["unvalidated-wire"] == 1
    assert data["exposure_counts"]["trusted-only"] == 1
    assert data["tier_counts"]["wire-untrusted"] == 1
    assert data["tier_counts"]["constant"] == 1
    hot = data["rows"][0]
    assert hot["is_exposed"] is True
    assert hot["boundary_reads"][0]["is_boundary_read"] is True
    assert hot["sources"][0]["tier"] == "wire-untrusted"


def test_markdown_report_lists_exposed():
    report = analyze_component(COMPONENT, limits=SMALL)
    md = markdown_report(report, "Title")
    assert "# Title" in md
    assert "Hot" in md
    assert "Safe" not in md  # trusted-only handler hidden by default
    assert md.endswith("\n")


def test_markdown_report_include_unexposed():
    report = analyze_component(COMPONENT, limits=SMALL)
    md = markdown_report(report, "Title", include_unexposed=True)
    assert "Hot" in md and "Safe" in md


def test_markdown_report_no_exposed():
    report = analyze_component({"handlers": [{"name": "Safe",
                                              "sources": [{"name": "K", "origin": "constant"}],
                                              "reaches": []}]}, limits=SMALL)
    md = markdown_report(report, "Title")
    assert "No handlers with an unrevalidated boundary read." in md


def test_markdown_report_truncation_note():
    limits = Limits(max_handlers=1, max_sources=4, max_reaches=4, max_name_len=64)
    report = analyze_component({"handlers": [
        {"name": "A", "sources": [{"name": "x", "origin": "wire"}],
         "reaches": [{"source": "x", "operation": "memcpy"}]},
        {"name": "B"},
    ]}, limits=limits)
    md = markdown_report(report, "T")
    assert "at least 2 handlers" in md
    assert "Warning:" in md


def test_plaintext_report():
    report = analyze_component(COMPONENT, limits=SMALL)
    text = plaintext_report(report, "Title")
    assert "Hot" in text
    assert "boundary read" in text.lower()


def test_plaintext_report_no_exposed():
    report = analyze_component({"handlers": []}, limits=SMALL)
    text = plaintext_report(report, "Title")
    assert "No handlers with an unrevalidated boundary read." in text


def test_markdown_escapes_pipes():
    report = analyze_component({"handlers": [
        {"name": "a|b", "sources": [{"name": "x", "origin": "wire"}],
         "reaches": [{"source": "x", "operation": "we|ird"}]},
    ]}, limits=SMALL)
    md = markdown_report(report, "T")
    assert "a\\|b" in md


def test_markdown_escapes_component_and_binary_meta():
    # The component/binary meta line must be escaped like every other cell: a
    # newline or pipe in the name must not split the line or inject a row.
    report = analyze_component({"name": "evil\nInjected | x | y", "binary": "b|ad\nlib",
                                "handlers": []}, limits=SMALL)
    md = markdown_report(report, "T")
    assert "\nevil\n" not in md  # the newline in the name must be flattened
    meta_line = md.splitlines()[2]
    assert "evil" in meta_line and "Injected" in meta_line
    assert "evil\nInjected" not in meta_line
    assert "\\|" in meta_line  # the pipe in the name is escaped


# --- option-consistent flags, detail sections, ranking ----------------------------------------

from trust_boundary_provenance.core.model import Exposure, HandlerRow, Report, TrustTier  # noqa: E402

UNKNOWN_COMPONENT = {"handlers": [{"name": "M", "sources": [{"name": "Mystery"}],
                                   "reaches": [{"source": "Mystery", "operation": "memcpy"}]}]}


def test_unknown_flags_follow_the_option_off():
    data = build_provenance_map(UNKNOWN_COMPONENT, limits=SMALL, treat_unknown_as_untrusted=False)
    row = data["rows"][0]
    assert row["exposure"] == "trusted-only" and row["boundary_reads"] == []
    assert row["trusted_reads"][0]["is_boundary_read"] is False
    assert row["sources"][0]["is_boundary"] is False
    assert "unestablished-provenance" in row["reasons"][0]


def test_unknown_flags_unchanged_by_default():
    data = build_provenance_map(UNKNOWN_COMPONENT, limits=SMALL)
    row = data["rows"][0]
    assert row["boundary_reads"][0]["is_boundary_read"] is True
    assert row["sources"][0]["is_boundary"] is True


def test_known_tier_flags_do_not_depend_on_the_option():
    for option in (True, False):
        data = build_provenance_map(COMPONENT, limits=SMALL, treat_unknown_as_untrusted=option)
        hot, safe = data["rows"]
        assert hot["sources"][0]["is_boundary"] is True and hot["boundary_reads"][0]["is_boundary_read"] is True
        assert safe["sources"][0]["is_boundary"] is False and safe["trusted_reads"][0]["is_boundary_read"] is False


def test_json_keys_are_unchanged():
    data = build_provenance_map(COMPONENT, limits=SMALL)
    assert set(data) == {"component", "binary", "handlers_seen", "handlers_analyzed", "truncated", "warnings",
                         "exposure_counts", "tier_counts", "exposed_handlers", "rows", "options"}
    assert set(data["rows"][0]) == {"name", "address", "exposure", "score", "is_exposed", "worst_tier", "sources",
                                    "boundary_reads", "revalidated_reads", "trusted_reads", "unresolved_sources",
                                    "reasons"}


DETAIL = {"name": "svc", "handlers": [
    {"name": "Mixed", "address": "0x10",
     "sources": [{"name": "Buf", "origin": "wire [in]"}, {"name": "Len", "origin": "wire"},
                 {"name": "Left", "origin": "wire"}],
     "reaches": [{"source": "Buf", "operation": "memcpy"},
                 {"source": "Len", "operation": "alloc", "guards": ["ProbeForRead"]},
                 {"source": "typo", "operation": "store"}]},
]}


def test_markdown_detail_section():
    md = markdown_report(analyze_component(DETAIL, limits=SMALL), "T")
    assert "## Handler details" in md and "### Mixed (0x10)" in md
    assert "- Source Buf: wire-untrusted (" in md
    assert "- Boundary read: Buf (wire-untrusted) -> memcpy [copy]" in md
    assert "- Revalidated read: Len (wire-untrusted) -> alloc [allocation], revalidated by ProbeForRead" in md
    assert "- Unresolved source: Left" in md
    assert "- Reason: note:" in md and "'typo'" in md
    assert "are treated as untrusted." in md
    # The table and the meta line keep their positions.
    assert md.splitlines()[2] == "svc"
    assert "| Handler | Address | Exposure | Score | Worst tier | Boundary reads |" in md


def test_markdown_detail_escapes_and_explicit_revalidation_without_name():
    md = markdown_report(analyze_component({"handlers": [
        {"name": "a|b\nc", "sources": [{"name": "x|y", "origin": "wire"}],
         "reaches": [{"source": "x|y", "operation": "op", "revalidated": True}]},
        {"sources": [{"origin": "wire"}], "reaches": [{"operation": ""}]},
    ]}, limits=SMALL), "T", include_unexposed=True)
    assert "### a\\|b c" in md and "- Source x\\|y: wire-untrusted" in md
    assert "-> op [other], revalidated\n" in md
    assert "### (unnamed)" in md and "Source (empty name)" in md and "-> (unnamed) [other]" in md


def test_settings_line_when_option_off():
    report = analyze_component(UNKNOWN_COMPONENT, limits=SMALL, treat_unknown_as_untrusted=False)
    assert "are not treated as untrusted." in markdown_report(report, "T")
    assert "are not treated as untrusted." in plaintext_report(report, "T")


def test_plaintext_detail_lines():
    text = plaintext_report(analyze_component(DETAIL, limits=SMALL), "T")
    assert "    - Boundary read: Buf (wire-untrusted) -> memcpy [copy]" in text
    assert "    - Unresolved source: Left" in text
    assert "    - Source Len: wire-untrusted" in text


def _row(name, score, reads, tier=TrustTier.WIRE_UNTRUSTED):
    from trust_boundary_provenance.core.model import BoundaryRead, OperationKind

    edges = tuple(BoundaryRead("s", tier, f"op{i}", OperationKind.OTHER, False) for i in range(reads))
    exposure = Exposure.UNVALIDATED_WIRE if score == 90 else Exposure.UNVALIDATED_CALLER
    return HandlerRow(name, "", exposure, score, boundary_reads=edges, worst_tier=tier)


def test_ties_rank_by_boundary_reads_then_known_tier_then_name():
    rows = (_row("a", 90, 1), _row("b", 90, 3), _row("c", 90, 3, TrustTier.UNKNOWN), _row("d", 60, 9),
            _row("e", 90, 3))
    report = Report(rows=rows)
    md = markdown_report(report, "T")
    order = [line.split("|")[1].strip() for line in md.splitlines() if line.startswith("| ") and "---" not in line
             and "Handler" not in line]
    assert order == ["b", "e", "c", "a", "d"]
    # The JSON keeps the input order and the scores.
    data = report_to_dict(report)
    assert [row["name"] for row in data["rows"]] == ["a", "b", "c", "d", "e"]
    assert [row["score"] for row in data["rows"]] == [90, 90, 90, 60, 90]
    text = plaintext_report(report, "T")
    headers = [line.split(":")[0] for line in text.splitlines() if line[:1].islower() and ": " in line]
    assert headers == ["b", "e", "c", "a", "d"]


def test_json_exports_the_unknown_option():
    assert build_provenance_map(UNKNOWN_COMPONENT, limits=SMALL)["options"] == {"treat_unknown_as_untrusted": True}
    data = build_provenance_map(UNKNOWN_COMPONENT, limits=SMALL, treat_unknown_as_untrusted=False)
    assert data["options"] == {"treat_unknown_as_untrusted": False}
    assert data["rows"][0]["sources"][0]["is_boundary"] is False
    json.dumps(data)


def test_plaintext_names_cannot_forge_lines():
    report = analyze_component({"handlers": [
        {"name": "H\nwarning: forged", "address": "0x1",
         "sources": [{"name": "S\r\nwarning: forged2", "origin": "wire"}],
         "reaches": [{"source": "S\r\nwarning: forged2", "operation": "op\nwarning: forged3",
                      "guards": ["G\nwarning: forged4"]},
                     {"source": "S\r\nwarning: forged2", "operation": "x"}]},
    ]}, limits=SMALL)
    text = plaintext_report(report, "T\nwarning: forged5", include_unexposed=True)
    lines = text.splitlines()
    assert not any(line.startswith("warning: forged") for line in lines)
    assert lines[0] == "T warning: forged5"
    assert any(line.startswith("H warning: forged 0x1: ") for line in lines)
    assert any("S  warning: forged2" in line for line in lines)


def test_plaintext_other_line_breaks_cannot_forge_lines():
    for brk in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
        report = analyze_component({"handlers": [
            {"name": f"H{brk}warning: forged", "address": "0x1",
             "sources": [{"name": f"S{brk}warning: forged2", "origin": "wire"}],
             "reaches": [{"source": f"S{brk}warning: forged2", "operation": f"op{brk}warning: forged3",
                          "guards": [f"G{brk}warning: forged4"]}]},
        ]}, limits=SMALL)
        text = plaintext_report(report, f"T{brk}warning: forged5", include_unexposed=True)
        lines = text.splitlines()
        assert not any(line.lstrip("- ").startswith("warning: forged") for line in lines), repr(brk)
        assert lines[0] == "T warning: forged5"


def _wide_row(name, reads):
    from trust_boundary_provenance.core.model import BoundaryRead, OperationKind

    edges = tuple(BoundaryRead("s", TrustTier.WIRE_UNTRUSTED, f"op{i}", OperationKind.OTHER, False)
                  for i in range(reads))
    return HandlerRow(name, "", Exposure.UNVALIDATED_WIRE, 90, boundary_reads=edges,
                      worst_tier=TrustTier.WIRE_UNTRUSTED)


def test_detail_lines_are_capped_per_handler():
    from trust_boundary_provenance.core import report as report_module
    from trust_boundary_provenance.core.report import omitted_detail_lines

    cap = report_module.MAX_DETAIL_LINES_PER_HANDLER
    report = Report(rows=(_wide_row("w", cap + 10),))
    md = markdown_report(report, "T")
    assert md.count("- Boundary read: ") == cap
    assert f"- and 10 more detail line(s) (see the JSON export)" in md
    text = plaintext_report(report, "T")
    assert text.count("    - Boundary read: ") == cap
    assert "    - and 10 more detail line(s) (see the JSON export)" in text
    assert omitted_detail_lines(report) == 10
    # The JSON keeps every read.
    assert len(report_to_dict(report)["rows"][0]["boundary_reads"]) == cap + 10
    # Under the cap nothing is noted.
    small = Report(rows=(_wide_row("w", 3),))
    assert omitted_detail_lines(small) == 0 and "more detail line" not in markdown_report(small, "T")


def test_detail_lines_are_capped_per_report(monkeypatch):
    from trust_boundary_provenance.core import report as report_module
    from trust_boundary_provenance.core.report import omitted_detail_lines

    monkeypatch.setattr(report_module, "MAX_DETAIL_LINES_PER_HANDLER", 4)
    monkeypatch.setattr(report_module, "MAX_DETAIL_LINES_PER_REPORT", 6)
    report = Report(rows=(_wide_row("a", 5), _wide_row("b", 5), _wide_row("c", 5)))
    md = markdown_report(report, "T")
    assert md.count("- Boundary read: ") == 6
    assert md.count("more detail line(s)") == 3
    assert "- and 3 more detail line(s)" in md and "- and 5 more detail line(s)" in md
    assert omitted_detail_lines(report) == 1 + 3 + 5
    text = plaintext_report(report, "T")
    assert text.count("    - Boundary read: ") == 6
