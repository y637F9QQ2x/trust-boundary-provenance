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
