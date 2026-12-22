"""Tests for the Binary Ninja glue (driven through the fake API)."""

from __future__ import annotations

import json

import binaryninja
import pytest

from trust_boundary_provenance import bn_adapter as adapter
from trust_boundary_provenance.core.errors import ParseError


def test_log_levels():
    for level in ("debug", "info", "warn", "error", "unknown"):
        adapter.log(level, f"m-{level}")
    levels = [entry[0] for entry in binaryninja.LOG]
    assert levels == ["debug", "info", "warn", "error", "info"]  # unknown falls back to info
    assert all(entry[2] == adapter.LOGGER_NAME for entry in binaryninja.LOG)


def test_ui_enabled():
    assert adapter.ui_enabled() is False
    binaryninja.UI_ENABLED = True
    assert adapter.ui_enabled() is True


def test_ui_enabled_survives_probe_failure(monkeypatch):
    monkeypatch.setattr(binaryninja, "core_ui_enabled", lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.ui_enabled() is False


def test_show_message_headless_is_silent():
    adapter.show_message("T", "hello")
    assert binaryninja.MESSAGES == []


@pytest.mark.parametrize("kwargs, icon", [
    ({}, binaryninja.MessageBoxIcon.InformationIcon),
    ({"warning": True}, binaryninja.MessageBoxIcon.WarningIcon),
    ({"error": True}, binaryninja.MessageBoxIcon.ErrorIcon),
])
def test_show_message_in_ui(kwargs, icon):
    binaryninja.UI_ENABLED = True
    adapter.show_message("T", "hello", **kwargs)
    assert binaryninja.MESSAGES[-1][3] == icon


def test_show_report_logs_when_headless():
    adapter.show_report(binaryninja.BinaryView(), "T", "# md", "plain")
    assert any("plain" in entry[1] for entry in binaryninja.LOG)


def test_show_report_in_ui():
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    adapter.show_report(bv, "T", "# md", "plain")
    assert bv.reports == [("T", "# md", "plain")]


def test_load_component_file(tmp_path):
    path = tmp_path / "component.json"
    path.write_text(json.dumps({"handlers": []}), encoding="utf-8")
    assert adapter.load_component_file(str(path)) == {"handlers": []}


def test_load_component_file_missing():
    with pytest.raises(ParseError):
        adapter.load_component_file("does-not-exist-12345.json")


def test_load_component_file_too_large(tmp_path, monkeypatch):
    path = tmp_path / "big.json"
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(adapter, "MAX_FILE_BYTES", 1)
    with pytest.raises(ParseError):
        adapter.load_component_file(str(path))


def test_load_component_file_bad_json(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_component_file(str(path))


def test_load_component_file_not_an_object(tmp_path):
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_component_file(str(path))


def test_component_from_metadata_dict():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, {"handlers": []})
    assert adapter.component_from_metadata(bv) == {"handlers": []}


def test_component_from_metadata_json_string():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, json.dumps({"handlers": []}))
    assert adapter.component_from_metadata(bv) == {"handlers": []}


def test_component_from_metadata_bad_string_is_none():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, "{not json")
    assert adapter.component_from_metadata(bv) is None


def test_component_from_metadata_absent_or_broken():
    assert adapter.component_from_metadata(binaryninja.BinaryView()) is None
    assert adapter.component_from_metadata(object()) is None
    bv = binaryninja.BinaryView()
    bv.metadata_error = RuntimeError("backend down")
    assert adapter.component_from_metadata(bv) is None


def test_component_from_metadata_non_string_non_dict():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, 42)
    assert adapter.component_from_metadata(bv) is None


def test_coerce_json_deeply_nested_raises_parse_error():
    # Deeply nested but otherwise well-formed JSON overflows the decoder's
    # recursion before it is a ValueError. The adapter must report ParseError,
    # not let a bare RecursionError escape.
    deep = "[" * 40000 + "]" * 40000
    with pytest.raises(ParseError):
        adapter._coerce_json(deep, "x")


def test_load_component_file_deeply_nested_raises_parse_error(tmp_path):
    path = tmp_path / "deep.json"
    path.write_text("[" * 40000 + "]" * 40000, encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_component_file(str(path))


def test_component_from_metadata_deeply_nested_string_is_none():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, "[" * 40000 + "]" * 40000)
    assert adapter.component_from_metadata(bv) is None


def test_write_json(tmp_path):
    out = tmp_path / "out.json"
    adapter.write_json(str(out), '{"a": 1}\n')
    assert out.read_text(encoding="utf-8") == '{"a": 1}\n'


# --- present-but-unreadable metadata is told apart from absent metadata -----------------------


def test_read_component_metadata_absent_is_not_a_problem():
    assert adapter.read_component_metadata(binaryninja.BinaryView()) == (None, None)
    assert adapter.read_component_metadata(None) == (None, None)
    assert not any(level == "warn" for level, _text, _log in binaryninja.LOG)


def test_read_component_metadata_readable():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, json.dumps({"handlers": []}))
    assert adapter.read_component_metadata(bv) == ({"handlers": []}, None)


@pytest.mark.parametrize("value, fragment", [
    ("{not json", "not valid JSON"),
    ("[" * 40000 + "]" * 40000, "nested too deeply"),
    ("[1, 2]", "must be a JSON object"),
    (42, "found int"),
    (b'{"handlers": []}', "found bytes"),
])
def test_read_component_metadata_unreadable_reports_the_reason(value, fragment):
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, value)
    data, problem = adapter.read_component_metadata(bv)
    assert data is None and fragment in problem
    assert any(level == "warn" and "unreadable" in text for level, text, _log in binaryninja.LOG)


def test_read_component_metadata_backend_failure_is_a_problem():
    bv = binaryninja.BinaryView()
    bv.metadata_error = RuntimeError("backend down")
    data, problem = adapter.read_component_metadata(bv)
    assert data is None and "backend down" in problem


def test_top_level_array_message_names_the_expected_shape(tmp_path):
    path = tmp_path / "list.json"
    path.write_text('[{"handlers": []}]', encoding="utf-8")
    with pytest.raises(ParseError) as caught:
        adapter.load_component_file(str(path))
    message = str(caught.value)
    assert "must be a JSON object" in message and '"handlers": [...]' in message
    assert "found a JSON array" in message and "one component per file" in message


@pytest.mark.parametrize("raw, name", [('"x"', "string"), ("1", "number"), ("true", "boolean"), ("null", "null")])
def test_non_object_json_names_its_type(tmp_path, raw, name):
    path = tmp_path / "scalar.json"
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ParseError) as caught:
        adapter.load_component_file(str(path))
    assert f"found a JSON {name}" in str(caught.value)
    assert "one component per file" not in str(caught.value)
