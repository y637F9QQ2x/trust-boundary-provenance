"""Tests for the plugin commands and option reading (driven through the fake API)."""

from __future__ import annotations

import json

import binaryninja

from trust_boundary_provenance import plugin

COMPONENT = {
    "name": "MS-EFSR dispatch", "binary": "efslsaext.dll",
    "handlers": [{"name": "EfsRpcOpenFileRaw", "address": "0x1800012f0",
                  "sources": [{"name": "FileName", "kind": "conformant_string",
                               "origin": "wire-recv [in] parameter"}],
                  "reaches": [{"source": "FileName", "operation": "CreateFileW", "revalidated": False}]}],
}


def _write(tmp_path, data):
    path = tmp_path / "component.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_analyze_file_shows_report(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    result = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert result["exposed_handlers"] == ["EfsRpcOpenFileRaw"]
    assert any("exposed handler" in text for _lvl, text, _log in binaryninja.LOG)


def test_analyze_file_cancelled_returns_none():
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None


def test_analyze_file_bad_json_is_handled(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    binaryninja.queue_response("open", str(path))
    wrapped = plugin._safe(plugin.cmd_analyze_file)
    assert wrapped(binaryninja.BinaryView()) is None
    assert any(level == "error" for level, _text, _log in binaryninja.LOG)


def test_analyze_metadata(tmp_path):
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, COMPONENT)
    result = plugin.cmd_analyze_metadata(bv)
    assert result["exposed_handlers"] == ["EfsRpcOpenFileRaw"]


def test_analyze_metadata_missing():
    assert plugin.cmd_analyze_metadata(binaryninja.BinaryView()) is None
    assert any(level == "warn" for level, _text, _log in binaryninja.LOG)


def test_export_json_writes_file(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    out = tmp_path / "report.json"
    binaryninja.queue_response("save", str(out))
    returned = plugin.cmd_export_json(binaryninja.BinaryView())
    assert returned == str(out)
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["exposed_handlers"] == ["EfsRpcOpenFileRaw"]


def test_export_json_cancel_source():
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None


def test_export_json_cancel_destination(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None


def test_report_shows_markdown_in_ui(tmp_path):
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView("target.dll")
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    plugin.cmd_analyze_file(bv)
    assert bv.reports and "EfsRpcOpenFileRaw" in bv.reports[0][1]
    assert bv.reports[0][0] == "Trust-Boundary Provenance Map: target.dll"


def test_report_without_show_setting_uses_message(tmp_path):
    plugin.register()
    binaryninja.Settings().set_bool("trust_boundary_provenance.showReport", False)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert binaryninja.MESSAGES  # a summary message box, not a report window


def test_options_from_settings_defaults():
    options = plugin.Options.from_settings()
    assert options == plugin.Options(show_report=True, include_unexposed=False, treat_unknown_as_untrusted=True)


def test_options_from_settings_reads_values():
    plugin.register()
    settings = binaryninja.Settings()
    settings.set_bool("trust_boundary_provenance.includeUnexposed", True)
    settings.set_bool("trust_boundary_provenance.treatUnknownAsUntrusted", False)
    options = plugin.Options.from_settings()
    assert options.include_unexposed and not options.treat_unknown_as_untrusted


def test_options_from_settings_survives_backend_failure():
    binaryninja.Settings.fail_reads = True
    plugin.register()
    assert plugin.Options.from_settings() == plugin.Options()


def test_title_for_handles_missing_file():
    class Broken:
        @property
        def file(self):
            raise RuntimeError("no file")

    assert plugin._title_for(Broken()) == "Trust-Boundary Provenance Map"
    assert plugin._title_for(binaryninja.BinaryView("a/b/c.bin")) == "Trust-Boundary Provenance Map: c.bin"


# --- background task, cancellation, truncation visibility, unreadable metadata ---------------

import functools  # noqa: E402

from trust_boundary_provenance.core.model import Limits  # noqa: E402
from trust_boundary_provenance.core.reach import analyze_component as _core_analyze  # noqa: E402

MANY = {"name": "MS-EFSR dispatch",
        "handlers": [dict(COMPONENT["handlers"][0], name=f"H{i}") for i in range(5)]}


def _cap(monkeypatch, max_handlers=2):
    monkeypatch.setattr(plugin, "analyze_component",
                        functools.partial(_core_analyze, limits=Limits(max_handlers=max_handlers)))


def test_commands_run_in_a_cancellable_background_task(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    assert len(plugin.cmd_analyze_file(binaryninja.BinaryView())["exposed_handlers"]) == 5
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, MANY)
    plugin.cmd_analyze_metadata(bv)
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    binaryninja.queue_response("save", str(tmp_path / "out.json"))
    plugin.cmd_export_json(binaryninja.BinaryView())
    assert len(binaryninja.TASKS) == 3
    for task in binaryninja.TASKS:
        assert task.can_cancel and task.started and task.finished
        assert task.progress_history[-1].endswith("analyzed 5 of 5 handler(s)")


def test_prompts_run_before_the_task(tmp_path):
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None  # destination cancelled
    assert binaryninja.TASKS == []


def test_cancelled_task_shows_no_report_and_writes_nothing(tmp_path):
    binaryninja.CANCEL_TASKS = True
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    assert plugin.cmd_analyze_file(bv) is None
    assert bv.reports == [] and binaryninja.MESSAGES == []
    out = tmp_path / "out.json"
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    binaryninja.queue_response("save", str(out))
    assert plugin.cmd_export_json(bv) is None and not out.exists()
    assert any("cancelled" in text for _lvl, text, _log in binaryninja.LOG)
    assert not any(level == "error" for level, _text, _log in binaryninja.LOG)


def test_error_inside_the_task_is_reported(tmp_path):
    binaryninja.UI_ENABLED = True
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    binaryninja.queue_response("open", str(path))
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None
    assert any(level == "error" for level, _text, _log in binaryninja.LOG)
    assert binaryninja.MESSAGES and binaryninja.MESSAGES[-1][3] == binaryninja.MessageBoxIcon.ErrorIcon


def test_truncation_is_logged_at_warn_and_summarized_as_at_least(tmp_path, monkeypatch):
    _cap(monkeypatch)
    plugin.register()
    binaryninja.Settings().set_bool("trust_boundary_provenance.showReport", False)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    result = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert result["truncated"]
    warns = [text for level, text, _log in binaryninja.LOG if level == "warn"]
    assert any("at least 5" in text for text in warns)
    assert "at least 5 handler(s) present, first 2 analyzed" in binaryninja.MESSAGES[-1][1]


def test_report_warnings_are_logged_at_warn(tmp_path):
    data = {"handlers": [dict(COMPONENT["handlers"][0], address="-0x10")]}
    binaryninja.queue_response("open", _write(tmp_path, data))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert any(level == "warn" and "address" in text for level, text, _log in binaryninja.LOG)


def test_export_logs_truncation_at_warn(tmp_path, monkeypatch):
    _cap(monkeypatch)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    out = tmp_path / "out.json"
    binaryninja.queue_response("save", str(out))
    plugin.cmd_export_json(binaryninja.BinaryView())
    assert json.loads(out.read_text(encoding="utf-8"))["truncated"]
    assert any(level == "warn" and "at least 5" in text for level, text, _log in binaryninja.LOG)
    assert "at least 5 handler(s) present, first 2 analyzed" in binaryninja.MESSAGES[-1][1]


def test_unreadable_metadata_is_not_reported_as_absent():
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, "{not json")
    assert plugin.cmd_analyze_metadata(bv) is None
    text = binaryninja.MESSAGES[-1][1]
    assert "unreadable" in text and "stores no component data" not in text
    assert any(level == "warn" and "unreadable" in t for level, t, _log in binaryninja.LOG)


# --- export from view metadata, partial report on work-budget exhaustion ---------------------


def test_export_metadata_json_writes_file(tmp_path):
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, COMPONENT)
    out = tmp_path / "meta-report.json"
    binaryninja.queue_response("save", str(out))
    assert plugin.cmd_export_metadata_json(bv) == str(out)
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["exposed_handlers"] == ["EfsRpcOpenFileRaw"]
    assert len(binaryninja.TASKS) == 1 and binaryninja.TASKS[0].can_cancel


def test_export_metadata_json_cancel_destination_runs_no_task():
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, COMPONENT)
    assert plugin.cmd_export_metadata_json(bv) is None
    assert binaryninja.TASKS == []


def test_export_metadata_json_without_metadata_writes_nothing(tmp_path):
    binaryninja.UI_ENABLED = True
    out = tmp_path / "none.json"
    binaryninja.queue_response("save", str(out))
    assert plugin.cmd_export_metadata_json(binaryninja.BinaryView()) is None
    assert not out.exists()
    assert "stores no component data" in binaryninja.MESSAGES[-1][1]


def test_export_metadata_json_unreadable_metadata_writes_nothing(tmp_path):
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, "{not json")
    out = tmp_path / "bad.json"
    binaryninja.queue_response("save", str(out))
    assert plugin.cmd_export_metadata_json(bv) is None
    assert not out.exists()
    assert "unreadable" in binaryninja.MESSAGES[-1][1]


def test_work_budget_gives_a_partial_report_in_the_commands(tmp_path, monkeypatch):
    monkeypatch.setattr(plugin, "analyze_component",
                        functools.partial(_core_analyze, limits=Limits(max_work=5)))
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, MANY))
    out = tmp_path / "partial.json"
    binaryninja.queue_response("save", str(out))
    assert plugin.cmd_export_json(binaryninja.BinaryView()) == str(out)
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["truncated"] and written["handlers_analyzed"] < 5 and written["handlers_seen"] == 5
    assert any(level == "warn" and "work budget" in text for level, text, _log in binaryninja.LOG)
    assert "at least 5 handler(s) present" in binaryninja.MESSAGES[-1][1]


def test_capped_report_detail_is_logged_at_warn(tmp_path, monkeypatch):
    from trust_boundary_provenance.core import report as report_module

    monkeypatch.setattr(report_module, "MAX_DETAIL_LINES_PER_HANDLER", 1)
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView("target.dll")
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    result = plugin.cmd_analyze_file(bv)
    assert any(level == "warn" and "report detail capped" in text for level, text, _log in binaryninja.LOG)
    assert "more detail line(s) (see the JSON export)" in bv.reports[0][1]
    assert result["rows"][0]["boundary_reads"]


def test_uncapped_report_logs_no_cap_warning(tmp_path):
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, COMPONENT))
    plugin.cmd_analyze_file(binaryninja.BinaryView("target.dll"))
    assert not any("report detail capped" in text for _level, text, _log in binaryninja.LOG)
