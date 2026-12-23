"""Plugin registration (settings and commands) and the command implementations.

``register`` is idempotent; the package entry point calls it once when Binary
Ninja loads the plugin. Every command loads the exported component data (from a
file or from view metadata), runs the pure core, and shows or writes the
provenance map. The core bounds the total analysis work by ``Limits.max_work``
(the commands ask it for a partial report that stops at a handler boundary and
says so, rather than exceed that budget; the source JSON is capped at
``bn_adapter.MAX_FILE_BYTES``). That cap limits how much work is done, not where
it runs: prompts run in the command callback, while reading, decoding, analysis
and rendering run in a cancellable ``BackgroundTaskThread``.
"""

from __future__ import annotations

import functools
import json
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Optional, Tuple

import binaryninja

from . import bn_adapter as adapter
from .core import analyze_component
from .core.errors import ParseError
from .core.model import Report
from .core.report import markdown_report, omitted_detail_lines, plaintext_report, report_to_dict

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "Options", "register"]

TITLE = "Trust-Boundary Provenance Map"
MENU = "Trust-Boundary Provenance Map\\"
SETTINGS_GROUP = "trust_boundary_provenance"

_REGISTERED = False

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("trust_boundary_provenance.showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report window after an analysis command.",
    }),
    ("trust_boundary_provenance.includeUnexposed", {
        "title": "Include unexposed handlers",
        "type": "boolean",
        "default": False,
        "description": ("List every handler in the report, including those whose sources are only "
                        "locally derived or constant."),
    }),
    ("trust_boundary_provenance.treatUnknownAsUntrusted", {
        "title": "Treat unestablished provenance as untrusted",
        "type": "boolean",
        "default": True,
        "description": ("Conservative triage: when a source's provenance is not established, treat it as a "
                        "boundary tier (so an unrevalidated consumption is still flagged) instead of ignoring it."),
    }),
)
_DEFAULTS = {key: properties["default"] for key, properties in SETTINGS}


@dataclass(frozen=True)
class Options:
    show_report: bool = True
    include_unexposed: bool = False
    treat_unknown_as_untrusted: bool = True

    @classmethod
    def from_settings(cls) -> "Options":
        def read(key: str) -> bool:
            try:
                settings = binaryninja.Settings()
                if not settings.contains(key):
                    return bool(_DEFAULTS[key])
                return bool(settings.get_bool(key))
            except Exception:  # settings backend trouble: fall back to the default
                return bool(_DEFAULTS[key])

        return cls(
            show_report=read("trust_boundary_provenance.showReport"),
            include_unexposed=read("trust_boundary_provenance.includeUnexposed"),
            treat_unknown_as_untrusted=read("trust_boundary_provenance.treatUnknownAsUntrusted"),
        )


def _register_settings() -> None:
    settings = binaryninja.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register setting {key}")


class _Cancelled(Exception):
    """Raised from the progress callback when the user cancels the background task."""


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except _Cancelled:
            adapter.log("info", f"{action.__name__}: cancelled")
            return None
        except ParseError as exc:
            adapter.log("error", f"{action.__name__}: {exc}")
            adapter.show_message(TITLE, str(exc), error=True)
            return None
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            adapter.show_message(TITLE, "The command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _title_for(bv: Any) -> str:
    name = ""
    try:
        name = str(getattr(getattr(bv, "file", None), "filename", "") or "")
    except Exception:
        name = ""
    leaf = name.replace("\\", "/").rsplit("/", 1)[-1]
    return f"{TITLE}: {leaf}" if leaf else TITLE


Progress = Callable[[int, int], None]

#: Handlers between two progress-text updates (the cancel flag is polled on every handler).
_PROGRESS_STEP = 256


class _AnalysisTask(binaryninja.BackgroundTaskThread):
    """Run one command's read, decode, analysis and rendering off the UI thread.

    ``work`` receives a progress callback that the core calls before each
    handler; it raises :class:`_Cancelled` once the user cancels. The task
    reports its own errors and shows its own result from ``run()``, because the
    real ``start()`` returns before ``run()`` executes. ``result`` is populated
    only for a synchronous caller (the tests' fake API runs ``run()`` inside
    ``start()``).
    """

    def __init__(self, work: Callable[[Progress], Any]) -> None:
        binaryninja.BackgroundTaskThread.__init__(self, f"{TITLE}: analyzing...", True)
        self._work = work
        self.result: Any = None

    def _progress(self, done: int, total: int) -> None:
        if self.cancelled:
            raise _Cancelled()
        if done % _PROGRESS_STEP == 0 or done == total:
            self.progress = f"{TITLE}: analyzed {done} of {total} handler(s)"

    def run(self) -> None:
        self.result = _safe(self._work)(self._progress)


def _run_task(work: Callable[[Progress], Any]) -> Any:
    task = _AnalysisTask(work)
    task.start()
    return task.result


def _analyze(component: Any, options: Options, progress: Optional[Progress]) -> Report:
    report = analyze_component(component, treat_unknown_as_untrusted=options.treat_unknown_as_untrusted,
                               progress=progress, partial_on_budget=True)
    for warning in report.warnings:
        adapter.log("warn", warning)
    return report


def _truncation_note(report: Report) -> str:
    return f"at least {report.handlers_seen} handler(s) present, first {len(report.rows)} analyzed"


def _summary(report: Report) -> str:
    counted = _truncation_note(report) if report.truncated else f"{len(report.rows)} handler(s)"
    return (f"{len(report.exposed)} exposed handler(s) in {counted} "
            f"of {report.component or report.binary or 'the component'}")


def _report(bv: Any, component: Any, options: Options, progress: Optional[Progress] = None) -> dict:
    report = _analyze(component, options, progress)
    title = _title_for(bv)
    summary = _summary(report)
    adapter.log("warn" if report.truncated else "info", summary)
    if options.show_report:
        omitted = omitted_detail_lines(report, include_unexposed=options.include_unexposed)
        if omitted:
            adapter.log("warn", f"report detail capped: {omitted} detail line(s) left out of the report "
                                "window; the JSON export keeps them all")
        adapter.show_report(bv, title,
                            markdown_report(report, title, include_unexposed=options.include_unexposed),
                            plaintext_report(report, title, include_unexposed=options.include_unexposed))
    else:
        adapter.show_message(TITLE, summary)
    return report_to_dict(report)


def cmd_analyze_file(bv: Any) -> Optional[dict]:
    """Pick an exported component JSON file and report its trust-boundary provenance map."""
    path = binaryninja.get_open_filename_input("Exported component analysis (JSON)", "*.json")
    if not path:
        return None
    options = Options.from_settings()

    def analyze_file(progress: Progress) -> dict:
        component = adapter.load_component_file(_decode_path(path))
        return _report(bv, component, options, progress)

    return _run_task(analyze_file)


def _metadata_component(bv: Any) -> Optional[Any]:
    """The component stored in the view's metadata, or None after telling the user why not."""
    component, problem = adapter.read_component_metadata(bv)
    if problem is not None:
        adapter.show_message(TITLE, f"The component data under {adapter.METADATA_KEY} is present but "
                                    f"unreadable: {problem}", warning=True)
        return None
    if component is None:
        adapter.show_message(TITLE, f"This view stores no component data under {adapter.METADATA_KEY}.",
                             warning=True)
        adapter.log("warn", f"no component data under {adapter.METADATA_KEY}")
        return None
    return component


def cmd_analyze_metadata(bv: Any) -> Optional[dict]:
    """Report the provenance map for the component data stored in this view's metadata."""
    options = Options.from_settings()

    def analyze_metadata(progress: Progress) -> Optional[dict]:
        component = _metadata_component(bv)
        if component is None:
            return None
        return _report(bv, component, options, progress)

    return _run_task(analyze_metadata)


def _ask_destination() -> Optional[Any]:
    return binaryninja.get_save_filename_input("Write the provenance map to", "*.json", "provenance-map.json")


def _write_map(component: Any, destination: Any, options: Options, progress: Progress) -> str:
    report = _analyze(component, options, progress)
    text = json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"
    out = _decode_path(destination)
    adapter.write_json(out, text)
    adapter.log("info", f"wrote the provenance map ({len(report.exposed)} exposed handlers) to {out}")
    message = f"Wrote the provenance map ({len(report.exposed)} exposed handlers) to {out}."
    if report.truncated:
        note = f"Input truncated: {_truncation_note(report)}."
        adapter.log("warn", note)
        message += f" {note}"
    adapter.show_message(TITLE, message)
    return out


def cmd_export_json(bv: Any) -> Optional[str]:
    """Pick a component JSON file and write the full provenance map as JSON."""
    source = binaryninja.get_open_filename_input("Exported component analysis (JSON)", "*.json")
    if not source:
        return None
    destination = _ask_destination()
    if not destination:
        return None
    options = Options.from_settings()

    def export_json(progress: Progress) -> str:
        component = adapter.load_component_file(_decode_path(source))
        return _write_map(component, destination, options, progress)

    return _run_task(export_json)


def cmd_export_metadata_json(bv: Any) -> Optional[str]:
    """Write the full provenance map as JSON for the component data stored in this view's metadata."""
    destination = _ask_destination()
    if not destination:
        return None
    options = Options.from_settings()

    def export_metadata_json(progress: Progress) -> Optional[str]:
        component = _metadata_component(bv)
        if component is None:
            return None
        return _write_map(component, destination, options, progress)

    return _run_task(export_metadata_json)


def _decode_path(value: Any) -> str:
    """Binary Ninja returns a filename as str or bytes; normalize to str."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


#: ``(context, menu path, description, action, is_valid)`` for every command, in menu order.
COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("view", MENU + "Build Trust-Boundary Provenance Map...",
     "Load an exported component (JSON) and build its per-handler trust-tier and boundary-read map",
     cmd_analyze_file, _valid_view),
    ("view", MENU + "Build Provenance Map from View Metadata",
     "Build the provenance map for component data stored in this view's metadata", cmd_analyze_metadata,
     _valid_view),
    ("view", MENU + "Export Provenance Map...",
     "Write the full trust-boundary provenance map for an exported component as JSON", cmd_export_json,
     _valid_view),
    ("view", MENU + "Export Provenance Map from View Metadata...",
     "Write the full trust-boundary provenance map for component data stored in this view's metadata as JSON",
     cmd_export_metadata_json, _valid_view),
)


def _register_commands() -> None:
    for _context, name, description, action, is_valid in COMMANDS:
        binaryninja.PluginCommand.register(name, description, _safe(action), is_valid)


def register() -> bool:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"settings unavailable, using defaults: {exc}")
    _register_commands()
    return True
