"""Plugin registration (settings and commands) and the command implementations.

``register`` is idempotent; the package entry point calls it once when Binary
Ninja loads the plugin. Every command loads the exported component data (from a
file or from view metadata), runs the pure core, and shows or writes the
provenance map. The core bounds the total analysis work by ``Limits.max_work``
(it raises rather than exceed that budget, and the source JSON is capped at
``bn_adapter.MAX_FILE_BYTES``), so a command runs inline without blocking the UI
on hostile or oversized input.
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
from .core.report import markdown_report, plaintext_report, report_to_dict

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


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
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


def _report(bv: Any, component: Any, options: Options) -> dict:
    report = analyze_component(component, treat_unknown_as_untrusted=options.treat_unknown_as_untrusted)
    title = _title_for(bv)
    summary = (f"{len(report.exposed)} exposed handler(s) in {len(report.rows)} handler(s) "
               f"of {report.component or report.binary or 'the component'}")
    adapter.log("info", summary)
    if options.show_report:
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
    component = adapter.load_component_file(_decode_path(path))
    return _report(bv, component, Options.from_settings())


def cmd_analyze_metadata(bv: Any) -> Optional[dict]:
    """Report the provenance map for the component data stored in this view's metadata."""
    component = adapter.component_from_metadata(bv)
    if component is None:
        adapter.show_message(TITLE, f"This view stores no component data under {adapter.METADATA_KEY}.",
                             warning=True)
        adapter.log("warn", f"no component data under {adapter.METADATA_KEY}")
        return None
    return _report(bv, component, Options.from_settings())


def cmd_export_json(bv: Any) -> Optional[str]:
    """Pick a component JSON file and write the full provenance map as JSON."""
    source = binaryninja.get_open_filename_input("Exported component analysis (JSON)", "*.json")
    if not source:
        return None
    component = adapter.load_component_file(_decode_path(source))
    options = Options.from_settings()
    report = analyze_component(component, treat_unknown_as_untrusted=options.treat_unknown_as_untrusted)
    destination = binaryninja.get_save_filename_input("Write the provenance map to", "*.json",
                                                      "provenance-map.json")
    if not destination:
        return None
    text = json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"
    out = _decode_path(destination)
    adapter.write_json(out, text)
    adapter.log("info", f"wrote the provenance map ({len(report.exposed)} exposed handlers) to {out}")
    adapter.show_message(TITLE, f"Wrote the provenance map ({len(report.exposed)} exposed handlers) to {out}.")
    return out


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
