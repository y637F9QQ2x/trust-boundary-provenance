"""Bounded coercion of caller-supplied JSON scalars to text and integers.

This centralizes the single hazard every analysis stage shares. Through the
orchestrator ``bn_analysis`` entry point the caller hands the core a plain
Python dict, which (unlike a value that passed through :mod:`json`, whose own
parser caps integer literals) may hold an arbitrarily large integer or an
oversized string. CPython caps ``int``-to-``str`` conversion at
``sys.get_int_max_str_digits()`` (4300 digits by default) and raises
``ValueError`` once that is exceeded, so a bare ``str(value)`` on such an int
would escape the core as a ``ValueError`` rather than the documented
:class:`.errors.ParseError`.

Every scalar the core turns into text or an integer therefore goes through one
of these helpers, so the bound lives in exactly one place:

* :func:`bounded_text` and :func:`opt_int` reject oversize input with a
  :class:`.errors.ParseError` (used for structural fields that the core would
  otherwise echo or render), so oversize data is refused explicitly, never
  silently truncated and never crashed on in ``str()``.
* :func:`fold_text` folds an unrepresentable or over-length value to ``""`` so a
  caller simply matches nothing; it keeps the total folders
  (:func:`~.sources.classify_source`, :func:`~.reach.classify_operation`) total,
  as their callers and the fuzz suite require.
"""

from __future__ import annotations

import sys
from typing import Any, Optional

from .errors import ParseError

__all__ = ["LINE_BREAK_CHARS", "bounded_text", "fold_text", "opt_int"]

#: Every character ``str.splitlines`` treats as a line boundary (LF, CR, VT, FF,
#: FS, GS, RS, NEL, LINE SEPARATOR, PARAGRAPH SEPARATOR). The single shared set:
#: the plain-text report folds exactly these to a space, and the negated
#: user-mode test ends a phrase at exactly these, so the two can never disagree.
LINE_BREAK_CHARS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"

#: Default text bound for the total folders (matches ``Limits.max_name_len``).
DEFAULT_MAX_LEN = 4096

#: Values that carry no scalar text: a field holding one is treated as absent.
_EMPTY_TYPES = (list, dict, tuple, set, bytes, bytearray)


def _decimal_digit_upper_bound(value: int) -> int:
    """An upper bound on ``len(str(abs(value)))`` that never converts the int.

    Each decimal digit carries at least three bits (``2 ** 3 == 8 < 10``), so
    ``bit_length // 3 + 1`` can never understate the decimal-digit count. This
    lets a caller reject an oversized integer before any ``str()`` is attempted,
    which is the whole point: ``str()`` on an int past CPython's digit limit
    raises ``ValueError``.
    """
    return value.bit_length() // 3 + 1


def _runtime_digit_limit() -> int:
    """CPython's int-to-str digit cap, or ``0`` when the host disabled it.

    ``str(int)`` raises ``ValueError`` once an integer needs more digits than
    ``sys.get_int_max_str_digits()`` (default 4300). A ``0`` return means the
    host removed the cap (``sys.set_int_max_str_digits(0)`` or the module is
    absent), so no runtime ceiling applies.
    """
    getter = getattr(sys, "get_int_max_str_digits", None)
    if getter is None:
        return 0
    try:
        return int(getter())
    except Exception:  # a hostile replacement must never break coercion
        return 0


def _int_within(value: int, max_len: int) -> bool:
    """Whether ``str(value)`` is safe to compute and at most ``max_len`` chars.

    The decimal-digit upper bound must fit within ``max_len`` *and* within
    CPython's own ``str(int)`` digit cap. Consulting the runtime cap as well as
    ``max_len`` is what makes the guard sound when the two disagree: a caller
    supplied a ``Limits`` wider than the interpreter cap, or the host lowered
    the cap below ``max_len`` (``sys.set_int_max_str_digits`` /
    ``PYTHONINTMAXSTRDIGITS``). Either way the value is rejected here (as
    ``ParseError`` upstream) or folded, never left to crash ``str()`` with a
    bare ``ValueError``. The bound is conservative: a value whose digit count is
    just under the runtime cap may be rejected, which is safe (``ParseError``),
    never a false pass.
    """
    upper = _decimal_digit_upper_bound(value)
    if upper > max_len:
        return False
    runtime_limit = _runtime_digit_limit()
    if runtime_limit and upper > runtime_limit:
        return False
    return True


def bounded_text(value: Any, max_len: int, where: Optional[str] = None) -> str:
    """Coerce a JSON scalar to text, rejecting oversize input with ``ParseError``.

    ``None`` and container values fold to ``""`` (the field is treated as
    absent, matching how the core has always handled a missing field). An
    integer too large to render within ``max_len`` digits, or a string longer
    than ``max_len`` characters, raises :class:`.errors.ParseError` rather than
    being silently truncated or crashing inside ``str()``.
    """
    if value is None:
        return ""
    if isinstance(value, bool) or isinstance(value, _EMPTY_TYPES):
        return ""
    if isinstance(value, int) and not _int_within(value, max_len):
        raise ParseError(f"integer value has more than {max_len} digits", where=where)
    text = str(value)
    if len(text) > max_len:
        raise ParseError(f"value longer than {max_len} characters", where=where)
    return text


def fold_text(value: Any, max_len: int = DEFAULT_MAX_LEN) -> str:
    """Coerce a scalar to text for a total folder, never raising.

    A huge integer (one ``str()`` could not render) or an over-length value
    folds to ``""`` so the caller matches nothing. ``None`` and container values
    fold to ``""`` as well.
    """
    if value is None:
        return ""
    if isinstance(value, bool) or isinstance(value, _EMPTY_TYPES):
        return ""
    if isinstance(value, int) and not _int_within(value, max_len):
        return ""
    text = str(value)
    if len(text) > max_len:
        return ""
    return text


def opt_int(value: Any, max_len: int = DEFAULT_MAX_LEN, where: Optional[str] = None) -> Optional[int]:
    """Parse an optional integer (decimal or ``0x`` hex) with a magnitude bound.

    Returns ``None`` for a value that is not an integer or an integer string (so
    the caller can fall back to a default). An integer, or a parsed string,
    whose magnitude would need more than ``max_len`` decimal digits raises
    :class:`.errors.ParseError`: a hex string such as ``"0x" + "f" * 5000``
    decodes without CPython's base-10 digit guard, so the bound is applied here,
    before the value can reach a renderer that would crash on ``str()``.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if not _int_within(value, max_len):
            raise ParseError(f"integer value has more than {max_len} digits", where=where)
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            parsed = int(text, 0) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None
        if not _int_within(parsed, max_len):
            raise ParseError(f"integer value has more than {max_len} digits", where=where)
        return parsed
    return None
