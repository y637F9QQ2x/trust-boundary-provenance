"""Tests for the bounded scalar coercion helpers."""

from __future__ import annotations

import sys

import pytest

from trust_boundary_provenance.core.coerce import bounded_text, fold_text, opt_int
from trust_boundary_provenance.core.errors import ParseError


def test_bounded_text_basic():
    assert bounded_text("hello", 10) == "hello"
    assert bounded_text(None, 10) == ""
    assert bounded_text(True, 10) == ""
    assert bounded_text([1, 2], 10) == ""
    assert bounded_text({"a": 1}, 10) == ""
    assert bounded_text(42, 10) == "42"


def test_bounded_text_oversize_string_raises():
    with pytest.raises(ParseError):
        bounded_text("A" * 11, 10)


def test_bounded_text_oversize_int_raises():
    with pytest.raises(ParseError):
        bounded_text(10 ** 5000, 10)


def test_fold_text_total():
    assert fold_text("hello") == "hello"
    assert fold_text(None) == ""
    assert fold_text(True) == ""
    assert fold_text([1]) == ""
    assert fold_text(10 ** 5000) == ""  # huge int folds, never raises
    assert fold_text("A" * 5000, max_len=16) == ""
    assert fold_text(7) == "7"


def test_opt_int_variants():
    assert opt_int(5) == 5
    assert opt_int("5") == 5
    assert opt_int("0x10") == 16
    assert opt_int("not-an-int") is None
    assert opt_int(None) is None
    assert opt_int(True) is None
    assert opt_int([1]) is None


def test_opt_int_oversize_raises():
    with pytest.raises(ParseError):
        opt_int(10 ** 5000)
    with pytest.raises(ParseError):
        opt_int("0x" + "f" * 5000)


def test_bounded_text_int_guard_respects_caller_max_len_above_runtime_cap():
    # A caller-supplied max_len wider than CPython's int-to-str digit cap (4300)
    # must still reject an int that str() could not render: the guard consults
    # the runtime cap, so this raises ParseError, never a bare ValueError.
    with pytest.raises(ParseError):
        bounded_text(10 ** 4400, 5000)
    assert fold_text(10 ** 4400, 5000) == ""


def test_int_guard_respects_lowered_runtime_digit_cap():
    # The host (or an embedding) may lower sys.get_int_max_str_digits below the
    # default max_len. An int past the lowered cap must raise ParseError from
    # bounded_text and fold to "" in fold_text, not escape str() as ValueError.
    previous = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(640)
        with pytest.raises(ParseError):
            bounded_text(10 ** 1000, 4096)
        assert fold_text(10 ** 1000, 4096) == ""
        with pytest.raises(ParseError):
            opt_int(10 ** 1000, 4096)
    finally:
        sys.set_int_max_str_digits(previous)


def test_int_guard_default_behavior_unchanged():
    # With the default runtime cap and max_len <= cap, behavior is identical to
    # before: a value within max_len renders, one past it raises.
    assert bounded_text(10 ** 100, 4096) == str(10 ** 100)
    with pytest.raises(ParseError):
        bounded_text(10 ** 5000, 4096)
