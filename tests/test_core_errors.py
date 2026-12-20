"""Tests for the core exception hierarchy."""

from __future__ import annotations

import pytest

from trust_boundary_provenance.core.errors import LimitError, ParseError, ProvenanceError


def test_parse_error_without_where():
    exc = ParseError("bad input")
    assert exc.where is None
    assert str(exc) == "bad input"
    assert exc.message == "bad input"


def test_parse_error_with_where():
    exc = ParseError("bad input", where="handler 2")
    assert exc.where == "handler 2"
    assert "handler 2" in str(exc)


def test_hierarchy():
    assert issubclass(ParseError, ProvenanceError)
    assert issubclass(LimitError, ParseError)
    assert isinstance(LimitError("x"), ParseError)


def test_limit_error_is_catchable_as_parse_error():
    with pytest.raises(ParseError):
        raise LimitError("too many")
