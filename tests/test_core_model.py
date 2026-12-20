"""Tests for the immutable data model."""

from __future__ import annotations

from trust_boundary_provenance.core.model import (
    BOUNDARY_TIERS,
    BoundaryRead,
    DEFAULT_LIMITS,
    Exposure,
    HandlerRow,
    Limits,
    OperationKind,
    Report,
    SourceInfo,
    TrustTier,
    tier_rank,
)


def test_tier_rank_order():
    assert tier_rank(TrustTier.WIRE_UNTRUSTED) < tier_rank(TrustTier.AUTHENTICATED_CALLER)
    assert tier_rank(TrustTier.AUTHENTICATED_CALLER) < tier_rank(TrustTier.LOCALLY_DERIVED)
    assert tier_rank(TrustTier.LOCALLY_DERIVED) < tier_rank(TrustTier.CONSTANT)
    # UNKNOWN is below wire (most conservative)
    assert tier_rank(TrustTier.UNKNOWN) < tier_rank(TrustTier.WIRE_UNTRUSTED)


def test_boundary_tiers():
    assert TrustTier.WIRE_UNTRUSTED in BOUNDARY_TIERS
    assert TrustTier.AUTHENTICATED_CALLER in BOUNDARY_TIERS
    assert TrustTier.UNKNOWN in BOUNDARY_TIERS
    assert TrustTier.LOCALLY_DERIVED not in BOUNDARY_TIERS
    assert TrustTier.CONSTANT not in BOUNDARY_TIERS


def test_source_info_is_boundary():
    wire = SourceInfo("a", "", "", TrustTier.WIRE_UNTRUSTED)
    const = SourceInfo("b", "", "", TrustTier.CONSTANT)
    assert wire.is_boundary
    assert not const.is_boundary


def test_boundary_read_flag():
    hot = BoundaryRead("a", TrustTier.WIRE_UNTRUSTED, "CreateFileW", OperationKind.EXTERNAL_CALL, False)
    checked = BoundaryRead("a", TrustTier.WIRE_UNTRUSTED, "CreateFileW", OperationKind.EXTERNAL_CALL, True)
    trusted = BoundaryRead("b", TrustTier.CONSTANT, "memcpy", OperationKind.COPY, False)
    assert hot.is_boundary_read
    assert not checked.is_boundary_read
    assert not trusted.is_boundary_read


def test_handler_row_is_exposed():
    exposed = HandlerRow("h", "", Exposure.UNVALIDATED_WIRE, 90)
    caller = HandlerRow("h", "", Exposure.UNVALIDATED_CALLER, 60)
    safe = HandlerRow("h", "", Exposure.REVALIDATED, 15)
    assert exposed.is_exposed
    assert caller.is_exposed
    assert not safe.is_exposed


def test_report_exposed():
    rows = (HandlerRow("a", "", Exposure.UNVALIDATED_WIRE, 90),
            HandlerRow("b", "", Exposure.TRUSTED_ONLY, 5))
    report = Report(component="c", rows=rows)
    assert len(report.exposed) == 1
    assert report.exposed[0].name == "a"


def test_limits_defaults():
    assert DEFAULT_LIMITS == Limits()
    assert DEFAULT_LIMITS.max_handlers > 0 and DEFAULT_LIMITS.max_sources > 0


def test_enum_values_are_stable():
    assert TrustTier.WIRE_UNTRUSTED.value == "wire-untrusted"
    assert Exposure.UNVALIDATED_WIRE.value == "unvalidated-wire"
    assert OperationKind.COMPARISON.value == "comparison"
