"""Tests for input-source enumeration and the trust-tier classifier."""

from __future__ import annotations

import pytest

from trust_boundary_provenance.core.model import TrustTier
from trust_boundary_provenance.core.sources import classify_source, normalize_tier


@pytest.mark.parametrize("raw, tier", [
    ("wire-untrusted", TrustTier.WIRE_UNTRUSTED),
    ("wire", TrustTier.WIRE_UNTRUSTED),
    ("anonymous", TrustTier.WIRE_UNTRUSTED),
    ("authenticated-caller", TrustTier.AUTHENTICATED_CALLER),
    ("caller", TrustTier.AUTHENTICATED_CALLER),
    ("locally-derived", TrustTier.LOCALLY_DERIVED),
    ("local", TrustTier.LOCALLY_DERIVED),
    ("constant", TrustTier.CONSTANT),
    ("literal", TrustTier.CONSTANT),
    ("nonsense", TrustTier.UNKNOWN),
    ("", TrustTier.UNKNOWN),
])
def test_normalize_tier(raw, tier):
    assert normalize_tier(raw) == tier


def test_normalize_tier_total_on_hostile():
    assert normalize_tier(10 ** 5000) == TrustTier.UNKNOWN
    assert normalize_tier(["x"]) == TrustTier.UNKNOWN
    assert normalize_tier(None) == TrustTier.UNKNOWN


def test_explicit_tier_wins():
    tier, reasons = classify_source("FileName", kind="wire", origin="wire", tier="constant")
    assert tier == TrustTier.CONSTANT
    assert "caller declared" in reasons[0]


def test_wire_from_origin():
    tier, reasons = classify_source("FileName", kind="conformant_string", origin="wire-recv [in] parameter")
    assert tier == TrustTier.WIRE_UNTRUSTED


def test_wire_from_kind_token():
    tier, _ = classify_source("Buf", kind="conformant_varying_string", origin="")
    assert tier == TrustTier.WIRE_UNTRUSTED


def test_authenticated_from_origin():
    tier, _ = classify_source("Sid", kind="", origin="authenticated caller token")
    assert tier == TrustTier.AUTHENTICATED_CALLER


def test_authenticated_from_impersonation():
    tier, _ = classify_source("x", origin="value read after impersonating the client")
    assert tier == TrustTier.AUTHENTICATED_CALLER


def test_constant_from_origin():
    tier, _ = classify_source("MaxLen", origin="compile-time constant")
    assert tier == TrustTier.CONSTANT


def test_local_from_origin():
    tier, _ = classify_source("Tmp", origin="locally derived internal value")
    assert tier == TrustTier.LOCALLY_DERIVED


def test_constant_precedence_over_wire():
    # a constant hint beats a wire kind: an immediate is a literal
    tier, _ = classify_source("x", kind="in", origin="immediate literal")
    assert tier == TrustTier.CONSTANT


def test_name_fallback_wire():
    tier, reasons = classify_source("remote_request_buffer")
    assert tier == TrustTier.WIRE_UNTRUSTED
    assert "name" in reasons[0]


def test_name_fallback_authenticated():
    tier, reasons = classify_source("caller_token")
    assert tier == TrustTier.AUTHENTICATED_CALLER
    assert "name" in reasons[0]


def test_has_value_fallback_constant():
    tier, reasons = classify_source("flag", has_value=True)
    assert tier == TrustTier.CONSTANT


def test_unknown_when_no_signal():
    tier, reasons = classify_source("param0")
    assert tier == TrustTier.UNKNOWN
    assert "not established" in reasons[0]


def test_classifier_is_total_on_hostile_scalars():
    tier, _ = classify_source(10 ** 5000, kind=["x"], origin={"k": "v"})
    assert tier == TrustTier.UNKNOWN


# --- token-boundary hint matching (negated authentication, short constant hints) ---------------


@pytest.mark.parametrize("origin", [
    "unauthenticated remote client", "unauthenticated request", "unauthenticated remote",
    "non-authenticated caller", "not authenticated", "pre-auth client value",
])
def test_negated_authentication_is_wire_not_authenticated(origin):
    tier, reasons = classify_source("x", origin=origin)
    assert tier == TrustTier.WIRE_UNTRUSTED
    assert "unauthenticated" in reasons[0]


def test_negated_authentication_in_name_is_wire():
    tier, reasons = classify_source("unauthenticated_buffer")
    assert tier == TrustTier.WIRE_UNTRUSTED
    assert "name" in reasons[0]


def test_authenticated_still_authenticated_after_negation_fix():
    assert classify_source("x", origin="authenticated caller")[0] == TrustTier.AUTHENTICATED_CALLER


@pytest.mark.parametrize("origin", [
    "wire request, trimmed", "recv buffer constructed by client", "swimming in the request",
    "network packet, constrained", "dimm wire field",
])
def test_short_constant_hints_do_not_match_inside_words(origin):
    tier, _ = classify_source("x", origin=origin)
    assert tier == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin, kind", [("imm", ""), ("const", ""), ("", "const"), ("imm operand", "")])
def test_short_constant_hints_match_as_whole_tokens(origin, kind):
    assert classify_source("x", kind=kind, origin=origin)[0] == TrustTier.CONSTANT
