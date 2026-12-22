"""Tests for operation classification, revalidation detection, and the composition."""

from __future__ import annotations

import pytest

from trust_boundary_provenance.core.errors import LimitError, ParseError
from trust_boundary_provenance.core.model import Exposure, Limits, OperationKind, TrustTier
from trust_boundary_provenance.core.reach import (
    analyze_component,
    analyze_handler,
    classify_operation,
    is_revalidation,
)

SMALL = Limits(max_handlers=8, max_sources=8, max_reaches=8, max_name_len=128)


@pytest.mark.parametrize("name, kind", [
    ("memcmp", OperationKind.COMPARISON),
    ("strcmp", OperationKind.COMPARISON),
    ("HeapAlloc", OperationKind.ALLOCATION),
    ("memcpy", OperationKind.COPY),
    ("RtlCopyMemory", OperationKind.COPY),
    ("sprintf", OperationKind.FORMAT),
    ("Dispatch", OperationKind.EXTERNAL_CALL),
    ("invoke_handler", OperationKind.EXTERNAL_CALL),
    ("Store", OperationKind.STORE),
    ("return", OperationKind.RETURN),
    ("TotallyUnknownOp", OperationKind.OTHER),
])
def test_classify_operation_by_name(name, kind):
    assert classify_operation(name) == kind


def test_classify_operation_namespace_and_variants():
    assert classify_operation("kernel32!memcpy") == OperationKind.COPY
    assert classify_operation("ns::StrCmpW") == OperationKind.COMPARISON


def test_classify_operation_declared_kind_wins():
    assert classify_operation("whatever", "allocation") == OperationKind.ALLOCATION
    assert classify_operation("whatever", "nonsense") == OperationKind.OTHER


def test_classify_operation_total_on_hostile():
    assert classify_operation(10 ** 5000) == OperationKind.OTHER
    assert classify_operation(None) == OperationKind.OTHER


@pytest.mark.parametrize("name", [
    "AccessCheck", "SeAccessCheck", "NtAccessCheck", "RpcImpersonateClient",
    "PathCanonicalize", "sanitize_input", "CheckBounds", "validate",
])
def test_is_revalidation_true(name):
    assert is_revalidation(name)


@pytest.mark.parametrize("name", ["CreateFileW", "memcpy", "", None, 123])
def test_is_revalidation_false(name):
    assert not is_revalidation(name)


def _handler(**kw):
    base = {"name": "H", "sources": [], "reaches": []}
    base.update(kw)
    return base


def test_unvalidated_wire():
    row = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "wire [in]"}],
        reaches=[{"source": "Buf", "operation": "memcpy", "revalidated": False}],
    ), limits=SMALL)
    assert row.exposure is Exposure.UNVALIDATED_WIRE
    assert row.score == 90
    assert len(row.boundary_reads) == 1
    assert row.worst_tier is TrustTier.WIRE_UNTRUSTED


def test_unvalidated_caller():
    row = analyze_handler(_handler(
        sources=[{"name": "Sid", "origin": "authenticated caller"}],
        reaches=[{"source": "Sid", "operation": "RegOpenKey"}],
    ), limits=SMALL)
    assert row.exposure is Exposure.UNVALIDATED_CALLER
    assert row.worst_tier is TrustTier.AUTHENTICATED_CALLER


def test_revalidated_by_bool():
    row = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "wire"}],
        reaches=[{"source": "Buf", "operation": "memcpy", "revalidated": True, "revalidation": "CheckBounds"}],
    ), limits=SMALL)
    assert row.exposure is Exposure.REVALIDATED
    assert row.revalidated_reads[0].revalidation == "CheckBounds"


def test_revalidated_by_guards():
    row = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "wire"}],
        reaches=[{"source": "Buf", "operation": "CreateFileW", "guards": ["LogEvent", "PathCanonicalize"]}],
    ), limits=SMALL)
    assert row.exposure is Exposure.REVALIDATED


def test_revalidated_by_single_name():
    row = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "wire"}],
        reaches=[{"source": "Buf", "operation": "CreateFileW", "revalidation": "AccessCheck"}],
    ), limits=SMALL)
    assert row.exposure is Exposure.REVALIDATED


def test_revalidated_accepts_string_and_int_forms():
    for flag in ("true", "yes", 1):
        row = analyze_handler(_handler(
            sources=[{"name": "Buf", "origin": "wire"}],
            reaches=[{"source": "Buf", "operation": "memcpy", "revalidated": flag}],
        ), limits=SMALL)
        assert row.exposure is Exposure.REVALIDATED
    for flag in ("no", 0, 3.0, ["x"]):
        row = analyze_handler(_handler(
            sources=[{"name": "Buf", "origin": "wire"}],
            reaches=[{"source": "Buf", "operation": "memcpy", "revalidated": flag}],
        ), limits=SMALL)
        assert row.exposure is (Exposure.REVALIDATED if flag == 3.0 else Exposure.UNVALIDATED_WIRE)


def test_unrecognized_guard_is_not_revalidation():
    row = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "wire"}],
        reaches=[{"source": "Buf", "operation": "memcpy", "guards": ["LogEvent", "Trace"]}],
    ), limits=SMALL)
    assert row.exposure is Exposure.UNVALIDATED_WIRE


def test_unresolved_when_no_reach():
    row = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "wire"}],
        reaches=[],
    ), limits=SMALL)
    assert row.exposure is Exposure.UNRESOLVED
    assert row.unresolved_sources == ("Buf",)


def test_trusted_only():
    row = analyze_handler(_handler(
        sources=[{"name": "K", "origin": "constant"}, {"name": "T", "origin": "local derived"}],
        reaches=[{"source": "K", "operation": "memcpy"}],
    ), limits=SMALL)
    assert row.exposure is Exposure.TRUSTED_ONLY
    assert len(row.trusted_reads) == 1


def test_no_source():
    row = analyze_handler(_handler(sources=[], reaches=[]), limits=SMALL)
    assert row.exposure is Exposure.NO_SOURCE
    assert row.score == 0


def test_unknown_tier_treated_as_untrusted_by_default():
    row = analyze_handler(_handler(
        sources=[{"name": "Mystery"}],
        reaches=[{"source": "Mystery", "operation": "memcpy"}],
    ), limits=SMALL)
    assert row.exposure is Exposure.UNVALIDATED_WIRE
    assert row.worst_tier is TrustTier.UNKNOWN


def test_unknown_tier_ignored_when_option_off():
    row = analyze_handler(_handler(
        sources=[{"name": "Mystery"}],
        reaches=[{"source": "Mystery", "operation": "memcpy"}],
    ), limits=SMALL, treat_unknown_as_untrusted=False)
    # an unknown source is no longer a boundary tier; its reach is a trusted read
    assert row.exposure is Exposure.TRUSTED_ONLY


def test_address_parsing():
    row = analyze_handler(_handler(address="0x401000", sources=[], reaches=[]), limits=SMALL)
    assert row.address == "0x401000"
    row2 = analyze_handler(_handler(addr=4198400, sources=[], reaches=[]), limits=SMALL)
    assert row2.address == "0x401000"
    row3 = analyze_handler(_handler(sources=[], reaches=[]), limits=SMALL)
    assert row3.address == ""


def test_component_level():
    report = analyze_component({
        "name": "svc", "binary": "svc.dll",
        "handlers": [
            _handler(name="A", sources=[{"name": "B", "origin": "wire"}],
                     reaches=[{"source": "B", "operation": "memcpy"}]),
            _handler(name="C", sources=[{"name": "D", "origin": "constant"}], reaches=[]),
        ],
    }, limits=SMALL)
    assert report.component == "svc" and report.binary == "svc.dll"
    assert len(report.rows) == 2
    assert len(report.exposed) == 1


def test_forward_reach_and_consumers_aliases():
    a = analyze_handler(_handler(sources=[{"name": "x", "origin": "wire"}],
                                 forward_reach=[{"source": "x", "operation": "memcpy"}]), limits=SMALL)
    b = analyze_handler({"name": "H", "sources": [{"name": "x", "origin": "wire"}],
                         "consumers": [{"param": "x", "op": "memcpy"}]}, limits=SMALL)
    assert a.exposure is Exposure.UNVALIDATED_WIRE
    assert b.exposure is Exposure.UNVALIDATED_WIRE


def test_truncation_records_at_least():
    limits = Limits(max_handlers=2, max_sources=4, max_reaches=4, max_name_len=64)
    report = analyze_component({"handlers": [_handler(name=str(i)) for i in range(5)]}, limits=limits)
    assert report.truncated
    assert report.handlers_seen == 5
    assert len(report.rows) == 2
    assert any("at least 5" in w for w in report.warnings)


def test_limit_errors():
    with pytest.raises(LimitError):
        analyze_handler(_handler(sources=[{"name": str(i)} for i in range(9)]), limits=SMALL)
    with pytest.raises(LimitError):
        analyze_handler(_handler(sources=[{"name": "x", "origin": "wire"}],
                                 reaches=[{"source": "x", "operation": "op"} for _ in range(9)]), limits=SMALL)
    with pytest.raises(LimitError):
        analyze_handler(_handler(sources=[{"name": "x", "origin": "wire"}],
                                 reaches=[{"source": "x", "operation": "op",
                                           "guards": ["g"] * 9}]), limits=SMALL)


def test_malformed_input_raises_parse_error():
    with pytest.raises(ParseError):
        analyze_component([1, 2, 3])
    with pytest.raises(ParseError):
        analyze_component({"handlers": "notalist"})
    with pytest.raises(ParseError):
        analyze_component({"handlers": [42]})
    with pytest.raises(ParseError):
        analyze_handler({"name": "H", "sources": [42], "reaches": []})
    with pytest.raises(ParseError):
        analyze_handler({"name": "H", "sources": [], "reaches": [42]})


def test_empty_component():
    report = analyze_component({})
    assert report.rows == ()
    assert report.handlers_seen == 0


def test_same_name_sources_resolve_to_least_trusted_tier():
    # Two sources named "Buf": one wire-untrusted, one constant. A forward-reach
    # that names "Buf" must resolve to the least-trusted tier (wire), so the
    # handler is still flagged as an unvalidated wire read, never masked by the
    # trusted same-named source.
    wire_first = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "wire [in]"}, {"name": "Buf", "origin": "constant"}],
        reaches=[{"source": "Buf", "operation": "memcpy"}],
    ), limits=SMALL)
    const_first = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "constant"}, {"name": "Buf", "origin": "wire [in]"}],
        reaches=[{"source": "Buf", "operation": "memcpy"}],
    ), limits=SMALL)
    assert wire_first.exposure is Exposure.UNVALIDATED_WIRE
    assert wire_first.score == 90
    # The verdict is order-independent: swapping the two entries does not change it.
    assert const_first.exposure is Exposure.UNVALIDATED_WIRE
    assert const_first.score == 90
    assert any("share a name" in reason for reason in wire_first.reasons)


def test_same_name_sources_appear_in_report():
    report = analyze_component({"handlers": [_handler(
        name="H",
        sources=[{"name": "Buf", "origin": "wire [in]"}, {"name": "Buf", "origin": "constant"}],
        reaches=[{"source": "Buf", "operation": "memcpy"}],
    )]}, limits=SMALL)
    assert len(report.exposed) == 1 and report.exposed[0].name == "H"


def test_unresolved_outranks_revalidated_when_both_present():
    # One boundary source "A" is consumed under a revalidation, a second boundary
    # source "B" has no forward-reach. UNRESOLVED (score 30) outranks REVALIDATED
    # (score 15), so the handler must be UNRESOLVED and B must be listed.
    row = analyze_handler(_handler(
        sources=[{"name": "A", "origin": "wire [in]"}, {"name": "B", "origin": "wire [in]"}],
        reaches=[{"source": "A", "operation": "memcpy", "guards": ["AccessCheck"]}],
    ), limits=SMALL)
    assert row.exposure is Exposure.UNRESOLVED
    assert row.score == 30
    assert row.unresolved_sources == ("B",)
    assert len(row.revalidated_reads) == 1


def test_pure_revalidated_still_reported_when_no_unresolved():
    row = analyze_handler(_handler(
        sources=[{"name": "A", "origin": "wire [in]"}],
        reaches=[{"source": "A", "operation": "memcpy", "guards": ["AccessCheck"]}],
    ), limits=SMALL)
    assert row.exposure is Exposure.REVALIDATED


def test_aggregate_work_budget_bounds_guard_product():
    # A handler whose edges each carry a large guard list would, without an
    # aggregate cap, do edges x guards work. The shared budget bounds the total
    # and raises LimitError (a ParseError subclass) rather than hanging.
    limits = Limits(max_handlers=8, max_sources=8, max_reaches=4096, max_name_len=128, max_work=10000)
    edge = {"source": "A", "operation": "memcpy", "guards": ["zz%d" % i for i in range(4000)]}
    handler = _handler(sources=[{"name": "A", "origin": "wire [in]"}],
                       reaches=[dict(edge) for _ in range(4000)])
    with pytest.raises(LimitError):
        analyze_handler(handler, limits=limits)


def test_aggregate_work_budget_spans_handlers():
    # The budget is shared across handlers, so aliased compact input that
    # presents the same large lists many times cannot multiply work unbounded.
    limits = Limits(max_handlers=65536, max_sources=8, max_reaches=4096, max_name_len=128, max_work=10000)
    edge = {"source": "A", "operation": "memcpy", "guards": ["zz%d" % i for i in range(500)]}
    handler = {"name": "H", "sources": [{"name": "A", "origin": "wire [in]"}],
               "reaches": [edge] * 500}
    with pytest.raises(LimitError):
        analyze_component({"handlers": [handler] * 500}, limits=limits)


def test_work_budget_allows_realistic_input():
    # A realistically sized component stays well within the default budget.
    handlers = [_handler(name=f"H{i}",
                         sources=[{"name": "A", "origin": "wire [in]"}, {"name": "B", "origin": "constant"}],
                         reaches=[{"source": "A", "operation": "memcpy", "guards": ["LogEvent", "AccessCheck"]}])
                for i in range(200)]
    report = analyze_component({"handlers": handlers})
    assert len(report.rows) == 200


# --- regression tests for the audit fixes -----------------------------------------------------

from trust_boundary_provenance.core import reach as _reach  # noqa: E402


def test_trusted_only_worst_tier_is_the_least_trusted():
    row = analyze_handler(_handler(
        sources=[{"name": "K", "origin": "constant"}, {"name": "T", "origin": "local derived"}],
        reaches=[{"source": "K", "operation": "memcpy"}],
    ), limits=SMALL)
    assert row.exposure is Exposure.TRUSTED_ONLY
    assert row.worst_tier is TrustTier.LOCALLY_DERIVED


def test_trusted_only_reports_unknown_as_worst_when_option_off():
    row = analyze_handler(_handler(
        sources=[{"name": "K", "origin": "constant"}, {"name": "Mystery"}],
        reaches=[{"source": "Mystery", "operation": "memcpy"}],
    ), limits=SMALL, treat_unknown_as_untrusted=False)
    assert row.exposure is Exposure.TRUSTED_ONLY
    assert row.worst_tier is TrustTier.UNKNOWN


@pytest.mark.parametrize("name", [
    "skip_verify", "no_validate", "bypass_sanitize", "copy_without_verify", "disable_access_check",
    "SkipValidate", "ignore bounds check",
])
def test_negated_guard_is_not_revalidation(name):
    assert not is_revalidation(name)


@pytest.mark.parametrize("name", ["verify_no_overflow", "validate_input", "sanitize_input", "SeAccessCheck"])
def test_guard_with_trailing_negation_still_revalidates(name):
    assert is_revalidation(name)


def test_negated_guard_does_not_mask_a_boundary_read():
    row = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "wire"}],
        reaches=[{"source": "Buf", "operation": "memcpy", "guards": ["skip_verify", "no_validate"]}],
    ), limits=SMALL)
    assert row.exposure is Exposure.UNVALIDATED_WIRE


@pytest.mark.parametrize("name", ["sub_401000", "j_sub_18000a2f0", "SUB_401000", "data_404000", "mod!sub_401000"])
def test_binary_ninja_auto_names_are_not_arithmetic(name):
    assert classify_operation(name) == OperationKind.OTHER


def test_plain_sub_mnemonic_is_still_arithmetic():
    assert classify_operation("sub") == OperationKind.ARITHMETIC
    assert classify_operation("sub_values") == OperationKind.ARITHMETIC


def test_lookup_keys_on_a_many_token_name_are_linear_and_unique():
    tokens = [a + b for a in "abcdefghijklmnopqrstuvwxyz" for b in "abcdefghijklmnopqrstuvwxyz"]
    name = "_".join(tokens * 3)[:4096]
    keys = _reach._lookup_keys(name)
    assert len(keys) == len(set(keys))
    assert len(keys) <= 6 * (len(name.split("_")) + 1)
    assert not is_revalidation(name)
    assert classify_operation(name) in tuple(OperationKind)


def test_many_token_guard_names_are_charged_per_token():
    # Each guard name has 700 tokens; one unit per guard would allow all of
    # them, the per-token charge refuses the input with LimitError.
    name = "_".join("t%d" % i for i in range(700))
    assert len(name) <= 4096
    limits = Limits(max_handlers=8, max_sources=8, max_reaches=64, max_name_len=4096, max_work=20000)
    handler = _handler(sources=[{"name": "A", "origin": "wire"}],
                       reaches=[{"source": "A", "operation": "memcpy", "guards": [name] * 32}])
    with pytest.raises(LimitError):
        analyze_handler(handler, limits=limits)


def test_many_token_operation_names_are_charged_per_token():
    name = "_".join("t%d" % i for i in range(700))
    limits = Limits(max_handlers=8, max_sources=8, max_reaches=64, max_name_len=4096, max_work=20000)
    handler = _handler(sources=[{"name": "A", "origin": "wire"}],
                       reaches=[{"source": "A", "operation": name} for _ in range(32)])
    with pytest.raises(LimitError):
        analyze_handler(handler, limits=limits)


@pytest.mark.parametrize("address", ["-0x10", "0o777", 4198400.0, "free text", -5, "9" * 5000, ["x"]])
def test_unusable_address_is_surfaced_not_silently_dropped(address):
    limits = Limits(max_handlers=8, max_sources=8, max_reaches=8, max_name_len=128)
    report = analyze_component({"handlers": [_handler(name="H", address=address)]}, limits=limits)
    row = report.rows[0]
    assert row.address == ""
    assert any("address" in warning and "H" in warning for warning in report.warnings)
    assert any("address" in reason for reason in row.reasons)
    single = analyze_handler(_handler(name="H", address=address), limits=limits)
    assert any("address" in reason for reason in single.reasons)


def test_absent_or_empty_address_adds_no_warning():
    for extra in ({}, {"address": None}, {"address": ""}, {"addr": "0x10"}):
        report = analyze_component({"handlers": [_handler(name="H", **extra)]}, limits=SMALL)
        assert report.warnings == ()


@pytest.mark.parametrize("guards", ["SeAccessCheck", {"g": "SeAccessCheck"}, 7, b"AccessCheck"])
def test_malformed_guards_raise_parse_error(guards):
    with pytest.raises(ParseError):
        analyze_handler(_handler(sources=[{"name": "Buf", "origin": "wire"}],
                                 reaches=[{"source": "Buf", "operation": "memcpy", "guards": guards}]),
                        limits=SMALL)


def test_progress_callback_is_called_per_handler_and_may_abort():
    calls = []
    analyze_component({"handlers": [_handler(name=str(i)) for i in range(3)]}, limits=SMALL,
                      progress=lambda done, total: calls.append((done, total)))
    assert calls == [(0, 3), (1, 3), (2, 3), (3, 3)]

    class Stop(Exception):
        pass

    def stop(done, total):
        if done == 1:
            raise Stop()

    with pytest.raises(Stop):
        analyze_component({"handlers": [_handler(name=str(i)) for i in range(3)]}, limits=SMALL, progress=stop)


# --- reviewed improvements: Windows guard table, dangling reaches, missing handlers, budget ---


@pytest.mark.parametrize("name", [
    "SeAccessCheckWithHint", "AccessCheckByType", "AccessCheckByTypeResultList", "NtAccessCheckByType",
    "SePrivilegeCheck", "SeSinglePrivilegeCheck", "ProbeForRead", "ProbeForWrite", "IsValidSid",
    "RtlValidSid", "IsValidSecurityDescriptor", "RtlValidSecurityDescriptor", "PathCchCanonicalize",
    "PathCchCanonicalizeEx", "StringCchLengthW", "StringCbLengthA", "RtlULongAdd", "RtlSizeTMult",
    "ULongLongToULong", "SizeTAdd", "ntoskrnl!ProbeForRead",
])
def test_windows_guards_are_revalidations(name):
    assert is_revalidation(name)


@pytest.mark.parametrize("name", ["VerifyVersionInfoW", "ValidateRect", "ValidateRgn", "ClampCursor",
                                  "skip_ProbeForRead", "no_RtlULongAdd"])
def test_camel_case_names_are_not_split_into_guard_tokens(name):
    # CamelCase is deliberately not split: "Verify" inside VerifyVersionInfoW is no guard.
    assert not is_revalidation(name)


def test_windows_guard_revalidates_an_edge():
    row = analyze_handler(_handler(
        sources=[{"name": "Buf", "origin": "IOCTL SystemBuffer from user mode"}],
        reaches=[{"source": "Buf", "operation": "memcpy", "guards": ["ProbeForRead"]}],
    ), limits=SMALL)
    assert row.exposure is Exposure.REVALIDATED


def test_dangling_reach_is_noted_and_warned():
    report = analyze_component({"handlers": [_handler(
        name="H",
        sources=[{"name": "A", "origin": "constant"}],
        reaches=[{"source": "a", "operation": "memcpy"}, {"source": "a", "operation": "memmove"},
                 {"source": "Zed", "operation": "memcpy"}],
    )]}, limits=SMALL)
    row = report.rows[0]
    notes = [reason for reason in row.reasons if reason.startswith("note:")]
    assert len(notes) == 1
    assert "'a' (did you mean 'A'?)" in notes[0] and "'Zed'" in notes[0] and "unknown" in notes[0]
    assert notes[0].count("'a'") == 1  # each undeclared name listed once
    assert any("name no declared source" in warning for warning in report.warnings)
    # The note is pure signal: the tier is not rebound.
    assert row.exposure is Exposure.UNVALIDATED_WIRE and row.worst_tier is TrustTier.UNKNOWN


def test_dangling_reach_note_lists_empty_and_caps_names():
    reaches = [{"operation": "memcpy"}] + [{"source": f"s{i}", "operation": "memcpy"} for i in range(11)]
    limits = Limits(max_handlers=8, max_sources=8, max_reaches=16, max_name_len=128)
    row = analyze_handler(_handler(sources=[], reaches=reaches), limits=limits)
    (note,) = [reason for reason in row.reasons if "declared source" in reason]
    assert "(empty name)" in note and "and 4 more" in note


def test_ambiguous_case_match_is_not_suggested():
    row = analyze_handler(_handler(
        sources=[{"name": "Ab", "origin": "wire"}, {"name": "AB", "origin": "wire"}],
        reaches=[{"source": "ab", "operation": "memcpy"}, {"source": "Ab", "operation": "memcpy"},
                 {"source": "AB", "operation": "memcpy"}],
    ), limits=SMALL)
    (note,) = [reason for reason in row.reasons if "declared source" in reason]
    assert "did you mean" not in note


def test_declared_reaches_add_no_note():
    row = analyze_handler(_handler(sources=[{"name": "A", "origin": "wire"}],
                                   reaches=[{"source": "A", "operation": "memcpy"}]), limits=SMALL)
    assert not any("declared source" in reason for reason in row.reasons)


def test_missing_handlers_key_is_warned():
    report = analyze_component({"name": "svc", "handler": []})
    assert report.rows == ()
    (warning,) = report.warnings
    assert "no 'handlers' key" in warning and "'name'" in warning and "'handler'" in warning
    assert "components" not in warning


def test_components_array_is_named_in_the_warning():
    report = analyze_component({"components": [{"handlers": []}]})
    assert "'components' list is not supported" in report.warnings[0]


def test_many_top_level_keys_are_capped_in_the_warning():
    report = analyze_component({f"k{i}": i for i in range(20)})
    assert report.warnings[0].count("'k") == 8 and ", ..." in report.warnings[0]


def test_explicit_empty_handlers_is_not_warned():
    assert analyze_component({"handlers": []}).warnings == ()


def _budget_component(count=10):
    return {"handlers": [_handler(name=f"H{i}", address="0x10",
                                  sources=[{"name": "A", "origin": "wire"}],
                                  reaches=[{"source": "A", "operation": "memcpy",
                                            "guards": ["g1", "g2", "g3"]}]) for i in range(count)]}


def test_budget_exhaustion_raises_by_default():
    limits = Limits(max_handlers=64, max_sources=8, max_reaches=8, max_name_len=128, max_work=20)
    with pytest.raises(LimitError):
        analyze_component(_budget_component(), limits=limits)


def test_budget_exhaustion_returns_a_partial_report_when_asked():
    limits = Limits(max_handlers=64, max_sources=8, max_reaches=8, max_name_len=128, max_work=20)
    calls = []
    report = analyze_component(_budget_component(), limits=limits, partial_on_budget=True,
                               progress=lambda done, total: calls.append((done, total)))
    # Each handler costs 1 source + 1 edge + 3 guards = 5 units: 4 fit in 20, the 5th is dropped.
    assert len(report.rows) == 4
    assert report.truncated and report.handlers_seen == 10
    assert any("work budget of 20 units reached: at least 10 handlers present, first 4 analyzed" in w
               for w in report.warnings)
    assert calls[-1] == (4, 10)


def test_partial_budget_still_raises_on_per_list_caps():
    limits = Limits(max_handlers=64, max_sources=1, max_reaches=8, max_name_len=128)
    with pytest.raises(LimitError):
        analyze_component({"handlers": [_handler(sources=[{"name": "a"}, {"name": "b"}])]}, limits=limits,
                          partial_on_budget=True)


def test_dropped_handler_leaves_no_note_behind():
    # The handler that exhausts the budget has a bad address; its note must not leak.
    limits = Limits(max_handlers=64, max_sources=8, max_reaches=8, max_name_len=128, max_work=7)
    component = _budget_component(1)
    component["handlers"].append(_handler(name="Bad", address="-5", sources=[{"name": "A", "origin": "wire"}],
                                          reaches=[{"source": "A", "operation": "memcpy",
                                                    "guards": ["g1", "g2", "g3"]}]))
    report = analyze_component(component, limits=limits, partial_on_budget=True)
    assert len(report.rows) == 1
    assert not any("Bad" in warning for warning in report.warnings)


def test_trusted_only_reason_names_unknown_sources_when_option_off():
    row = analyze_handler(_handler(sources=[{"name": "Mystery"}],
                                   reaches=[{"source": "Mystery", "operation": "memcpy"}]),
                          limits=SMALL, treat_unknown_as_untrusted=False)
    assert row.exposure is Exposure.TRUSTED_ONLY
    assert "unestablished-provenance" in row.reasons[0] and "not treated as untrusted" in row.reasons[0]


def test_trusted_only_reason_unchanged_for_known_tiers():
    for option in (True, False):
        row = analyze_handler(_handler(sources=[{"name": "K", "origin": "constant"}]), limits=SMALL,
                              treat_unknown_as_untrusted=option)
        assert row.reasons[0] == "only locally-derived or constant sources"


def test_report_records_the_unknown_option():
    assert analyze_component({"handlers": []}).treat_unknown_as_untrusted is True
    assert analyze_component({"handlers": []}, treat_unknown_as_untrusted=False).treat_unknown_as_untrusted is False
