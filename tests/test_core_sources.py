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


# --- punctuated hints fold like the descriptor (they could never match before) ---------------


@pytest.mark.parametrize("origin, tier", [
    ("[in] parameter", TrustTier.WIRE_UNTRUSTED),
    ("[in, out] field", TrustTier.WIRE_UNTRUSTED),
    ("client-supplied path", TrustTier.WIRE_UNTRUSTED),
    ("client_supplied path", TrustTier.WIRE_UNTRUSTED),
    ("in-param", TrustTier.WIRE_UNTRUSTED),
    ("in_param", TrustTier.WIRE_UNTRUSTED),
    ("hard-coded", TrustTier.CONSTANT),
    ("caller-sid", TrustTier.AUTHENTICATED_CALLER),
    ("caller_sid", TrustTier.AUTHENTICATED_CALLER),
    ("session-token", TrustTier.AUTHENTICATED_CALLER),
    ("security-context", TrustTier.AUTHENTICATED_CALLER),
    ("server-side state", TrustTier.LOCALLY_DERIVED),
    ("server_side state", TrustTier.LOCALLY_DERIVED),
    ("registry-read from HKLM", TrustTier.LOCALLY_DERIVED),
])
def test_punctuated_hints_now_match(origin, tier):
    assert classify_source("x", origin=origin)[0] == tier


@pytest.mark.parametrize("origin", ["stored in config", "computed in the server", "within param block"])
def test_bare_in_is_not_a_wire_hint(origin):
    # "[in]" is matched on the bracketed raw text, so an English "in" is not a wire signal.
    assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED


def test_bare_in_phrases_classify_as_before():
    assert classify_source("x", origin="stored in config")[0] == TrustTier.LOCALLY_DERIVED
    assert classify_source("x", origin="within param block")[0] == TrustTier.UNKNOWN


def test_registry_read_from_hkcu_is_wire_not_local():
    # HKCU is user-writable: the wire hint is tested before the local registry-read hint.
    assert classify_source("x", origin="registry-read from HKCU")[0] == TrustTier.WIRE_UNTRUSTED
    assert classify_source("x", origin="registry read of HKEY_CURRENT_USER")[0] == TrustTier.WIRE_UNTRUSTED


# --- C type qualifiers in kind do not mark a constant -----------------------------------------


@pytest.mark.parametrize("kind", ["const wchar_t*", "wchar_t const *", "unsigned short const *",
                                  "const char &", "volatile const int"])
def test_c_const_qualifier_does_not_override_wire_origin(kind):
    tier, _ = classify_source("p", kind=kind, origin="wire-recv [in] parameter")
    assert tier == TrustTier.WIRE_UNTRUSTED


def test_c_const_qualifier_alone_is_not_constant():
    assert classify_source("p", kind="wchar_t const *")[0] == TrustTier.UNKNOWN


def test_constant_kind_word_does_not_override_wire_origin():
    assert classify_source("p", kind="const", origin="[in] parameter")[0] == TrustTier.WIRE_UNTRUSTED
    assert classify_source("p", kind="literal", origin="unauthenticated remote")[0] == TrustTier.WIRE_UNTRUSTED


def test_constant_pins_are_kept():
    assert classify_source("x", kind="const")[0] == TrustTier.CONSTANT
    assert classify_source("x", origin="const")[0] == TrustTier.CONSTANT
    assert classify_source("x", origin="imm operand")[0] == TrustTier.CONSTANT
    assert classify_source("x", kind="in", origin="immediate literal")[0] == TrustTier.CONSTANT
    assert classify_source("x", kind="const", origin="authenticated caller")[0] == TrustTier.CONSTANT


# --- Windows local trust-boundary sources and MIDL format characters -------------------------


@pytest.mark.parametrize("origin", [
    "IOCTL SystemBuffer from user mode", "Irp->AssociatedIrp.SystemBuffer", "Type3InputBuffer",
    "Irp->UserBuffer", "IRP input", "PreviousMode user buffer", "ALPC port message", "LPC message",
    "named pipe read", "NamedPipe message", "WM_COPYDATA payload", "HKCU value",
    "user-writable file", "shared section view",
])
def test_windows_boundary_sources_are_wire(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin", ["shirpa field", "alpcx value"])
def test_short_windows_hints_match_whole_tokens_only(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.UNKNOWN


@pytest.mark.parametrize("kind", [
    "FC_C_WSTRING", "FC_C_CSTRING", "FC_WSTRING", "FC_CSTRING", "FC_CARRAY", "FC_CVARRAY",
    "FC_BOGUS_ARRAY", "FC_STRUCT", "FC_PSTRUCT", "FC_CSTRUCT", "FC_CPSTRUCT", "FC_CVSTRUCT",
    "FC_BOGUS_STRUCT", "FC_UP", "FC_RP", "FC_FP", "FC_OP", "FC_USER_MARSHAL", "fc_c_wstring",
])
def test_midl_format_characters_are_wire(kind):
    tier, reasons = classify_source("x", kind=kind)
    assert tier == TrustTier.WIRE_UNTRUSTED
    assert "wire" in reasons[0]


@pytest.mark.parametrize("kind", ["FC_BIND_CONTEXT", "FC_BIND_PRIMITIVE", "handle_t", "up", "op", "struct"])
def test_handles_and_bare_short_words_are_not_wire(kind):
    assert classify_source("x", kind=kind)[0] != TrustTier.WIRE_UNTRUSTED


def test_uppercase_wire_kind_tokens_match():
    assert classify_source("x", kind="LPWSTR")[0] == TrustTier.WIRE_UNTRUSTED
    assert classify_source("x", kind="CONFORMANT_STRING")[0] == TrustTier.WIRE_UNTRUSTED


def test_in_attribute_in_the_name_is_a_weak_wire_signal():
    tier, reasons = classify_source("[in] buffer")
    assert tier == TrustTier.WIRE_UNTRUSTED and "name" in reasons[0]


@pytest.mark.parametrize("kind", ["[in] const wchar_t *", "[in, string] wchar_t *", "[in] wchar_t *",
                                  "[in, string] const wchar_t *", "[in] const DWORD"])
def test_in_attribute_survives_qualifier_stripping(kind):
    tier, reasons = classify_source("x", kind=kind)
    assert tier == TrustTier.WIRE_UNTRUSTED and "wire" in reasons[0]


@pytest.mark.parametrize("kind", ["const DWORD", "const ULONG", "UCHAR const", "const HANDLE",
                                  "volatile LONG", "const SIZE_T"])
def test_qualifier_with_a_typedef_is_not_constant(kind):
    assert classify_source("x", kind=kind)[0] != TrustTier.CONSTANT


def test_bare_const_kind_stays_constant():
    assert classify_source("x", kind="const")[0] == TrustTier.CONSTANT
    assert classify_source("x", kind="constant")[0] == TrustTier.CONSTANT


def test_previous_mode_is_not_a_wire_value():
    assert classify_source("PreviousMode", kind="KPROCESSOR_MODE")[0] != TrustTier.WIRE_UNTRUSTED
    assert classify_source("x", origin="KeGetPreviousMode()")[0] != TrustTier.WIRE_UNTRUSTED
    # The user buffer, not the PreviousMode word, is the wire signal.
    assert classify_source("x", origin="user buffer")[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin", ["kernel-only, never reachable from user mode",
                                    "not accessible from usermode", "unreachable from user-mode callers"])
def test_negated_user_mode_is_not_wire(origin):
    assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin", ["not probed, user mode pointer", "no length check on buffer from user mode",
                                    "never validated user mode buffer", "without a probe, usermode address"])
def test_negation_of_something_else_keeps_user_mode_wire(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


def test_negation_in_one_field_does_not_cancel_user_mode_in_another():
    assert classify_source("x", kind="user mode pointer", origin="not validated")[0] == TrustTier.WIRE_UNTRUSTED
    assert classify_source("x", kind="user mode pointer", origin="not reachable from")[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin", ["not from user mode", "never directly reachable from user mode",
                                    "no user mode access", "not callable by any user-mode caller"])
def test_negation_governing_user_mode_is_not_wire(origin):
    assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("kind", ["const value", "compile time const", "constant value", "const data"])
def test_const_with_provenance_words_stays_constant(kind):
    assert classify_source("x", kind=kind)[0] == TrustTier.CONSTANT


@pytest.mark.parametrize("kind", ["const size_t", "const my_handle_t", "const Foo"])
def test_qualifier_with_a_type_like_name_is_not_constant(kind):
    assert classify_source("x", kind=kind)[0] != TrustTier.CONSTANT


@pytest.mark.parametrize("origin", ["pointer without user mode probe", "no user-mode probe on this pointer",
                                    "not user mode validated", "never user mode checked",
                                    "without user mode validation"])
def test_bare_negation_of_a_following_noun_keeps_user_mode_wire(origin):
    # The negation governs the word after "user mode" (probe, validated), not user mode itself.
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin", ["no user mode access", "not from user mode", "never user mode",
                                    "no user-mode callers", "not user mode, kernel thread",
                                    "without any user mode input", "not user-mode accessible"])
def test_bare_negation_ending_at_user_mode_or_an_access_noun_is_not_wire(origin):
    # The round-2 case: a negation that governs user mode itself must still cancel the hint.
    assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("kind", ["Compile time const", "Compile-time const", "Const value", "Constant value"])
def test_sentence_case_const_phrase_stays_constant(kind):
    assert classify_source("x", kind=kind)[0] == TrustTier.CONSTANT


@pytest.mark.parametrize("kind", ["const DWORD", "ULONG volatile", "Compile const DWORD", "const volatile HANDLE",
                                  "Foo const"])
def test_qualifier_next_to_a_type_name_is_still_not_constant(kind):
    assert classify_source("x", kind=kind)[0] != TrustTier.CONSTANT


@pytest.mark.parametrize("origin", ["not user mode reachable", "not user-mode reachable", "never user mode callable",
                                    "not user mode visible", "not user mode exposed", "not user mode controllable",
                                    "not user mode writable", "not user-mode-accessible", "not user mode available",
                                    "not user-mode-reachable", "not user mode directly reachable",
                                    "never user-mode directly-callable"])
def test_bare_negation_before_a_reachability_word_is_not_wire(origin):
    # A reachability word after "user mode" means the negation governs user mode itself.
    assert classify_source("x", origin=origin)[0] == TrustTier.UNKNOWN


@pytest.mark.parametrize("origin", ["not user mode (kernel only)", "not user mode - kernel only",
                                    "not user mode\nkernel", "no user mode/kernel", "not user mode\r\nkernel",
                                    "not user mode | kernel", "not user mode -- kernel only",
                                    "not user mode [kernel]"])
def test_bare_negation_before_any_clause_break_is_not_wire(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.LOCALLY_DERIVED


def test_every_reachability_word_and_break_is_shared_by_both_negation_forms():
    # One word set and one phrase-end rule: any word that negates "X from user mode"
    # also negates "user mode X", and every punctuation break (not just a listed few)
    # ends the phrase. The round-3 keep-wire cases stay wire.
    import string
    from trust_boundary_provenance.core import sources
    for word in sources._USER_MODE_REACH_WORDS:
        for origin in (f"not {word} from user mode", f"not user mode {word}", f"never user-mode-{word}",
                       f"no user mode {word}"):
            assert classify_source("x", origin=origin)[0] == TrustTier.UNKNOWN, origin
    for char in string.punctuation:
        if char in "-'_":
            continue
        origin = f"not user mode{char} kernel"
        assert classify_source("x", origin=origin)[0] == TrustTier.LOCALLY_DERIVED, origin
    for origin in ("not user mode validated", "pointer without user mode probe", "no user mode's probe",
                   "no user mode-probe", "not user mode directly validated"):
        assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED, origin


#: Every code point ``str.splitlines`` breaks a line at, derived independently of the plugin's constant.
_SPLITLINES_BREAKS = frozenset(chr(code) for code in range(0x110000)
                               if len(("a" + chr(code) + "b").splitlines()) == 2)


def test_one_shared_line_break_set_is_every_splitlines_boundary():
    # One set, complete by construction: it equals every splitlines boundary, and the
    # plain-text report folds exactly the same characters the phrase-end rule stops at.
    from trust_boundary_provenance.core import coerce, report
    assert frozenset(coerce.LINE_BREAK_CHARS) == _SPLITLINES_BREAKS
    assert frozenset(map(chr, report._LINE_BREAKS)) == _SPLITLINES_BREAKS


@pytest.mark.parametrize("brk", sorted(_SPLITLINES_BREAKS) + ["\r\n", " \u2028 ", "\t\x85"])
def test_bare_negation_before_every_line_break_is_not_wire(brk):
    # Round 5: only "\n" ended the phrase; CR, VT, FF, FS-RS, NEL, LS and PS were eaten as spaces.
    assert classify_source("x", origin=f"not user mode{brk}kernel")[0] == TrustTier.LOCALLY_DERIVED
    assert classify_source("x", origin=f"no user-mode{brk}kernel thread")[0] == TrustTier.LOCALLY_DERIVED


@pytest.mark.parametrize("origin", ["buffer with no user-mode/kernel-mode probe",
                                    "no user-mode/kernel-mode/hypervisor-mode probe",
                                    "no user mode / kernel mode probe", "no user_mode/kernel_mode probe",
                                    "without usermode/kernelmode validation", "no user-mode-kernel-mode probe",
                                    "no user mode (probe) on buffer"])
def test_parallel_mode_compound_keeps_user_mode_wire(origin):
    # "user-mode/kernel-mode" is one modifier: the negation governs the following noun.
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin", ["not user-mode/kernel-mode reachable",
                                    "no user-mode/kernel-mode/hypervisor-mode access",
                                    "never user mode / kernel mode callers"])
def test_parallel_mode_compound_governed_by_the_negation_is_not_wire(origin):
    assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED


def test_slash_before_a_non_mode_word_still_ends_the_phrase():
    # The round-4 pin: "/" before an ordinary word is still a phrase end.
    for origin in ("no user mode/kernel", "not user mode / kernel only", "not user mode/ kernel"):
        assert classify_source("x", origin=origin)[0] == TrustTier.LOCALLY_DERIVED, origin


@pytest.mark.parametrize("origin", ["no user mode early input check", "no user mode early or late input check",
                                    "not user mode friendly reachable", "not early reachable from user mode",
                                    "not user mode early or directly reachable",
                                    "never user mode ever-so validated"])
def test_adverb_slot_accepts_only_the_shared_adverb_list(origin):
    # Round 5: any word ending in "ly" filled the slot ("early input" read as an actor noun).
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


def test_every_shared_adverb_and_adverb_pair_serves_both_negation_forms():
    from trust_boundary_provenance.core import sources
    adverbs = sources._USER_MODE_ADVERBS
    assert set(adverbs) >= {"directly", "indirectly", "externally", "remotely", "publicly", "locally", "ever"}
    slots = list(adverbs) + [f"{first} or {second}" for first in adverbs for second in adverbs]
    slots += ["directly and indirectly", "directly-or-indirectly"]
    for slot in slots:
        for origin in (f"not {slot} reachable from user mode", f"not user mode {slot} reachable",
                       f"never user-mode {slot} callable"):
            # The whole negated phrase, adverbs included, is cancelled in both forms.
            assert "user" not in sources._NEGATED_USER_MODE.sub(" ", origin), origin
            if "remote" not in slot:  # "remotely" carries the separate "remote" wire hint
                assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED, origin


def test_every_prior_round_case_still_holds():
    # Round 1.
    for origin in ("kernel-only, never reachable from user mode", "not accessible from usermode",
                   "unreachable from user-mode callers"):
        assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED, origin
    assert classify_source("x", origin="IOCTL buffer, never validated")[0] == TrustTier.WIRE_UNTRUSTED
    assert classify_source("x", origin="kernel-only, never reachable from user mode")[0] == TrustTier.LOCALLY_DERIVED
    # Round 2: keep-wire and drop-wire.
    for origin in ("not probed, user mode pointer", "no length check on buffer from user mode",
                   "never validated user mode buffer", "without a probe, usermode address"):
        assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED, origin
    assert classify_source("x", kind="user mode pointer", origin="not validated")[0] == TrustTier.WIRE_UNTRUSTED
    for origin in ("not from user mode", "never directly reachable from user mode", "no user mode access",
                   "not callable by any user-mode caller", "never user mode"):
        assert classify_source("x", origin=origin)[0] == TrustTier.UNKNOWN, origin
    # Round 3: keep-wire and drop-wire.
    for origin in ("pointer without user mode probe", "no user-mode probe on this pointer", "not user mode validated",
                   "never user mode checked", "without user mode validation"):
        assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED, origin
    assert classify_source("x", origin="not user mode, kernel thread")[0] == TrustTier.LOCALLY_DERIVED
    # Round 4: drop-wire (reach words, every clause break) and keep-wire.
    for origin in ("not user mode reachable", "not user-mode-accessible", "not user mode directly reachable",
                   "never user-mode directly-callable"):
        assert classify_source("x", origin=origin)[0] == TrustTier.UNKNOWN, origin
    for origin in ("not user mode (kernel only)", "not user mode - kernel only", "not user mode\nkernel",
                   "no user mode/kernel", "not user mode\r\nkernel", "not user mode | kernel",
                   "not user mode -- kernel only", "not user mode [kernel]"):
        assert classify_source("x", origin=origin)[0] == TrustTier.LOCALLY_DERIVED, origin
    for origin in ("no user mode's probe", "no user mode-probe", "not user mode directly validated"):
        assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED, origin


@pytest.mark.parametrize("origin", ["buffer with no user-mode & kernel-mode probe", "no user mode & kernel mode probe",
                                    "no user-mode + kernel-mode probe", "no user-mode | kernel-mode probe",
                                    "no user-mode \\ kernel-mode probe", "no user-mode\u2013kernel-mode probe",
                                    "no user mode \u2013 kernel mode probe", "no user mode (or kernel mode) probe",
                                    "buffer with no user-mode (or kernel-mode) probe", "no user mode (nor kernel) probe",
                                    "no user-mode && kernel-mode probe", "no user-mode /+/ kernel-mode probe",
                                    "no user-mode & kernel-mode | hypervisor-mode probe",
                                    "no user-mode/kernel-mode (or hypervisor mode) probe",
                                    "no user mode [or kernel mode] probe", "no user mode {kernel} probe"])
def test_any_punctuation_joiner_or_bracket_group_keeps_the_compound_wire(origin):
    # Round 6: only "/", "-", "_" and a one-word "(...)" joined; any other joiner ended the phrase.
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin", ["not user-mode & kernel-mode reachable", "no user mode | kernel mode access",
                                    "no user mode (or kernel mode) callers", "not user mode (or kernel mode)",
                                    "never user-mode \u2013 kernel-mode + hypervisor-mode code"])
def test_any_joiner_compound_governed_by_the_negation_is_not_wire(origin):
    assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED


def test_every_punctuation_joiner_before_a_mode_term_joins():
    # Generality pin: every punctuation character (ASCII and a few Unicode dashes and
    # symbols) before a parallel mode term joins the compound; the same character before
    # an ordinary word still ends the phrase (the round-4 pin), in both spacings.
    import string
    from trust_boundary_provenance.core import sources
    brackets = "".join(open_ + close for open_, close in sources._BRACKET_PAIRS)
    joiners = [char for char in string.punctuation if char not in brackets]
    joiners += ["\u2013", "\u2014", "\u00b7", "\u2022", "--", "&&", "/+/"]
    for joiner in joiners:
        for left, right in (("", ""), (" ", " ")):
            compound = f"no user-mode{left}{joiner}{right}kernel-mode probe"
            # Round 7 correction: a clause or sentence terminator (".", ",", ";", ":", "!", "?")
            # is not a joiner; it ends the negated phrase, as it did in round 5, so the strict
            # value there is LOCALLY_DERIVED. Every connective character still joins.
            joins = not any(char in sources._TERMINATOR_CHARS for char in joiner)
            expected = TrustTier.WIRE_UNTRUSTED if joins else TrustTier.LOCALLY_DERIVED
            assert classify_source("x", origin=compound)[0] == expected, compound
            if joiner in "-'_":
                continue  # a word-joining hyphen or apostrophe never ends the phrase
            ordinary = f"not user mode{left}{joiner}{right}kernel"
            assert classify_source("x", origin=ordinary)[0] == TrustTier.LOCALLY_DERIVED, ordinary


def test_punctuation_before_an_ordinary_word_and_unclosed_brackets_still_end_the_phrase():
    for origin in ("not user mode | kernel", "not user mode (kernel only)", "not user mode & kernel",
                   "not user mode + kernel only", "not user mode \u2013 kernel", "not user mode( kernel",
                   "not user mode [kernel", "no user mode/kernel", "not user mode [kernel]",
                   "not user mode (kernel) thread", "not user mode (kernel only) code"):
        assert classify_source("x", origin=origin)[0] == TrustTier.LOCALLY_DERIVED, origin


def test_every_round_five_case_still_holds():
    for origin in ("buffer with no user-mode/kernel-mode probe", "no user-mode/kernel-mode/hypervisor-mode probe",
                   "no user mode / kernel mode probe", "no user_mode/kernel_mode probe",
                   "without usermode/kernelmode validation", "no user-mode-kernel-mode probe",
                   "no user mode (probe) on buffer", "no user mode early input check",
                   "no user mode early or late input check", "not user mode friendly reachable",
                   "not early reachable from user mode", "not user mode early or directly reachable",
                   "never user mode ever-so validated", "not currently reachable from user mode"):
        assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED, origin
    for origin in ("not user-mode/kernel-mode reachable", "no user-mode/kernel-mode/hypervisor-mode access",
                   "never user mode / kernel mode callers", "not directly or indirectly reachable from user mode",
                   "not user mode directly or indirectly reachable"):
        assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED, origin
    for origin in ("no user mode/kernel", "not user mode / kernel only", "not user mode/ kernel"):
        assert classify_source("x", origin=origin)[0] == TrustTier.LOCALLY_DERIVED, origin
    for brk in sorted(_SPLITLINES_BREAKS) + ["\r\n"]:
        assert classify_source("x", origin=f"not user mode{brk}kernel")[0] == TrustTier.LOCALLY_DERIVED, repr(brk)
        assert classify_source("x", origin=f"no user mode{brk}(kernel mode) probe")[0] \
            == TrustTier.LOCALLY_DERIVED, repr(brk)


def test_hostile_joiner_and_bracket_chains_classify():
    # Functional only (no clock): long joiner chains, nested and unclosed brackets, each
    # under the 4096-character field cap so the negation rule really runs on it.
    from trust_boundary_provenance.core import coerce
    cases = (("no user-mode" + " & kernel-mode" * 250 + " probe", TrustTier.WIRE_UNTRUSTED),
             ("no user-mode" + " & kernel-mode" * 250 + " access", TrustTier.LOCALLY_DERIVED),
             ("no user mode " + "(" * 2000 + " kernel probe", TrustTier.LOCALLY_DERIVED),
             ("no user mode " + "(x)" * 1000 + " probe", TrustTier.WIRE_UNTRUSTED),
             ("no user mode (" + "a " * 1500 + "kernel mode) probe", TrustTier.WIRE_UNTRUSTED),
             ("not user mode " + "&" * 3000 + " kernel", TrustTier.LOCALLY_DERIVED),
             ("no user mode " + "& " * 1500 + "kernel", TrustTier.LOCALLY_DERIVED))
    for origin, tier in cases:
        assert len(origin) < coerce.DEFAULT_MAX_LEN
        assert classify_source("x", origin=origin)[0] == tier, origin[:40]


def test_negated_user_mode_keeps_other_wire_hints_and_clauses():
    assert classify_source("x", origin="kernel-only, never reachable from user mode")[0] == TrustTier.LOCALLY_DERIVED
    assert classify_source("x", origin="IOCTL buffer, never validated")[0] == TrustTier.WIRE_UNTRUSTED
    assert classify_source("x", origin="buffer from user mode")[0] == TrustTier.WIRE_UNTRUSTED
    assert classify_source("x", origin="not from the kernel; from user mode")[0] == TrustTier.WIRE_UNTRUSTED


# Round 7: a clause or sentence terminator ends the negated phrase and never joins a
# compound, and a compound never takes in a second user-mode phrase or a determiner.
_ROUND7_MAJOR = ("kernel thread, not user mode. User mode code can write it",
                 "kernel only, never user mode; usermode app supplies length",
                 "no user mode. User mode process sets it", "not user mode, user mode caller writes it",
                 "not user mode; user mode input arrives later", "not user mode, usermode thread",
                 "not user mode (see below). User mode code writes it",
                 "not user mode. User mode code can write it")


@pytest.mark.parametrize("origin", _ROUND7_MAJOR)
def test_negation_never_swallows_a_positive_user_mode_phrase_after_a_terminator(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin, tier", [
    ("no user mode. Kernel mode handles it", TrustTier.LOCALLY_DERIVED),
    ("never user mode. Kernel mode only", TrustTier.LOCALLY_DERIVED),
    ("not user mode, kernel mode only", TrustTier.LOCALLY_DERIVED),
    ("not user mode... kernel mode only", TrustTier.LOCALLY_DERIVED),
    ("not user mode\u2026 kernel mode only", TrustTier.LOCALLY_DERIVED),
    ("kernel thread, not user mode. Safe mode toggles it", TrustTier.LOCALLY_DERIVED),
    ("not user mode; the mode switch follows", TrustTier.UNKNOWN),
    ("no user mode; kernel mode probe", TrustTier.LOCALLY_DERIVED),
])
def test_negated_user_mode_ending_its_sentence_stays_negated(origin, tier):
    assert classify_source("x", origin=origin)[0] == tier


@pytest.mark.parametrize("origin", ["buffer with no user-mode & kernel-mode probe", "no user-mode + kernel-mode probe",
                                    "no user-mode | kernel-mode probe", "no user-mode \\ kernel-mode probe",
                                    "no user-mode / kernel-mode probe", "no user-mode/kernel-mode/hypervisor-mode probe",
                                    "no user mode (or kernel mode) probe", "no user-mode - kernel-mode probe",
                                    "no user_mode_kernel_mode probe", "no user-mode\u2013kernel-mode probe"])
def test_round_six_connective_joiners_still_join(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


def test_every_terminator_ends_the_phrase_and_never_joins():
    from trust_boundary_provenance.core import coerce, sources
    assert set(".,;:!?\u2026") <= set(sources._TERMINATOR_CHARS)
    assert set(coerce.LINE_BREAK_CHARS) <= set(sources._TERMINATOR_CHARS)
    for term in sorted(sources._TERMINATOR_CHARS) + ["...", ".\n", "\r\n"]:
        for left, right in (("", ""), ("", " "), (" ", " ")):
            sep = f"{left}{term}{right}"
            for head in ("not user mode", "no user-mode & kernel-mode", "never usermode (see below)"):
                positive = f"{head}{sep}user mode code writes it"
                assert classify_source("x", origin=positive)[0] == TrustTier.WIRE_UNTRUSTED, repr(positive)
                negated = f"{head}{sep}kernel mode handles it"
                assert classify_source("x", origin=negated)[0] == TrustTier.LOCALLY_DERIVED, repr(negated)
            assert classify_source("x", origin=f"no user-mode{sep}kernel-mode probe")[0] \
                == TrustTier.LOCALLY_DERIVED, repr(sep)


@pytest.mark.parametrize("origin", ["not user mode - user mode code writes it", "not user mode / usermode caller",
                                    "not user mode & user_mode input", "not user-mode/kernel-mode / user mode thread",
                                    "never user mode + user-mode app", "no user mode (x) user mode code",
                                    "not user mode_user mode caller"])
def test_a_compound_never_takes_in_a_second_user_mode_phrase(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


def test_a_determiner_is_not_a_mode_term_head():
    from trust_boundary_provenance.core import sources
    for det in sources._MODE_DETERMINERS:
        # A determiner-led mode phrase never joins the compound (so the negation does not
        # reach the access noun behind it). After " / " or a word-joining "-" it does not end
        # the phrase either: the hint stays, toward wire.
        for joiner in (" / ", "-"):
            origin = f"not user mode{joiner}{det} mode access"
            assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED, origin
        # Round 8 correction: after any other connective (" & " here) it ends the phrase, as
        # in round 5, so the negated "user mode" is cancelled and the strict value is UNKNOWN
        # (round 5 gives UNKNOWN for this string with every determiner).
        origin = f"not user mode & {det} mode access"
        assert classify_source("x", origin=origin)[0] == TrustTier.UNKNOWN, origin
        origin = f"not user mode; {det} mode switch follows"
        assert classify_source("x", origin=origin)[0] == TrustTier.UNKNOWN, origin
    # A real mode word still joins and the negation governs the access noun behind it.
    assert classify_source("x", origin="not user mode / kernel mode access")[0] != TrustTier.WIRE_UNTRUSTED


def test_hostile_terminator_chains_classify():
    from trust_boundary_provenance.core import coerce
    cases = (("not user mode" + ", kernel mode" * 300 + ", user mode code", TrustTier.WIRE_UNTRUSTED),
             ("not user mode" + ". " * 1500 + "user mode code", TrustTier.WIRE_UNTRUSTED),
             ("no user-mode" + " & kernel-mode" * 250 + "; kernel mode only", TrustTier.LOCALLY_DERIVED))
    for origin, tier in cases:
        assert len(origin) < coerce.DEFAULT_MAX_LEN
        assert classify_source("x", origin=origin)[0] == tier, origin[:40]


# Round 8: a bracket group whose body holds a user-mode hint is not an aside (deleting it
# with the negation dropped a positive user-mode phrase), a mode word that holds a user-mode
# hint never joins the compound, and a determiner-led mode phrase after any connective other
# than a single "/" ends the phrase, as in round 5.
_ROUND8_BRACKET_WIRE = ("no user mode (but user mode code can write it) access",
                        "no user mode (but user-mode writable) access",
                        "not user mode (it is user mode controllable) input",
                        "no user mode (user mode input) access",
                        "no user mode [but user mode code can write it] access",
                        "no user mode {user-mode input} access",
                        "not user mode [usermode caller] thread",
                        "never user_mode {it is user_mode writable} code")


@pytest.mark.parametrize("origin", _ROUND8_BRACKET_WIRE)
def test_a_bracket_group_holding_a_user_mode_phrase_is_not_an_aside(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin", ["no user mode (kernel) (but user mode code can write it) access",
                                    "not user mode [x] (user mode input) thread",
                                    "no user-mode & kernel-mode (or hypervisor mode) {user mode caller} access",
                                    "never usermode (see below) [but usermode writes it] code",
                                    "no user mode (kernel) (x) (user  mode input) access"])
def test_a_user_mode_bracket_after_another_aside_is_not_an_aside(origin):
    # The first group is a plain aside and joins; the second holds a user-mode hint, so its
    # opening bracket ends the negated phrase and the hint inside it stays.
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin, tier", [
    ("not user mode (kernel) thread", TrustTier.LOCALLY_DERIVED),
    ("not user mode (kernel only) code", TrustTier.LOCALLY_DERIVED),
    ("not user mode [kernel]", TrustTier.LOCALLY_DERIVED),
    ("not user mode (or kernel mode)", TrustTier.LOCALLY_DERIVED),
    ("no user mode (or kernel mode) callers", TrustTier.LOCALLY_DERIVED),
    ("no user mode (or kernel mode) probe", TrustTier.WIRE_UNTRUSTED),
    ("no user mode {kernel} probe", TrustTier.WIRE_UNTRUSTED),
    ("no user mode (x) access", TrustTier.UNKNOWN),
    ("not user mode (superuser) thread", TrustTier.UNKNOWN),
])
def test_a_plain_bracket_aside_keeps_its_round_seven_tier(origin, tier):
    assert classify_source("x", origin=origin)[0] == tier


@pytest.mark.parametrize("origin", ["never user_mode - kernelusermode", "without user mode - accessusermode",
                                    "not user mode & kernel_user_mode probe", "no user mode | xusermode",
                                    "not user mode + kernel_user mode access"])
def test_a_mode_word_holding_a_user_mode_hint_never_joins_the_compound(origin):
    assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED


@pytest.mark.parametrize("origin, tier", [
    ("not user mode - the mode", TrustTier.UNKNOWN),
    ("no user mode - the mode", TrustTier.UNKNOWN),
    ("kernel thread, not user mode - the mode; probe", TrustTier.LOCALLY_DERIVED),
    ("not user mode - the mode is kernel only", TrustTier.LOCALLY_DERIVED),
])
def test_a_determiner_mode_after_a_connective_ends_the_phrase(origin, tier):
    assert classify_source("x", origin=origin)[0] == tier


def test_a_determiner_mode_after_every_non_slash_connective_ends_the_phrase():
    import string
    from trust_boundary_provenance.core import sources
    brackets = "".join(open_ + close for open_, close in sources._BRACKET_PAIRS)
    connectives = [char for char in string.punctuation
                   if char not in brackets and char not in sources._TERMINATOR_CHARS and char not in "/'_"]
    connectives += ["\u2013", "\u2014", "\u00b7", "--", "&&", "/+/", "+/", "//"]
    for conn in connectives:
        # A hyphen glued to the next word joins words, so it is tested spaced only.
        spacings = ((" ", " "),) if conn == "-" else (("", ""), (" ", " "), ("", " "))
        for left, right in spacings:
            sep = f"{left}{conn}{right}"
            for det in sources._MODE_DETERMINERS:
                for origin, tier in ((f"not user mode{sep}{det} mode", TrustTier.UNKNOWN),
                                     (f"not user mode{sep}{det} mode access", TrustTier.UNKNOWN),
                                     (f"kernel thread, not user mode{sep}{det} mode; probe",
                                      TrustTier.LOCALLY_DERIVED)):
                    assert classify_source("x", origin=origin)[0] == tier, repr(origin)
            # A positive user-mode phrase after the determiner phrase still counts.
            origin = f"not user mode{sep}the mode, user mode code writes it"
            assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED, repr(origin)


def test_the_slash_and_round_six_seven_cases_are_unchanged():
    for origin in ("not user mode / the mode probe", "not user mode / the mode access",
                   "not user mode/the mode probe", "buffer with no user-mode & kernel-mode probe",
                   "no user-mode + kernel-mode probe", "no user-mode | kernel-mode probe",
                   "no user-mode \\ kernel-mode probe", "no user-mode / kernel-mode probe",
                   "no user-mode/kernel-mode/hypervisor-mode probe", "no user mode (or kernel mode) probe",
                   "not user mode. User mode code can write it", "not user mode, user mode caller writes it",
                   "not user mode - user mode code writes it"):
        assert classify_source("x", origin=origin)[0] == TrustTier.WIRE_UNTRUSTED, origin
    for origin in ("not user-mode & kernel-mode reachable", "no user-mode/kernel-mode/hypervisor-mode access",
                   "not user mode; the mode switch follows", "no user mode. Kernel mode handles it"):
        assert classify_source("x", origin=origin)[0] != TrustTier.WIRE_UNTRUSTED, origin


def test_hostile_user_mode_bracket_chains_classify():
    # Functional only (no clock), each under the 4096-character field cap.
    from trust_boundary_provenance.core import coerce
    cases = (("no user mode (" + "user " * 700 + ") access", TrustTier.UNKNOWN),
             ("no user mode (user" + " " * 3000 + "mode) access", TrustTier.WIRE_UNTRUSTED),
             ("no user mode " + "(x) " * 900 + "(user mode input) access", TrustTier.WIRE_UNTRUSTED),
             ("no user mode " + "(x) " * 900 + "access", TrustTier.UNKNOWN),
             ("not user mode " + "- the mode " * 300, TrustTier.UNKNOWN),
             ("not user mode & kernel" + "x" * 3000 + "usermode probe", TrustTier.WIRE_UNTRUSTED))
    for origin, tier in cases:
        assert len(origin) < coerce.DEFAULT_MAX_LEN
        assert classify_source("x", origin=origin)[0] == tier, origin[:40]
