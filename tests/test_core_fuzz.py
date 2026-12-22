"""Seeded fuzzing: the public surface returns a JSON-serializable dict or raises ParseError, never anything else.

The analyzer takes structured data, not bytes, so the fuzzer builds arbitrary
JSON-compatible values (and mutates a valid seed) and feeds them in. The only
tolerated failure is the plugin's own ParseError (LimitError is a subclass); any
other exception, a hang, or an unbounded result is a defect.
"""

from __future__ import annotations

import json
import os
import random
import time

import pytest

from trust_boundary_provenance.core.errors import LimitError, ParseError
from trust_boundary_provenance.core.model import Limits
from trust_boundary_provenance.core.reach import _lookup_keys, classify_operation, is_revalidation
from trust_boundary_provenance.core.report import build_provenance_map
from trust_boundary_provenance.core.sources import classify_source, normalize_tier

MUTATIONS = 2500
_SMALL = Limits(max_handlers=64, max_sources=32, max_reaches=32, max_name_len=256)

_ATOMS = [
    None, True, False, 0, 1, -1, 7, 0x7fffffff, 3.5, "", "FileName", "Buf", "0x401000",
    "wire", "constant", "authenticated", "local", "caller", "unknown",
    "memcpy", "AccessCheck", "CreateFileW", "conformant_string", "ulong", "[in]",
    "wire-recv", "token", "impersonate", "\n", "a|b", "A" * 300,
    "wire-untrusted", "authenticated-caller", "locally-derived",
    # Oversized scalars that bypass json's literal guard on the orchestrator dict
    # path: a huge int (past CPython's 4300-digit int-to-str limit), its
    # negation, a huge hex-string int, and an over-length plain string. The
    # analyzer must fold or reject these, never crash str() with a ValueError.
    10 ** 5000, -(10 ** 5000), "0x" + "f" * 5000, "A" * 20000,
]
_KEYS = ["name", "binary", "handlers", "sources", "reaches", "forward_reach", "consumers",
         "kind", "ndr_kind", "type", "origin", "tier", "value", "source", "param", "operation",
         "op", "sink", "op_kind", "revalidated", "revalidation", "guards", "address", "addr", "junk", "0"]


def _value(rng: random.Random, depth: int):
    if depth <= 0 or rng.random() < 0.45:
        return rng.choice(_ATOMS)
    if rng.random() < 0.5:
        return [_value(rng, depth - 1) for _ in range(rng.randint(0, 4))]
    return {rng.choice(_KEYS): _value(rng, depth - 1) for _ in range(rng.randint(0, 4))}


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 6)):
        if not chars:
            break
        index = rng.randrange(len(chars))
        action = rng.random()
        if action < 0.4:
            chars[index] = rng.choice("{}[]\":,0917abctrunefls \\")
        elif action < 0.7:
            chars.insert(index, rng.choice("{}[]\":,0917abct "))
        else:
            chars.pop(index)
    return "".join(chars)


SEED = {
    "name": "svc", "binary": "svc.dll",
    "handlers": [
        {"name": "Hot", "address": "0x401000",
         "sources": [{"name": "Buf", "kind": "conformant_string", "origin": "wire [in]"},
                     {"name": "K", "origin": "constant", "value": 260}],
         "reaches": [{"source": "Buf", "operation": "memcpy", "revalidated": False},
                     {"source": "K", "operation": "CreateFileW", "guards": ["AccessCheck"]}]},
    ],
}


def _check_result(result) -> None:
    assert isinstance(result, dict)
    text = json.dumps(result)  # must round-trip
    assert isinstance(json.loads(text), dict)
    assert len(result["rows"]) <= _SMALL.max_handlers


def test_fuzz_random_values_only_raise_parse_error():
    rng = random.Random(0x7B9)
    for _ in range(MUTATIONS):
        candidate = _value(rng, depth=4)
        try:
            result = build_provenance_map(candidate, limits=_SMALL)
        except ParseError:
            continue
        _check_result(result)


def test_fuzz_mutated_seed_json():
    rng = random.Random(0x6AD9E7)
    seed_text = json.dumps(SEED)
    checked = 0
    for _ in range(MUTATIONS):
        try:
            data = json.loads(_mutate(rng, seed_text))
        except ValueError:
            continue
        try:
            result = build_provenance_map(data, limits=_SMALL)
        except ParseError:
            continue
        _check_result(result)
        checked += 1
    assert checked > 0


def test_fuzz_classifiers_do_not_raise_other_errors():
    rng = random.Random(0x5111)
    for _ in range(MUTATIONS):
        atom = rng.choice(_ATOMS)
        other = rng.choice(_ATOMS)
        third = rng.choice(_ATOMS)
        # the total folders never raise on any scalar
        classify_operation(atom, other)
        is_revalidation(atom)
        normalize_tier(atom)
        classify_source(atom, other, third, rng.choice(_ATOMS), bool(rng.getrandbits(1)))


def test_deeply_nested_handler_values_are_bounded():
    nested = {"handlers": [{"name": "x", "sources": [{"name": ["deep"], "origin": {"k": "v"}}],
                            "reaches": [{"source": {"a": 1}, "operation": [1, 2, 3]}]}]}
    result = build_provenance_map(nested, limits=_SMALL)
    assert isinstance(result, dict) and len(result["rows"]) == 1


def test_dos_shaped_input_is_bounded_functionally():
    # DEFAULT (always runs): an aliased, compact object graph that presents a
    # large guard list on every edge of every handler would, without an
    # aggregate work budget, do handlers x edges x guards work. The budget bounds
    # the total and refuses it with LimitError instead of hanging. This is the
    # functional DoS guarantee, asserted without any clock.
    limits = Limits(max_handlers=65536, max_sources=8, max_reaches=4096, max_name_len=128, max_work=50000)
    edge = {"source": "A", "operation": "memcpy", "guards": ["zz%d" % i for i in range(1000)]}
    handler = {"name": "H", "sources": [{"name": "A", "origin": "wire [in]"}], "reaches": [edge] * 1000}
    with pytest.raises(LimitError):
        build_provenance_map({"handlers": [handler] * 1000}, limits=limits)

    # OPT-IN wall-clock budget (TRUST_BOUNDARY_PROVENANCE_PERF): a realistically
    # sized component that stays within the default budget must complete
    # quickly. Gated so shared CI runners never fail on timing (see the
    # README Development section).
    if os.environ.get("TRUST_BOUNDARY_PROVENANCE_PERF"):
        ok = {"name": "H", "sources": [{"name": "A", "origin": "wire [in]"}],
              "reaches": [{"source": "A", "operation": "memcpy",
                           "guards": ["zz%d" % i for i in range(100)]} for _ in range(100)]}
        started = time.perf_counter()
        build_provenance_map({"handlers": [dict(ok) for _ in range(50)]})
        assert time.perf_counter() - started < 30


def test_max_length_many_token_names_are_bounded_functionally():
    # A max-length (4096 char) name made of about 1365 distinct 2-char tokens,
    # used as an operation and as a guard on every edge. Key generation is
    # linear in the token count and each name is charged per token, so the
    # aliased input is refused with LimitError instead of running for hours.
    letters = "abcdefghijklmnopqrstuvwxyz"
    tokens = [a + b for a in letters for b in letters]
    name = "_".join(tokens * 3)[:4096]
    assert len(name) == 4096 and len(name.split("_")) > 1300
    keys = _lookup_keys(name)
    assert len(keys) == len(set(keys)) and len(keys) <= 6 * (len(name.split("_")) + 1)
    edge = {"source": "A", "operation": name, "guards": [name] * 64}
    handler = {"name": "H", "sources": [{"name": "A", "origin": "wire [in]"}], "reaches": [edge] * 64}
    limits = Limits(max_handlers=64, max_sources=8, max_reaches=64, max_name_len=4096, max_work=100000)
    with pytest.raises(LimitError):
        build_provenance_map({"handlers": [handler] * 64}, limits=limits)


_PIECES = ["[in]", "[in,", "out]", "[", "]", "in", "const", "volatile", "*", "&", "wchar_t", "FC_", "C_WSTRING",
           "BIND_CONTEXT", "_", "-", " ", "hard-coded", "client-supplied", "caller-sid", "server-side",
           "registry-read", "HKCU", "IOCTL", "irp", "alpc", "lpc", "user mode", "wire", "token", "constant",
           "unauthenticated", "\x00", "\u00e9", "|", "\n", "A" * 50]


def test_fuzz_descriptor_pieces_classify_totally():
    from trust_boundary_provenance.core.model import TrustTier

    rng = random.Random(0xC0FFEE)
    for _ in range(MUTATIONS):
        kind = "".join(rng.choice(_PIECES) for _ in range(rng.randint(0, 8)))
        origin = "".join(rng.choice(_PIECES) for _ in range(rng.randint(0, 8)))
        name = "".join(rng.choice(_PIECES) for _ in range(rng.randint(0, 3)))
        tier, reasons = classify_source(name, kind, origin, None, bool(rng.getrandbits(1)))
        assert isinstance(tier, TrustTier) and reasons


def test_fuzz_partial_reports_render_or_raise_parse_error():
    from trust_boundary_provenance.core.reach import analyze_component
    from trust_boundary_provenance.core.report import markdown_report, plaintext_report, report_to_dict

    rng = random.Random(0xB0D6E7)
    limits = Limits(max_handlers=64, max_sources=32, max_reaches=32, max_name_len=256, max_work=60)
    for _ in range(MUTATIONS):
        candidate = _value(rng, depth=4)
        if isinstance(candidate, dict) and rng.random() < 0.5:
            candidate = dict(candidate, handlers=[_value(rng, depth=3) for _ in range(rng.randint(0, 6))])
        try:
            report = analyze_component(candidate, limits=limits, partial_on_budget=True,
                                       treat_unknown_as_untrusted=bool(rng.getrandbits(1)))
        except ParseError:
            continue
        assert isinstance(json.loads(json.dumps(report_to_dict(report))), dict)
        assert markdown_report(report, "T", include_unexposed=True).endswith("\n")
        assert plaintext_report(report, "T", include_unexposed=True).endswith("\n")
