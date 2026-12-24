# Trust-Boundary Provenance Map

Trust-Boundary Provenance Map reads a JSON description of a component's
handlers and builds a per-handler map of where each input comes from and where
it is used. Every input source gets a trust tier, and every place where a
source that is neither locally derived nor constant reaches a consuming
operation with no revalidation in between is listed as a boundary read.

For each handler the map combines two facts supplied as JSON (written by an
exporter script that walks the binary in Binary Ninja, by another tool, or by
hand; see "Input format"):

1. the input sources, each classified into one of four ordered trust tiers from
   its provenance signals (an explicit tier, a free-text origin, a type or NDR
   descriptor, the name, and whether a constant value is attached); and
2. the forward-reach from each source to its consuming operations, with a flag
   for whether a revalidation intervenes on the path.

The four trust tiers, from least to most trusted:

| Tier | Meaning |
| --- | --- |
| `wire-untrusted` | an `[in]` parameter, a request-buffer field, an unauthenticated remote or client-supplied value |
| `authenticated-caller` | a value established only after the caller is authenticated or impersonated |
| `locally-derived` | a value produced by a local, trusted computation |
| `constant` | a compile-time literal or immediate |

A source whose provenance the supplied analysis does not establish is placed in
an explicit `unknown` tier. It counts as a boundary tier while
`trust_boundary_provenance.treatUnknownAsUntrusted` is on, which is the default.

A **boundary read** is a boundary-tier source (wire-untrusted, authenticated-caller
or unknown) consumed at an operation with no intervening revalidation. A
revalidation is an access check, a re-authentication, a sanitizer, or a bounds
or canonicalization check. The map covers every handler in the input.

The plugin reads only the supplied JSON, never the binary's bytes. Its output is
the report window or a message box, an exported JSON file and log messages; it
makes no network connection. It runs on Windows, Linux and macOS.

## Installation

Install from the Binary Ninja Extension Manager (Plugins > Manage Extensions),
or clone this repository into your user plugins folder:

- Linux: `~/.binaryninja/plugins`
- macOS: `~/Library/Application Support/Binary Ninja/plugins`
- Windows: `%APPDATA%\Binary Ninja\plugins`

The plugin has no runtime dependencies beyond Binary Ninja and the Python
standard library.

## Input format

The plugin consumes one component (a binary or module and its handlers) as a JSON
object. Any exporter, or a hand-written file, can produce it:

```json
{
  "name": "MS-EFSR dispatch",
  "binary": "efslsaext.dll",
  "handlers": [
    {
      "name": "EfsRpcOpenFileRaw",
      "address": "0x1800012f0",
      "sources": [
        {"name": "FileName", "kind": "conformant_string", "origin": "wire-recv [in] parameter"},
        {"name": "CallerSid", "origin": "authenticated caller token"},
        {"name": "MaxLen", "origin": "constant", "value": 260}
      ],
      "reaches": [
        {"source": "FileName", "operation": "CreateFileW", "revalidated": false},
        {"source": "CallerSid", "operation": "AccessCheck", "guards": ["SeAccessCheck"]}
      ]
    }
  ]
}
```

A source's `tier` may be stated directly (one of the tier names above); otherwise
it is inferred from `origin`, `kind` and `name`. A reach's `revalidated` boolean
wins when present; otherwise a `revalidation` name or any entry of a `guards`
list that the built-in table recognizes marks the path as revalidated.

Accepted keys and aliases (the first spelling present wins):

| Object | Key | Aliases | Meaning |
| --- | --- | --- | --- |
| component | `name` | `component` | component name |
| component | `binary` | `module` | binary or module file name |
| component | `handlers` | | list of handlers |
| handler | `name` | `handler` | handler name |
| handler | `address` | `addr` | integer or `0x` hex string |
| handler | `sources` | | list of input sources |
| handler | `reaches` | `forward_reach`, `consumers` | list of forward-reach edges |
| source | `name` | | source name, referenced by a reach's `source` |
| source | `kind` | `ndr_kind`, `type` | type or NDR descriptor (C type qualifiers such as `const` are ignored) |
| source | `origin` | | free-text provenance descriptor |
| source | `tier` | | explicit tier; also `wire`, `untrusted`, `anonymous`, `authenticated`, `caller`, `local`, `derived`, `const`, `literal`, `immediate`, `unknown` |
| source | `value` | | an attached constant value (a constant hint of last resort) |
| reach | `source` | `param` | the source name this edge starts from |
| reach | `operation` | `op`, `sink` | the consuming operation |
| reach | `op_kind` | | operation family: `comparison`, `arithmetic`, `index`, `allocation`, `copy`, `format`, `external-call`, `store`, `return` or `other` |
| reach | `revalidated` | | boolean (also `"true"`, `"yes"`, `1`) |
| reach | `revalidation` | | the guard that revalidates this edge |
| reach | `guards` | | list of guard operations on the path |

A file holds one component. A top-level JSON array is refused with an error, and
a component without a `handlers` key is reported with a warning, so neither is
analyzed as empty.

## Usage

Run the commands from the `Plugins > Trust-Boundary Provenance Map` menu:

- `Plugins > Trust-Boundary Provenance Map > Build Trust-Boundary Provenance Map...`
  loads an exported component JSON file and shows the provenance map.
- `Plugins > Trust-Boundary Provenance Map > Build Provenance Map from View Metadata`
  builds the map from component data stored in this view's metadata (under
  `trust_boundary_provenance.component`, as a JSON object or JSON string), which
  a script can write with `bv.store_metadata`.
- `Plugins > Trust-Boundary Provenance Map > Export Provenance Map...`
  loads a component JSON file and writes the full map as JSON.
- `Plugins > Trust-Boundary Provenance Map > Export Provenance Map from View Metadata...`
  writes the full map as JSON for the component data stored in this view's metadata.

Each report ranks exposed handlers first (by score; within a score, by the number
of boundary reads, then a known tier before `unknown`, then the name). It gives
a table of the exposure verdict, score and worst tier per handler, followed
by a detail section per handler: the sources with their tiers and reasons, each
boundary read and revalidated read as `source (tier) -> operation [family]`, the
unresolved sources, and the notes. The JSON export keeps the input order and
carries the same data.

### Exposure verdicts

| Verdict | Score | Meaning |
| --- | --- | --- |
| `unvalidated-wire` | 90 | a wire-untrusted (or unknown) source is consumed with no intervening revalidation |
| `unvalidated-caller` | 60 | an authenticated-caller source is consumed with no intervening revalidation |
| `unresolved` | 30 | a boundary-tier source is present, but no forward-reach was supplied to confirm a consumer |
| `revalidated` | 15 | every boundary-tier source is revalidated before it is consumed |
| `trusted-only` | 5 | only locally-derived or constant sources |
| `no-source` | 0 | no input sources enumerated for this handler |

## Settings

Settings live under `Settings > Trust-Boundary Provenance Map`:

| Key | Title |
| --- | --- |
| `trust_boundary_provenance.showReport` | Show report |
| `trust_boundary_provenance.includeUnexposed` | Include unexposed handlers |
| `trust_boundary_provenance.treatUnknownAsUntrusted` | Treat unestablished provenance as untrusted |

## Limits

The analysis is bounded so hostile or oversized input cannot hang it:

| Limit | Value | When exceeded |
| --- | --- | --- |
| component JSON file size | 16 MiB | refused with an error |
| handlers per component | 65536 | the first 65536 are analyzed; the report says "at least N handlers" and logs a warning |
| sources per handler | 4096 | refused with an error |
| forward-reach edges per handler, guards per edge | 8192 | refused with an error |
| length of any name or text value | 4096 characters | refused with an error |
| total work (one unit per source, edge and guard, plus one per extra name token) | 2,000,000 units | the commands stop at the handler that reached it and report the handlers analyzed before it, marked truncated with an "at least N handlers" warning (the core API refuses with an error unless the caller asks for this partial report) |

## Limitations

- The plugin takes the handler-to-source mapping, the provenance signals, the
  forward-reach edges and the intervening guards as given and recovers none of
  them from the binary, so the map is as accurate as that input.
- Revalidation detection matches guard names against a built-in table
  (`REVALIDATION_OPS` in `trust_boundary_provenance/core/reach.py`, for example
  `SeAccessCheck`, `AccessCheck`, `CheckTokenMembership`, `RpcImpersonateClient`,
  `PathCanonicalize` and `CheckLength`). A guard that is not in the table counts
  as a revalidation only when the caller sets `revalidated` directly.
- Each boundary read also names the consuming operation's family (`op_kind`, see
  the key table above). The family is shown for grouping and does not change the
  verdict.
- A forward-reach whose `source` names no declared source (a typo or a case
  mismatch) is tiered `unknown`. The report adds a note that names it and any
  declared name that matches it case-insensitively, but does not rebind it.
- With `Treat unestablished provenance as untrusted` off, `unknown` sources are
  not boundary tiers: their reads are listed as trusted reads and their JSON
  `is_boundary` / `is_boundary_read` flags are false.

## Prior art

This plugin builds a static, per-handler trust-tier and boundary-read map. The
tools below address nearby problems; they are credited here and no code is taken
from any of them.

- Dataflow Labels (https://github.com/y637F9QQ2x/dataflow-labels, MIT) is the
  generic forward label-propagation engine in this suite: the user defines
  sources, propagators, sanitizers and sinks as JSON rules. This map adds a
  fixed, ordered trust-tier taxonomy, a per-handler source enumeration and a
  "consumed with no intervening revalidation" boundary-read concept.
- Wire-Identity Trust Flagger
  (https://github.com/y637F9QQ2x/wire-identity-trust, MIT) classifies one
  authorization-decision operand as wire-supplied / locally-verified / unknown
  and pairs it with impersonation state. This map generalizes source
  classification to a graded four-tier taxonomy over every source in the handler
  and reports a general boundary-read map rather than one authz verdict.
- Coercion Gadget Finder
  (https://github.com/y637F9QQ2x/coercion-gadget-finder, MIT) forward-reaches
  path parameters to filesystem / UNC sinks with impersonation state. It shares
  the forward-reach-to-consumer mechanism; it keys on a path-sink taxonomy and a
  coercion verdict, while this map keys on the source tier and a general
  no-revalidation boundary read.
- Mole (https://github.com/cyber-defence-campus/mole, Cyber-Defence Campus,
  Apache-2.0) and VulnFanatic (https://github.com/Martyx00/VulnFanatic, by
  Martin Petran, Apache-2.0) are Binary Ninja plugins for generic source-to-sink
  taint with user-defined patterns. This map adds a graded trust-tier taxonomy
  and a per-handler provenance map.
- CodeQL (https://codeql.github.com, GitHub) ships `cpp/tainted-permissions-check`
  and the windows-drivers query pack for untrusted input reaching a security
  decision. These are queries over source code that track whether a value is
  tainted; this map grades the input sources in a supplied per-handler analysis
  export into ordered tiers. The weakness definitions it operationalizes
  are CWE-501 (Trust Boundary Violation) and CWE-807 (Reliance on Untrusted Inputs
  in a Security Decision) from MITRE.

No code from these projects is used; this implementation follows the public
Binary Ninja API, the public CWE definitions and the public [MS-*] / MSDN
documentation. This project is not affiliated with or endorsed by any of them.

## Development

Run the tests the way CI does, under CPython 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The core is pure standard-library Python with no Binary Ninja dependency; the
tests run against a small stand-in for the Binary Ninja API in
`tests/fake_binaryninja/`.

Opt-in environment variables for the tests:

| Variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | path to a Binary Ninja installation, so `tests/test_api_conformance.py` can check the API surface instead of skipping |
| `TRUST_BOUNDARY_PROVENANCE_PERF` | enable the opt-in wall-clock timing assertion in `tests/test_core_fuzz.py` (off by default so shared CI runners do not fail on timing; the functional work-budget check runs regardless) |

## License

Third-party material kept in this repository, each under its own notice:

- `.github/workflows/release.yml` is copied unmodified from the Binary Ninja
  sample plugin (`Vector35/sample_plugin`, MIT); see `.github/PROVENANCE.md`.
- `tests/fake_binaryninja/` is a small stand-in for the Binary Ninja Python API
  (`Vector35/binaryninja-api`, MIT); see `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
