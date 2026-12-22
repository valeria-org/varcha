# AMD64 recognition, 13 December 2026

> **Historical snapshot (13 December 2026, Windows x64, iteration 39 follow-up).** For current `rustbox` AMD64/x86 timings (Gates C1–C4 and C6 Pass), see [benchmarks/inst/README.md](../../../inst/README.md#current-standing-on-rustbox), [benchmarks/c4/README.md](../../../c4/README.md#current-standing-on-rustbox) and [benchmarks/README.md](../../../README.md).

This run measures the effect of changing address-length lookup, incomplete
input handling and LOCK dispatch after [snapshot C](../README.md).
The [stage samples](samples.csv) and [medians](summary.csv) compare each
experiment with C. The [reference samples](references.csv) compare the
chosen implementation G with the original pre-redesign Varcha decoder,
iced and yaxpeax in a separate executable. The [input hashes](inputs.csv)
identify workloads, stage binaries and source snapshots.

## Matched reference run

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, minimal Rust libraries,
one codegen unit, three balanced cycles, 21 samples per cell, unrestricted
affinity. Results are medians in ns per instruction on one shared host.
Each iteration consumes the end offset and an instruction identifier.
The record consumer also exposes the returned value through `black_box`.
The 48-byte compact record borrows source and configuration and defers
operands and effects. Full includes both. Readers have different native
records. Summary exposes only position, length, identity, flow and
availability, so comparisons against full records need that qualification.

| Workload and consumer | Archived | Full | Compact | Expand | Summary | iced | yaxpeax |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Mixed Rust, record | 201.54 | 85.23 | 11.50 | 86.56 | 10.82 | 10.95 | 12.14 |
| Rust backend, record | 216.73 | 92.94 | 19.04 | 93.97 | 16.20 | 16.75 | 20.15 |
| C++ client, record | 209.75 | 90.05 | 16.24 | 92.47 | 14.29 | 12.93 | 15.14 |
| Held-out Rust, record | 213.63 | 91.66 | 16.98 | 92.03 | 14.49 | 16.91 | 19.85 |
| Mixed Rust, ID | 190.88 | 72.73 | 7.73 | 86.72 | 7.89 | 9.34 | 11.76 |
| Rust backend, ID | 205.20 | 80.84 | 14.25 | 94.35 | 13.95 | 16.00 | 20.06 |
| C++ client, ID | 197.43 | 77.30 | 12.06 | 91.90 | 12.06 | 11.78 | 15.25 |
| Held-out Rust, ID | 202.01 | 79.56 | 12.35 | 91.80 | 12.25 | 16.11 | 20.13 |

The compact ID loop led on all three Rust streams. Iced recorded the lowest
record median on each stream and the lowest C++ ID median. The 0.07 ns
gap on the held-out record workload is small relative to observed jitter.
The C++ record gap remains clear. Expanding everything costs about as much
as direct full decoding.

### Checks before timing

The [reproduction procedure](../../../comparison/COMPACT.md#reproduction)
prepares three streams. Add this fourth stream after building those inputs
and before invoking `compare_revision.py`.

```powershell
python -I -B benchmarks/comparison/prepare_holdout.py $base $out --llvm $llvm
$inputs += @("--stream", "$out/holdout.bin", "$out/holdout.widths")
python -I -B benchmarks/comparison/compare_revision.py @inputs --cycles 3
python -I -B benchmarks/comparison/compare_revision.py @inputs --all-features
```

The fourth input was prepared after choosing G. It uses the frozen Arm
backend compiled to AMD64 for size, 952 COFF sections, 516,895 bytes and
120,891 instructions. All four streams together have 304,080 instructions.
LLVM-C 21.1.0 supplied each section's widths, joining 775 standalone LOCK
tokens to instructions in the same section on the C++ stream. All boundaries
matched iced and yaxpeax. The exact physical constant spans matched iced.
Eight separate controls cover dual immediates, SIB, PC-relative addressing,
a 15-byte NOP and vector encodings.

Both minimal and all-feature runs matched the original decoder on 25,288,336
calls each. The 13,062,890 successful comparisons include 1,607,917 unavailable
records and 477,806 cases with INVALID_LOCK. The remainder returned matching
errors. These include repeated profiles, truncated prefixes and different
finality choices. The [per-field tests](../../../../backends/x86/tests/compact.rs)
also derive the next missing byte count independently for every ModRM byte
of seven ALU opcodes, with and without LOCK, including disp32 and immediate
boundaries. Agreement with an older decoder alone cannot establish correctness.

## Paired development stages

The [stage runner](../../README.md) compares C with each experiment in ABBA
order. D uses two rounds per process and at least 18,000 units. E through G
use three rounds per process and at least 30,000 units. Each build used the
same workloads and stage set. All 6,292 rows passed checksum, size, order
and paired-stage checks. The recorded thread cycles come from
QueryThreadCycleTime. Hardware branch and cache event counts were unavailable.

* D uses borrowed cache entries and a 256-byte table indexed by ModRM.
  Only a no-displacement SIB with base 5 needs another four bytes.
* E handles the first incomplete field directly and shares the LOCK policy
  with the form validator. F adds early strict checks and isolates the
  LOCK helper. Both reduce malformed input cost but lose throughput for
  ordinary instructions. The compact mixed medians rose to 15.05 and
  17.76 ns respectively, compared with 11.27 ns in D.
* G moves prefix recovery to the existing fallback and inlines the ordinary
  decoder and summary entry points. Strict cases that need operand-dependent
  error ordering return to the general reader. Illegal encodings still have
  structural records in the default profile.

| Stage, default profile | Mixed C → G | Rust backend C → G | C++ client C → G |
| --- | ---: | ---: | ---: |
| Raw | 93.34 → 88.10 | 105.01 → 95.65 | 102.00 → 93.71 |
| Full stream | 108.82 → 102.19 | 118.53 → 112.23 | 115.17 → 107.39 |
| Compact | 13.88 → 10.43 | 20.45 → 18.36 | 19.76 → 15.40 |
| Compact scan | 14.22 → 10.81 | 19.26 → 16.50 | 19.15 → 14.49 |
| Generic scan | 12.19 → 10.77 | 18.88 → 16.99 | 18.21 → 14.90 |
| Access operands from retained compact views | 28.78 → 29.74 | 36.84 → 39.53 | 36.59 → 37.16 |
| Expand retained compact views | 72.56 → 81.72 | 81.73 → 86.60 | 85.62 → 78.83 |

Raw partial and final truncated inputs improved from 97.81 to 8.14 and
92.62 to 7.89 ns per attempt on these fixtures. Full extension decoding
regressed from 281.15 to 296.01 ns. Extended forms can still construct an
intermediate full record and replay it on a later operand request.
The held-out input was reserved for the separate reference run.

## Code, memory and stack

The all-feature backend grew from 440,747 to 443,746 code bytes and from
141,329 to 143,141 bytes of read-only data. The ordinary compact probe grew
from 226 to 682 code bytes as the previously separate 671-byte recognition
helper became inline. All probes together grew from 2,434 to 4,114 bytes.
The compact probe's local stack allocation plus register pushes increased
from 88 to 104 bytes. The general reader retained a 712-byte frame. These
are static per-function figures from compiler output, excluding callees.
The compact view remains 48 bytes and its reusable decoder 40 bytes. A
full editable instruction is 304 bytes. Code duplication at downstream call
sites and extension cost remain reasons to revisit the inlining boundary.

[Backend C](c-resources.csv) · [Backend G](g-resources.csv) ·
[Probes C](c-probe-resources.csv) · [Probes G](g-probe-resources.csv)

## Alignment and trap forms

In the older [fallback census](../fallbacks.csv), 931 of the C++ client's
79,790 instructions were 0F 1F NOPs that needed an expanded temporary.
H recognizes the complete 64-bit alignment patterns with repeated 66 and
optional CS prefixes. It reuses the ordinary hint classifier, preserving
the forced-reserved profile, other ModRM groups, exact bytes and all cuts
at the 15-byte limit. UD2 and immediate bit operations use the existing
form cache. The test matrix above passed on H with all features.

The [paired stages](alignment-summary.csv) use the same ABBA protocol as G.
On the small mixed Rust, Rust backend and C++ streams the compact medians
were 10.48 → 8.68, 18.68 → 17.80 and 15.76 → 12.62 ns. Generic scans were
10.75 → 9.01, 17.07 → 16.58 and 15.12 → 12.07 ns. The extension median for a
compact record fell from 213.61 to 189.96 ns. Expanding a retained record on
the small mixed input regressed from 72.71 to 82.35 ns. Full stream medians
on the same input rose from 102.15 to 109.61 ns.

All-feature code grew by 632 bytes to 444,378. Read-only data fell by 26
bytes to 143,115. Compact and scan [probe frames](h-probe-resources.csv)
were unchanged. This H comparison precedes the [legacy-mode changes](../../../x86-legacy/README.md).
Keep these measurements separate from the minimal reference run above.

[Inputs](alignment-inputs.csv) · [Raw samples](alignment-samples.csv) ·
[Backend symbols](h-resources.csv) · [Recheck all medians](../../verify.py)

## Merged reader

The first merged snapshots I, J and K missed a historical-profile override
for UMOV in 16-bit and 32-bit mode. The full crate tests found this after
the stream comparisons. These measurements describe the default modern
profiles only. The profile matrix now includes both HISTORICAL and the
separate early CMPXCHG interpretation, and the [regression test](../../../../backends/x86/tests/compact_legacy.rs)
pins the UMOV case. The earlier totals exclude these additional comparisons.

Snapshot I combines H with the [legacy reader](../../../x86-legacy/README.md).
Its x86 source digest by the legacy test's convention is
`10fd6ace3852b7fa8479df667ce29ac4f6d6fbb992faa7984505dc4901b69389`.
Both feature sets matched the archived reader on all 25,288,336 cases.
The independent checks passed on all four AMD64 streams and eight legacy
streams. The [21 samples for every path](merged-references.csv) use the
same minimal reference harness as G.

| Input | Compact ID | iced ID | yaxpeax ID | Compact record | iced record | yaxpeax record | Summary record |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Mixed | 6.27 | 9.10 | 11.47 | 13.86 | 10.71 | 12.01 | 8.94 |
| Rust backend | 13.98 | 15.44 | 19.15 | 21.06 | 17.00 | 19.66 | 15.71 |
| C++ | 9.67 | 11.35 | 14.74 | 16.90 | 12.77 | 15.12 | 11.43 |
| Held-out Rust | 11.63 | 15.82 | 19.52 | 18.88 | 16.68 | 19.87 | 13.41 |

ID-only performance improved while retaining the record became more
expensive. The compact probe allocated 80 bytes on the stack, up from 48
in H. Its fast return stored the intermediate fields on the stack and
immediately loaded the combined value.

## Keeping the compact return local

[Dispatch samples](dispatch.csv) compare three alternatives. The legacy
loop's Prior column uses I. The AMD64 loop uses the archived decoder and
both independent reference engines. J and K used two cycles on AMD64 and
six rotations on the legacy workloads. L used three cycles and eight
rotations respectively. The host was shared and some J samples overlapped
compilation, so they are exploratory. Use the paired [stage samples](projection-samples.csv)
and [stage medians](projection-summary.csv) for the direct I to L change.

* J routed both legacy modes through the cold extension reader. On compiler
  output, legacy compact record medians rose to 19.15 ns for 16-bit code
  and 17.25 for 32-bit.
* K isolated both legacy read and scan entry points. The resulting records
  took 18.55 and 15.01 ns.
* L isolates only the legacy compact record return. It expands the shared
  legacy recognition logic into that entry point and leaves summaries
  and full records on their previous dispatch path. It also fixes UMOV.
  The corresponding medians were 15.35 and 12.26 ns against paired I at
  16.73 and 13.63. Iced recorded 13.90 and 9.40. It still led on both.

| AMD64 workload | Compact ID | iced ID | yaxpeax ID | Compact record | iced record | yaxpeax record | Full Varcha record |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Mixed | 5.99 | 9.41 | 11.48 | 9.59 | 10.92 | 11.90 | 86.86 |
| Rust backend | 13.79 | 15.81 | 19.31 | 18.34 | 16.31 | 19.63 | 95.70 |
| C++ | 9.56 | 11.78 | 14.75 | 13.66 | 12.88 | 15.48 | 92.15 |
| Held-out Rust | 11.62 | 16.25 | 20.01 | 16.02 | 16.67 | 19.94 | 92.79 |

L's compact record led on the mixed and held-out Rust streams. Iced led on
the C++ and Rust backend record workloads. The compact ID-only loop
led on all four. Expanded records remain much more expensive. The static
compact probe fell from 876 to 735 bytes of code and from 80 to 48 bytes
of local allocation, with 56 bytes of register saves in both. The
all-feature backend grew from 448,100 to 450,687 code bytes and from
148,252 to 151,940 read-only bytes. L's [input digests](projection-inputs.csv)
include the legacy recognizer. Other stages varied, with the mixed full
stream regressing from 108.89 to 117.17 ns. Extension compact decoding still
takes over 200 ns on the paired run. These figures leave expansion cost,
extension handling and code size open for further work.

The expanded history matrix adds 86,016 checks. L passed 25,374,352 cases
each with minimal and all-feature builds, including 13,105,187 successes and 1,611,765 unavailable
instructions. It also passed the eight legacy stream checks, the 1,179,648
prefix cases and the [crate tests](../../../../backends/x86/tests/compact_legacy.rs).
Every run compares the same finality and profile choices on both sides.

[Probe I](i-probe-resources.csv) · [Probe L](l-probe-resources.csv) ·
[Symbols I](i-resources.csv) · [Symbols L](l-resources.csv)
