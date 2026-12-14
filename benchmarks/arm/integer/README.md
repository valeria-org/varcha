# Compact A64 scalar integer extensions

The [common selector](../../../backends/arm/src/a64/base.rs) now handles extended-register arithmetic, unary integer operations, widening and high multiplies, checked-pointer arithmetic, min/max, FLAGM and exception immediates. [Integer forms](../../../backends/arm/src/integer.rs) share the field checks and availability rules with typed assembly. Compact reads retain the word, form, flow, modifiers and availability. Scanning skips the editable instruction. Operands and effects are materialized on request.

## Compiler inputs

An [isolated control](slice.py) keeps extended-register, unary, widening and high multiply instructions and BRK in order, preserving duplicates. It contains 404 words from the Rust backend, eight from the mixed sample and 300 from the isolated compiler build. None came from the SIMD workload. These 712 words account for all transitions from the general reader to the integer path. General reads across the four original streams fell from 1,577 to 865. The isolated control measures the affected subset repeatedly. Its speedup is much larger than the changes on complete workloads.

The table reports median nanoseconds per instruction with full record consumption on one Windows x64 Core i5-9600KF host using rustc 1.100.1, `-O -C codegen-units=1`. Each row has 27 rotations per mode, each sample covering at least 131,072 words. Both revisions and fARM64 run in the same process. Varcha compact and scan defer operands and analysis. Expand includes the initial compact read. Full decodes directly into the editable representation. fARM64 exposes its own instruction with operands. [Raw samples](samples.csv) · [Ranges and medians](medians.csv) · [Paired changes including ID-only loops](paired.csv)

| Stream | Compact before → after | Scan before → after | Expand before → after | Full before → after | fARM64 |
|---|---:|---:|---:|---:|---:|
| Rust backend | 12.38 → 12.11 | 11.69 → 11.48 | 34.14 → 33.82 | 42.63 → 43.85 | 20.73 |
| Mixed | 11.21 → 10.50 | 10.99 → 10.04 | 37.07 → 35.88 | 44.51 → 45.31 | 19.13 |
| SIMD | 18.64 → 17.22 | 18.42 → 16.73 | 52.59 → 48.86 | 52.08 → 51.51 | 19.21 |
| Isolated compiler | 12.64 → 13.22 | 11.74 → 11.79 | 35.47 → 34.47 | 43.80 → 45.37 | 21.58 |
| Integer subset | 38.93 → 13.08 | 38.17 → 12.30 | 76.12 → 37.60 | 57.86 → 47.44 | 16.86 |

The [harness](../compare.rs) ran at above-normal scheduling priority while separate validation jobs were active. An earlier pinned-core trial saw substantial scheduling noise. The reported run used normal affinity. Variations in the unaffected SIMD stream show how code placement and scheduling can dominate small deltas. On the isolated compiler, compact reads took 4.6% longer and direct full reads took 3.6% longer. The integer subset took 66.4% less time per compact read and 67.8% less per scan. Two earlier candidates kept the integer test in the compact reader, duplicating dispatch and costing extra time on the full integer control. Sharing dispatch removed that additional work.

## Footprint and checks

The x64 compact view and decoder each remain 40 bytes. The editable instruction occupies 304 bytes and the fARM64 record 104. Executable sections in the full A64 backend changed from 388,045 to 388,013 bytes and read-only sections from 97,354 to 97,779. Minimal executable sections changed from 261,682 to 261,522 bytes and read-only sections from 88,484 to 88,973. Embedded paths can affect read-only sizes. In the [consumer probes](../probe.rs) read and scan remain 366 and 359 code bytes respectively, with 152-byte frames including saved registers. The common selector frame grew from 16 to 56 bytes, and fill from 88 to 104 bytes. The integer path calls an 88-byte selection helper with a 120-byte form lookup. It skips the 344-byte general reader and its nested calls. These are individual local stack frames.

Both the minimal and full builds matched the previous revision on 17,941,422 comparisons apiece. The [integer matrix](../integers.rs) adds 3,145,728 cases across neighboring classes, profile controls and all exception immediate values. It includes 1,422,813 successful decodes, 210,502 of them unavailable. The [original four streams](streams.csv) include 239,214 LLVM spellings. All full-build listings and re-encodings agreed. Additional tests cover [23,961 LLVM integer assemblies](../../../backends/arm/tests/integer.rs), [noncanonical fields](../../../backends/arm/tests/should_be.rs), [register and flag effects](../../../backends/arm/tests/scalar64.rs) and [explicit compact results](../../../backends/arm/tests/compact_integer.rs).

## Reproduction

Prepare the [same four inputs](../fp-transfer/README.md) in `$out` and identify a source tree from before the selector change as `$base`. The [verifier](verify.py) also runs without `--streams` to check the stored samples alone. Scheduling priority is a host setting outside the harness.

```powershell
python -I -B benchmarks/arm/integer/slice.py $out
$checks = @($base, "--compact-baseline", "--streams", $out, "--extra-stream", "simd",
            "--extra-stream", "isolated", "--extra-stream", "integer", "--farm", "../fARM64",
            "--transfers", "--fp-transfers", "--integers", "--decode-only", "--raw")
python -I -B benchmarks/arm/compare.py @checks --resources target/integer-min
python -I -B benchmarks/arm/compare.py @checks --full --cycles 3 --resources target/integer-full
python -I -B benchmarks/arm/integer/verify.py --streams $out
```

The hashes use the [normalized path and content rule](../fp-transfer/README.md). These revisions predate the change to overlap checking after transfer edits.

| Input | SHA-256 |
|---|---|
| Before | `73690bc48bb60e1a5994af26f7393e45cafc16dae445eabaf80978b12e566935` |
| After | `15ef0d52fd2c86057a982d74c2dcca90f98e7c7c645b8788a8d7afd4bb64e35c` |
| Comparison executable | `40b9180467c07bf91b06b1787e63b9e7c0ddc7744bfc57962c99a16576d16ee9` |
