# Compact A64 scalar floating point

Compact reads of 152 scalar FP words from four compiler inputs took **13.11 ns per instruction**, down from 42.51. Scans took 11.90 ns, down from 42.48. This subset includes 133 FMOVs. The two large Rust streams contain just 76 and 57 scalar FP words respectively, so their changes are much smaller.

## Scope

The [A64 selector](../../../backends/arm/src/a64/base.rs) now checks the [scalar FP layout](../../../backends/arm/src/a64/float.rs) before entering general extension dispatch. Full and compact decoding share the precision, width, opcode, feature and reserved-field decisions. A compact read or scan can identify this family without building a 304-byte instruction. A name or operand query can project those fields independently. Expansion also fills in register accesses, predicates and NZCV.

The checks cover the upper-lane FMOV exception to the usual precision rule, narrowing and widening, fixed-point scale limits, FEAT_FPRCVT, FP16, BF16, JSCVT and FRINTTS. A nonzero Rm in a compare with zero remains visible, marked `FP_SBZ` and unavailable. Adjacent SIMD words still use their own decoder. Shared mnemonic arrays use static storage to avoid constructing arrays of string references at run time.

## Observations

Median nanoseconds per instruction on one Windows x64 Core i5-9600KF host, rustc 1.100.1, `-O -C codegen-units=1`. Each row shows the previous and current full-feature builds, both linked into the same process alongside fARM64. Record mode exposes each native result to the compiler barrier. Expand includes compact read and conversion to an editable instruction. Full decodes directly to that instruction. fARM64 produces its own 104-byte record. The compact view and decoder remain 40 bytes each.

| Input | Words | Compact read | Scan | Expand | Full | fARM64 |
|---|---:|---:|---:|---:|---:|---:|
| Backend | 147,934 | 12.13 → 11.98 | 11.38 → 11.16 | 33.04 → 32.14 | 41.34 → 41.91 | 20.56 |
| Mixed | 454 | 10.23 → 10.28 | 9.83 → 9.55 | 34.76 → 33.25 | 42.41 → 42.33 | 18.78 |
| SIMD | 290 | 16.72 → 14.89 | 16.31 → 14.26 | 47.63 → 43.34 | 48.67 → 48.27 | 18.27 |
| Isolated | 90,536 | 11.76 → 11.65 | 11.12 → 10.89 | 32.40 → 31.09 | 40.73 → 41.53 | 19.81 |
| Integer subset | 712 | 12.67 → 12.92 | 12.21 → 12.13 | 36.62 → 36.37 | 44.66 → 45.42 | 16.41 |
| Scalar FP subset | 152 | 42.51 → 13.11 | 42.48 → 11.90 | 83.68 → 32.64 | 59.64 → 45.19 | 19.20 |

Direct full-record decoding cost 1.4% more on the backend, 2.0% more on isolated and 1.7% more on the integer subset. Compact reads on that last subset cost 2.0% more. In the ID-only consumer, direct full decoding took 1.8%, 2.5% and 1.3% less respectively. The SIMD input includes 17 scalar FP instructions. The scalar subset favors moves and omits many conversions. Small changes on these inputs can depend on code placement, scheduling and sample variation.

The nine paths rotated through 27 rounds in each of two modes. Every sample covers at least 131,072 words. The timing process ran at above-normal priority with normal affinity while a separate single-core reference job was active. [Raw samples](samples.csv), [ranges and medians](medians.csv), [paired changes in both modes](paired.csv) and [input hashes](streams.csv) record this run.

## Code and stack

Full A64 executable sections changed from 388,492 to 388,281 bytes and read-only sections from 97,875 to 98,817 bytes. Minimal code changed from 261,973 to 261,764 bytes and read-only sections from 89,048 to 89,990 bytes. Source paths can affect these totals.

In the full build, [read and scan probes](../probe.rs) retain 366 and 359 code bytes respectively, each with a 152-byte frame including saved registers. The common selector frame remained 56 bytes. Its scalar FP helper uses 72 bytes and the classifier has no local frame. Scalar FP skips the general extension reader's 344-byte local frame. The common expansion helper changed from 104 to 88 bytes. The mnemonic lookup changed from 1,636 to 1,055 code bytes and its frame from 168 to 72 bytes. The largest observed local frame in either backend remains 1,944 bytes. These measurements do not sum nested call frames.

## Correctness and reproduction

Both builds matched their corresponding previous revision on 19,638,686 comparisons each. The [scalar FP sweep](../scalar_fp.rs) adds 1,695,744 cases. It covers every combination of bits 31 through 10 in the two dispatch slots across six profiles, plus compare selectors and zero-field checks. Of 229,398 successful reads, 82,578 were unavailable. The [stream checks](../compare.rs) validate boundaries, state, full and compact fields, summaries, expansion and errors. The full-feature builds agree on text and checked re-encoding for every compiler input. The original four streams contain 239,214 LLVM spellings. Both subsets reuse those words. fARM64 checks instruction acceptance and boundaries.

Separate [compact operand checks](../../../backends/arm/tests/compact_scalar_fp.rs) use fixed LLVM MC 21.1.0 words and profile controls. The [existing FP comparison](../../../backends/arm/tests/fp_inventory.rs) matches 309,852 assembly cases and probes 393,216 candidates across scalar FP, SIMD and transfers.

Prepare the [same four compiler inputs](../fp-transfer/README.md) in `$out` and identify a source tree including [the integer changes](../integer/README.md) and [the transfer overlap checks](../../../backends/arm/INVENTORY.md#constrained-operands-in-the-two-inventories) as `$base`. The [verifier](verify.py) also checks stored data without `--streams`. Process priority is external to these commands.

```powershell
python -I -B benchmarks/arm/integer/slice.py $out
python -I -B benchmarks/arm/scalar-fp/slice.py $out
$checks = @($base, "--compact-baseline", "--streams", $out, "--farm", "../fARM64",
            "--extra-stream", "simd", "--extra-stream", "isolated",
            "--extra-stream", "integer", "--extra-stream", "scalarfp",
            "--transfers", "--fp-transfers", "--integers", "--scalar-fp",
            "--decode-only", "--raw")
python -I -B benchmarks/arm/compare.py @checks --resources target/scalar-min
python -I -B benchmarks/arm/compare.py @checks --full --cycles 3 --resources target/scalar-full
python -I -B benchmarks/arm/scalar-fp/verify.py --streams $out
```

Source hashes use the [normalized path and content rule](../fp-transfer/README.md).

| SHA-256 input | Digest |
|---|---|
| Before | `b620d00374ee7940c3f0cadedfbf617ffda48df086a00392e0c1899fe987ccec` |
| After | `77d5a5553851fc9ad2889232373672b078991f63e3c699f7470bfdd3a7e62538` |
| fARM64 source | `a81d2d4805b7d6585d07a57d970da3b82e22a080d013d53ef7b5a760b4513016` |
| Timing executable | `a8df0590d823ec44626df0e3eacdbdae9d9cb0f01dcedd8859cc4a378d773d98` |
