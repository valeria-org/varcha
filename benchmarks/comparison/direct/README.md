# Sharing vector recognition and reusing operand storage

On the SSE, AVX and AVX-512 compiler workloads, **direct decoding into an editable record took 14–23% less time** across two paired benchmarks. The new `CompactInstruction::operands_into` method reduced the cost of obtaining both operands and byte spans by 31–45% across all seven workloads compared with two separate calls on the preceding revision. Callers that only need operands also saved 1–10% with the reusable array. These measurements include reading the instruction.

The [previous change](../PACKED.md) moved validated vector projections out of the general reader. This revision also lets the [editable reader](../../../backends/x86/src/read.rs) use that [same recognizer](../../../backends/x86/src/read/compact/packed.rs) after scalar and special forms have had their normal priority. It retains the selected form just until the operands have been filled. Unrecognized or incomplete encodings still go through the general reader. Compact reads retain the same 48-byte view.

## Reusing an array

```rust
use varcha_core::Operand;
use varcha_x86::{CompactDecoder, DEFAULT};

let decoder = CompactDecoder::new(DEFAULT).unwrap();
let mut slots = [Operand::None; 5];
let bytes = [0x89, 0xc1, 0x90];
let mov = decoder.decode(&bytes, 0, true).unwrap();
let fields = mov.operands_into(&mut slots);
assert_eq!(fields.modrm, Some(1));
assert_eq!(slots, mov.operands());
let nop = decoder.decode(&bytes[2..], 2, true).unwrap();
nop.operands_into(&mut slots);
assert_eq!(slots, [Operand::None; 5]);
```

The [x86 API](../../../backends/x86/src/read/compact.rs) replaces all five entries on every call, preserving architectural order and filling unused entries with `Operand::None`. It returns the same physical spans as `fields()`. Ignoring that result is fine. All three methods use one private projection. The cold fallback owns its editable temporary in a separate frame.

## Measurements

Medians in nanoseconds per instruction on one Windows x64 i5-9600KF host, 13 December 2026. **Old** and **New** use the by-value APIs before and after the change. **Into** reuses a single array per pass. The first three columns expose only operands to a compiler barrier. The last three expose both operands and fields. The by-value columns use separate queries when both are needed. [Six-stage loop](../operand_pair.rs) · [Raw samples](operand.csv) · [Medians](operand-medians.csv)

| Stream | Old operands | New operands | Into | Old both | New both | Into both |
|---|---:|---:|---:|---:|---:|---:|
| SSE | 97.92 | 99.40 | 93.76 | 142.48 | 143.01 | 94.10 |
| AVX | 148.53 | 152.45 | 146.72 | 212.23 | 213.21 | 146.16 |
| AVX-512 | 169.65 | 170.51 | 163.82 | 236.70 | 238.72 | 163.54 |
| Rust backend | 48.37 | 50.21 | 46.49 | 74.65 | 77.40 | 45.36 |
| C++ | 44.29 | 43.98 | 40.13 | 67.53 | 69.12 | 39.33 |
| Rust holdout | 47.53 | 48.53 | 44.23 | 74.05 | 77.64 | 43.92 |
| Mixed | 39.44 | 39.85 | 35.57 | 62.77 | 63.29 | 34.72 |

The existing by-value operands call still copies the 160-byte array in this build. In these samples its runtime changed by −0.7% to +3.8%. In the separate [compact measurement](packed-medians.csv) the range was −1.4% to +4.1%. Reusable output avoids that final copy on the scalar and packed paths. The general fallback still copies operands from its private editable record. The two simultaneous-output barriers can give slightly different timings from observing only operands. Read small differences cautiously on a shared host.

The [stream benchmark](../expand_pair.rs) times direct decode and direct decode with fields, then the facade's full and reused output records. Each column below shows default-profile median times before → after. [Raw samples](expanded.csv) · [Medians and two additional processor profiles](expanded-medians.csv)

| Stream | Direct | Direct with fields | Full cursor | Reused cursor |
|---|---:|---:|---:|---:|
| SSE | 160.29 → 138.39 | 157.35 → 135.53 | 169.83 → 146.86 | 160.93 → 139.44 |
| AVX | 232.59 → 184.65 | 228.48 → 175.10 | 239.48 → 191.03 | 231.09 → 181.00 |
| AVX-512 | 240.63 → 189.62 | 236.04 → 187.13 | 251.08 → 198.03 | 243.50 → 193.65 |
| Rust backend | 90.66 → 89.42 | 86.94 → 86.29 | 98.67 → 97.75 | 89.71 → 89.80 |
| C++ | 84.60 → 84.69 | 82.89 → 83.10 | 92.53 → 94.20 | 85.54 → 84.82 |
| Rust holdout | 87.72 → 88.48 | 86.13 → 84.86 | 95.28 → 97.84 | 88.21 → 86.99 |
| Mixed | 80.77 → 80.34 | 79.44 → 79.46 | 89.07 → 90.71 | 82.24 → 81.98 |

The separate [compact loop](../packed_pair.rs) measured SSE, AVX and AVX-512 direct decode at 159.20 → 134.13, 229.61 → 177.95 and 235.46 → 188.83 ns. See [all samples](packed.csv). Across both loops, the three large default-profile compiler streams changed by −1.4% to +1.5% for direct decode and −1.8% to +1.0% for compact reads. The full cursor cost increased by 2.7% on the Rust holdout. The vector-heavy workloads and compiler controls exercise different instruction mixes. These results do not predict performance on malformed or uncommon inputs.

## Footprint and checks

All-feature x86 code sections in the compiler's Windows COFF object grew from 475,143 to 477,053 bytes. Read-only data decreased from 155,549 to 155,501 bytes. The view and full-record sizes stayed at 48 and 304 bytes. Per-function stack allocations from the unwind directives follow. The figures exclude caller-owned storage, other frames, alignment between calls and return addresses. They do not measure peak stack depth.

| Function | Local bytes before → after | Saved register bytes before → after |
|---|---:|---:|
| Compact operands | 616 → 296 | 32 → 32 |
| Compact fields | 448 → 288 | 40 → 40 |
| Reusable output | added 144 | added 40 |
| Cold replay for operands or fields | added 440 | added 16 |
| Direct extended reader | 520 → 520 | 64 → 64 |
| Direct extended reader with fields | 504 → 504 | 64 → 64 |
| Packed recognizer | 280 → 264 | 64 → 64 |
| Direct packed projection | added 280 | added 48 |
| Shared packed operand and field reader | 424 → 424 | 64 → 64 |

The direct projection invokes recognition and operand reading in sequence. Both operations previously happened inside the general reader. For example, the new projection and operand reader together account for 816 bytes of local allocation and register saves before further calls. The general reader itself uses 712. Along the prefix parsing branch, the new projection and recognition together use 656 before entering the prefix parser. The additional helper can change individual call-chain costs even when the entry-point allocation stays the same.

The [frozen revision check](../compare_revision.rs) matched 27,453,360 outcomes, including the wide, vector and seven stream matrices. With `--operand-rounds`, every successful compact comparison also overwrites a prefilled array and verifies both the resulting slots and physical spans against the baseline. The [compact tests](../../../backends/x86/tests/compact.rs) switch between packed, scalar and replayed records. The packed unit tests use the general reader as a separate oracle on 32,768 register triples and selected malformed, truncated and profile-dependent inputs. Independent iced and yaxpeax checks passed the same 305,350 AMD64 instruction boundaries. The [Zydis audit](../../zydis/README.md) reproduced the recorded checks and sizes across its 17 streams. These are bounded conformance results.

## Reproduction

Use the [seven frozen inputs](../../zydis/streams.csv) and [stream preparation instructions](../PACKED.md#checks-and-reproduction). Set `$previous` to an isolated copy of the pre-change tree, including the packed projection, and `$corpus` to the input directory. Use a fresh resource folder for Windows COFF measurements. The recorded build used rustc 1.100.1 with optimization level 3, all x86 features and one codegen unit. CPU affinity was unrestricted.

```powershell
$args50 = @($previous, "../iced/src/UnitTests/Intel", "--all-features", "--wide", "--vector-matrix",
            "--references", "--vector-resources", "target/direct-sizes", "--packed-rounds", "16",
            "--expand-rounds", "14", "--operand-rounds", "18")
foreach ($name in "sse","avx","evex","backend","cpp","holdout","mixed") {
    $args50 += @("--stream", "$corpus/$name.bin", "$corpus/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @args50
python -I -B benchmarks/comparison/direct/verify.py
```

The three timing executables were run consecutively after successful correctness checks. Each measured cell uses whole passes reaching at least 65,536 instructions for compact and operand stages, or 100,000 for the stream suite. Timed passes use the remaining input suffix with no width hints. Each uses the sum of end offset XOR native ID, plus the availability bit per instruction. Output barriers preserve the requested work. The six operand stages rotate through every slot three times. Use a multiple of six rounds, or zero to check only. [The verifier](verify.py) independently checks the recorded sample counts, order, passes, native checksums, timings and medians. It covers 4,312 samples and 400,491,168 decodes. It reads the saved CSVs and does not compile or time any code.

| SHA-256 input | Digest |
|---|---|
| Before, [source convention](../../zydis/README.md#reproduction) | `fbc25108733f73e2773286cff08b6b9431083b585534ae216f56abe737c9447b` |
| After | `6d7d2b9e0c5be91d820d59c1e36e0a6227dabf6465480415cb9accdcbac7560e` |
| Compact executable | `d7e90d3f17d2a1d44c4639e3f25d0b0c0fa109c5974a114447cab83f969fd58e` |
| Stream executable | `0d7991bf50c72b5cf0aa283c4627ad0e2965a13a1a4679f7d92b58de01d44a85` |
| Operand executable | `56d7207a5a7d6cafe4b33fee8a87b535558deedca41f995f971652c4ac89ff25` |
