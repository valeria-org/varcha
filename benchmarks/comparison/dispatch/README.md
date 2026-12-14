# Compact AMD64 dispatch and prefix controls

Compact reads took **6.7% less time on AVX and 4.6% less on AVX-512** in a paired comparison. On three large compiler workloads the change stayed within 0.6%. Direct editable decoding was 0.2–2.2% slower across the seven normal inputs. Iced and yaxpeax remained faster on vector-heavy inputs.

## Decoder work

The [compact frontend](../../../backends/x86/src/read/compact.rs) first tries integer and familiar scalar forms. A miss previously called a 2.3 KiB function for LOCK and alignment before trying deferred forms or the full parser. Both compact projections reserved a slot for a 304-byte instruction even on the packed path.

Counting decoder plans outside the timed loops found 80 packed records among 357 SSE instructions, 229 among 448 AVX instructions and 221 among 465 AVX-512 instructions. The three large compiler workloads together contained just 628 packed records among 303,798 instructions. General replay handled [339 records from the Rust backend, 31 from C++ and 70 from held-out Rust](../compiler/README.md#what-took-time).

Only F0, 66, 2E and 0F can begin the forms in [that special reader](../../../backends/x86/src/read/compact/index.rs). These leads still run there first. Other leads skip that call. Only a miss in both compact readers now enters the shared replay function. It still runs the full parser and its operand-dependent validation. The feature gates and prefix rules are unchanged.

The [packed reader](../../../backends/x86/src/read/compact/packed.rs) keeps map 0F operand recipes out of recognition. Direct editable decoding uses the verified key to obtain the recipe once. Map 0F 38 broadcasts already need a full recipe to validate the input, so that reader passes its selected recipe to direct decoding.

A private regression runs 31,122 checks per projection, including every truncation point, both finalities, repeated 66 prefixes and neighboring LOCK, alignment, vector and hint encodings on seven profiles. It compares both projections with the full parser, bypassing fast dispatch for the expected result. The matched [pre-change comparison](../compare_revision.rs) passed 27,525,080 outcomes across the legacy suite, wide and vector matrices, AVX10.1 controls and seven streams at eleven profiles. [Iced and yaxpeax checks](../check_streams.rs) passed on the same 305,350 boundaries. The [17-stream Zydis check](../../zydis/README.md) reproduced the recorded checks and sizes.

## Ordinary streams

Windows x64, Intel Core i5-9600KF, 13 December 2026. All values below are medians in ns per instruction. Percentage changes use unrounded times. [Sixteen rounds](../packed_pair.rs) rotate stream and stage order and alternate the two revisions. Each pass receives unpadded input with no boundary hints. All stages check instruction counts and a checksum of the end offsets, form IDs and availability. A compiler barrier consumes the complete result. [1,792 samples covering 145,052,928 instructions](packed.csv) · [All eight stage medians](packed-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Change | Direct change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SSE | 27.19 | 26.64 | −2.0% | 27.13 | 26.61 | −1.9% | +1.8% |
| AVX | 27.66 | 25.79 | −6.7% | 27.13 | 25.26 | −6.9% | +0.3% |
| AVX-512 | 31.64 | 30.17 | −4.6% | 31.43 | 29.66 | −5.6% | +0.2% |
| Rust backend | 14.47 | 14.46 | −0.1% | 13.74 | 13.69 | −0.3% | +2.2% |
| C++ | 11.90 | 11.97 | +0.6% | 11.86 | 11.89 | +0.3% | +0.3% |
| Held-out Rust | 13.18 | 13.20 | +0.2% | 12.62 | 12.62 | 0.0% | +1.3% |
| Mixed | 9.86 | 9.90 | +0.4% | 10.35 | 10.36 | +0.2% | +0.4% |

Retrieving AVX and AVX-512 operands from a compact view took 3.7% and 2.5% less time respectively, including the initial decode. Full expansion improved by 4.2% on AVX-512 and took 2.5% longer on held-out Rust. Small differences can be sensitive to code placement and host variation.

## Dedicated prefix controls

An earlier pilot tried packed forms before LOCK and alignment. We discarded it after isolated alignment reads slowed down despite little change on the C++ stream. The [splitter](split.py) gathers complete F0 and 0F 1F records at the original LLVM boundaries and verifies source hashes before reading them. The 775 LOCK instructions come from the C++ stream. Of 1,199 alignment records, 947 begin with 66. These inputs expose changes hidden by the overall mix. Each is a small, repeatedly visited input with limited opcode diversity. [Input hashes](controls.csv) · [Raw samples](controls-paired.csv) · [Medians](controls-paired-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Change | Direct change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LOCK | 21.15 | 21.39 | +1.1% | 21.44 | 21.92 | +2.2% | +5.5% |
| Alignment | 19.50 | 20.01 | +2.6% | 18.94 | 19.60 | +3.5% | +3.9% |

Both compact controls became slightly slower. Neither isolated input contains a packed form, so the 3.9–5.5% increase in direct editable times cannot be attributed to executing the new map 0F recipe lookup on these instructions. The 512 samples span 33,745,920 instructions.

## Profiles and other engines

The [profile run](../vector_pair.rs) repeats the compact comparisons under selected Intel i9-13900 P-core and Ryzen 9 3900X instruction sets on this same host. Every profile uses the same stream, including instructions reported unavailable. Its summary loop consumes selected fields, whereas the eight-stage loop exposes the entire summary. [1,344 samples covering 420,867,648 instructions](profiles.csv) · [Profile medians](profiles-medians.csv)

Compact AVX medians dropped 9.0% with the Intel profile and 8.5% with the AMD profile. The corresponding AVX-512 decreases were 5.8% and 3.6%. Both profiles reported the same 176 unavailable records among 465 AVX-512 instructions before and after the change.

The separate [reference loop](../check_streams.rs) rotates engine order, validates the streams before timing, and exposes each native record to a compiler barrier. Varcha's compact result borrows the input and defers operands. Iced and yaxpeax use their native instruction representations. Times include the loop and the engines perform different work. [1,372 samples covering 221,969,216 instructions](references.csv) · [Record and ID medians](references-medians.csv)

| Stream | Compact Varcha | Iced 1.21.0 | yaxpeax-x86 2.2.1 |
| --- | ---: | ---: | ---: |
| SSE | 27.42 | 14.12 | 14.73 |
| AVX | 26.80 | 14.41 | 17.57 |
| AVX-512 | 31.59 | 15.27 | 23.60 |
| Rust backend | 15.70 | 16.24 | 19.80 |
| C++ | 13.25 | 12.73 | 15.00 |
| Held-out Rust | 14.77 | 16.59 | 19.93 |
| Mixed | 11.09 | 10.92 | 11.95 |

## Resources

The x86 object changed from 504,610 to 504,769 executable bytes and from 162,973 to 162,873 read-only bytes. Including register saves, the extended compact and summary functions each went from 456 to 152 bytes of stack, and the packed recognizer from 328 to 264. Direct vector decoding stayed at 328 bytes and the compact and summary caller probes at 120 bytes each. A general fallback now enters a separate 424-byte replay frame. That path uses 120 extra bytes across the two functions before calling the full parser.

The [static frame data](resources.csv) come from optimized Windows COFF sections and unwind directives. Stack allocations exclude register pushes, which are listed separately, and do not include the called functions. No public layouts changed.

## Reproduction

Follow the [compiler comparison](../compiler/README.md#reproduction) with a snapshot that includes [map-specific features](../vector-profile/README.md) and the matching flag observations. Add `--compare-avx10 --vector-profiles --vector-rounds 16` to the seven-stream command. Build the [caller probes](../../stages/probe.rs) with the compact configuration to compare consumer code. The run used rustc 1.100.1, optimization level 3, one codegen unit, all x86 features and unrestricted CPU affinity. The timing executables ran separately after correctness checks.

For the additional controls, use a fresh output directory and the same frozen inputs. Use zero rounds for checks only.

```powershell
$controls = "target/dispatch-controls"
python -I -B benchmarks/comparison/dispatch/split.py $corpus $controls
$args60 = @($previous, "../iced/src/UnitTests/Intel", "--all-features", "--wide", "--vector-matrix",
            "--compare-avx10", "--references", "--cycles", "0", "--packed-rounds", "16", "--operand-rounds", "0")
foreach ($name in "lock","alignment") {
    $args60 += @("--stream", "$controls/$name.bin", "$controls/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @args60
python -I -B benchmarks/comparison/dispatch/verify.py
```

The [offline checker](verify.py) checks sample counts, checksums, timings and medians without external libraries.

| SHA-256 input | Digest |
| --- | --- |
| Before, [source convention](../../zydis/README.md#reproduction) | `c766ef569cb78deb3879672ac05fe2fc3c5e9ab3f2a66869b8a252c42672b4fb` |
| After | `b62c3b8f5ba3450e6d421a661c36537a3d44b3f1b3dfc883cc2dac47cebc8ed1` |
| Paired executable | `b1c5483a8ce1a4650a2bd0193957decca2637e8398ce4f461ab1c2f7a765055c` |
| Profile executable | `6933be132e29cd75376adea0f3eed4a30112694fe7e34731029ac83200d0f4c0` |
| Reference executable | `a4359dc1c16007dfe3d767405f7bcdd138c1fa0769fe4b4f25af9fdce1e126ea` |
