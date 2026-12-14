# Compact vector prefix study

The [packed reader](../../../backends/x86/src/read/compact/packed.rs) now dispatches legacy SSE, VEX and EVEX before building a prefix. A single Rust implementation specializes on the prefix family. The optimizer can drop unreachable selector checks, preserve the fixed SSE width, reuse the EVEX width and apply scalar L overrides only to VEX. Plain unmasked EVEX map 0F forms with no decorators need no decorator check. A shape test verifies that premise for each eligible group and width against the full validator. Masking, zeroing, broadcast and rounding still use the full check. The fallback handles the same unrecognized and invalid cases.

**Compact AVX reads fell 7.0%, AVX-512 reads fell 8.4%.** On larger C++ workloads combining scalar and vector instructions, compact reads fell 2.4% and 4.7%. Iced and yaxpeax remained faster on the short vector loops.

## Follow-up experiments

Twelve further candidate changes were tried on the nine streams below. Each used eight rounds of the [paired reader](../packed_pair.rs), Windows x64, all operation features, one Rust codegen unit, with the current prefix reader on the other side of the pair. These exploratory values are percentage changes in median compact-read time on the same stream. A positive value means slower. The candidates were discarded. Their timings are separate from the archived measurements of the shipped implementation.

| Change | AVX | AVX-512 | C++ v3 | C++ v4 |
|---|---:|---:|---:|---:|
| Return a 16-byte parsed key before materializing the record | −6.9 | +3.6 | −2.1 | +0.9 |
| Pack the key in one nonzero 64-bit value | +6.9 | +7.6 | +3.8 | +7.4 |
| Move uncommon broadcast and supplemental selectors out of line | +1.3 | +0.8 | +0.5 | +1.1 |
| Out-of-line selectors with 16-byte key | −7.3 | +5.5 | +4.1 | +4.2 |
| Separate C4 and C5 prefix handling | +19.0 | +2.9 | +6.7 | +1.7 |
| Separate C4 and C5 with out-of-line selectors | −0.9 | 0.0 | −1.0 | −0.7 |
| Double shape table to 4 KiB to carry scalar, source and store flags | −0.3 | +0.3 | −4.3 | −1.3 |
| Larger shape table with 16-byte key | +6.6 | +2.7 | +0.9 | +1.3 |
| Inline plain EVEX length, move decorated path out of line | +0.1 | −3.5 | −1.0 | −2.1 |
| Specialize unmasked packed moves | −8.1 | −0.2 | −1.9 | −3.0 |
| Generalize to unmasked packed operations without a third register | −0.4 | −1.2 | −1.5 | −1.9 |
| Route vector prefix bytes ahead of the scalar reader | −13.4 | −8.1 | +2.3 | +0.7 |

The separate C4 and C5 path with out-of-line selectors was close to flat on compact reads across the nine streams. The larger table helped both C++ builds but slowed the Rust backend stream by 4.5%. Routing prefixes earlier slowed the large scalar workloads 11.1–12.4%. Specializing moves improved both vector-heavy C++ cases, while the scalar C++ case slowed 2.8%. It expanded the EVEX recognition function from 367 to 503 assembly instructions and increased its stack frame by 16 bytes. The [move tests](../../../backends/x86/src/read/compact/packed/tests/moves.rs) retain the new coverage of malformed selectors, addressing, input cuts and EVEX lengths. Small timing differences can reflect code placement and host noise. None of the candidates justified adopting a second representation or adding dispatch complexity.

## Workload choice

The [earlier seven-stream study](../primary/README.md) had three large compiler workloads, all with **zero VEX or EVEX leads** at instruction boundaries. The AVX and AVX-512 loops exercise these paths frequently but contain only 448 and 465 instructions. We added two [Clang 21.1.0 C++17 builds](../prepare_cpp.py) from a frozen SDK consumer. These include scalar, vector and control code. Both builds used `-O3` on x86_64-pc-windows-msvc, with the CPU level and preferred vector width shown below. Each supplied 257 executable COFF sections. [LLVM-C 21.1.0](../../stages/prepare.py) independently supplied instruction widths. Benchmarking reads these binaries as data.

| Input | Instructions | C5 | C4 | 62 | Packed plan | General replay |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SSE | 357 | 0 | 0 | 0 | 99 | 0 |
| AVX | 448 | 110 | 130 | 0 | 236 | 4 |
| AVX-512 | 465 | 17 | 39 | 176 | 221 | 11 |
| C++ x86-64-v3, 256 | 49,656 | 7,669 | 396 | 0 | 8,003 | 63 |
| C++ x86-64-v4, 512 | 48,669 | 3,974 | 86 | 3,408 | 7,420 | 49 |

Counts refer to the first byte. The packed plan can include legacy SSE. The [input ledger](inputs.csv) includes stream hashes. Of the 15,533 VEX and EVEX instruction starts in the two larger vector inputs, 15,430 use map 0F. The [private plan census](../primary/replay.rs) method found only 112 general replay cases across all 98,325 instructions. Improving ordinary map 0F reads has more potential here than adding specialized replay cases.

Three early prototypes tried lighter EVEX validation, passing selected fields to cold helpers and returning a smaller internal result. None gave consistent improvements across both AVX loops. [Three more pilots](pilots.csv) used the same nine streams and a complete eight-round rotation. D split all three prefix families, E separated only EVEX and inlined its length computation, F combined the three-way split with inlined length. E and F helped AVX-512 but changed shared EVEX code. D gave broad gains on packed reads, reduced stack frames and stayed within one compact reader module. The final measurements below use a fresh paired build of D.

## Verification and independent engines

The [revision comparison](../compare_revision.py) matched **29,727,679 cases per build** with all x86 backend features and with no optional features. That includes 7,112,730 fixture and control cases, 12,023,808 wide cases, 1,828,768 [vector cases](../vector_matrix.rs), 424 AVX10 availability cases and 8,761,949 stream cases. The controls include default and strict policy, historical and KNC modes, nonfinal reads, truncated input, unavailable profiles, expansion, field spans and reused operands.

All 403,675 compiler boundaries matched on both revisions and iced 1.21.0. The independent [reference loop](../check_streams.rs) checks the three physical constant spans against iced. Yaxpeax-x86 2.2.1 matches every boundary on eight streams, including C++ v3. It reports `InvalidOpcode` on 15 VEX opmask instructions in C++ v4, seven KMOVD, five shifts and three logical operations. The [diagnostic](masks.rs) verifies all 48,654 other v4 boundaries and requires the exact [15 offsets, bytes, iced codes and errors](masks.csv). No instruction is removed from any timed stream. We omit the yaxpeax v4 timing.

The regular `--references` check still fails on any engine rejection. Only `--cpp512-mask-controls`, together with the exact v4 bytes and widths, selects this diagnostic. Changed masks or errors, a different checksum, another rejected instruction or a changed boundary fail the check. The exception must be reviewed again if the corpus or decoder changes.

## Measurements

Times are median nanoseconds per instruction on one Windows x86-64 host with rustc 1.100.1, optimization enabled and one codegen unit. Smaller is faster. Streams and stages rotate and the order of the two revisions reverses each round. The [paired loop](../packed_pair.rs) preflights every width, field and code on each stream and measures whole passes with at least 65,536 instructions. Sixteen rounds cover two full stage rotations. Inputs are warm and scheduling and clock frequencies are unrestricted. Small changes may reflect run-to-run noise or code placement.

[2,304 paired samples](packed.csv) · [All eight stage medians](packed-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Change | Direct change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SSE | 16.97 | 16.12 | -5.0% | 16.67 | 15.96 | -4.2% | -2.6% |
| AVX | 23.54 | 21.88 | -7.0% | 22.72 | 21.26 | -6.4% | -0.5% |
| AVX-512 | 30.44 | 27.88 | -8.4% | 29.70 | 27.82 | -6.3% | -2.6% |
| Rust backend | 14.01 | 14.13 | 0.9% | 13.44 | 13.37 | -0.6% | -0.4% |
| C++ | 11.92 | 11.90 | -0.2% | 11.68 | 11.63 | -0.4% | -2.4% |
| Held-out Rust | 13.12 | 13.17 | 0.4% | 12.55 | 12.53 | -0.2% | -2.2% |
| Mixed | 9.91 | 9.93 | 0.2% | 10.50 | 10.36 | -1.3% | 2.5% |
| C++ v3 | 15.48 | 15.11 | -2.4% | 15.01 | 14.29 | -4.8% | -0.7% |
| C++ v4 | 15.93 | 15.18 | -4.7% | 15.58 | 14.67 | -5.8% | -2.1% |

The four original streams with no VEX or EVEX leads changed by −0.2% to +0.9% in compact reads. Costs increased in several other stages, including held-out Rust mnemonic lookup (+4.3%), direct mixed decoding (+2.5%) and C++ v4 operand access (+1.8%).

The [profile loop](../vector_pair.rs) uses at least 300,000 instructions per sample. Intel Core i9-13900 P-core and AMD Ryzen 9 3900X here name decoding policies exercised on the same host. Each lane keeps unavailable instructions, verifies their counts and checks a code and availability checksum. [1,728 profile samples](profiles.csv) · [Profile medians](profiles-medians.csv)

Both named policies marked 176 AVX-512 loop instructions and 3,423 C++ v4 instructions unavailable. Compact reads improved across all three policies on the AVX loop (1.3–6.0%), AVX-512 loop (4.8–7.8%), C++ v3 (2.7–3.8%) and C++ v4 (3.3–5.5%).

### External comparisons

The [independent loop](../check_streams.rs) rotates the available engines through all slots twice, with separate code-ID and record consumers. Each timed entry covers complete passes of at least 131,072 instructions. The record mode below exposes each native result to the optimizer barrier. Varcha compact borrows the input and defers operand extraction. Its summary returns scan metadata. Iced and yaxpeax return their own instruction records. Varcha full requests fields and exposes the editable instruction. These APIs do different amounts of work. [1,712 samples](references.csv) · [Both consumer medians](references-medians.csv)

| Stream | Compact | Summary | iced | yaxpeax | Varcha full |
| --- | ---: | ---: | ---: | ---: | ---: |
| SSE | 16.46 | 14.72 | 14.10 | 14.69 | 116.01 |
| AVX | 22.24 | 21.51 | 15.07 | 18.58 | 136.50 |
| AVX-512 | 28.69 | 27.37 | 16.20 | 23.84 | 138.97 |
| Rust backend | 15.11 | 12.71 | 16.21 | 19.70 | 91.68 |
| C++ | 12.89 | 11.08 | 12.89 | 15.62 | 90.49 |
| Held-out Rust | 14.32 | 12.04 | 16.36 | 19.72 | 90.04 |
| Mixed | 10.66 | 9.40 | 10.67 | 11.98 | 84.20 |
| C++ v3 | 15.87 | 13.88 | 13.37 | 17.24 | 102.67 |
| C++ v4 | 16.56 | 14.13 | 13.70 | unavailable | 103.38 |

On the two larger vector inputs the compact record took about 19–21% longer than iced, while the summary took 3–4% longer. The small AVX-512 loop still shows a much larger gap. AVX and AVX-512 fallback work and the cost of constructing packed records remain worth investigating.

## Resources

The optimized x86 object grew from 529,546 to 531,095 executable bytes (+1,549 bytes, 0.29%). Read-only data moved from 163,459 to 163,354 bytes. Source path length affects that measurement. The five [consumer probes](../../stages/probe.rs) still occupy 4,915 executable bytes.

The old packed recognizer occupied 2,797 executable bytes with a 248-byte frame and 95 static jump sites. Its three specializations use 1,218, 1,378 and 1,396 executable bytes, with frames of 232, 216 and 200 bytes for legacy SSE, VEX and EVEX. They contain 37, 46 and 41 static jump sites respectively. The enclosing extended read and summary functions still use 152-byte frames, and direct reads still use 328 bytes. Static site counts describe compiler output. They cannot establish actual branch misses.

The [per-function figures](resources.csv) come from [COFF sections and unwind directives](../../stages/prepare.py). Stack counts include local allocation and pushed registers, excluding return addresses and nested callees. They do not measure peak stack depth. Empty fields denote symbols without the corresponding unwind data.

## Reproduction

Use the [compiler comparison](../compiler/README.md#reproduction) to obtain the seven original streams. Set `$previous` to a separate checkout with the same profile rules before the vector prefix change. Set `$sdk` to the SDK snapshot matching [the recorded hashes](sources.csv). Set `$corpus` to the prepared corpus directory. The following commands add only the two new inputs.

```powershell
foreach ($width in 256,512) {
    python -I -B benchmarks/comparison/prepare_cpp.py $sdk $corpus --llvm C:/LLVM21/bin/LLVM-C.dll --vector-width $width
}
$common = @($previous, "../iced/src/UnitTests/Intel", "--wide", "--vector-matrix", "--compare-avx10",
            "--references", "--cpp512-mask-controls", "--operand-rounds", "0", "--vector-profiles")
foreach ($name in "sse","avx","evex","backend","cpp","holdout","mixed","cpp256","cpp512") {
    $common += @("--stream", "$corpus/$name.bin", "$corpus/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @common --packed-rounds 0
python -I -B benchmarks/comparison/compare_revision.py @common --all-features --packed-rounds 16 --vector-rounds 16 --cycles 2
python -I -B benchmarks/comparison/dispatch/verify.py --fast-vector
```

Set the three timing counts to zero for verification only. The observations used the same independently linked runners after preflight. The [offline sample verifier](../dispatch/verify.py) needs Python alone. [Source digests](sources.csv) use the [backend convention](../../zydis/README.md#reproduction) for Rust trees and raw file SHA-256 for the individual C++ inputs and executables.
