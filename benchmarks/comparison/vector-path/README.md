# Compact map 0F vector decoding

On the frozen AVX and AVX-512 streams, default compact reads took **21% and 27% less time**. The change addresses a repeated form lookup on instructions that already avoid replay. Iced and yaxpeax remain faster on the vector workloads.

## What changed

The [packed reader](../../../backends/x86/src/read/compact/packed.rs) used to construct the operand recipe and mnemonic even for a summary. For each map 0F opcode, four 16-bit masks now identify the assigned selectors, instructions with a source field, stores and trailing immediate bytes. Rust computes these 2,048 read-only bytes from the [existing recipes](../../../backends/x86/src/vector.rs) at compile time. Scalar width rules, [EVEX decorator checks](../../../backends/x86/src/evex.rs) and form IDs still use the same functions as the full reader. Restricted profiles construct a form to check availability. The editable reader retains its selected form for operand decoding.

The baseline chose the packed path for 80 of 357 SSE instructions, 229 of 448 AVX instructions and 221 of 465 AVX-512 instructions. It replayed 19, 11 and 11 respectively. The other instructions include scalar code and alignment. The change adds no opcodes. Map 0F 38 [broadcasts](../broadcast/README.md) keep their own validation and feature checks.

## Complete workloads

Intel Core i5-9600KF, Windows x64, 13 December 2026. Median ns per instruction from the [eight-stage loop](../packed_pair.rs). Sixteen rounds rotate streams, stages and revision order. The 1,792 [samples](packed.csv) cover 145,052,928 decoded instructions. [All stage medians](packed-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Direct before | Direct after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SSE | 29.59 | 27.01 | −8.7% | 29.94 | 27.04 | 119.20 | 120.16 |
| AVX | 36.11 | 28.40 | −21.3% | 36.38 | 27.50 | 141.20 | 138.08 |
| AVX-512 | 44.19 | 32.27 | −27.0% | 43.09 | 31.87 | 145.33 | 144.73 |
| Rust backend | 14.46 | 14.43 | −0.2% | 13.95 | 13.72 | 93.26 | 90.51 |
| C++ | 12.12 | 12.42 | +2.5% | 11.89 | 11.82 | 86.15 | 84.67 |
| Held-out Rust | 13.07 | 13.21 | +1.1% | 12.65 | 12.58 | 89.13 | 88.41 |
| Mixed | 9.82 | 9.75 | −0.8% | 10.34 | 10.39 | 81.16 | 81.41 |

Changes use unrounded medians. Direct requests editable output. The AVX and AVX-512 streams improved on all eight stages. The Rust backend operand stage took 4.9% longer, and SSE field extraction took 2.5% longer. Small changes on a single shared host can reflect noise and code layout.

## Register and memory controls

A [splitter](split.py) takes complete instructions at the frozen LLVM boundaries. It filters 14 map 0F opcodes and groups them by actual prefix and ModRM, preserving record order within each group. This brings together VEX forms from the AVX and AVX-512 streams. All 484 selected records used the packed path in both snapshots. The probes checked the debug plan outside timed loops. There are no general reader replays, broadcasts or VZERO records here. These small warm inputs change the branch mix and instruction addresses. They isolate recurring paths and do not estimate whole-program performance.

| Prefix and ModRM | Count | SIB | Compact before | Compact after | Change | Operands after | Direct after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SSE register | 37 | 0 | 42.82 | 30.40 | −29.0% | 68.23 | 121.91 |
| SSE memory | 43 | 37 | 43.39 | 33.22 | −23.4% | 105.84 | 161.03 |
| VEX register | 61 | 0 | 42.42 | 29.46 | −30.5% | 75.46 | 136.15 |
| VEX memory | 197 | 185 | 46.60 | 31.63 | −32.1% | 112.87 | 177.48 |
| EVEX register | 59 | 0 | 64.88 | 37.21 | −42.6% | 91.69 | 156.06 |
| EVEX memory | 87 | 84 | 64.09 | 38.02 | −40.7% | 143.38 | 201.55 |

The compact memory groups took 0.8–2.8 ns more than their register counterparts. Projecting operands showed a wider 37–52 ns difference. Opcode and prefix distributions also vary, so this does not isolate a causal cost per address. The next useful measurements are the restricted-profile feature lookup, EVEX length and decorator selection, and full address projection. [Input hashes](subsets.csv) · [1,536 samples covering 100,726,272 instructions](subsets-paired.csv) · [Stage medians](subsets-paired-medians.csv)

## Profile cost

A separate [compact and summary run](../vector_pair.rs) checked native IDs, end offsets and availability with three profiles. Both the Intel i9-13900 P-core and Ryzen 9 3900X profiles marked 176 of 465 instructions unavailable on the AVX-512 stream and none on AVX. Compact reads improved 2.1–2.3% on AVX and 3.1–3.8% on AVX-512 for these profiles. Both still have to resolve the full feature requirements. The default profile improved 21.8% and 22.9% in this loop. Each of 16 rounds used at least 300,000 instructions per sample. [384 samples covering 115,305,600 instructions](profiles.csv) · [Profile medians](profiles-medians.csv)

## Independent checks

The [reference loop](../check_streams.rs) checked all 305,350 original AMD64 boundaries and iced constant offsets. It also checked the six filtered inputs independently before timing. The record loop exposes each native record to a compiler barrier. Compact Varcha borrows the input and defers operand work. Full Varcha builds an editable instruction. These outputs differ in content. Each row gives median ns per instruction from 14 samples per engine and mode. [1,372 samples covering 221,969,216 instructions](references.csv) · [ID and record medians](references-medians.csv)

| Stream | Compact record | Iced 1.21.0 record | yaxpeax-x86 2.2.1 record | Full Varcha record |
| --- | ---: | ---: | ---: | ---: |
| SSE | 27.85 | 14.07 | 18.71 | 120.60 |
| AVX | 28.44 | 14.49 | 21.39 | 141.19 |
| AVX-512 | 34.42 | 15.88 | 26.95 | 147.12 |
| Rust backend | 15.70 | 16.48 | 21.17 | 95.63 |
| C++ | 13.03 | 14.10 | 19.51 | 91.11 |
| Held-out Rust | 14.64 | 16.41 | 20.90 | 93.98 |
| Mixed | 10.91 | 10.62 | 16.59 | 87.23 |

The [matched-snapshot comparison](../compare_revision.rs) passed 27,525,080 outcomes. These include the [vector matrix](../vector_matrix.rs), AVX10.1 availability controls, truncated and malformed inputs, both finalities, profile behavior and reusable operand storage. The new private test compares the projection against all applicable selector and width combinations. The [Zydis audit](../../zydis/README.md) reproduced the recorded checks and sizes across its 17 streams.

## Build cost

The all-feature x86 object changed from 499,977 to 499,373 executable COFF bytes and from 160,630 to 162,610 read-only bytes. Isolating broadcast selection reduced the packed recognizer from 3,985 to 2,594 bytes. Its frame still uses 264 bytes plus 64 of register saves. The nested broadcast helper has its own 152 bytes plus 64 of saves. Static unwind data does not establish peak stack usage. The compact and summary probes stayed at 761 and 720 bytes with 56 bytes of locals plus 64 of saves each. Record sizes stayed unchanged.

Two before-after-after-before rotations of [metadata-only compilation](compile.py) took medians of 2,109.69 ms before and 2,128.17 ms after (+0.9%). The [eight measurements](metadata.csv) include type checking, constant evaluation and compiler startup. They exclude code generation and linking. The ranges overlap and do not establish a build-time regression.

## Reproduction

Follow the [compiler comparison instructions](../compiler/README.md#reproduction) with the seven frozen inputs, an isolated pre-change snapshot including [broadcast recognition](../broadcast/README.md), and a fresh output directory. Add `--compare-avx10` to the matched comparison. The recorded build used rustc 1.100.1, optimization level 3, one codegen unit, all x86 features and unrestricted affinity. Timing followed successful preflight on the same binaries.

For the six controls run `python -I -B benchmarks/comparison/vector-path/split.py $corpus target/vector-parts`. Use the same comparison command with `--cycles 0 --packed-rounds 16`, supplying only these newly created stream pairs in the order `sse-reg`, `sse-mem`, `vex-reg`, `vex-mem`, `evex-reg`, `evex-mem`. For the profile run supply only the original `avx`, then `evex` pairs with `--cycles 0 --packed-rounds 0 --vector-rounds 16`.

For metadata timing supply a single core rlib built with the format feature for both trees. From the repository root run `python -I -B benchmarks/comparison/vector-path/compile.py $previous . $core target/metadata-vector`. All timing files use elapsed nanoseconds divided by passes times instructions per pass, except metadata timings which are wall-clock nanoseconds per compiler invocation.

| SHA-256 input | Digest |
| --- | --- |
| Before, [source convention](../../zydis/README.md#reproduction) | `ebf2de04c1930ec3cdf117d0a3a460b3f2e6f2d12cc7f68d4e65f470481a4b62` |
| After | `893c91363aed0ed7df31e81d1923c69a812125727f5f844d0dc7967294c0ae84` |
| Paired executable | `29fc4f39be64c2ac26222fb425b38ffdfc5cbd1b8c1224e0ec1f19aaa6f8db63` |
| Reference executable | `55eb045c2c8cbbb2746b2647039f09f5e0d75a16ae8494894d4d2889ae730d56` |
| Profile executable | `a8c0523868d604e88bec2372840086d5db6acb36c24e5119cbc3dd5904ca7386` |
