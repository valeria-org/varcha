# CPU profile cost for compact AMD64 vector decoding

Selecting an Intel or AMD profile previously added about 22–26 ns per compact instruction to the AVX and AVX-512 compiler streams. After sharing the map-specific feature checks, the difference from the default profile was **under 3.1 ns** on these streams.

## What changed

The [map 0F projection](../vector-path/README.md) avoided the full operand recipe when the default profile enabled every instruction. Choosing a particular processor still made the compact path construct that recipe, dispatch through the generic feature lookup and discard the operands. A [compact read](../../../backends/x86/src/read/compact/packed.rs) now uses the recognized opcode, selector group and effective width to check the same VEX and [EVEX requirements](../../../backends/x86/src/evex.rs) directly. These cover AVX, AVX2, AVX-512F, VL, BW and DQ. The [common feature check](../../../backends/x86/src/forms.rs) still applies AVX2 implications and AVX10 convergence. Map 0F 38 broadcasts keep their register versus memory distinction.

The private shape test compares requirements to the generic dispatcher for every accepted selector and width. A pre-change snapshot independently checked instructions, availability, error priority, physical fields, replay and summaries in [27,525,080 outcomes](../compare_revision.rs), including the wide matrix, [vector matrix](../vector_matrix.rs) and AVX10.1 controls. The 17-stream [Zydis audit](../../zydis/README.md) reproduced the recorded checks and sizes.

## CPU profiles

Windows x64, Intel Core i5-9600KF, 13 December 2026. The Intel i9-13900 P-core and Ryzen 9 3900X entries describe the selected instruction set. All measurements ran on the same host. The [paired loop](../vector_pair.rs) rotates stream and CPU order, then alternates stage and revision order. Each of 16 rounds includes all seven streams under all three profiles. Timing starts after the decoder is constructed, with at least 300,000 instructions per sample. Both revisions consume each end offset, instruction ID and availability bit. The compact stage also exposes the borrowed result to a compiler barrier. Summary timing consumes the selected fields only.

The [1,344 samples](profiles.csv) cover 420,867,648 instructions. Median ns per instruction follow. Changes use unrounded medians. [All 42 stage and profile comparisons](profiles-medians.csv)

| Stream | Selected profile | Compact before | Compact after | Change | Summary before | Summary after |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| SSE | Default | 27.71 | 28.15 | +1.6% | 25.51 | 25.06 |
| SSE | Intel | 34.62 | 28.06 | −19.0% | 32.53 | 24.87 |
| SSE | AMD | 35.55 | 28.09 | −21.0% | 32.67 | 25.24 |
| AVX | Default | 29.34 | 29.81 | +1.6% | 26.85 | 25.77 |
| AVX | Intel | 51.60 | 30.33 | −41.2% | 49.40 | 27.51 |
| AVX | AMD | 52.02 | 30.52 | −41.3% | 49.43 | 27.33 |
| AVX-512 | Default | 33.22 | 33.63 | +1.2% | 30.58 | 29.87 |
| AVX-512 | Intel | 59.45 | 36.68 | −38.3% | 55.54 | 33.31 |
| AVX-512 | AMD | 57.57 | 36.70 | −36.2% | 56.21 | 32.64 |
| Rust backend | Intel | 15.80 | 15.36 | −2.8% | 12.67 | 12.45 |
| Rust backend | AMD | 15.68 | 15.43 | −1.6% | 12.59 | 12.37 |
| C++ | Intel | 12.90 | 12.67 | −1.7% | 10.02 | 10.03 |
| C++ | AMD | 12.89 | 12.92 | +0.2% | 10.10 | 9.98 |
| Held-out Rust | Intel | 14.17 | 14.18 | +0.1% | 11.20 | 11.24 |
| Held-out Rust | AMD | 14.21 | 14.26 | +0.3% | 11.19 | 11.31 |

Both processor profiles continued to mark exactly 176 of 465 instructions unavailable on the AVX-512 workload and none on the other six. Differences were much smaller on compiler streams dominated by scalar instructions. The small mixed stream varied more, including an 8.0% slower summary under AMD and an 11.8% faster compact result under Intel. One host and a small set of workloads cannot establish general throughput.

## Default profile and independent engines

A separate [eight-stage loop](../packed_pair.rs) using the default profile recorded [1,792 samples](packed.csv) covering 145,052,928 decoded instructions. Compact medians ranged from 2.3% faster on SSE to 2.5% slower on the Rust backend. Direct editable decoding changed between −1.1% and +1.9%. Expanding a compact view took 4.9% longer on C++ and 5.7% longer on mixed. The summary stage in this loop exposes the entire summary to a compiler barrier. [Stage medians](packed-medians.csv)

The [independent engine check](../check_streams.rs) verified all 305,350 boundaries before timing the [pinned comparisons](../compiler/README.md#reproduction). Record mode exposes each engine's native record. Varcha's compact output borrows the input and defers operand work. The engines perform different amounts of work. These default-profile timings exclude restricted-profile lookup. Iced and yaxpeax remain faster than compact Varcha on the vector streams. [1,372 samples covering 221,969,216 instructions](references.csv) · [ID and record medians](references-medians.csv)

| Stream | Compact Varcha | Iced 1.21.0 | yaxpeax-x86 2.2.1 |
| --- | ---: | ---: | ---: |
| SSE | 28.50 | 14.13 | 14.83 |
| AVX | 29.54 | 14.61 | 17.70 |
| AVX-512 | 33.24 | 15.29 | 23.74 |
| Rust backend | 16.04 | 16.37 | 20.07 |
| C++ | 13.05 | 12.69 | 15.10 |
| Held-out Rust | 14.91 | 16.39 | 20.05 |
| Mixed | 11.03 | 10.80 | 12.52 |

## Resources

The x86 object changed from 499,366 to 499,434 executable COFF bytes and from 162,710 to 162,685 read-only bytes. The recognizer grew from 2,594 to 2,601 bytes. Both versions use 264 local bytes plus 64 bytes of register saves. The compact and summary probes stayed at 761 and 720 bytes with 56 local bytes plus 64 bytes of saves each. Static frames exclude nested calls. An earlier inline implementation took 16 more local bytes and increased total executable bytes by 203. Keeping the map-specific feature lookup separate avoided the frame increase. No public layouts changed.

## Reproduction

Follow the [compiler comparison instructions](../compiler/README.md#reproduction) using the seven frozen inputs in the stated order and an isolated pre-change snapshot including [compact vector masks](../vector-path/README.md). Add `--compare-avx10 --vector-profiles --vector-rounds 16`. The new profile switch includes both processor selections on every stream. Without it the processor-specific timing loops only run for `avx` and `evex`. Use zero cycles and rounds for preflight only. The comparison script's `--all-features` enables the x86 backend feature set directly with rustc. The measured configuration used rustc 1.100.1, optimization level 3, one codegen unit and unrestricted CPU affinity.

Run `python -I -B benchmarks/comparison/vector-profile/verify.py` to check profile timing order, counts, checksums and medians offline.

| SHA-256 input | Digest |
| --- | --- |
| Before, [source convention](../../zydis/README.md#reproduction) | `7905610213f0999f953ceb9ed1f7f1bfffb89aeeaed05579ce7b021bcbebd549` |
| After | `777ffacd630ddfc3db574f5bcf2b511d56f374a27428dc2c87afb84579f2b2aa` |
| Profile executable | `66235181299783bcde71730d778a1258e76cd2c98c5873a10dd5558c1e946609` |
| Paired executable | `ef2b558fbefd5d7cfdeff214c4d2233e34929f218002b1edd4c89aba2f47ef0e` |
| Reference executable | `604b74878c1ff999410763b80a98092fc24cb6be6f098a1bfef0aac57af7b3b6` |
