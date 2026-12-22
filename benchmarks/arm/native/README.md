# AArch64 native API comparison

> **Historical snapshot (13 December 2026, Windows x64, `va_step` / `va_format`).** Current `rustbox` Arm A64 timings (Gate C5 Pass, ABI 10) live in [../c5/README.md](../c5/README.md#current-standing-on-rustbox), and Arm A32/T32 timings live in [../../isa/README.md](../../isa/README.md#pinned-p-core-results-rustbox-22-december-2026).

The installed Windows x64 SDK, Capstone 5.0.7 and LLVM 21.1.0 accepted **all 239,214 A64 words** in the [four pinned compiler streams](../word/streams.csv). All paths advanced by four bytes on every word. No instruction was rejected, skipped, split or reported unavailable. The [C++17 driver](main.cpp) reads the streams as data.

## Decode and print

Median nanoseconds per instruction over fourteen rounds. Each path consumes the length and first and last bytes of the listing. Varcha uses `va_step` and `va_format`, including the latter's validation of the source-backed record. Capstone uses `cs_disasm_iter` with detail off, counting a space between the mnemonic and any operands. LLVM uses `LLVMDisasmInstruction`. All three produce text, with different conventions for aliases, spacing, addresses and numbers. The checksums catch changes within a run. These measurements do not establish spelling or operand equivalence.

| Input | Words | Varcha | Capstone | LLVM | Varcha / Capstone | Varcha / LLVM |
|---|---:|---:|---:|---:|---:|---:|
| Rust backend | 147,934 | 366.27 | 812.68 | 376.12 | 0.450 | 0.974 |
| Mixed | 454 | 388.62 | 927.74 | 390.40 | 0.417 | 0.993 |
| Advanced SIMD | 290 | 414.45 | 696.64 | 393.79 | 0.593 | 1.051 |
| Isolated Rust backend | 90,536 | 369.55 | 802.18 | 378.19 | 0.456 | 0.981 |

Ratios are medians of paired per-round times. Varcha was faster than Capstone on this task. It took 5.1% longer than LLVM on the SIMD workload. The other LLVM gaps are small relative to observed scheduling noise. These compiler streams have a high proportion of integer and transfer instructions. They do not measure unusual profiles, malformed inputs or the full extension inventory.

## Records and summaries

| Input | Varcha step | Capstone detail | Varcha / detail | Varcha batch | Batch / step | Varcha scan |
|---|---:|---:|---:|---:|---:|---:|
| Rust backend | 120.20 | 829.67 | 0.145 | 92.90 | 0.770 | 14.81 |
| Mixed | 123.45 | 949.06 | 0.130 | 95.68 | 0.771 | 13.33 |
| Advanced SIMD | 128.74 | 720.92 | 0.178 | 99.61 | 0.773 | 18.19 |
| Isolated Rust backend | 120.21 | 823.08 | 0.146 | 93.61 | 0.773 | 14.88 |

Step and detail request one full instruction at a time, consuming the local ID and checking address, length and progress. Capstone detail also emits text. LLVM's C disassembly interface returns only a listing. The [Rust comparison with fARM64](../README.md) measures a different API.

The Varcha batch and scan paths amortize the call and validation across at most 64 instructions. All three Varcha form-ID checksums must match. Batch includes all 448 bytes of the expanded C record per slot, a 28,672-byte caller buffer. Scan returns 48-byte summaries in 3,072 bytes. It omits operands and effects. Batch reduced elapsed time by about 23% on all four streams. This comparison combines boundary costs with native work.

## Moving multiple blocks

Four blocks each contain ADD, CBZ to a different block, NOP and B to the preceding block. All four destination addresses change independently. The driver checks every source mapping and compares all output bytes to independently calculated branch fields. It verifies all original and relocated instruction boundaries with Capstone and LLVM and the sixteen branch destinations with Capstone. This case needs no widening or veneers.

| Work per pass | Median ns per input instruction | Minimum | Maximum |
|---|---:|---:|---:|
| Layout starting with decoded records | 644.87 | 633.97 | 731.86 |
| Decode four buffers and lay out the blocks | 749.90 | 736.51 | 770.72 |

Including decode cost 1.160 times as much in the median paired round. Each sample repeats the sixteen-instruction task 512 times, reuses the C buffers and checksums all 64 output bytes per pass. The calls include conversion at the ABI boundary and any internal scratch allocation. These numbers characterize one small layout with internal control flow.

## Reproduction and limits

The [manifest](manifest.csv) identifies the measured build through A64 mnemonic selection, the input and library hashes and the host. This used Clang 21.1.0 `-O3 -std=c++17` on an Intel i5-9600KF running Windows x64. One setup observation for all engines together was 301,500 ns, after DLL loading. The driver warms each path, then rotates the seven stream tasks in both directions. Each timed task consumes complete passes until at least 90,000 words per sample. The layout jobs alternate. See the [420 raw samples](samples.csv). No CPU affinity or hardware counters were used.

Use the [compiler stream recipe](../fp-transfer/README.md) with the archived corpus and build the [Windows SDK](../../../README.md#reproduce-the-checks). Supply a separate Capstone 5 distribution containing `lib/capstone.dll` and `include/capstone/capstone.h`. The [import definitions](capstone.def) let LLVM's librarian link that DLL. No comparison library is included in Varcha.

```powershell
python -I -B benchmarks/arm/native/run.py target/arm-native-check --streams $corpus --capstone $capstone --llvm C:/LLVM21
python -I -B benchmarks/arm/native/run.py target/arm-native-time --streams $corpus --capstone $capstone --llvm C:/LLVM21 --time
python -I -B benchmarks/arm/native/run.py benchmarks/arm/native --check
```

Use new output directories. Pass `--sdk` to select a different installation. The [verification script](run.py) checks stream hashes against the archived inputs, sample-file integrity against the accompanying manifest, sample order and counts, repeated checksums and Varcha form IDs. Its saved-results check does not require the external DLLs and cannot authenticate the original host, executable or libraries independently.
