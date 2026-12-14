# Packed x86 record timings

This standalone crate times `CompactDecoder::decode_inst`, which returns the 48-byte packed [`Inst`](../../backends/x86/src/inst.rs) with every explicit operand readable. It compares iced and yaxpeax on the same saved compiler streams. Reference engines live only in this workspace. Before timing, every engine must reproduce the saved instruction boundaries. Every Varcha record must also equal the full decoder's output, effects excepted.

```powershell
python -B benchmarks/stages/prepare.py --root target/perf-baseline39 --llvm C:/LLVM21/bin/LLVM-C.dll --out target/inputs
python -B benchmarks/comparison/prepare_cpp.py target/perf-baseline39 target/inputs --llvm C:/LLVM21/bin/LLVM-C.dll --clangxx C:/LLVM21/bin/clang++.exe
python -I -B benchmarks/comparison/prepare_holdout.py target/perf-baseline39 target/inputs --llvm C:/LLVM21/bin/LLVM-C.dll
cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml -- target/inputs 7 300000
python -I -B benchmarks/comparison/prepare_vector.py --clang C:/LLVM21/bin/clang.exe --llvm C:/LLVM21/bin/LLVM-C.dll --out target/inputs-vector
cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml -- target/inputs 7 300000 target/inputs-vector target/inputs-legacy
```

Folders after the timing arguments add the SSE, AVX and AVX-512 streams and the 16- and 32-bit streams of [x86-legacy](../x86-legacy/README.md): `address`, `arithmetic`, `branch` and `compiler` with suffix `16` or `32`. Copy the latter from that runner's output folder. The two compiler streams have no width file. Their boundaries come from iced and must then match Varcha. yaxpeax rejects or splits some fixture rows differently: `check` counts them and its timing loop skips one byte on a rejection, so its legacy fixture timings cover a slightly different stream. Set `VARCHA_BENCH_STREAMS` to a comma-separated list to time only some streams.

Check equality first, then time:

```powershell
cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin check -- target/xed-inventory/inputs.tsv 2000000
```

`check` compares `decode_inst` with the full decoder for each XED witness at three addresses and for seeded random inputs. It covers eight profiles, including strict, early 16-bit and Knights Corner, under both finality states. It fails on any difference.

The timing arguments are the input folder, rounds and the minimum instructions per sample. Each round rotates and alternates the engine order. The output gives the median, minimum and maximum ns per instruction. `VARCHA_BENCH_EXPERIMENT=1` skips the record equality check for experiments that stub fields. Boundaries are still checked.

| Job | Work per instruction |
|---|---|
| `iced`, `yaxpeax` | Native decode into a reused record |
| `iced+ops` | Native decode, then each operand kind and register plus memory and immediate fields |
| `compact` | Varcha compact view without operands |
| `summary` | Varcha `summary_at`, the length and code scan of gate C3 |
| `inst` | Varcha packed record with all explicit operands |
| `inst+ops` | Packed record, then all operands expanded to `Operand` values |
| `inst-next` | Packed record through the `decode_inst_next` cursor, which advances the position and IP itself |
| `inst+access` | As `iced+ops`: the cursor, each `Inst::operand`, then `Inst::memory` |
| `inst-widths` | As `inst`, advancing by the saved widths to remove the loop-carried length dependency |
| `summary-widths`, `compact-widths` | As `summary` and `compact`, advancing by the saved widths |
| `full` | Generic editable `Instruction` with effects |

The `compact+name` and `compact+flow` jobs of the first version were dropped.

## 14 December 2026

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, one codegen unit, seven rounds. The process ran at high priority, pinned to one core with `start /high /affinity 0x20`. Other build jobs ran on the remaining cores. Within each cell, the spread between minimum and maximum stayed within about 2%.

| Stream | iced | yaxpeax | compact | inst | inst, saved widths |
|---|---:|---:|---:|---:|---:|
| Mixed Rust | 8.63 | 9.18 | 9.97 | 22.60 | 18.38 |
| Rust backend | 14.96 | 17.74 | 14.19 | 32.79 | 27.43 |
| C++ client | 10.93 | 13.06 | 11.87 | 27.35 | 22.33 |
| Held-out Rust | 15.19 | 17.87 | 13.40 | 30.83 | 25.46 |

Before this change, the generic editable record took 82 to 87 ns on the three compiler streams. The packed record is 2.6 to 3.1 times faster, but it does not yet meet gate C1. Pinned bisection on the earlier version split the cost above compact recognition into the following parts:

* operand fill, 4.5 to 8 ns
* availability and flow, about 4 ns
* the stored mnemonic, now removed, about 7 ns
* a call to the out-of-line finishing code, now inlined

Advancing by the record's length adds a loop-carried dependency worth 4 to 5 ns. The `inst, saved widths` column removes it.

The equality checks covered 24,598,228 successful decodes and 10,919,884 matching errors. The inputs were the XED witnesses at three addresses and 2,000,000 random inputs, under eight profiles and both finality states.

## C interface

[`c_bench.c`](c_bench.c) decodes each stream through `va_x86_decode` in batches of 64. It times decoding alone, and decoding plus `va_x86_inst_header` and `va_x86_inst_operands` on every record. Build it against the release `varcha.dll` and run it pinned as above. Measured before the optimizations below, under the same conditions as the first table, ns per instruction:

| Stream | Rust `inst` | C batch | C batch with header and operands |
|---|---:|---:|---:|
| Mixed Rust | 22.60 | 22.17 | 47.66 |
| Rust backend | 32.79 | 32.46 | 60.91 |
| C++ client | 27.35 | 26.05 | 52.15 |
| Held-out Rust | 30.83 | 29.31 | 57.13 |

The C batch path costs the same as the Rust loop, within measurement spread. Reading the header and operands adds two calls and an operand conversion per record. The [Zydis comparison](../zydis/README.md) recorded 51.12 to 57.94 ns for Zydis full decoding on an earlier run. A matched same-host comparison needs the pinned Zydis 4.1.1 and Zycore-C 1.5.2 source archives, which are not present on this host.

## Standing after this work

Paired run of the original tree (`4314d51`) against `9a58ec7`, alternating the two binaries twice with four rounds each on core 3. Each cell is the median of the two runs' medians in ns per instruction. The iced and yaxpeax columns come from the original binary. In the newer binary the plain `iced` loop ran 1 to 3 ns slower although its code is identical, while `iced+ops` did not. Such layout effects, probably the Skylake jump alignment erratum, limit every comparison here to a few percent.

| Stream | iced | yaxpeax | inst | inst-next | summary | compact | full |
|---|---:|---:|---:|---:|---:|---:|---:|
| mixed | 8.79 | 9.92 | 19.55 → 12.33 | 12.41 | 9.13 → 9.01 | 9.83 → 10.12 | 80.25 → 78.42 |
| backend | 15.37 | 17.48 | 29.91 → 19.11 | 19.18 | 11.82 → 12.31 | 14.23 → 14.41 | 87.02 → 86.68 |
| cpp | 11.10 | 12.97 | 24.27 → 15.23 | 15.07 | 10.25 → 10.48 | 11.94 → 11.93 | 83.14 → 82.71 |
| holdout | 15.68 | 17.52 | 28.21 → 17.98 | 17.93 | 11.04 → 11.41 | 13.48 → 13.40 | 87.07 → 84.27 |
| sse | 12.81 | 13.64 | 59.75 → 29.37 | 29.90 | 14.64 → 14.75 | 15.46 → 15.86 | 109.81 → 111.74 |
| avx | 13.28 | 16.67 | 106.92 → 53.36 | 53.04 | 20.94 → 21.60 | 21.52 → 22.93 | 128.93 → 133.38 |
| evex | 13.98 | 22.49 | 121.28 → 58.67 | 58.97 | 27.39 → 27.75 | 28.72 → 28.48 | 137.46 → 135.20 |
| address16 | 9.72 | 13.36 | 98.75 → 17.34 | 16.86 | 14.43 → 12.34 | 13.17 → 12.27 | 80.03 → 85.31 |
| arithmetic16 | 10.46 | 14.04 | 108.72 → 15.77 | 15.79 | 17.27 → 13.09 | 15.81 → 15.02 | 87.84 → 93.21 |
| branch16 | 9.29 | 13.20 | 101.35 → 17.18 | 16.38 | 17.50 → 15.38 | 16.48 → 15.65 | 86.78 → 88.55 |
| compiler16 | 11.43 | 11.18 | 103.44 → 15.29 | 14.57 | 14.43 → 12.00 | 13.59 → 12.52 | 85.40 → 88.69 |
| address32 | 8.53 | 12.82 | 98.58 → 16.19 | 15.96 | 13.54 → 11.80 | 12.19 → 11.54 | 79.87 → 84.78 |
| arithmetic32 | 10.57 | 12.98 | 110.85 → 16.94 | 17.10 | 18.03 → 13.30 | 16.56 → 15.04 | 91.80 → 93.50 |
| branch32 | 9.88 | 10.39 | 101.41 → 17.59 | 16.74 | 17.59 → 15.60 | 16.48 → 15.59 | 86.92 → 89.12 |
| compiler32 | 7.71 | 9.37 | 92.76 → 13.66 | 13.27 | 13.23 → 10.90 | 12.09 → 11.23 | 78.57 → 82.09 |

Gate C1 compares `inst-next` with the faster of iced and yaxpeax. No stream passes. The long-mode streams are at 1.14 to 1.41 times the faster engine. The held-out and backend streams are below yaxpeax. The 16- and 32-bit streams are at 1.30 to 1.87 times, and the vector streams at 2.3 to 4.2 times. Vector recognition alone, the `summary` column, is slower than iced's complete decode. Gate C3 asks for `summary` at most 0.8 times iced. The held-out stream passes at 0.73 and the backend stream measured 0.80 to 0.82. Mixed and C++ are at 0.94 to 1.05, the 16/32-bit streams at 1.05 to 1.66 and the vector streams at 1.15 to 1.98.

Reading operands costs more than decoding them. `inst+access`, which mirrors `iced+ops`, takes 21.2 to 29.9 ns on the integer streams against 8.9 to 17.1 ns for iced, because each `Inst::operand` builds a full `Operand` value. Scalar accessors in the style of iced need a public operand-kind type in the crate root.

The general decoder (`full`) is 0 to 3% faster in long mode. In 16- and 32-bit modes it measured 2 to 6% slower in this run, but within 1.5% of the original or faster in the paired run of step 6, with the same code. Vector `full` moved by -2 to +3%.

Code size: the backend object's `.text` grows from 353,882 to 366,366 bytes and `.rdata` shrinks from 134,587 to 126,620 bytes, with one codegen unit, measured at step 5. The `inst` loop with `decode_inst` inlined grows from 12,812 to 20,586 bytes because it inlines the one-pass legacy reader as well. Its frame shrinks from 440 to 344 bytes plus eight pushes. `x86::Inst` stays at 48 bytes.

## Optimization log

Each entry compares the commit with its parent in one pinned session. Other owners' benchmarks also pin cores, so these runs use core 3 (`/affinity 0x08`) and wait while another single-core process holds it. Code size is the bench loop with the decoder inlined, from `llvm-objdump` on the bench object. Frames are the loop's local stack frame plus pushed registers.

### 1. Masked windows and one-pass legacy records

The plain recognizers read a 16-byte window. Positions are masked, so a complete window needs no bounds or truncation checks. Inputs shorter than 16 bytes use a zero-padded copy and keep every truncation and NeedMore rule. `decode_inst` fills the packed record in one pass for 16- and 32-bit plain layouts too, including 16-bit addresses, segment and LOCK modifiers and wrapped relative targets. Before, these went through the 304-byte record and `Inst::from_instruction`. Tables are `const` references: as `static` items, readers inlined into other crates loaded each table address through an import slot. Short and legacy inputs take separate out-of-line functions so that their results never merge with the inline head, which had forced the head through memory with a store-forwarding stall.

| Stream | iced | yaxpeax | compact | summary | inst | inst, saved widths | full |
|---|---:|---:|---:|---:|---:|---:|---:|
| mixed | 9.18 | 10.25 | 10.03 → 10.37 | 9.37 → 8.99 | 20.27 → 18.22 | 17.57 → 13.75 | 85.97 → 78.56 |
| backend | 16.69 | 18.24 | 15.47 → 14.73 | 12.91 → 12.29 | 32.60 → 27.57 | 28.89 → 23.10 | 95.94 → 83.98 |
| cpp | 11.89 | 13.44 | 12.39 → 12.19 | 10.72 → 10.38 | 25.57 → 22.12 | 22.08 → 17.52 | 89.26 → 80.06 |
| holdout | 16.60 | 18.23 | 14.22 → 13.56 | 11.73 → 11.84 | 29.74 → 26.07 | 25.83 → 20.82 | 92.08 → 82.24 |
| sse | 13.45 | 14.24 | 16.20 → 15.70 | 15.33 → 15.18 | 65.70 → 59.08 | 63.78 → 54.91 | 124.95 → 110.47 |
| avx | 14.07 | 17.49 | 24.30 → 22.48 | 23.50 → 22.01 | 121.65 → 108.75 | 119.38 → 105.88 | 146.89 → 133.45 |
| evex | 14.98 | 24.03 | 31.03 → 29.80 | 30.50 → 30.20 | 133.97 → 127.26 | 133.25 → 123.61 | 154.55 → 143.24 |
| address16 | 9.83 | 13.69 | 12.69 → 12.39 | 15.19 → 14.43 | 102.34 → 23.07 | 101.69 → 19.54 | 82.08 → 85.97 |
| arithmetic16 | 11.06 | 14.50 | 16.51 → 16.32 | 18.36 → 18.05 | 116.23 → 24.56 | 116.38 → 20.82 | 95.64 → 99.62 |
| branch16 | 9.36 | 13.39 | 16.57 → 15.76 | 17.93 → 17.75 | 104.54 → 27.72 | 103.67 → 23.92 | 89.77 → 89.17 |
| compiler16 | 11.74 | 11.25 | 13.25 → 12.94 | 14.51 → 14.49 | 106.00 → 21.30 | 105.43 → 17.45 | 87.63 → 88.55 |
| address32 | 8.66 | 12.97 | 11.89 → 11.33 | 14.96 → 13.25 | 100.42 → 22.06 | 101.22 → 19.15 | 81.31 → 85.38 |
| arithmetic32 | 10.90 | 13.26 | 16.98 → 16.64 | 18.71 → 18.21 | 115.25 → 25.26 | 116.54 → 21.41 | 95.38 → 99.04 |
| branch32 | 9.87 | 10.62 | 16.77 → 15.89 | 18.23 → 17.88 | 105.02 → 28.85 | 105.03 → 24.70 | 88.84 → 91.38 |
| compiler32 | 7.79 | 9.53 | 12.32 → 11.92 | 13.47 → 13.57 | 98.27 → 20.13 | 98.31 → 16.01 | 83.09 → 85.46 |

The iced and yaxpeax columns are the parent's run; their run-to-run spread was within 5%. The general decoder in 16- and 32-bit modes is 1 to 5% slower, from an extra call layer that keeps the long-mode head in registers. The `inst` loop grows from 12,812 to 21,614 bytes because it now inlines the legacy fill as well, and its frame shrinks from 440 to 360 bytes plus eight pushes. The `compact` and `summary` loops are 1,466 and 1,209 bytes, against 1,454 and 1,311.

### 2. One-pass vector records and a single fallback decode

`decode_inst` packs map 0F, broadcast and supplemental vector forms directly from the recognized prefix fields and form, with the long-mode address reader extended by a compressed disp8 scale. The general reader's instructions are decoded once and packed. Before, the replay view decoded them a second time. LOCK and alignment heads and legacy x87 views take the same one-pass paths as `decode`.

| Stream | inst before → after |
|---|---:|
| sse | 62.02 → 36.04 |
| avx | 118.00 → 59.97 |
| evex | 128.21 → 69.16 |
| branch16 | 29.19 → 25.16 |
| branch32 | 30.96 → 25.20 |

Other streams changed by less than the run spread. The `inst` loop is 21,506 bytes, frame unchanged.

### 3. Packed words as values

The fill computes each layout's register, kind, displacement and immediate words as plain values, and the r/m reader returns its words. Before, a 40-byte operand accumulator stayed on the stack across the layout dispatch and was zeroed for every instruction. Register IDs use arithmetic instead of branching on REX presence, and the operand size comes from a 16-entry table instead of a switch.

| Stream | inst before → after |
|---|---:|
| mixed | 18.64 → 19.26 |
| backend | 27.84 → 25.66 |
| cpp | 22.23 → 22.09 |
| holdout | 26.45 → 24.39 |
| sse | 35.33 → 34.61 |
| avx | 57.95 → 56.38 |
| evex | 67.41 → 65.25 |

The 16- and 32-bit streams moved by at most 0.5 ns either way. The `inst` loop shrinks from 21,506 to 20,525 bytes.

### 4. Lengths outside the record, and a cursor

The one-pass readers return the length they measured alongside the record. `decode_inst` and the new `decode_inst_next` cursor no longer route the next start through the packed length field or through the out-of-line result's memory slot. `summary_at` reads complete windows inline in all three modes. `decode` keeps the legacy reader out of line, since inlining both readers slowed the long-mode view.

| Stream | inst | inst-next | summary |
|---|---:|---:|---:|
| mixed | 19.39 → 12.44 | 11.70 | 9.04 → 9.21 |
| backend | 25.57 → 18.87 | 18.20 | 11.98 → 12.22 |
| cpp | 22.17 → 15.12 | 14.29 | 10.30 → 10.36 |
| holdout | 24.33 → 17.83 | 17.26 | 11.33 → 11.40 |
| sse | 35.41 → 30.36 | 29.73 | 14.83 → 15.64 |
| avx | 55.64 → 52.90 | 53.20 | 21.11 → 22.73 |
| evex | 64.33 → 62.42 | 61.56 | 28.11 → 29.84 |
| address16 | 23.30 → 17.13 | 16.90 | 13.85 → 11.90 |
| arithmetic16 | 23.87 → 16.40 | 16.82 | 17.45 → 13.49 |
| branch16 | 25.09 → 17.30 | 16.71 | 17.77 → 14.87 |
| compiler16 | 22.62 → 15.61 | 15.04 | 14.70 → 11.75 |
| address32 | 22.38 → 15.87 | 16.07 | 13.23 → 11.27 |
| arithmetic32 | 24.52 → 17.52 | 17.66 | 17.49 → 13.96 |
| branch32 | 24.98 → 17.37 | 16.86 | 17.54 → 14.99 |
| compiler32 | 20.48 → 13.87 | 13.71 | 13.53 → 10.62 |

The width-driven jobs show that recognition is throughput-bound: `summary-widths` is within 0.7 ns of `summary`. Before this change `inst` was 4 to 5 ns slower than `inst-widths`. Now the two are equal. Vector summaries are 0.8 to 1.7 ns slower, from an extra call layer before the vector recognizer. The general decoder in 16- and 32-bit modes measured 1 to 4 ns slower in this pairing, without a change to its path. The `inst` loop is 20,339 bytes with a 328-byte frame. The `summary` loop grows from 1,209 to 2,945 bytes, since it now inlines both window readers.

### 5. Vector form dispatch, INC/DEC and single operands

The vector fill rebuilds a validated view's form with the shared map 0F recipe directly. The recognizer has already applied the scalar width rule that `vector::form_0f` repeats, and a debug assertion keeps both selections equal. One-byte INC and DEC heads use constant form IDs and flow. LOCK checks test a constant layout predicate instead of calling `Layout::slots`. `Inst::operand` reads only the requested operand, and `Inst::memory` returns the memory operand.

Paired with the parent, vector `inst` is 0.3 to 2.9 ns faster and 16-bit arithmetic 1 ns faster. The other streams are within the run spread. The `inst` loop is 20,586 bytes with a 344-byte frame.

### 6. A legacy-only general decoder path

After step 5, the general decoder in 16- and 32-bit modes was 3 to 8% slower than the original tree. Its fallback frame inlined the long-mode readers for short inputs as well as the legacy readers. `decode` and `decode_fields` now call a frame with only the legacy readers in those modes. Paired against the original tree and step 5:

| Stream | full: original, step 5, step 6 |
|---|---:|
| mixed | 81.41, 79.06, 77.06 |
| backend | 89.00, 87.31, 84.56 |
| address16 | 83.28, 86.13, 84.45 |
| arithmetic16 | 92.89, 96.65, 91.20 |
| compiler16 | 87.88, 90.03, 87.32 |
| address32 | 83.77, 86.19, 83.59 |
| branch32 | 89.58, 90.88, 87.72 |
| compiler32 | 81.56, 83.83, 80.84 |

### 7. One summary head per mode

After step 6 the long-mode `summary` was up to 6% slower than the original, because `summary_at` merged the heads of both inline window readers. Each mode now returns its own head, and long mode keeps its original sequence. In a three-way paired run the long-mode summaries were within 2.3% of the original, against up to 6% before, and the 16/32-bit summaries kept the step 4 gain: address16 13.98, 12.37, 12.21 and compiler32 13.05, 11.10, 11.00 ns for the original, step 6 and this step.

### Tried and rejected

Each of these was measured paired against its parent and reverted.

| Change | Result |
|---|---|
| Branch-free long-mode fill: every layout's operands from a shape table, every address field decoded and masked | 10 to 12 ns slower. Dozens of spills, and the compiler reintroduced the SIB branch |
| Decoding the r/m operand once, before the layout dispatch | 2 to 3 ns slower than per-layout decoding |
| Branch-free 66 reload, map escape and group lookup in the recognizer | About 3 ns slower on long-mode streams, 2.5 ns with only the escape and SIB test branch-free. The second table load joins every instruction's dependency chain |
| Filling the record inside the recognizer through an always-inlined closure | Within 0.5 ns either way |
| Keeping the legacy plain reader out of line for the general decoder | Slower on every stream |
| Reading both window readers inline in `decode` | Long-mode view 0.5 to 1 ns faster, legacy view 2.5 to 3 ns slower |
| Sending complete windows straight to the extended summary | Long-mode summary 0.8 to 1 ns slower |
| Rebuilding all five operands in `Inst::operands` through the single-operand reader | `inst+ops` 1.5 to 2 ns slower |
