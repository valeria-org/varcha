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
| `inst-widths` | As `inst`, advancing by the saved widths to remove the loop-carried length dependency |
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
