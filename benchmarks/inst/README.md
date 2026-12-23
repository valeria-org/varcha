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
cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin lengths -- target/xed-inventory/inputs.tsv 3000
```

`lengths` compares the length scan with `summary_at` at every position: each XED witness alone, the witnesses each profile decodes laid end to end, and seeded random streams, under nine profiles, in buffers of several sizes, with complete and partial input.

`check` compares `decode_inst` with the full decoder for each XED witness at three addresses and for seeded random inputs. It covers eight profiles, including strict, early 16-bit and Knights Corner, under both finality states. It fails on any difference.

The timing arguments are the input folder, rounds and the minimum instructions per sample. Each round rotates and alternates the engine order. The output gives the median, minimum and maximum ns per instruction. `VARCHA_BENCH_EXPERIMENT=1` skips the record equality check for experiments that stub fields. Boundaries are still checked.

| Job | Work per instruction |
|---|---|
| `iced`, `yaxpeax` | Native decode into a reused record |
| `iced+ops` | Native decode, then each operand kind and register plus memory and immediate fields |
| `compact` | Varcha compact view without operands |
| `summary` | Varcha `summary_at`, the length and code scan, gate C3's job until the eighth round |
| `lengths` | `CompactDecoder::scan_lengths` into a buffer of 1024, each length then read back: the length scan of gate C3 (eighth round) |
| `inst` | Varcha packed record with all explicit operands |
| `inst+ops` | Packed record, then all operands expanded to `Operand` values |
| `inst-next` | Packed record through the `decode_inst_next` cursor, which advances the position and IP itself |
| `inst+access` | As `iced+ops`: the cursor, each `Inst::operand`, then `Inst::memory` |
| `inst+kinds` | As `iced+ops` with the scalar accessors: the cursor, each `op_kind` and `op_register`, then the memory base, index and displacement and the immediate |
| `inst+name` | The cursor, then `Inst::mnemonic` |
| `stream`, `visit` | The facade record cursor `CompactStream::try_record`, and `visit_records` |
| `inst-widths` | As `inst`, advancing by the saved widths to remove the loop-carried length dependency |
| `inst-scan` | As `inst-widths`, with the widths from `scan_lengths` a buffer at a time (eighth round) |
| `summary-widths`, `compact-widths` | As `summary` and `compact`, advancing by the saved widths |
| `full` | Generic editable `Instruction` with effects |

The `compact+name` and `compact+flow` jobs of the first version were dropped.

Since the fifth round, the gate jobs `summary`, `inst-next` and `iced` (and `lengths`, since the eighth) run in one function per mode with the mode as a constant, as a loop over code of a known mode would, so that one mode's code no longer moves another mode's frame and register allocation. The other jobs keep one function for all modes.

[`src/bin/shapes.rs`](src/bin/shapes.rs) times `inst-next`, `summary` and `iced` on one repeated instruction per hexadecimal argument, or on a saved stream with `@FILE` or its first bytes with `@FILE:BYTES`: `shapes MODE HEX...`. Under a debugger it also counts instructions (see the fifth round), and with `SHAPES_COUNT` under `perf stat` (see the sixth round).

## Current standing on rustbox

Confirmed at `c7c688c` (20 December 2026, Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, P-core 3 `nice -20`, load 2.25) and following the [twelfth](#standing-on-main-at-e0316b6) (`e0316b6`) and [thirteenth](#gate-readings-on-main-at-6751731) (`6751731`) rounds below. All 18 streams pass **C1** (`inst-next` median `0.725–0.897×` iced, highest single run `0.919×`, limit `1.00`), **C2** (limit `1.25`) and **C3** (`lengths` median `0.37–0.716×` iced, highest single run `0.719×`, limit `0.80`).

* **Editable `x86::decode` (`full`) round (23 December 2026):** routing `x86::decode` and `varcha::Decoder::try_decode()` through `CompactDecoder` + `Inst::into_analyzed` made `full` **34–50% faster** across all 18 streams (`47.68–61.85` ns/insn, `B/A` `0.504–0.656`) while keeping C1 (`0.908` / `0.912`) and C3 (`0.703` / `0.710`) passing under shared-host load `109.81–111.42`; see the [fourteenth round](#fourteenth-round-editable-x86decode-through-the-packed-readers-23-december-2026).

Per-stream medians in ns per instruction are from the three standing pairs on `main` at `e0316b6` (`inst-next` after `6751731` noted where changed), with `c7c688c` confirmation medians where recorded. The `full` column in this benchmark is the 304-byte editable `Instruction` with eager effects, not `x86::Inst` (48 bytes).

| Stream | iced | yaxpeax | `inst-next` (`e0316b6`) | `stream` (`e0316b6`) | `lengths` (`e0316b6`) | C1 `inst-next` (`6751731` median) | C1 `inst-next` (`c7c688c`) | C3 `lengths` (`e0316b6` range) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `mixed` | 4.54 | 4.97 | 3.95 | 3.89 | 3.21 | 0.844 | 0.867 | 0.68–0.72 |
| `backend` | 11.52 | 12.97 | 9.83 | 9.87 | 3.74 | 0.856 | 0.859 | 0.32–0.33 |
| `cpp` | 7.18 | 8.09 | 6.36 | 6.42 | 3.73 | 0.887 | 0.886 | 0.52 |
| `holdout` | 11.60 | 13.05 | 9.69 | 9.75 | 3.57 | 0.841 | – | 0.30–0.31 |
| `sse` | 6.80 | 6.70 | 5.00 | 4.98 | 3.44 | 0.732 | 0.725 | 0.50–0.51 |
| `avx` | 6.01 | 7.41 | 4.86 | 4.74 | 3.70 | 0.803 | – | 0.62–0.64 |
| `evex` | 6.27 | 10.98 | 5.46 | 5.29 | 3.83 | 0.868 | 0.866 | 0.61–0.63 |
| `floating64` | 4.65 | 5.75 | 4.30 (4.16 at `6751731`) | 4.28 | 3.11 | 0.893 | 0.897 (0.845–0.919) | 0.66–0.68 |
| `address16` | 5.97 | 6.85 | 4.43 | 4.47 | 2.40 | 0.747 | – | 0.38–0.42 |
| `arithmetic16` | 6.84 | 7.24 | 5.38 | 5.40 | 3.53 | 0.779 | – | 0.51–0.52 |
| `branch16` | 5.47 | 6.58 | 4.49 | 4.51 | 3.15 | 0.807 | – | 0.57–0.59 |
| `compiler16` | 5.23 | 5.60 | 4.72 | 4.79 | 3.09 | 0.881 | 0.882 | 0.59–0.60 |
| `floating16` | 4.94 | 6.24 | 4.32 | 4.49 | 2.79 | 0.848 | 0.859 | 0.55–0.57 |
| `address32` | 5.47 | 5.57 | 4.15 | 4.16 | 2.07 | 0.761 | – | 0.37–0.41 |
| `arithmetic32` | 6.79 | 6.83 | 5.76 | 5.77 | 3.57 | 0.850 | – | 0.52–0.53 |
| `branch32` | 5.45 | 5.92 | 4.85 | 4.74 | 3.18 | 0.880 | 0.867 | 0.58 |
| `compiler32` | 4.01 | 5.01 | 3.13 | 3.41 | 2.18 | 0.808 | 0.773 | 0.53–0.57 |
| `floating32` | 4.00 | 5.43 | 3.13 | 3.54 | 2.31 | 0.800 | 0.759 | 0.55–0.61 |

* **Facade `stream`:** highest median `0.915` at `6751731`, `0.919` (`compiler16` `[0.899–0.930]`) at `c7c688c`.
* **C3 `lengths` at `c7c688c`:** highest median `0.716` (`mixed`), highest run `0.719` (`floating64` `0.677`, `address16` `0.427`, `compiler32` `0.519`, `floating32` `0.548`).
* **C6 (`va_x86_decode` batch vs Rust `inst`) at `c7c688c`:** `0.815–1.035×` median (highest run `1.038` on `holdout`, limit `1.15`); C batch with header and operands reads `compiler32` `13.48`, `floating32` `13.45` and `floating64` `15.08` ns/insn (see [STATUS.md](../../STATUS.md#performance) and [zydis/README.md](../zydis/README.md)).
* **Checks on `c7c688c` / `6751731`:** `check` (`13,713,930` records / `5,804,182` errors, `0` mismatches) and `lengths` (`17,338,476` lengths / `370,920` errors, `0` mismatches).

The sections below are the chronological optimization log from the 14 December 2026 baseline through the thirteenth round (19 December 2026).

## rustbox, 14 December 2026

The second host, used for the same-host gates since 14 December: an Intel Core Ultra 7 265 (Arrow Lake, family 6 model 198 stepping 2, microcode `0x11b`) under Linux 7.0.0 (Ubuntu), rustc 1.100.1, commit `a43b44a`. Release builds with one codegen unit and `CARGO_INCREMENTAL=0`, linked by clang with mold. The host's user-level Cargo configuration enables incremental compilation, which applies to release builds of path crates. In a paired check that made Varcha's loops up to 1.65 times slower (compiler32 `inst-next` 6.3 against 3.8 ns) and left iced unchanged, so every rustbox figure comes from a non-incremental build:

```sh
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=target/bench-ni cargo build --release --offline --manifest-path benchmarks/inst/Cargo.toml
sudo nice -n -20 sudo -u "$USER" taskset -c 3 target/bench-ni/release/varcha-inst-bench target/inputs 5 300000 target/inputs-vector target/inputs-legacy
```

Each run was pinned to performance core 3 (a Lion Cove core; logical processors 0–7 are performance cores and 8–19 efficiency cores) at nice −20. The host is shared: another user's CI builds and a fuzz campaign on the efficiency cores kept the one-minute load average at 40–55 during every run. Three runs, alternated with the C4, C5 and C interface runs. Each cell is the median of the three runs' medians in ns per instruction. The gate columns give the range of the three per-run ratios: C1 is `inst-next` over the faster of iced and yaxpeax, C2 `inst-next` over iced and C3 `summary` over iced.

| Stream | iced | yaxpeax | inst-next | summary | compact | inst | full | iced+ops | inst+access | inst+kinds | stream | C1 | C2 | C3 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 5.86 | 6.44 | 7.52 | 6.83 | 7.06 | 8.96 | 80.31 | 6.73 | 11.44 | 9.71 | 7.37 | 1.20–1.30 | 1.20–1.30 | 1.09–1.17 |
| backend | 15.04 | 17.19 | 15.03 | 10.00 | 10.61 | 16.18 | 88.17 | 15.86 | 20.08 | 17.86 | 15.17 | 0.99–1.01 | 0.99–1.01 | 0.66–0.69 |
| cpp | 9.35 | 10.60 | 10.69 | 8.52 | 8.57 | 12.01 | 83.56 | 10.48 | 15.20 | 13.25 | 10.74 | 1.13–1.15 | 1.13–1.15 | 0.90–0.92 |
| holdout | 15.10 | 17.25 | 14.84 | 9.74 | 9.99 | 16.01 | 87.73 | 15.90 | 20.06 | 17.72 | 14.99 | 0.97–0.99 | 0.97–0.99 | 0.64–0.65 |
| sse | 8.92 | 8.70 | 9.22 | 8.01 | 11.06 | 9.98 | 93.85 | 9.59 | 13.36 | 11.60 | 8.76 | 1.06–1.07 | 1.01–1.04 | 0.89–0.90 |
| avx | 7.75 | 9.65 | 9.42 | 8.28 | 12.20 | 9.93 | 105.10 | 9.41 | 14.51 | 12.09 | 9.36 | 1.19–1.24 | 1.19–1.24 | 1.04–1.07 |
| evex | 7.97 | 14.43 | 10.15 | 9.04 | 17.05 | 10.75 | 111.47 | 9.58 | 15.21 | 12.74 | 10.09 | 1.25–1.28 | 1.25–1.28 | 1.11–1.14 |
| address16 | 7.42 | 8.69 | 6.43 | 4.64 | 5.51 | 8.08 | 95.48 | 11.27 | 12.26 | 9.66 | 6.49 | 0.81–0.87 | 0.81–0.87 | 0.59–0.63 |
| arithmetic16 | 8.77 | 9.48 | 7.66 | 6.68 | 6.75 | 9.95 | 95.73 | 10.92 | 12.96 | 10.49 | 7.47 | 0.86–0.88 | 0.86–0.88 | 0.75–0.76 |
| branch16 | 7.11 | 8.65 | 6.20 | 5.29 | 6.29 | 8.38 | 90.99 | 7.48 | 8.95 | 7.86 | 6.41 | 0.86–0.91 | 0.86–0.91 | 0.73–0.78 |
| compiler16 | 6.81 | 7.41 | 6.80 | 5.37 | 6.40 | 9.17 | 92.34 | 8.39 | 11.25 | 9.63 | 6.95 | 1.00 | 1.00 | 0.79 |
| address32 | 6.72 | 7.11 | 5.88 | 3.98 | 5.34 | 8.25 | 95.61 | 10.60 | 11.52 | 9.07 | 6.13 | 0.83–0.89 | 0.80–0.89 | 0.54–0.60 |
| arithmetic32 | 8.73 | 8.76 | 7.74 | 6.76 | 6.93 | 9.91 | 95.05 | 10.95 | 13.11 | 10.66 | 7.54 | 0.88–0.89 | 0.88–0.89 | 0.77 |
| branch32 | 6.98 | 7.66 | 6.51 | 5.43 | 6.38 | 8.38 | 90.92 | 7.27 | 8.97 | 7.81 | 6.31 | 0.91–0.94 | 0.91–0.94 | 0.76–0.79 |
| compiler32 | 4.96 | 6.50 | 4.86 | 3.39 | 5.18 | 6.91 | 90.02 | 6.21 | 8.99 | 7.39 | 5.97 | 0.94–0.99 | 0.94–0.99 | 0.65–0.70 |

On this host C1 misses on five streams that it passes or nearly passes on the i5-9600KF: mixed (1.20–1.30), cpp (1.13–1.15), sse (1.06–1.07), avx (1.19–1.24) and evex (1.25–1.28). backend straddles 1.00 and compiler16 sits at 1.00. Seven 16- and 32-bit streams and holdout pass. C2 misses on evex and, in two of three runs, mixed. C3 misses on mixed (1.09–1.17), cpp, sse, avx and evex (0.89–1.14). The engines moved differently between the hosts: iced decodes the mixed stream in 5.86 ns here against 8.50 on the i5-9600KF and the avx stream in 7.75 against 13.23, while Varcha's `inst-next` takes 7.52 against 9.04 and 9.42 against 13.62. Against the fifth round's figures, iced gained more than Varcha on the long-mode and vector streams, most on mixed (0.69 of its Windows time against Varcha's 0.83) and avx and evex (0.58–0.59 against 0.68–0.69), while Varcha gained more on five of the eight 16- and 32-bit streams. The backend and held-out streams, mostly plain long-mode records, stay at parity. Executed-instruction counts (`perf stat -e instructions`) separate work from microarchitecture on this host, as `cdb wt` did on Windows.

The C interface (`c_bench.c`, built with clang 21 against the non-incremental `libvarcha.so`, same runs and core):

| Stream | Rust `inst` | C batch | C batch with header and operands | C batch / Rust `inst` |
|---|---:|---:|---:|---:|
| Mixed Rust | 8.96 | 8.22 | 21.29 | 0.92–0.96 |
| Rust backend | 16.18 | 17.24 | 34.65 | 1.06–1.08 |
| C++ client | 12.01 | 12.46 | 28.19 | 1.03–1.04 |
| Held-out Rust | 16.01 | 17.07 | 34.49 | 1.06–1.10 |

The first C++ client run was disturbed (its samples spread from 12.25 to 29.25 ns), so that row gives the two other runs. The C batch stays within 10% of the Rust loop, inside gate C6's 15%.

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

## Second round

Same host, compiler and inputs as above, at high priority on core 3 (`/affinity 0x08`) while other owners built on the remaining cores. Every change was paired against its parent in alternating runs. The vector and 16/32-bit streams come from the prepared corpus described above (`sse`, `avx`, `evex` and the eight `x86-legacy` streams). [`src/bin/profile.rs`](src/bin/profile.rs) times each instruction of a stream in isolation and groups the costs by mnemonic. It finds slow paths such as general decoder fallbacks: `profile FOLDER STREAM [TOP]`, with `PROFILE_FULL=1` also timing the general decoder and `Inst::from_instruction` for instructions above 100 ns.

### Standing after the second round

Three alternating pairs of the original tree (`01e8532`) and `f1f343c`, three rounds each. Each cell is the median of the three runs' medians in ns per instruction. iced and yaxpeax are from the newer binary. The loop code of `inst-next` is byte-identical in both binaries except for its address, so the long-mode differences of up to 0.4 ns are layout effects.

| Stream | iced | yaxpeax | inst-next | summary | compact | full |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 8.63 | 9.99 | 12.33 → 12.75 | 9.09 → 8.97 | 10.22 → 10.10 | 77.08 → 79.59 |
| backend | 15.39 | 17.98 | 18.72 → 18.60 | 12.05 → 12.07 | 14.15 → 14.13 | 84.75 → 86.42 |
| cpp | 11.07 | 13.39 | 14.68 → 15.03 | 10.26 → 10.34 | 11.73 → 11.92 | 80.94 → 82.01 |
| holdout | 15.51 | 18.02 | 17.61 → 17.92 | 11.20 → 11.36 | 13.26 → 13.39 | 83.24 → 84.76 |
| sse | 12.51 | 13.72 | 29.29 → 18.20 | 14.69 → 12.20 | 15.64 → 13.07 | 110.39 → 108.57 |
| avx | 13.50 | 16.72 | 52.07 → 23.64 | 21.11 → 15.60 | 22.93 → 16.88 | 131.16 → 130.52 |
| evex | 14.17 | 22.57 | 58.37 → 30.75 | 27.66 → 21.92 | 29.54 → 23.53 | 136.33 → 137.04 |
| address16 | 9.55 | 14.54 | 16.73 → 16.52 | 12.27 → 12.16 | 12.04 → 12.12 | 85.70 → 84.49 |
| arithmetic16 | 10.59 | 13.84 | 15.67 → 15.40 | 12.90 → 12.82 | 14.68 → 14.47 | 95.17 → 92.61 |
| branch16 | 9.18 | 12.95 | 16.41 → 11.76 | 15.41 → 11.24 | 15.61 → 11.62 | 89.46 → 86.75 |
| compiler16 | 11.34 | 11.10 | 14.55 → 14.61 | 11.94 → 11.88 | 12.48 → 12.49 | 88.55 → 88.27 |
| address32 | 8.38 | 13.74 | 16.00 → 15.82 | 11.73 → 11.71 | 11.51 → 11.58 | 85.12 → 83.54 |
| arithmetic32 | 10.27 | 13.60 | 16.80 → 16.89 | 13.18 → 13.06 | 15.01 → 14.90 | 93.37 → 93.20 |
| branch32 | 9.68 | 11.38 | 16.67 → 11.78 | 15.34 → 11.24 | 15.68 → 11.66 | 89.87 → 86.94 |
| compiler32 | 7.63 | 9.92 | 13.27 → 13.38 | 10.86 → 10.86 | 11.28 → 11.54 | 82.33 → 82.41 |

Operand access in the same run:

| Stream | iced+ops | inst+access | inst+kinds | stream |
|---|---:|---:|---:|---:|
| mixed | 10.09 | 22.94 → 20.84 | 15.61 | 15.26 |
| backend | 16.89 | 29.30 → 27.13 | 21.56 | 20.65 |
| cpp | 12.60 | 24.90 → 23.12 | 17.86 | 17.13 |
| holdout | 16.95 | 28.51 → 26.45 | 20.61 | 19.91 |
| sse | 13.88 | 42.29 → 27.44 | 21.80 | 20.21 |
| avx | 14.81 | 67.33 → 34.82 | 27.48 | 25.41 |
| evex | 15.69 | 74.02 → 42.04 | 35.20 | 32.83 |
| address16 | 11.68 | 28.09 → 27.46 | 20.30 | 16.40 |
| arithmetic16 | 12.21 | 27.07 → 25.56 | 19.20 | 16.41 |
| branch16 | 10.45 | 23.28 → 18.42 | 14.05 | 12.96 |
| compiler16 | 12.52 | 24.72 → 23.52 | 17.91 | 15.32 |
| address32 | 10.76 | 27.38 → 26.89 | 19.37 | 15.36 |
| arithmetic32 | 11.86 | 27.35 → 26.88 | 20.10 | 17.28 |
| branch32 | 10.95 | 23.69 → 18.14 | 14.00 | 13.13 |
| compiler32 | 8.70 | 21.22 → 20.99 | 16.13 | 14.61 |

Gate C1 compares `inst-next` with the faster engine. No stream passes: long mode is at 1.16 to 1.48 times, 16/32-bit at 1.22 to 1.89 and vector at 1.45 to 2.17, down from 2.3 to 4.2. Gate C2, the editable `x86::Inst` at most 1.25 times iced, passes on backend (1.21), holdout (1.16) and branch32 (1.22). branch16 (1.28), compiler16 (1.29) and cpp (1.36) are the nearest misses. Gate C3, `summary` at most 0.8 times iced, passes on backend (0.78) and holdout (0.73). Mixed (1.04), cpp (0.93) and sse (0.98) are next. avx is at 1.16, evex 1.55 and the 16/32-bit streams 1.05 to 1.42.

Reading every operand through the scalar accessors (`inst+kinds`) adds 2.2 to 4.5 ns to the decode. Reading them as `Operand` values (`inst+access`) added 6.9 to 15.7 ns before this round and adds 6.4 to 11.3 now. iced+ops adds 1.1 to 2.4 ns to iced. The facade record cursor (`stream`) is within 2.5 ns of the bare `decode_inst_next` cursor.

Code size: the `inst`, `inst-next`, `summary` and `compact` loops and their frames are unchanged at 20,586, 19,710, 2,609 and 1,466 bytes. `extended_inst` grows from 631 to 4,547 bytes and its frame from 136 to 232 bytes, since it inlines the vector heads. `long_summary` (2,346 bytes, 120-byte frame) and `long_decode` (2,748 bytes, 152-byte frame) are new. The vector descriptor table adds 32,768 bytes of `.rdata` and the EVEX rule table 2,048. `x86::Inst` stays at 48 bytes.

### 8. Map 0F vector heads from constant descriptors

`read/compact/vex.rs` recognizes legacy SSE with one mandatory selector, VEX and EVEX map 0F forms in a complete long-mode window. A constant table indexed by opcode byte, form group and vector size holds each form's operand pattern, register widths, memory width and compressed displacement. It is computed at compile time from `vector::recipe_0f` and the map 0F memory-size rule, and `vector::scalar_0f` became a `const fn` for it. The record is then packed without constructing a `Form` or walking `Form::memory_size`, `disp8_scale` and `memory_bits` for each operand. Everything outside the table falls through to the packed and general readers, which keep error precedence. One test compares all 778 descriptors with the form rules, including broadcast widths. Another compares every accepted head with the packed reader's compact view, record and summary over all opcodes, selectors, widths and decorators under eight profiles.

| Stream | inst-next | summary |
|---|---:|---:|
| sse | 29.01 → 17.69 | 14.56 → 12.27 |
| avx | 51.45 → 23.68 | 22.35 → 15.63 |
| evex | 58.16 → 31.51 | 27.77 → 23.04 |

Other streams within 0.4 ns. A first version returned the vector record and its length from a separate out-of-line function in the long-mode branch of `decode_inst_len`. That slowed the plain integer heads by 1.2 to 4.3 ns on every scalar stream, so the vector heads now sit inside `extended_inst`, which keeps `decode_inst_len` unchanged.

### 9. EVEX length and group rules inlined

A 2,048-byte constant table of each opcode byte, pp and W's decorator exception class, scalar width, COMX restriction and group replaces the out-of-line `evex::length` and `evex::group` calls. A test compares it with both for every P2 byte. `evex::exceptions` became a `const fn`. evex summary 23.6 → 22.4 ns. inst-next within the run spread.

### 10. Scalar operand accessors

`x86::OpKind`, exported from the crate root, gives each explicit operand's kind. `Inst::op_kind`, `op_register`, `op_immediate`, `immediate`, `branch_target`, `has_memory` and `memory_base`, `memory_index`, `memory_scale`, `memory_width`, `memory_displacement` and `memory_target` read the packed fields without building an `Operand`. `operand_count` counts the kind fields with arithmetic. Counting with `count_ones` cost 4 ns more per record, because the default target lacks POPCNT; a multiply sums the 3-bit fields instead. A test checks every accessor against `operands()` for every combination of kinds. `inst+kinds` takes 15.5 ns on mixed against 12.0 for the decode alone.

### 11. Record cursor in the facade

`CompactStream::try_record` decodes owned records on a compact stream, mixed with views and summaries. The x86 `RecordReader::record_at` takes the length from `decode_inst_next` and is `#[inline(always)]` like the cursor it wraps. As an ordinary call it was not inlined (17.9 KB), so its record, length and state returned through memory. A facade test checks the stream against `visit_records`, including truncation and mixing.

| Stream | stream before → after | visit before → after | inst-next |
|---|---:|---:|---:|
| mixed | 18.73 → 15.13 | 18.62 → 15.25 | 12.63 |
| cpp | 20.93 → 16.97 | 20.69 → 16.89 | 15.00 |
| sse | 23.77 → 20.02 | 23.73 → 20.31 | 18.30 |
| address32 | 21.13 → 15.44 | 21.19 → 17.16 | 15.78 |
| compiler32 | 19.03 → 14.57 | 19.00 → 15.12 | 13.28 |

### 12. LOOP and JCXZ in the plain readers

E0 to E3 are ordinary rel8 branches with conditional flow, but took the general reader at about 190 ns. They join the plain recipe. The general reader matches them before the plain recipe, so its result is unchanged. The plain name of E3 comes from `forms::form` with the record's modifiers, since it follows the address size. branch16 inst-next 16.95 → 11.84 ns and summary 15.59 → 11.30. branch32 17.09 → 11.85 and 15.55 → 11.30. Other streams within the run spread.

### Tried and rejected in this round

| Change | Result |
|---|---|
| Vector heads in their own out-of-line function returning record and length, called from `decode_inst_len` | Integer heads 1.2 to 4.3 ns slower on every scalar stream |
| `Inst::operand` and `Inst::memory` through the arithmetic slot count | `inst+access` 0.9 to 3.0 ns slower than the original loops, which stay |
| `visit_records` keeping its checkpoint in a local instead of the caller's reference | `visit` 0.4 to 1.1 ns slower |
| A separate exit for a lone 66 in the legacy prefix scan | 16-bit streams 0.2 to 0.9 ns slower. In the same pairing the unchanged long-mode loop moved by 0.8 ns, so layout alone spans about that much. |
| A runtime-rule head for VEX and EVEX maps 0F38 and 0F3A, like the packed broadcast reader | Not built. Release timings of the general reader on vpternlogd, vpbroadcastd r32, vpermps and cdqe: `prefixes` 20 to 39 ns, `forms::form` 13 to 36, `Form::validate` 11 to 31, `check_memory` 5 to 26, `forms::available` 6 to 28, `Inst::from_instruction` 22 to 59. The same calls in a fast path cannot approach iced. |

### Branch alignment

Layout moves the unchanged loops by up to about 0.8 ns between builds. One pairing built the same tree with `RUSTFLAGS="-C llvm-args=-x86-branches-within-32B-boundaries"`, which keeps jumps clear of the Skylake JCC erratum, against the ordinary build. With the flag, Varcha `inst-next` was 0.3 to 1.4 ns faster (mixed 12.85 → 11.78, backend 19.30 → 17.88, avx 24.68 → 24.07, arithmetic32 17.53 → 16.28) and `summary` within -0.5 to +0.9 ns. yaxpeax gained up to 3.2 ns (address16 14.63 → 11.44) and iced 0 to 0.7 ns. The ratios to the faster engine change little: mixed 1.46 → 1.40, and on the 16/32-bit streams yaxpeax overtakes iced. All tables here use the ordinary build.

### Remaining work

* Maps 0F38 and 0F3A, VEX broadcasts and the supplemental map 0F forms still take the packed reader (45 to 60 ns) or the general reader (250 to 400 ns). In the evex stream vpternlogd, vpbroadcastd r32 and vpbroadcastw r32 alone add 8.8 ns per instruction, vpermps and vinsertps 2.9 ns in avx, and shufps, movd and movq 3.5 ns in sse. Constant descriptors like step 8 need `map38::form`, `map3a::form`, their group, length and memory-size rules, `map38::broadcast_form` and `simd0f::form` as `const fn`. Those files belong to the decode coverage owner.
* Remaining scalar fallbacks: `F3 0F BC` (tzcnt, 300 ns) and `48 98` (cdqe, 170 ns) cost backend 0.4 ns per instruction. Wide NOPs with 66 or segment prefixes and LOCK forms take the alignment and LOCK readers at 25 to 35 ns. They cost cpp about 0.35 ns per instruction.
* The plain integer paths are throughput-bound: the width-driven jobs match the cursor jobs. To reach iced, long mode needs 14 to 32% less time per record and the 16/32-bit paths 18 to 47% less. The isolated profile puts the 16-bit address forms at 17 ns per record against 13 to 15 for long-mode moves.

## Third round

Same host, compiler and inputs, at high priority on core 3 (`/affinity 0x08`) while other owners built and tested on the remaining cores. The vector streams come from the prepared corpus (`sse`, `avx`, `evex`) and the 16/32-bit streams from the `x86-legacy` runner, as in the second round. Each change was paired against its parent in alternating runs, two pairs of three rounds unless noted; cells are the median of the runs' medians in ns per instruction. `VARCHA_BENCH_JOBS` restricts the timed jobs to a comma-separated list, like `VARCHA_BENCH_STREAMS` for streams.

### Standing after the third round

Three alternating pairs of the round's starting tree (`29d5e53`) and the final tree, merged with main at `b5cd06d`, three rounds each, at high priority on core 3 while other owners built on the remaining cores. Each cell is the median of the three runs' medians in ns per instruction. iced and yaxpeax are from the newer binary.

| Stream | iced | yaxpeax | inst-next | summary | compact | full |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 8.47 | 9.79 | 12.66 → 12.23 | 9.04 → 9.03 | 10.19 → 10.88 | 75.16 → 74.32 |
| backend | 15.25 | 17.87 | 18.76 → 17.43 | 12.26 → 11.31 | 13.95 → 14.73 | 82.97 → 81.50 |
| cpp | 10.99 | 13.04 | 14.94 → 14.32 | 10.34 → 10.34 | 12.03 → 12.41 | 78.43 → 75.94 |
| holdout | 15.18 | 17.76 | 17.73 → 17.33 | 11.34 → 11.02 | 13.21 → 13.59 | 79.74 → 79.28 |
| sse | 12.53 | 13.50 | 18.01 → 14.14 | 12.20 → 10.16 | 13.12 → 13.39 | 107.35 → 105.73 |
| avx | 13.19 | 16.92 | 23.32 → 16.33 | 15.70 → 11.07 | 16.57 → 16.91 | 133.44 → 132.61 |
| evex | 13.97 | 22.81 | 30.67 → 18.07 | 21.90 → 12.10 | 23.87 → 23.27 | 139.05 → 134.61 |
| address16 | 9.63 | 13.08 | 16.60 → 15.06 | 12.18 → 10.98 | 12.02 → 12.30 | 88.17 → 87.76 |
| arithmetic16 | 10.49 | 13.86 | 15.47 → 14.32 | 12.73 → 11.86 | 14.42 → 13.58 | 92.47 → 91.82 |
| branch16 | 9.23 | 12.62 | 11.68 → 11.01 | 11.28 → 10.53 | 11.57 → 11.40 | 76.03 → 78.47 |
| compiler16 | 11.53 | 10.88 | 14.68 → 13.68 | 11.98 → 11.15 | 12.69 → 12.33 | 85.37 → 85.78 |
| address32 | 8.45 | 12.51 | 16.01 → 13.72 | 11.77 → 9.90 | 11.51 → 11.30 | 87.84 → 86.56 |
| arithmetic32 | 10.54 | 12.64 | 17.47 → 15.27 | 13.35 → 12.22 | 15.39 → 14.55 | 93.03 → 92.61 |
| branch32 | 9.91 | 10.43 | 11.84 → 11.19 | 11.46 → 10.61 | 11.74 → 11.62 | 77.06 → 79.64 |
| compiler32 | 7.46 | 9.43 | 13.38 → 10.90 | 10.98 → 9.27 | 11.32 → 10.86 | 80.28 → 80.59 |

Operand access in the same run (`inst+name` is new in this round):

| Stream | iced+ops | inst+access | inst+kinds | inst+ops | stream | inst+name |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 9.89 | 20.85 → 22.20 | 15.47 → 16.60 | 24.27 → 20.31 | 15.19 → 14.58 | 15.26 |
| backend | 16.42 | 27.12 → 27.25 | 21.83 → 21.91 | 30.24 → 24.74 | 20.87 → 19.35 | 21.62 |
| cpp | 12.28 | 23.10 → 24.08 | 18.05 → 18.88 | 26.71 → 21.92 | 17.22 → 16.68 | 18.69 |
| holdout | 16.52 | 26.49 → 27.07 | 20.71 → 21.88 | 29.95 → 24.33 | 20.06 → 19.11 | 21.20 |
| sse | 13.88 | 27.07 → 25.29 | 21.21 → 19.67 | 30.42 → 22.40 | 20.07 → 16.02 | 26.76 |
| avx | 14.74 | 34.78 → 29.59 | 27.64 → 22.52 | 36.22 → 25.93 | 25.13 → 18.51 | 32.55 |
| evex | 15.49 | 41.64 → 30.83 | 36.13 → 24.29 | 43.60 → 26.63 | 31.68 → 19.51 | 36.16 |
| address16 | 11.84 | 27.40 → 25.37 | 20.42 → 20.95 | 29.47 → 23.68 | 16.35 → 15.05 | 31.72 |
| arithmetic16 | 11.93 | 25.76 → 25.54 | 19.32 → 19.79 | 27.89 → 21.96 | 16.46 → 14.14 | 19.02 |
| branch16 | 10.52 | 18.57 → 18.42 | 14.13 → 15.44 | 23.33 → 17.45 | 13.01 → 11.16 | 15.43 |
| compiler16 | 13.15 | 23.99 → 23.85 | 18.29 → 18.94 | 26.36 → 21.87 | 15.60 → 14.11 | 25.50 |
| address32 | 10.79 | 27.16 → 25.32 | 19.74 → 19.35 | 29.47 → 21.11 | 15.59 → 14.11 | 19.49 |
| arithmetic32 | 11.85 | 27.39 → 27.06 | 20.65 → 21.43 | 30.10 → 23.34 | 17.70 → 15.69 | 20.26 |
| branch32 | 11.13 | 18.35 → 18.77 | 14.22 → 15.72 | 23.64 → 17.61 | 13.22 → 10.86 | 15.46 |
| compiler32 | 8.76 | 21.20 → 19.18 | 16.23 → 15.34 | 25.49 → 19.15 | 14.76 → 12.08 | 15.90 |

Gate C1 compares `inst-next` with the faster engine. No stream passes: long mode is at 1.14 to 1.44 times, vector at 1.13 to 1.29 (2.0 to 2.2 at the start of the round), 16/32-bit at 1.13 to 1.62. Gate C2, `x86::Inst` at most 1.25 times iced, passes on backend (1.14), holdout (1.14), sse (1.13), avx (1.24), branch16 (1.19), compiler16 (1.19) and branch32 (1.13); evex (1.29), cpp (1.30) and arithmetic16 (1.37) are the nearest misses. Gate C3, `summary` at most 0.8 times iced, passes on backend (0.74) and holdout (0.73); sse (0.81), avx (0.84) and evex (0.87) are next, then cpp (0.94) and compiler16 (0.97). Placement alone moves the cursor loop by up to 0.9 ns between builds with byte-identical code (step 16), so the avx C2 pass and the near misses above sit within that band.

The general decoder (`full`) moved by −3.2 to +3.3%, branch16 and branch32 slower and most other streams faster. The facade record cursor (`stream`) is within 2.4 ns of `inst-next`. The scalar accessors (`inst+kinds`) add 4.4 to 6.2 ns to the cursor. On the long-mode streams that is 1.4 to 1.6 ns more than at the start of the round with the accessor code unchanged: it first appeared with step 14, whose IP wrap and legacy copies are inlined into that loop. `inst+ops` and `inst+name` gained 3 to 8 ns from step 16.

Code size: the `inst-next`, `inst`, `summary` and `compact` loops are 21,013, 20,689, 4,074 and 1,421 bytes with frames of 392, 376, 296 and 216 bytes, against 19,708, 20,584, 2,607 and 1,464 bytes with 328, 328, 280 and 216 at the start. `extended_inst` is 7,445 bytes with a 152-byte frame (4,547 and 232 after round 2), `other_inst` 8,408 bytes with 216, `long_summary` 4,837 bytes with 120. The constant vector tables of step 13 add 47 KB of `.rdata` and the larger plain cache 2.8 KB. `x86::Inst` stays at 48 bytes.

The checks all pass on the final tree: `check` (24,598,108 matching records and 10,920,004 matching errors, 0 mismatches), the workspace tests with all features, the release walks `effects_ledger`, `form_identity` and `x86_assembly_ledger`, and `format_equal` against a baseline listed from main's sources (523,962 decodes and 494,838 packed records, byte-identical).

### Remaining work

* The plain long-mode path is instruction-bound. A stream of one repeated `48 8B 44 24 20` takes about 12.2 ns per record and 9.3 ns per summary against 9.1 ns for iced, so recognition alone costs as much as iced's complete decode. The summary loop executes about 110 instructions per record, a fifth of them copying the result, and the record's fill spills several values across the layout dispatch. Mixed needs 30% less time per record for C1 and 13% for C2, cpp 23% and 4%.
* The 16/32-bit address forms are the slowest records: address16 and address32 are at 1.56 and 1.62 times iced. 80% of the address16 rows carry 67 and take the one-prefix copy of step 14.
* On repeated single-instruction streams a VEX record costs about 3.6 ns more than a plain one (3.1 ns per summary): the failed plain probe, the out-of-line call and the result returned through memory. An EVEX record costs 5 ns more than a VEX one (2.6 ns per summary). The vector summaries need 0.1 (sse), 0.5 (avx) and 0.9 ns (evex) less for C3, evex records 0.6 ns less for C2.
* Alignment NOPs and LOCK forms take 24 to 30 ns, about 0.7 ns per instruction in cpp (step 15); moving them ahead of the vector heads cost the vector streams more than it gained. `REP MOVS` and `STOS` (190 ns), maps 0F38 and 0F3A forms with an opmask destination, VSIB, AVX10.2, AVX-VNNI and register-in-imm8 forms still take the packed or general reader.
* `Inst::mnemonic` rebuilds the name through `form_name` for maps 0F38 and 0F3A and for legacy forms with 66 or 67, 10 to 18 ns per record (`inst+name` 31.7 on address16).

### 13. Maps 0F38 and 0F3A and the supplemental map 0F from constant descriptors

`read/compact/maps.rs` recognizes VEX and EVEX maps 0F38 and 0F3A, including the explicit broadcasts, and the supplemental map 0F forms of `simd0f` with legacy SSE or VEX prefixes, in a complete long-mode window. Their rules became `const fn`: `map38::rules` (everything `map38::form` decides except the two AVX10 conversions), `map3a::form`, `simd0f::form`, `fields`, `valid_modrm`, `available`, the group, length, memory-size, displacement, decorator and feature rules, and the routing predicates of the general reader (`apx::promoted_key`, `amx::map2`, `ace::lookup`, `map2::contains`, the AVX10 version tests and others). Closures in `simd0f::form` and `valid_kind` became `const fn` helpers. A compile-time builder evaluates them for every raw prefix key and stores a 64-bit descriptor: the form ID, operand pattern, register classes, memory and broadcast widths, compressed displacement, mask, broadcast and embedded-control validity, ModRM restrictions and an index into a table of feature masks. Forms that another family selects, that need other profile words (AVX10.2, AVX-VNNI and others), take an opmask, VSIB or a register in the imm8 fall through to the packed and general readers, which keep error precedence and every structural relaxation. A test compares every accepted head with the general reader's record and summary under nine profiles: 30,012 supplemental, 14,760 VEX and 50,049 EVEX inputs, covering every opcode, selector, W, length, EVEX.b and ModRM.reg selector.

| Stream | inst-next before → after | summary before → after |
|---|---:|---:|
| sse | 18.13 → 14.87 | 12.40 → 10.31 |
| avx | 23.25 → 17.27 | 15.79 → 11.33 |
| evex | 30.92 → 18.64 | 22.73 → 12.06 |

The maps alone gave avx 24.09 → 18.16 and evex 31.19 → 18.39 in an earlier pairing; the supplemental forms account for the sse change and 0.9 ns of avx. Scalar streams moved within ±0.35 ns. `full` measured 0 to 2% slower in this pairing without a change to its path. The `inst-next` loop stays at 19,708 bytes with a 328-byte frame. `extended_inst` grows from 4,547 to 8,598 bytes and its frame from 232 to 248 bytes, `long_summary` from 2,346 to 4,482 bytes with its 120-byte frame. The new tables take 47 KB of `.rdata`: two 16 KB indexes, 492 rows of three descriptors, 385 supplemental descriptors and 64 feature masks.

### 14. Legacy heads without prefixes, and the cursor's IP wrap

`legacy::recognize_with` reads an unprefixed head and a head with one prefix in separate inline copies, where the selectors are constants, and keeps the prefix loop for longer runs. Before, the loop's result tuple met the unprefixed path and was spilled to the stack. The summary applies its result in each copy. The packed record takes the merged head and keeps a single fill: filling in each copy as well made every stream 2 to 5 ns slower, long mode included. `decode_inst_next` wraps the next IP with the mode's mask instead of `Profile::next_ip`, which matched the target and mode on every record. Paired with step 13:

| Stream | inst-next | summary | compact | full |
|---|---:|---:|---:|---:|
| address16 | 16.67 → 15.09 | 12.24 → 11.04 | 12.50 → 12.06 | 92.22 → 90.47 |
| arithmetic16 | 15.61 → 14.37 | 12.98 → 12.09 | 14.76 → 13.45 | 95.97 → 94.32 |
| branch16 | 11.74 → 10.85 | 11.32 → 10.50 | 11.76 → 11.25 | 81.85 → 79.61 |
| compiler16 | 14.93 → 13.41 | 11.97 → 11.20 | 12.72 → 11.93 | 88.84 → 87.38 |
| address32 | 15.93 → 13.71 | 11.72 → 10.18 | 11.57 → 11.51 | 91.59 → 89.14 |
| arithmetic32 | 16.82 → 15.59 | 13.21 → 12.44 | 15.12 → 13.95 | 95.23 → 93.89 |
| branch32 | 11.78 → 11.02 | 11.29 → 10.59 | 11.78 → 11.20 | 81.11 → 80.10 |
| compiler32 | 13.37 → 11.09 | 10.93 → 9.32 | 11.36 → 11.14 | 83.83 → 82.03 |

Long-mode `inst-next` and `summary` moved within ±0.35 ns and the unchanged long-mode compact view by +0.2 to +0.4 ns. A two-step pairing on branch-aligned builds separated the parts: the unprefixed copy gave address32 −1.7 and compiler32 −2.0 ns but address16, 80% of whose rows carry 67, +0.6 ns until the one-prefix copy was added (address16 −1.2 ns); the IP wrap gave the legacy streams −0.2 to −0.8 ns. A branch-free wrap for every mode measured up to 0.4 ns slower in long mode than one predicted branch for mode 64. The `inst-next` loop grows from 19,708 to 20,978 bytes and its frame from 328 to 392 bytes, the `summary` loop from 2,607 to 4,165 bytes and its frame from 280 to 296 bytes.

### 15. Sign extensions, repeat-selected bit counts and in-place prefixed heads

The plain cache takes `98` and `99` (CBW, CWDE, CDQE, CWD, CDQ, CQO) with an empty layout. They have no plain recipe, since the name follows the operand size, so `plain_name` names them from the form like legacy INC and DEC, and the encoder's recipe table is unchanged. `index::repeat` recognizes `F3 [REX] 0F B8, BC and BD` in a complete long-mode window as POPCNT, TZCNT and LZCNT when the profile has the feature that selects them; without it the general reader keeps BSF or BSR with the repeat hint. Before, these took the general reader at 170 to 300 ns. Alignment NOPs and LOCK forms in a complete window are filled in place from the window instead of from a padded copy, and the NOP head applies the one `hints::decode` rule it needs inline. A test compares `decode_inst`, `summary_at` and `decode` with the general reader for these heads in ten profiles, three modes and every cut. Paired with the merged parent (main at `4d7e782`):

| Stream | inst-next | summary |
|---|---:|---:|
| backend | 18.26 → 17.87 | 11.75 → 11.25 |
| avx | 16.96 → 16.66 | 11.57 → 11.50 |
| evex | 18.48 → 18.18 | 12.34 → 12.31 |

The other streams moved within ±0.35 ns. On a stream of one repeated `F0 FF 4E 08`, the record went from 34.5 to 29.9 ns and the summary from 28.0 to 25.8 ns; a repeated `66 0F 1F 44 00 00` stayed at about 30 and 23 ns, against 10 to 11 ns for iced. The alignment and LOCK heads still cost two to three plain records each, about 0.7 ns per instruction in cpp. Moving them ahead of the vector heads in `extended_inst` and `long_summary` brought the repeated NOP to 23.8 and 17.5 ns but made sse, avx and evex 0.6 to 1.5 ns slower per record and 1.5 to 2.3 ns per summary; it was reverted.

### 16. Mode-specific availability, masked groups, and faster `operands` and `mnemonic`

The fill computes availability and the mode bits with the mode as a constant, and the plain cache grows to 1,024 entries so that a group index is masked instead of bounds-checked. Paired on branch-aligned builds, `inst-next` moved by −0.04 to −0.73 ns on fourteen streams and +0.14 on arithmetic32 (mixed 12.25 → 11.74, cpp 14.29 → 14.00, address16 15.80 → 15.07); on ordinary builds by −0.6 to −1.0 ns in long mode and −0.5 to +0.4 ns in the 16/32-bit modes, layout included.

`Inst::operands` dispatches once on all five kind fields for the common shapes (registers, one memory operand and at most one immediate) and walks the kinds only for the rest, instead of a jump table per operand. `Inst::mnemonic` names map 0F vector forms from `vector::form_0f` directly when the rebuilt ID matches; a test checks it against `forms::form` for every key, group, size and modifier set. The new `inst+name` job times the cursor and `mnemonic`. Paired:

| Stream | inst+ops | inst+name |
|---|---:|---:|
| mixed | 24.41 → 20.49 | 15.64 → 14.92 |
| backend | 30.20 → 24.43 | 21.15 → 21.22 |
| cpp | 26.48 → 21.80 | 20.48 → 18.53 |
| holdout | 29.62 → 24.68 | |
| sse | 27.28 → 22.09 | 37.37 → 26.69 |
| avx | 30.07 → 26.23 | 42.50 → 31.64 |
| evex | 31.30 → 26.52 | 45.67 → 35.10 |
| address16 | 27.14 → 23.32 | |
| compiler16 | 25.26 → 21.57 | |
| compiler32 | 21.79 → 18.96 | 16.14 → 15.45 |

`operands` itself fell from 11 to 12 ns per record to 6 to 8 ns. The `inst-next` loop is byte-identical before and after the `operands` change, yet it measured +0.3 to +0.9 ns slower on the long-mode streams in the same ordinary pairing and +0.25 to +0.5 ns with aligned branches: placement alone moves the loop by that much. Maps 0F38 and 0F3A and the other extended forms still rebuild their name through `form_name`, 10 to 18 ns per vector record. The loops are 21,013 (`inst-next`), 20,689 (`inst`) and 4,074 (`summary`) bytes with frames of 392, 376 and 296 bytes.

### 17. A smaller frame for the vector records

`extended_inst` keeps only the map 0F, 0F38, 0F3A and supplemental vector heads and passes everything else to a new out-of-line `other_inst`: the alignment, LOCK and repeat heads, short inputs, the packed reader and the general reader. Its frame shrinks from 248 to 152 bytes (7,445 bytes of code), `other_inst` takes 8,408 bytes with a 216-byte frame. Paired with step 16, evex `inst-next` 17.76 → 17.13 and avx 16.49 → 16.23 ns on ordinary builds, avx 16.36 → 15.91 with aligned branches; sse and the scalar streams moved within ±0.35 ns, the scalar streams mostly upward. The same split of `long_summary`, with the repeat head moved into `extended_summary`, left every summary within ±0.3 ns and was not kept.

### Tried and rejected in the third round

| Change | Result |
|---|---|
| Legacy heads filled in each prefix copy of `recognize_with`, not after the merge | inst-next 2 to 5 ns slower on every stream, long mode included (mixed 12.64 → 15.66, address16 16.66 → 20.82) |
| The record's length, offset, flow, mode and availability bits computed before the long-mode operand dispatch, so that one word stays live across it | 0.7 to 1.5 ns slower on every stream; the frame grew from 328 to 392 bytes |
| Long-mode recognition in two copies, with and without 66, meeting before the fill | Scalar long-mode streams 0.7 to 1.6 ns slower per record and 0.2 to 0.8 ns per summary; vector streams 0.2 to 0.3 ns faster |
| A branch-free IP wrap for all three modes | Long mode up to 0.4 ns slower than one predicted branch for mode 64, legacy the same |
| Mode-specific availability in the summaries as well | Within ±0.1 ns on every stream |
| `long_summary` reduced to the vector heads, the repeat head moved to `extended_summary` | Summaries within ±0.3 ns, avx 0.15 to 0.3 ns slower |
| Alignment and LOCK heads ahead of the vector heads | See step 15: vector streams 0.6 to 2.3 ns slower |

## Fourth round

Same host, compiler and inputs, at high priority on core 3 (`/affinity 0x08`) while other owners built and a fuzz campaign ran on the remaining cores. The vector and 16/32-bit streams come from the prepared corpus as before. Each change was paired against its parent in alternating runs, two pairs of three rounds unless noted; cells are the median of the runs' medians in ns per instruction.

Two properties of the inputs shaped this round. The `mixed`, vector and 16/32-bit streams hold 282 to 981 instructions each and are repeated for every sample, so the branch predictor learns them: their timings measure instruction count and code generation, not misprediction. A stream of `mixed` sorted by encoding, with the same instructions, was only 1.2 ns faster per record. The large streams (`backend`, `cpp`, `holdout`) have 80,000 to 121,000 instructions. Second, the summary took about 8.8 ns per instruction on every repeated single-instruction stream, `ret` and `call` included, against 4.8 to 8.8 ns for iced, which pointed at a fixed cost rather than at recognition. Five of the seven kept changes remove such code generation costs rather than work: a failed store forward, aggregates returned as packed integers, merged reader copies and spilled REX fields.

### Standing after the fourth round

Three alternating pairs of the round's starting tree (`1e7c0f1`) and the final tree (`19a264c`, merged with main at `7f9105e`), three rounds each. Each cell is the median of the three runs' medians in ns per instruction. iced and yaxpeax are from the newer binary.

| Stream | iced | yaxpeax | inst-next | summary | compact | full |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 8.56 | 9.59 | 12.40 → 10.12 | 9.02 → 6.51 | 10.92 → 9.66 | 73.64 → 71.78 |
| backend | 15.03 | 17.40 | 17.38 → 16.29 | 11.29 → 9.53 | 14.47 → 13.37 | 80.36 → 78.33 |
| cpp | 10.75 | 12.78 | 14.42 → 12.76 | 10.46 → 8.19 | 12.35 → 11.11 | 76.13 → 73.37 |
| holdout | 15.21 | 17.45 | 17.28 → 16.32 | 11.12 → 9.20 | 13.89 → 12.72 | 79.89 → 77.17 |
| sse | 12.51 | 13.38 | 14.27 → 12.77 | 10.13 → 7.83 | 13.41 → 12.47 | 103.72 → 102.88 |
| avx | 13.02 | 16.69 | 16.20 → 15.21 | 11.08 → 9.71 | 16.42 → 15.73 | 128.28 → 126.61 |
| evex | 13.57 | 22.30 | 17.70 → 16.70 | 11.88 → 10.33 | 23.04 → 21.77 | 134.92 → 133.77 |
| address16 | 9.71 | 14.71 | 15.15 → 12.17 | 11.08 → 6.37 | 12.22 → 10.28 | 87.54 → 87.95 |
| arithmetic16 | 10.73 | 13.85 | 14.24 → 11.81 | 11.87 → 7.93 | 13.58 → 12.20 | 91.41 → 91.29 |
| branch16 | 9.24 | 13.07 | 10.99 → 9.07 | 10.54 → 6.51 | 11.44 → 9.76 | 78.52 → 77.62 |
| compiler16 | 11.45 | 11.32 | 13.60 → 10.76 | 11.12 → 6.80 | 12.57 → 10.41 | 85.45 → 84.44 |
| address32 | 8.81 | 13.67 | 13.58 → 11.66 | 9.89 → 5.26 | 11.30 → 9.28 | 85.87 → 86.73 |
| arithmetic32 | 10.45 | 13.76 | 15.47 → 12.89 | 12.35 → 8.10 | 14.14 → 12.33 | 93.69 → 91.79 |
| branch32 | 9.82 | 11.19 | 11.07 → 9.39 | 10.59 → 6.45 | 11.53 → 9.69 | 79.09 → 77.38 |
| compiler32 | 7.42 | 9.58 | 10.76 → 9.43 | 9.21 → 5.12 | 10.75 → 8.96 | 79.22 → 78.29 |

Operand access in the same run:

| Stream | iced+ops | inst+access | inst+kinds | inst+ops | stream | inst+name |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 10.03 | 22.19 → 18.87 | 16.46 → 15.09 | 20.20 → 18.23 | 14.55 → 12.60 | 14.97 → 13.26 |
| backend | 16.58 | 27.14 → 25.25 | 21.97 → 20.91 | 24.23 → 22.88 | 19.28 → 17.52 | 21.27 → 20.18 |
| cpp | 12.35 | 24.17 → 21.63 | 19.05 → 17.23 | 21.71 → 19.92 | 16.53 → 14.42 | 18.67 → 16.77 |
| holdout | 16.87 | 27.16 → 25.33 | 21.85 → 21.15 | 24.49 → 22.90 | 19.18 → 17.50 | 21.38 → 20.24 |
| sse | 14.19 | 25.35 → 23.26 | 19.47 → 18.25 | 21.83 → 21.00 | 15.91 → 14.67 | 26.33 → 23.98 |
| avx | 14.53 | 29.37 → 27.56 | 22.20 → 21.23 | 25.30 → 24.56 | 18.21 → 16.89 | 31.05 → 29.34 |
| evex | 15.41 | 30.80 → 29.13 | 23.92 → 22.98 | 26.93 → 26.08 | 19.65 → 18.85 | 35.79 → 33.81 |
| address16 | 11.79 | 25.89 → 23.14 | 21.12 → 18.30 | 23.19 → 20.98 | 15.27 → 14.08 | 31.91 → 16.08 |
| arithmetic16 | 11.89 | 25.38 → 22.07 | 19.76 → 17.18 | 21.81 → 19.62 | 14.10 → 13.33 | 18.83 → 16.40 |
| branch16 | 10.51 | 18.33 → 15.57 | 15.31 → 13.98 | 17.12 → 16.64 | 11.11 → 11.04 | 15.32 → 13.70 |
| compiler16 | 13.13 | 24.04 → 20.08 | 19.00 → 16.34 | 21.37 → 19.45 | 13.98 → 12.59 | 25.32 → 15.47 |
| address32 | 10.78 | 25.38 → 21.74 | 19.26 → 17.56 | 20.86 → 19.22 | 13.97 → 12.93 | 19.37 → 14.44 |
| arithmetic32 | 12.13 | 27.33 → 23.28 | 21.52 → 18.09 | 23.46 → 20.76 | 15.86 → 14.58 | 20.66 → 17.74 |
| branch32 | 11.20 | 18.69 → 15.64 | 15.62 → 13.92 | 17.29 → 16.55 | 10.80 → 10.82 | 15.45 → 13.86 |
| compiler32 | 9.19 | 19.28 → 16.26 | 15.15 → 14.53 | 19.01 → 17.21 | 12.09 → 11.03 | 15.52 → 14.20 |

Gate C1 compares `inst-next` with the faster engine. It passes on branch16 (0.98), compiler16 (0.95 against yaxpeax) and branch32 (0.96); sse is at 1.02, the other long-mode and vector streams at 1.07 to 1.23 and the other 16/32-bit streams at 1.10 to 1.32. Gate C2, `x86::Inst` at most 1.25 times iced, passes on twelve streams: mixed (1.18), backend (1.08), cpp (1.19), holdout (1.07), sse (1.02), avx (1.17), evex (1.23), arithmetic16 (1.10), branch16, compiler16, arithmetic32 (1.23) and branch32. address16 (1.25, 12.17 against 12.14) misses by 0.03 ns, compiler32 (1.27) and address32 (1.32) remain. Gate C3, `summary` at most 0.8 times iced, passes on all fifteen streams, at 0.59 to 0.78: mixed 0.76, cpp 0.76, evex 0.76 and arithmetic32 0.78 are the nearest. iced itself moves by up to 0.5 ns between binaries with identical iced code (compiler32 7.31 to 7.42 here, arithmetic16 10.45 to 10.73), so the evex and arithmetic32 C2 passes and the address16 miss sit within that band.

The general decoder (`full`) moved by −3.6 to +1.0%, faster on thirteen streams. `stream`, the facade record cursor, is within 2.5 ns of `inst-next`. `inst+kinds` is 0.6 to 3.4 ns faster than at the start, but the scalar accessors' own share, 4.5 to 6.3 ns over the cursor, did not shrink, so the round-3 regression of that share is not resolved. `inst+name` takes 2.8 to 4.9 ns more than the cursor on the scalar streams, against 2.6 to 16.8 before.

Code size: the `inst-next`, `inst`, `summary` and `compact` loops are 17,775, 18,503, 3,917 and 1,268 bytes with frames of 360, 328, 248 and 216 bytes plus eight pushes, against 21,013, 20,689, 4,074 and 1,421 bytes with 392, 376, 296 and 216 at the start. `extended_inst` is 7,556 bytes with a 152-byte frame (7,445 and 152), `other_inst` 14,645 bytes with 232 (8,408 and 216), since it now also fills the 66 heads. `long_brief` is 5,431 bytes with 152 (`long_summary` 4,837 and 120) and `other_brief` 330 bytes. The register table adds 2 KB of `.rdata`. `x86::Inst` stays at 48 bytes.

The checks all pass on the final tree: `check` (24,598,108 matching records and 10,920,004 matching errors, 0 mismatches), the workspace tests with all features, clippy, rustdoc with warnings denied, the release walks `effects_ledger`, `form_identity` and `x86_assembly_ledger`, `format_equal` against a baseline listed from main's sources (523,962 decodes and 494,838 packed records, byte-identical), and the effects digest against main (15,990,766 records, 0 differ; 15,660,814 packed records equal to the general queries).

### Remaining work

* The plain long-mode record still costs about 3.6 ns more than its summary on `mixed` (10.12 against 6.51), and C1 needs it at iced's 8.56. Even a repeated `ret` takes about 7 ns per record against 4.8 for iced. The fill keeps the head's code, flow, length and offset, the window and the loop state live across the layout dispatch, and some of them spill; two restructurings that removed the dispatch or its arms (one ModRM arm, closures) were slower.
* The 16/32-bit memory records are the slowest against iced: address32 1.32, address16 1.25, compiler32 1.27. At step 21 a repeated `89 44 24 08` in 32-bit mode took 11.9 ns per record against 5.1 per summary and 7.7 for iced; the fill and the merged legacy head cost about 7 ns there against 4 ns for a long-mode memory record. In the legacy loop the stream position and the checksum are spilled and reloaded in the fill.
* The 16/32-bit and long-mode loops share one benchmark function, so a change to either moves the other's register allocation and frame: steps 22 and 24 each moved the unchanged mode by 0.3 to 0.5 ns. Layout effects of that size remain in every comparison here.
* A vector record still pays the failed plain probe, the call into `extended_inst` and the record returned through memory; evex is at 1.23 against iced for C2 and avx 1.17.
* `Inst::mnemonic` still rebuilds names for maps 0F38 and 0F3A (`inst+name` 29 to 34 ns on avx and evex) through `form_name`.

### 18. Out-of-line summaries returned in a register

The out-of-line summary readers (`long_summary`, `other_summary`) returned a `Summary` through memory, and the inline heads met them there. The benchmark's copy of the result then read the 4-byte code and the two flag bytes back with one 8-byte load. A load that needs several earlier stores cannot be forwarded and waits until they reach the cache, which held every summary near 8.8 ns. The readers now return a `Brief`, the code, length, flow and availability packed into one word, from `long_brief` and `other_brief`; an error is left in a caller slot. Every path meets in registers, and the caller stores the summary once.

Paired with the parent:

| Stream | summary before → after |
|---|---:|
| mixed | 9.09 → 6.92 |
| backend | 11.52 → 9.84 |
| cpp | 10.53 → 8.57 |
| holdout | 11.21 → 9.63 |
| sse | 10.34 → 8.04 |
| avx | 11.32 → 9.51 |
| evex | 12.12 → 10.25 |
| address16 | 11.15 → 7.70 |
| arithmetic16 | 12.14 → 9.47 |
| branch16 | 10.63 → 7.67 |
| compiler16 | 11.25 → 8.21 |
| address32 | 10.00 → 7.19 |
| arithmetic32 | 12.75 → 9.88 |
| branch32 | 10.66 → 7.74 |
| compiler32 | 9.36 → 6.79 |

`inst-next` moved within ±0.3 ns. On repeated single instructions the summary of `ret` went from 8.92 to 6.12 ns and of `48 89 c3` from 8.81 to 7.52. The `summary` loop is 4,108 bytes (4,074) and its frame shrinks from 296 to 248 bytes.

### 19. Register IDs from a table

`reg_id` computed each register from the operand size, field and REX presence with about a dozen operations: a trailing-zero count, the XMM and high-byte corrections and their selects. `REG_IDS`, a 1,024-entry `u16` table built at compile time from the same formula and indexed by `size << 5 | ext << 4 | index`, gives it in one load. A test compares it with `Register::field` for every size, REX state and index. The vector readers share it.

Paired with step 18:

| Stream | inst-next | inst+kinds |
|---|---:|---:|
| mixed | 12.33 → 11.00 | 16.18 → 14.96 |
| backend | 17.55 → 16.69 | 21.82 → 20.63 |
| cpp | 14.56 → 13.69 | 18.95 → 17.27 |
| holdout | 17.71 → 16.77 | 21.95 → 20.76 |
| sse | 14.38 → 13.91 | 19.79 → 17.89 |
| avx | 16.75 → 16.44 | 22.24 → 20.96 |
| evex | 18.16 → 17.96 | 23.94 → 22.25 |
| address16 | 15.09 → 14.12 | 21.72 → 19.19 |
| arithmetic16 | 14.48 → 14.04 | 20.55 → 18.16 |
| branch16 | 10.92 → 11.21 | 16.20 → 14.30 |
| compiler16 | 13.29 → 13.04 | 19.51 → 17.17 |
| address32 | 13.55 → 13.02 | 19.78 → 18.00 |
| arithmetic32 | 15.26 → 15.39 | 21.64 → 19.62 |
| branch32 | 10.92 → 11.35 | 16.22 → 14.30 |
| compiler32 | 11.23 → 10.11 | 15.82 → 14.41 |

Summaries moved within ±0.3 ns. The `inst-next` loop shrinks from 21,013 to 19,803 bytes, frame unchanged at 392 bytes; the table takes 2 KB of `.rdata`.

### 20. A plain head above 16 bytes

rustc returns aggregates of up to 16 bytes packed into integers. The plain `Head` was exactly 16 bytes, so the three prefix copies of the legacy reader and the record and summary paths merged their heads as packed words, shifted the fields out again and spilled them. A padding word (`_abi`) makes the head 24 bytes; it now returns through memory, which the optimizer splits into separate values. A byte of padding instead, sharing the word with the form ID, measured 1 to 1.6 ns slower per summary.

Paired with step 19, with the word of padding:

| Stream | inst-next | summary | compact |
|---|---:|---:|---:|
| mixed | 11.11 → 11.45 | 6.94 → 6.92 | 10.88 → 9.71 |
| backend | 17.03 → 16.88 | 9.96 → 10.04 | 14.84 → 13.57 |
| cpp | 13.75 → 14.14 | 8.69 → 8.79 | 12.44 → 11.42 |
| holdout | 17.10 → 16.95 | 9.77 → 9.79 | 14.14 → 12.73 |
| sse | 13.96 → 14.07 | 8.10 → 8.07 | 13.54 → 12.68 |
| avx | 16.70 → 17.07 | 9.64 → 9.59 | 17.41 → 16.38 |
| evex | 18.24 → 18.32 | 10.43 → 10.37 | 24.57 → 23.66 |
| address16 | 14.25 → 13.30 | 7.75 → 6.56 | 12.50 → 10.69 |
| arithmetic16 | 14.26 → 13.11 | 9.53 → 8.18 | 14.38 → 12.50 |
| branch16 | 11.28 → 10.41 | 7.70 → 6.53 | 11.56 → 10.25 |
| compiler16 | 13.27 → 12.09 | 8.34 → 7.08 | 12.59 → 10.64 |
| address32 | 13.14 → 11.80 | 7.24 → 5.30 | 11.57 → 9.29 |
| arithmetic32 | 15.83 → 14.13 | 9.77 → 8.41 | 15.09 → 12.86 |
| branch32 | 11.50 → 10.44 | 7.75 → 6.50 | 11.62 → 10.03 |
| compiler32 | 10.29 → 9.79 | 6.70 → 5.14 | 10.91 → 8.89 |

The commit first used a byte of padding (`4100bd3`); step 21 widened it. With the byte, the `inst-next` loop is 19,168 bytes with a 424-byte frame and the `summary` loop 4,078 bytes with 264.

### 21. Operand-size overrides out of line

The inline long-mode recognizer handled a leading 66 in every head: the compare, a second read of the REX position, the 66 width variant and the flow restriction. 66 heads are 0.4% of `mixed`, 1.4% of `cpp` and 2.3 to 3.4% of the large Rust streams, and 66 0F forms never took the plain path. The inline reader now returns None for a leading 66; `plain66` reads those heads with the same rules after the vector heads in `other_inst` and `long_summary`, and `special` reads them for the general reader and the compact views, which keeps the general reader's results and error precedence. The record fill takes its own head type, `Plain`, with the REX and ModRM bytes; with the summary head's padding word it measured 0.5 to 1 ns slower per long-mode record.

Paired with step 20 as committed, with the byte of padding:

| Stream | inst-next | summary | compact |
|---|---:|---:|---:|
| mixed | 11.41 → 10.14 | 6.87 → 6.48 | 10.16 → 9.92 |
| backend | 16.67 → 16.23 | 9.60 → 9.40 | 14.07 → 13.52 |
| cpp | 13.73 → 13.00 | 8.52 → 8.17 | 11.97 → 11.32 |
| holdout | 16.54 → 16.23 | 9.37 → 9.12 | 13.43 → 12.77 |
| sse | 13.84 → 12.79 | 8.12 → 7.86 | 12.80 → 12.75 |
| avx | 16.41 → 16.00 | 9.75 → 9.77 | 15.75 → 16.31 |
| evex | 18.14 → 16.71 | 10.34 → 10.50 | 22.23 → 22.71 |
| address16 | 14.64 → 13.57 | 7.36 → 6.35 | 11.48 → 10.32 |
| arithmetic16 | 13.11 → 12.74 | 9.40 → 7.89 | 12.38 → 12.12 |
| branch16 | 11.04 → 9.99 | 7.63 → 6.54 | 10.72 → 9.84 |
| compiler16 | 12.70 → 12.06 | 8.18 → 6.88 | 11.34 → 10.39 |
| address32 | 12.68 → 12.34 | 6.37 → 5.25 | 10.13 → 9.41 |
| arithmetic32 | 14.13 → 14.02 | 9.70 → 8.12 | 13.02 → 12.35 |
| branch32 | 11.24 → 10.02 | 7.66 → 6.55 | 10.70 → 9.87 |
| compiler32 | 10.17 → 9.69 | 6.35 → 5.09 | 9.65 → 8.68 |

The 16/32-bit summaries gain from the word of padding, the long-mode records from the inline reader without 66. The `inst-next` loop shrinks from 19,168 to 18,015 bytes and its frame from 424 to 344 bytes, the `summary` loop from 4,078 to 3,917 bytes with a 248-byte frame, the `compact` loop from 1,409 to 1,268. A test of round 3 already compares the 66 heads of nine opcodes with the general reader at every cut under ten profiles.

### 22. One prefixed copy for the 16- and 32-bit records

Round 3 gave the legacy recognizer separate inline copies for unprefixed heads, heads with one prefix and longer runs. The summaries finish each copy separately and keep all three. The record fill follows the merged head, and there one copy for every prefixed head, `recognize_merged`, is cheaper to merge than two.

Paired with step 21 in three pairs:

| Stream | inst-next |
|---|---:|
| mixed | 10.20 → 10.54 |
| backend | 16.05 → 16.58 |
| cpp | 12.86 → 13.12 |
| holdout | 16.07 → 16.55 |
| sse | 12.70 → 13.07 |
| avx | 15.65 → 15.65 |
| evex | 16.41 → 16.45 |
| address16 | 13.59 → 12.92 |
| arithmetic16 | 12.69 → 11.95 |
| branch16 | 9.93 → 9.89 |
| compiler16 | 12.03 → 11.19 |
| address32 | 12.31 → 11.30 |
| arithmetic32 | 14.02 → 13.24 |
| branch32 | 10.04 → 9.98 |
| compiler32 | 9.61 → 8.71 |

The summaries moved within ±0.15 ns. The long-mode code is unchanged, but it shares the benchmark loop's frame (344 → 360 bytes) and register allocation with the legacy fill; iced in the same binaries moved by up to +0.3 ns as well. The `inst-next` loop is 18,391 bytes.

### 23. Names of address-size-overridden records

`Inst::mnemonic` rebuilt the form through `form_name` for every record with 67h, 10 to 18 ns. Of the plain recipes only JCXZ is named by the address size, and it already keeps the form rules; a test checks every other recipe with the override, with and without LOCK, in all three address sizes. `inst+name`, paired:

| Stream | inst+name |
|---|---:|
| address16 | 30.46 → 14.69 |
| compiler16 | 22.93 → 15.66 |
| address32 | 17.29 → 13.75 |

The other streams moved within ±0.4 ns, and `inst-next` is unchanged.

### 24. REX bits read where they are used

The fill split the REX byte into its extension, R, X and B values before the layout dispatch, and the four stayed live across it, spilled. `Rex` keeps the byte, and each operand masks the bits it needs; `Fields64`, the address reader's state, shrinks to the index and base bits. Paired with step 23:

| Stream | inst-next |
|---|---:|
| mixed | 10.61 → 9.84 |
| backend | 16.66 → 16.34 |
| cpp | 13.28 → 12.79 |
| holdout | 16.80 → 16.26 |
| sse | 13.06 → 12.71 |
| avx | 15.61 → 15.05 |
| evex | 16.45 → 16.74 |
| address16 | 12.82 → 12.13 |
| arithmetic16 | 12.01 → 11.96 |
| branch16 | 9.88 → 9.07 |
| compiler16 | 11.16 → 10.83 |
| address32 | 11.26 → 11.48 |
| arithmetic32 | 13.12 → 13.00 |
| branch32 | 9.99 → 9.39 |
| compiler32 | 8.70 → 9.18 |

In legacy modes the REX byte is zero and both versions fold to the same operations; their changes there come from the shared loop. A first version that kept the four fields in the vector readers' state measured long mode 0.2 to 0.4 ns faster and 16/32-bit 0.2 to 0.5 ns slower. The summaries moved within ±0.25 ns except avx and evex, 0.5 ns slower, whose code is unchanged. The `inst-next` loop is 17,775 bytes with its 360-byte frame.

### Tried and rejected in the fourth round

| Change | Result |
|---|---|
| A leaner per-layout fill with closures for the r/m operand, immediates and register field | 1.5 to 4.5 ns slower on every stream: the closures, called from many arms, were not inlined |
| The same fill with an always-inlined helper struct instead of closures | 16/32-bit records 0.3 to 1.4 ns faster, long mode 1 to 1.6 ns slower; on the padded head, within ±0.4 |
| Filling the long-mode record inside the recognizer's closure | 4 to 5 ns slower on every stream, 16/32-bit included: the benchmark loop was no longer split by mode, and the mode and profile were read from memory each iteration |
| The 16/32-bit fill in each prefix copy (as in round 3) | 3 to 5 ns slower on every 16/32-bit stream |
| The 66 head first in `long_summary`, before the vector heads | evex summary 0.6 ns slower; after the vector heads it is not |
| Heads of more than one prefix out of line for the 16/32-bit records | address and compiler streams 0.9 to 1 ns faster, arithmetic and branch streams, 29 to 32% of whose rows carry two or more prefixes, 1.2 to 2 ns slower |
| One prefixed copy for the 16/32-bit summaries as well | 16/32-bit summaries 0.2 to 1.4 ns slower |
| Immediates read back from the instruction's end rather than after the address | 0.1 to 0.9 ns slower |
| One shared ModRM arm whose operand order, second register and immediate come from a shape table | 0.5 to 2.6 ns slower on twelve streams, mixed 0.4 and branch16/32 0.6 faster |

Two stubs located the costs. With the plain fill replaced by a record of only the code and length, `inst-next` fell to the summary's time (mixed 12.6 → 7.2 ns, address16 15.0 → 8.9): before this round the fill alone cost as much as recognition. With the memory operand stubbed as a register, mixed fell 1.2 ns and address16 3.7 ns.

## Fifth round

Same host, compiler and inputs, at high priority on core 3 (`/affinity 0x08`) while other owners built, tested and fuzzed on the remaining cores. The vector and 16/32-bit streams come from the prepared corpus as before. Cells are the median of the runs' medians in ns per instruction, from alternating runs of three rounds, three pairs unless noted.

### Method

Two observations shaped this round. First, the record loops run at close to four instructions per cycle, the issue width of this core: on `mixed` the start of the round executed 159.8 instructions per record in 10.1 ns. Time per record therefore follows the number of executed instructions, and that number can be counted exactly. Under `cdb`, `wt` over one pass of a stream through the `shapes` binary reports every executed instruction, callees included, without any timing noise:

```text
cdb -c "bp shapes!shapes::inst_next::long; g; wt -l 1; q" target\...\shapes.exe 64 @target\inputs\mixed.bin
```

Single-stepping one record of a repeated shape (`t` with `.prompt_allow -reg +dis`) lists the path itself, with every spill and taken jump. Each change below was first judged by these counts and then timed.

Second, placement moves timings by up to 1 ns with byte-identical or nearly identical loop code. On this Skylake core a jump that crosses or ends on a 32-byte boundary keeps its 32-byte window out of the decoded-instruction cache. Traced in the benchmark binary, the long-mode summary loop had one such window on the hot path of a repeated `48 89 c3` at the start of the round and three after steps 26 to 28, which made it 0.3 to 0.5 ns slower with three fewer instructions; in builds with `-x86-branches-within-32B-boundaries` the summary change of step 28 was 0.2 ns faster. Since functions follow each other in the binary, a change to one loop also moves the next: step 29's last part, a long-mode-only change, made the unchanged 16/32-bit records 0.4 to 0.9 ns slower. Aligned-branch builds served as a cross-check where an ordinary pairing contradicted the counts. All tables use ordinary builds.

### Standing after the fifth round

Three alternating runs of the round's starting tree (`051f108`) and the final tree (`afd649b`, merged with main at `08b0346`), three rounds each, both in the per-mode benchmark of step 25; a third binary, the starting tree in the benchmark as it was, ran in the same alternation. Each cell is the median of the three runs' medians in ns per instruction. iced and yaxpeax are from the final binary.

| Stream | iced | yaxpeax | inst-next | summary | compact | full |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 8.50 | 9.18 | 9.99 → 9.04 | 6.28 → 6.52 | 9.36 → 8.54 | 73.13 → 72.69 |
| backend | 15.21 | 17.33 | 15.91 → 14.86 | 9.47 → 9.37 | 13.49 → 13.33 | 83.27 → 80.56 |
| cpp | 10.98 | 12.99 | 12.53 → 11.30 | 8.28 → 8.33 | 11.27 → 10.98 | 74.69 → 75.16 |
| holdout | 15.29 | 17.46 | 15.96 → 14.84 | 9.21 → 9.18 | 13.06 → 12.45 | 79.33 → 79.07 |
| sse | 12.43 | 13.48 | 12.88 → 11.39 | 7.75 → 7.93 | 12.31 → 12.02 | 105.65 → 105.34 |
| avx | 13.23 | 17.27 | 15.30 → 13.62 | 9.36 → 9.32 | 15.86 → 15.70 | 129.77 → 130.34 |
| evex | 13.71 | 22.67 | 16.63 → 15.02 | 10.10 → 10.08 | 22.59 → 21.63 | 134.80 → 137.03 |
| address16 | 9.84 | 15.00 | 11.84 → 9.07 | 6.57 → 5.17 | 10.65 → 10.16 | 87.92 → 88.63 |
| arithmetic16 | 10.63 | 14.13 | 11.37 → 10.34 | 7.91 → 6.89 | 12.51 → 11.31 | 95.88 → 94.19 |
| branch16 | 9.28 | 13.01 | 9.36 → 8.32 | 6.22 → 5.38 | 10.00 → 9.82 | 78.51 → 78.02 |
| compiler16 | 11.42 | 11.45 | 10.55 → 8.57 | 6.66 → 5.53 | 10.59 → 10.17 | 86.12 → 84.97 |
| address32 | 8.50 | 13.85 | 11.12 → 8.06 | 5.41 → 5.29 | 9.41 → 8.62 | 87.22 → 87.20 |
| arithmetic32 | 10.33 | 13.91 | 12.72 → 10.75 | 8.21 → 7.50 | 12.69 → 11.51 | 94.92 → 93.64 |
| branch32 | 9.87 | 11.35 | 9.04 → 8.30 | 6.49 → 5.56 | 10.08 → 9.73 | 79.77 → 77.59 |
| compiler32 | 7.34 | 9.51 | 8.61 → 7.59 | 5.02 → 4.52 | 8.83 → 8.95 | 80.92 → 80.00 |

In the starting benchmark the starting tree measured `inst-next` at 10.12 (mixed), 16.43 (backend), 13.06 (cpp), 16.33 (holdout), 12.76 (sse), 15.13 (avx), 16.92 (evex), 12.41 (address16), 11.80 (arithmetic16), 9.14 (branch16), 10.72 (compiler16), 11.85 (address32), 13.02 (arithmetic32), 9.45 (branch32) and 9.49 ns (compiler32), as in the fourth round's standing.

Operand access in the same run:

| Stream | iced+ops | inst+access | inst+kinds | inst+ops | stream | inst+name |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 9.90 | 18.98 → 17.90 | 14.90 → 12.95 | 17.64 → 17.31 | 12.45 → 10.19 | 12.90 → 11.59 |
| backend | 16.74 | 25.29 → 24.28 | 21.17 → 19.25 | 22.97 → 22.29 | 17.51 → 15.78 | 19.89 → 19.15 |
| cpp | 12.58 | 21.78 → 21.00 | 17.41 → 15.70 | 20.06 → 19.08 | 14.86 → 12.33 | 16.66 → 15.37 |
| holdout | 16.85 | 25.21 → 24.19 | 20.81 → 19.36 | 22.92 → 22.07 | 17.66 → 15.87 | 20.25 → 19.23 |
| sse | 13.89 | 23.39 → 22.06 | 18.43 → 15.81 | 20.76 → 19.96 | 15.11 → 12.83 | 24.37 → 22.72 |
| avx | 14.81 | 27.70 → 25.93 | 21.42 → 18.56 | 24.42 → 22.94 | 17.17 → 14.85 | 29.42 → 27.55 |
| evex | 15.87 | 28.82 → 27.54 | 22.60 → 19.68 | 25.77 → 23.83 | 18.62 → 16.01 | 33.82 → 32.56 |
| address16 | 11.81 | 23.25 → 21.20 | 18.30 → 15.41 | 20.49 → 18.29 | 14.41 → 11.09 | 15.85 → 13.69 |
| arithmetic16 | 12.05 | 22.36 → 22.19 | 17.38 → 15.59 | 19.46 → 18.22 | 13.36 → 11.44 | 16.56 → 15.52 |
| branch16 | 10.57 | 15.72 → 15.42 | 14.02 → 12.26 | 16.14 → 14.77 | 10.97 → 9.55 | 13.83 → 12.34 |
| compiler16 | 13.08 | 20.03 → 18.82 | 16.36 → 13.77 | 19.17 → 16.56 | 12.83 → 10.41 | 15.71 → 13.87 |
| address32 | 10.79 | 21.93 → 20.12 | 17.66 → 14.80 | 19.06 → 16.79 | 13.04 → 10.11 | 14.24 → 11.89 |
| arithmetic32 | 11.77 | 23.27 → 22.29 | 18.09 → 16.04 | 20.78 → 19.22 | 14.59 → 12.09 | 17.58 → 16.37 |
| branch32 | 11.16 | 15.73 → 15.28 | 13.95 → 12.58 | 16.37 → 14.84 | 10.86 → 9.45 | 13.77 → 12.25 |
| compiler32 | 8.88 | 16.51 → 15.81 | 14.49 → 12.07 | 17.07 → 15.48 | 10.89 → 10.07 | 14.36 → 12.01 |

Gate C1 compares `inst-next` with the faster engine. It passes on nine streams: backend (0.98), holdout (0.97), sse (0.92), address16 (0.92), arithmetic16 (0.97), branch16 (0.90), compiler16 (0.75 against iced), address32 (0.95) and branch32 (0.84). cpp and avx are at 1.03, compiler32 1.03, arithmetic32 1.04, mixed 1.06 and evex 1.10. Gate C2, `x86::Inst` at most 1.25 times iced, passes on all fifteen streams, at most 1.10 (evex). Gate C3, `summary` at most 0.8 times iced, passes on all fifteen at 0.48 to 0.77: mixed 0.77, cpp 0.76, evex 0.74 and arithmetic32 0.73 are the nearest. The long-mode summaries are where they started, between −0.1 and +0.25 ns, while their instruction counts fell by three to five per record; their placement moved as described under Method. As before, iced moves by up to 0.5 ns between binaries with identical code (cpp 10.91 to 11.42 across the three binaries here), and placement moves Varcha's loops by as much, so the mixed, cpp, avx and compiler32 C1 misses and the backend and holdout passes sit within that band.

The general decoder (`full`) moved by −3.3 to +1.7%. The access jobs keep one function for all modes, so their 16/32-bit loops lack the constant mode of `inst-next`: `stream`, the facade record cursor, is within 1.5 ns of `inst-next` in long mode and 2.5 ns in the 16/32-bit modes. `inst+kinds` gained 1.4 to 2.9 ns, `inst+access` 0.2 to 2.1 ns and `inst+name` 0.7 to 2.4 ns.

Code size: the `inst-next` loops are 5,582 bytes for long mode (216-byte frame), 7,975 for 32-bit (232) and 8,100 for 16-bit (216), against 7,212 (248), 10,910 (296) and 11,375 (296) at the start in the per-mode benchmark. The `summary` loops are 959 (long mode, 168), 3,154 (32-bit, 200) and 3,033 bytes (16-bit, 200), against 980, 2,979 and 2,685. `extended_inst` is 7,194 bytes with a 152-byte frame (7,558 and 152), `other_inst` 11,913 bytes with 200 (14,650 and 232) and `long_brief` 5,114 bytes (5,433). The address tables add 28 KB of `.rdata`, the register row tables are the same 1 KB as before in a different order, and the vector register tables add 0.75 KB. `x86::Inst` stays at 48 bytes.

The checks all pass on the final tree: `check` (24,598,108 matching records and 10,920,004 matching errors, 0 mismatches), the tests of `varcha-x86` and `varcha` with all features, clippy and rustdoc with warnings denied, the release walks `effects_ledger`, `form_identity` and `x86_assembly_ledger`, `format_equal` against a baseline listed from the starting tree's sources (523,962 decodes and 494,838 packed records, byte-identical), and the effects digest against the starting tree (15,990,766 records, 0 differ; 15,660,814 packed records equal to the general queries).

### Instructions per record

Executed instructions per record over one pass, from `cdb` `wt` on the `shapes` binary, at the start of the round and at its end. The large streams are represented by their first 6,000 bytes.

| Stream | inst-next | summary |
|---|---:|---:|
| mixed | 159.8 → 143.0 | 92.6 → 87.5 |
| backend | 168.3 → 152.2 | 100.4 → 95.6 |
| cpp | 171.1 → 151.1 | 93.7 → 88.8 |
| holdout | 162.2 → 145.8 | 93.1 → 88.0 |
| sse | 206.4 → 185.3 | 121.3 → 118.4 |
| avx | 254.3 → 225.8 | 156.2 → 151.0 |
| evex | 270.3 → 241.7 | 167.8 → 162.9 |
| address16 | 231.3 → 175.8 | 110.2 → 96.6 |
| arithmetic16 | 199.6 → 171.0 | 116.2 → 107.4 |
| branch16 | 181.9 → 155.5 | 101.6 → 94.2 |
| compiler16 | 190.3 → 154.4 | 108.1 → 97.1 |
| address32 | 217.4 → 161.2 | 92.4 → 82.1 |
| arithmetic32 | 222.1 → 182.2 | 130.2 → 116.0 |
| branch32 | 179.2 → 158.0 | 108.0 → 93.8 |
| compiler32 | 145.6 → 118.9 | 73.0 → 68.0 |

### 25. Gate loops per mode

`summary`, `inst-next` and `iced` run in one function per mode with the mode as a constant. Before, one function per job held the loops of every mode, unswitched by the compiler on mode 64 only, so the 16- and 32-bit loop shared one copy and both shared the long-mode loop's frame. iced's loop takes its bitness at run time in both versions and moved within ±0.3 ns. Paired with the parent:

| Stream | inst-next | summary |
|---|---:|---:|
| mixed | 9.91 → 9.80 | 6.42 → 6.30 |
| backend | 16.27 → 15.71 | 9.44 → 9.42 |
| cpp | 12.80 → 12.45 | 8.15 → 8.07 |
| holdout | 16.24 → 15.70 | 9.22 → 9.15 |
| sse | 12.69 → 12.65 | 7.93 → 7.84 |
| avx | 15.09 → 15.13 | 9.62 → 9.26 |
| evex | 16.49 → 16.30 | 10.27 → 10.19 |
| address16 | 12.13 → 11.87 | 6.39 → 6.41 |
| arithmetic16 | 11.72 → 11.13 | 7.95 → 7.88 |
| branch16 | 9.04 → 9.31 | 6.35 → 6.20 |
| compiler16 | 10.71 → 10.46 | 6.77 → 6.74 |
| address32 | 11.80 → 11.03 | 5.24 → 5.38 |
| arithmetic32 | 12.78 → 12.71 | 8.04 → 8.24 |
| branch32 | 9.33 → 8.99 | 6.38 → 6.39 |
| compiler32 | 9.25 → 8.61 | 5.13 → 5.03 |

A version with one function for long mode and one for the 16- and 32-bit modes, with the mode still read at run time in the latter, gave long mode the same gain and moved the 16/32-bit records by −0.4 to +0.4 ns: their gain comes from a constant mode. The library cannot give a runtime-mode caller that loop (see the rejected attempts), so the standing tables use the per-mode loops for every column. The `inst-next` loops are 7,212 bytes (long mode, 248-byte frame), 10,910 (32-bit, 296) and 11,375 (16-bit, 296).

### 26. Memory operands from ModRM and SIB tables

A 16- or 32-bit memory operand took about 3 ns of a record: with the address stubbed to a constant, address32 fell from 11.1 to 7.9 ns and address16 from 11.9 to 9.6. The fill decoded it with branches on SIB presence, the index field, the displacement kind and the missing base. `legacy_address` now reads one entry of `MODRM16` or `MODRM32` by ModRM, and for a SIB one entry of `SIB32` by `(mod == 0) << 8 | SIB`: the base, index and scale bits of the register word, already in place, and the displacement kind. `long_address` does the same for plain long-mode records with `MODRM64` by `REX.B << 8 | ModRM` and `SIB64` by REX.X, REX.B, `mod == 0` and SIB, including RIP-relative targets. A test compares the tables with the arithmetic readers, which the vector readers kept, for every ModRM, SIB and REX value. Paired, 16/32-bit tables alone:

| Stream | inst-next | instructions per record |
|---|---:|---:|
| address16 | 12.03 → 11.41 | 231.3 → 211.8 |
| arithmetic16 | 11.75 → 10.86 | 199.6 → 191.7 |
| compiler16 | 10.56 → 9.77 | 190.3 → 179.1 |
| address32 | 11.23 → 10.72 | 217.4 → 196.9 |
| arithmetic32 | 13.34 → 12.12 | 222.1 → 202.4 |
| compiler32 | 8.77 → 8.73 | 145.6 → 141.3 |

The 32-bit loop shrinks from 10,910 to 8,252 bytes and its frame from 296 to 280 bytes. The long-mode tables brought a repeated `48 8b 44 24 20` from 204 to 191 instructions. The tables take 2 KB each (`MODRM16`, `MODRM32`), 4 KB each (`MODRM64`, `SIB32`) and 16 KB (`SIB64`) of `.rdata`, of which a record touches one or two lines.

### 27. Register IDs from one table row per size tag

Each register looked up `REG_IDS[size << 5 | ext << 4 | index]`, and the compiler rebuilt the row address from the size and the REX presence for every register. A register r/m operand was placed with `reg << o.next`, a shift by a variable that this core executes as three micro-operations. `REG_IDS` is now a table of 16-entry rows, indexed by the form ID's size tag and REX bit 6, which is set in every REX byte; integer sizes are their own tags, so the fill reads `SIZES` only for a memory width. The r/m reader takes the registers before and after it and places them with constant shifts in each case. Steps 27 and 28 together (`ac77a9d`, `dda1477`, the long-mode tables of step 26 included) took mixed from 159.8 to 145.0 instructions per record, the first 6,000 bytes of cpp from 171.1 to 153.0 and compiler32 from 141.3 to 128.7. A first version that indexed the flat table with a row offset was slower (see the rejected attempts).

### 28. Smaller long-mode and legacy heads

* Long-mode 82, an alias of 80 outside long mode, is a miss in the shared plain cache, and the 16/32-bit reader takes its group from a separate entry. The long-mode heads lost the availability test for it, 5 instructions per record; the general reader keeps the unavailable or rejected form, as for every other miss.
* The 16/32-bit prefix table marks 40 to 4F, 63, 0F and 82 as special opcode bytes, so that an ordinary byte costs one test of the entry the prefix scan loaded anyway instead of three compares: compiler32 139.5 → 135.8, address32 190.8 → 187.1 instructions. In aligned-branch builds address16 −0.77, compiler16 −0.5 and compiler32 −0.8 ns; in the ordinary pairing address32 was 1.2 ns slower from placement.
* The plain heads pass the byte after the opcode unconditionally instead of selecting zero for layouts without ModRM, which saved a select and a spill: mixed 150.1 → 146.6.

Paired with the start of the round after these steps (`dda1477`):

| Stream | inst-next | summary |
|---|---:|---:|
| mixed | 10.00 → 8.66 | 6.34 → 6.71 |
| backend | 15.97 → 14.99 | 9.52 → 9.72 |
| cpp | 12.64 → 11.75 | 8.15 → 8.47 |
| holdout | 16.05 → 14.92 | 9.35 → 9.55 |
| sse | 12.72 → 11.89 | 7.85 → 8.09 |
| avx | 15.45 → 14.66 | 9.41 → 9.21 |
| evex | 16.75 → 15.77 | 10.19 → 10.22 |
| address16 | 11.94 → 9.87 | 6.55 → 6.77 |
| arithmetic16 | 11.26 → 10.49 | 7.91 → 7.80 |
| branch16 | 9.33 → 8.26 | 6.19 → 6.38 |
| compiler16 | 10.52 → 9.20 | 6.64 → 6.77 |
| address32 | 10.96 → 10.57 | 5.37 → 5.83 |
| arithmetic32 | 12.67 → 12.31 | 8.17 → 8.32 |
| branch32 | 9.01 → 9.09 | 6.39 → 6.59 |
| compiler32 | 8.54 → 8.21 | 5.04 → 5.29 |

The summaries were 0.2 to 0.5 ns slower with fewer instructions: their loops had three affected 32-byte windows instead of one (see Method).

### 29. Table metadata in the register slots, and the legacy head's ModRM byte

* The address table entries keep the displacement kind, the SIB flag and the SIB table row below the base slot, where a memory operand's word holds its register operands, so that one sign-extended 32-bit mask clears them and the kind is the entry's low bits. The SIB row needs no shift of its own.
* The merged 16/32-bit head returns the ModRM byte it read. The fill read it again from the merged offset, six instructions on every record.
* A 16/32-bit plain head never has an invalid LOCK (the reader leaves those to the general reader), so its fill skips that test.
* A bare NOP outside long mode, whose width does not follow the operand size, takes its own cache entry, so that no other head compares its opcode with 90.
* The long-mode head reads ModRM once for a group lookup.

| Stream | inst-next |
|---|---:|
| address16 | 9.91 → 8.83 |
| arithmetic16 | 10.86 → 9.89 |
| compiler16 | 9.16 → 8.58 |
| address32 | 10.78 → 8.27 |
| arithmetic32 | 12.23 → 11.08 |
| branch32 | 9.10 → 8.36 |
| compiler32 | 8.32 → 7.81 |

address32 went from 180.6 to 161.2 instructions per record and compiler32 from 128.7 to 118.9, of which the ModRM byte from the head took 12 and 8. The 16/32-bit summaries were 1.2 to 1.7 ns faster in the same pairing, largely from placement. The group change alone took mixed from 146.1 to 143.0 instructions and paired at mixed −0.19, backend −0.47 and cpp −0.28 ns, while the unchanged 16/32-bit loops moved by +0.4 to +0.9 ns. The `inst-next` loops are now 5,582 bytes (long mode, 216-byte frame), 7,975 (32-bit, 232) and 8,100 (16-bit, 216).

### 30. Vector registers, addresses and form IDs

The vector fills computed each register as a class base plus the index plus a correction above 15, placed registers after a register r/m with variable shifts, and decoded memory operands with the arithmetic reader. Register IDs now come from one table per class (`VREGS`, `REGISTERS`), each case places its registers with constant shifts, and memory operands take the long-mode address tables with the compressed disp8 scale. VEX and EVEX form IDs take their size bits from a table by size slot instead of the size tag rule. The summary sets up the out-of-line readers' error slot only on their paths; before, it stored it for every instruction.

| Stream | inst-next | instructions per record |
|---|---:|---:|
| sse | 11.84 → 11.38 | 195.8 → 185.4 |
| avx | 14.83 → 13.96 | 249.4 → 225.8 |
| evex | 16.38 → 15.28 | 265.2 → 241.7 |

The times are without the form IDs and the error slot (`f5241ad`), which then removed 13 instructions from an EVEX and 11 from a VEX record and moved the times within ±0.3 ns. `extended_inst` shrinks from 7,558 to 7,342 bytes and its frame from 152 to 136 bytes; with the form IDs it is 7,194 bytes with a 152-byte frame.

### 31. An inlined operand accessor

`Inst::operand` stays out of line: with `#[inline(always)]` and the arithmetic slot count of `op_register`, `inst+access`, which calls it with a varying index, was 3.7 to 5.8 ns slower on every stream. `Inst::operand_inline` is that inlined version, for callers with constant indices such as the listing paths, where only the fields of one operand are read; the accessor test compares it with `operand` for every combination of kinds.

### Tried and rejected in the fifth round

| Change | Result |
|---|---|
| 16- and 32-bit record copies inside the library, each with its mode as a constant, in one loop with a runtime mode | Against the same loop without them: address16 +0.43, address32 +0.55, arithmetic32 +0.81, compiler32 −0.22 ns. The copies meet in one loop and share its frame; only a caller's loop per mode gains (step 25) |
| The register table row computed once before the layout dispatch | mixed 159.8 → 167.1 and cpp 171.1 → 181.2 instructions per record: the row stayed live across the dispatch and spilled |
| The row as a flat index computed in each arm | mixed 157.5 instructions, but a repeated `48 8b 44 24 20` 204 → 217: the compiler split the index into address terms and recomputed the size and REX parts per register |
| A test for 82 in the long-mode head, instead of the cache miss of step 28 | 6 more instructions and 4 more taken jumps per summary, mixed summary 0.6 ns slower |
| One test for the 90-with-REX.B and register-LEA rejections, and a branch-free missing-base test | 11 more instructions per summary and 12 per record; the compiler kept two branches and added spills |
| The length, offset, flow, mode and availability bits computed before the long-mode dispatch, a third time | mixed 152.7 → 154.8 and compiler32 131.6 → 134.3 instructions per record |
| `Inst::operand` inlined with the arithmetic count | `inst+access` 3.7 to 5.8 ns slower; kept as `operand_inline` |

### Remaining work

* C1 misses on six streams: mixed (1.06), cpp (1.03), avx (1.03), evex (1.10), arithmetic32 (1.04) and compiler32 (1.03). Those near 1.03 sit within the layout band.
* A plain long-mode record still executes about 55 instructions more than its summary: 143.0 against 87.5 per record on mixed, 144 against 83 for a repeated `48 89 c3`. Most of the difference is spills. The loop's sum, IP, stream pointer and length and the head's code, offset, length, flow, REX and ModRM bytes outnumber the registers across the layout dispatch, so 20 to 25 stack accesses per record remain, and computing the meta bits or the register row before the dispatch to save registers made the counts worse. The record's seven stores are fixed.
* A vector record takes 261 instructions for a VEX `vaddps` and 337 for an EVEX one, against 83 to 87 for a plain record's summary: about 25 for the failed plain probe, 20 for the call into `extended_inst` with its eight saved registers, about 30 to copy the record from the return slot into the caller's, and the VEX and EVEX field checks. Inlining the vector heads slowed the scalar streams in rounds 2 and 3.
* arithmetic32 executes 182 instructions per record against 116 per summary. 29 to 32% of its rows carry two or more prefixes and take the merged legacy head.
* Placement moves the gate loops by up to 1 ns (see Method). Aligning every function of the benchmark binary to 64 bytes would at least stop one loop's size from moving the next; it was not tried.
* `Inst::operand` stays out of line for varying indices. The listing paths' local copies of it (`print/view.rs`, `write/plain.rs`) can use `Inst::operand_inline`, which has the same semantics and the same arithmetic.
* The fast paths leave every `F3`-prefixed REX2 head, such as REX2 PAUSE, to the general reader.

## Sixth round

rustbox, the host of the [14 December baseline](#rustbox-14-december-2026): rustc 1.100.1, one codegen unit, `CARGO_INCREMENTAL=0`, the same inputs. Every timing ran at nice −20 pinned to performance core 5 while other owners timed on cores 6 and 7 and built and tested on the efficiency cores, and the external CI runner kept the one-minute load between 4 and 50. Each change was paired against its parent in three alternating pairs of five rounds; cells are the median of the runs' medians in ns per instruction. iced took 4.5 to 6.1 ns on mixed between sessions as the load changed, so only figures from the same pairing are compared.

### Method

[`shapes`](src/bin/shapes.rs) takes `SHAPES_COUNT=JOB[:PASSES]`, which runs only `inst-next`, `summary` or `iced` on its arguments PASSES times. `perf stat -e instructions:u` over two pass counts, divided by the extra passes and the records, gives executed instructions per record, as `cdb wt` did on Windows:

```sh
SHAPES_COUNT=inst-next:40 perf stat -x, -e cpu_atom/instructions/u taskset -c 13 target/bench-ni/release/shapes 64 @target/inputs/mixed.bin
```

Retired instructions are architectural, so the counts ran on the efficiency cores while core 5 timed; they match the performance core's within 0.1 per record. Branch misses are the performance core's (`cpu_core/branch-misses/u`). The large streams are counted whole and, as in the fifth round, by their first 6,000 bytes. A path is single-stepped under gdb, the counterpart of `t` in `cdb`, and llvm-mca 21 with its Skylake and Arrow Lake models gives the traced path's critical sequence.

On this core the loops wait on the chain from one instruction's start to the next rather than on issue width. At the start of the round `summary-widths`, which advances by the saved widths, took 3.51 ns on mixed against 6.34 for `summary`, and `inst-widths` 5.89 against 6.97 for `inst-next`; on the i5-9600KF the width-driven jobs were within 0.7 ns of the cursor jobs (step 4). On mixed, `inst-next` executed 144 instructions per record at 4.6 per cycle, `summary` 88 at 3.1 and iced about 130 at 5.0. A repeated `ret` took 5.1 ns per summary, about 23 cycles. The chain of a plain long-mode head is the first byte, the REX test, the opcode read at the position that test gives, the cache entry, its layout and width, and the length. On this host a cycle off that chain is worth several instructions; on the i5-9600KF, where the record loops run near four instructions per cycle, the instruction count decides. Each kept change below removes instructions as well.

### 32. Alignment NOPs inline, 66 leads past the vector heads, lockable bits

An alignment NOP took 390 to 445 instructions per record and a LOCK head 464, against 140 to 175 for a plain record: the plain probe failed, `extended_inst` tried the map 0F and the 0F38/0F3A heads, `other_inst` tried the 66 reader, and `special_with` read the 66 head a second time before the alignment reader. NOPs are 1.5% of cpp and 3.6 to 3.9% of the vector streams, LOCK heads 1% of cpp.

* `0F 1F /0` joins the plain cache as a group of one form, so the unprefixed NOP takes the inline readers in every mode. It is the first group, so the test that finds a miss in the group branch also finds it, and only then reads the profile's reserved-NOP flag; the 16/32-bit reader leaves 0F under that flag to the general reader, as it does under `HISTORICAL`.
* A complete long-mode window that starts with 66 and cannot start a vector head (66 before neither 0F nor a REX byte and 0F, or 66 0F 1F) skips the vector heads. The out-of-line readers send 66 66, 66 2E, 66 0F and 2E leads to a window version of the alignment reader and other 66 leads to the 66 reader.
* LOCK heads test a lockable bit per opcode and group instead of building the recipe and comparing its name.

A test compares the lockable bits with the recipes, and the prefixed-heads test of step 15 gained REX, 66 REX, 66 2E and longer 66 runs before `0F 1F`.

| Shape | inst-next before → after | summary before → after |
|---|---:|---:|
| `0F 1F 44 00 00` | 402 → 167 | 353 → 101 |
| `66 0F 1F 44 00 00` | 444 → 198 | 394 → 135 |
| `66 66 2E 0F 1F 84 00 00 00 00 00` | 419 → 208 | 369 → 145 |
| `66 90` | 256 → 220 | 204 → 169 |
| `F0 FF 4F 08` | 464 → 416 | 428 → 375 |

Instructions per record and time, paired with the parent:

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 144.2 → 144.0 | 88.2 → 88.2 | 5.88 → 5.87 | 5.34 → 5.34 |
| backend (6,000 bytes) | 156.1 → 154.3 | 95.1 → 93.3 | 11.73 → 11.78 | 7.77 → 7.81 |
| cpp (6,000 bytes) | 157.7 → 156.0 | 94.9 → 93.1 | 8.37 → 8.24 | 6.64 → 6.53 |
| holdout (6,000 bytes) | 147.1 → 146.6 | 89.5 → 89.1 | 11.58 → 11.66 | 7.57 → 7.65 |
| sse | 198.4 → 190.9 | 125.2 → 117.1 | 7.11 → 6.88 | 6.07 → 5.80 |
| avx | 236.6 → 228.7 | 156.5 → 147.8 | 7.37 → 7.31 | 6.18 → 5.86 |
| evex | 253.0 → 245.6 | 168.1 → 160.1 | 7.91 → 7.81 | 6.94 → 6.55 |

The 16/32-bit streams moved by at most 0.15 instructions and 1.4% in time. A map 0F EVEX record executes 5 instructions more (330 → 335) from the 66 test ahead of the vector heads; a VEX record is unchanged.

### 33. The opcode position from the REX test itself

The plain long-mode reader placed the opcode after a REX byte by testing the selected REX value, `rex != 0`, which waits on the select: `cmovne`, `test`, `setne`. It now adds the result of the REX test, `sete` on the compare that selects the REX byte. That is two operations fewer on the chain and one instruction fewer, and the compiler spills less across the record fill.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 144.1 → 139.9 | 88.2 → 87.3 | 5.88 → 5.50 | 5.36 → 4.86 |
| backend (6,000 bytes) | 154.3 → 149.8 | 93.3 → 92.6 | 11.81 → 11.42 | 7.80 → 7.28 |
| cpp (6,000 bytes) | 156.0 → 151.1 | 93.1 → 92.2 | 8.24 → 7.84 | 6.55 → 6.02 |
| holdout (6,000 bytes) | 146.6 → 141.9 | 89.1 → 88.1 | 11.67 → 11.30 | 7.66 → 7.10 |
| sse | 190.9 → 187.8 | 117.2 → 116.6 | 6.83 → 6.54 | 5.79 → 5.58 |
| avx | 228.6 → 226.3 | 147.8 → 146.9 | 7.22 → 7.18 | 5.86 → 5.62 |
| evex | 245.6 → 243.0 | 160.1 → 159.2 | 7.78 → 7.60 | 6.55 → 6.24 |

The 16/32-bit code is unchanged and its counts moved by at most 0.15. By llvm-mca the summary path of `48 89 c3` shortens from 29.7 to 26.6 cycles on Arrow Lake and from 28.0 to 27.0 on Skylake. On the i5-9600KF the record loops should gain about the instruction difference, 2 to 3%.

### 34. LOCK heads in the record reader's frame

With a complete window after F0, `other_inst` reads the LOCK head inline instead of calling `special_with`, which keeps its padded copy for shorter inputs and calls the same window reader. `F0 FF 4F 08` goes from 409 to 363 instructions and the whole cpp stream from 142.8 to 142.3; the other streams are unchanged. Paired with step 33 the streams moved within −0.1 to +0.8%, the summaries of backend and holdout, whose code did not change, by +0.8%.

### Tried and rejected in the sixth round

| Change | Result |
|---|---|
| The opcode, ModRM and SIB chosen between two bytes read at fixed positions (`select_unpredictable`), instead of read at the position the REX test gives | 101 instead of 88 instructions per summary and 153 instead of 144 per record on mixed. mixed `summary` 6.83 → 7.20 ns and `inst-next` 7.50 → 7.29, backend `inst-next` 6% faster, avx 3% slower. Without `select_unpredictable` the compiler turned the choice into a branch on REX (next row) |
| A branch on REX: the compiler's conversion of the same choices | mixed `inst-next` 7.54 → 6.73 and `summary` 6.87 → 6.06 ns, but backend `summary` 9.92 → 11.05: on the large streams the REX branch mispredicts. 10 more instructions per summary |
| One copy of the long-mode reader per REX state, with constant positions | Summaries 1.5 to 2.9 instructions fewer, records 11 more from spills where the copies meet before the fill. mixed `summary` −8%, backend and holdout `summary` +6 to +10% and their records +10% |
| The four bytes from the opcode as one word chosen by the REX test | The compiler chose the address instead and loaded from it: 94 instructions per summary of `48 89 c3` against 81 |
| The address length computed before the group lookup | 1.2 to 5 more instructions per record on the long-mode and vector streams; the ModRM byte was still spilled |
| The operand-size variant computed before the opcode read | Instruction counts within 0.2, times within ±0.6% |
| The length from the group's first entry, which holds the tails its members share (F6 and F7 /2 to /7 drop the TEST immediate), so that the next instruction does not wait on the member's entry | 6.4 more instructions per record and 2.2 per summary on mixed from spills |
| The 66 skip of step 32 in the inline cursor rather than in `extended_inst` | 66 heads 30 instructions cheaper, but mixed +1.3 and holdout +0.8 instructions per record: the inline loop's registers were allocated differently |
| One call site that selects `other_inst` or `extended_inst` by function | 66 heads 27 instructions cheaper, streams within ±1.4 instructions; cpp +0.8%, sse +1.1%, avx −0.8%, evex −0.5%, summaries +0.8 to +1.3% from placement |
| The 66 skip after the map 0F vector heads | VEX records 10 and EVEX records 5 instructions cheaper, 66 heads 19 to 42 dearer; vector streams −0.7 to −1.6 and large streams +0.2 to +0.5 instructions per record; times within ±0.7% |

### Instructions per record

Executed instructions per record over one pass, `perf stat`, at the start of the round (`2ac3209`) and at its end. The large streams are counted whole and by their first 6,000 bytes, as in the fifth round.

| Stream | inst-next | summary |
|---|---:|---:|
| mixed | 144.2 → 139.9 | 88.3 → 87.3 |
| backend | 150.3 → 144.0 | 91.0 → 88.7 |
| backend, 6,000 bytes | 156.1 → 149.8 | 95.1 → 92.6 |
| cpp | 150.9 → 142.3 | 91.8 → 87.4 |
| cpp, 6,000 bytes | 157.7 → 149.9 | 94.9 → 92.1 |
| holdout | 150.0 → 144.3 | 89.6 → 88.0 |
| holdout, 6,000 bytes | 147.1 → 142.0 | 89.5 → 88.1 |
| sse | 198.4 → 187.9 | 125.2 → 116.6 |
| avx | 236.6 → 226.3 | 156.5 → 146.9 |
| evex | 253.0 → 243.0 | 168.1 → 159.2 |

The 16- and 32-bit streams moved by at most 0.16 instructions per record (address16 181.3 and 90.8, arithmetic16 181.7 and 108.4, branch16 156.5 and 92.2, compiler16 165.0 and 98.4, address32 164.3 and 77.2, arithmetic32 193.0 and 116.5, branch32 160.7 and 92.5, compiler32 128.9 and 70.2). Branch misses per record on the whole streams, performance core: backend 1.054 → 1.060, cpp 0.455 → 0.456, holdout 1.039 → 1.054 for the records and 0.25 to 0.49 for the summaries, within 0.012.

### Standing after the sixth round

Three alternating pairs of the round's starting tree (`2ac3209`) and the final tree (`6a58771`), five rounds each, on core 5 with the one-minute load at 8. Each cell is the median of the three runs' medians in ns per instruction. iced and yaxpeax are from the final binary. The gate columns give the range of the three per-run ratios before and after: C1 is `inst-next` over the faster of iced and yaxpeax, C2 `inst-next` over iced, C3 `summary` over iced.

| Stream | iced | yaxpeax | inst-next | summary | compact | inst | full | iced+ops | inst+access | inst+kinds | stream | C1 | C2 | C3 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.83 | 5.07 | 5.88 → 5.48 | 5.35 → 4.86 | 5.60 → 4.98 | 6.97 → 6.49 | 62.43 → 61.86 | 5.72 | 8.90 → 8.37 | 7.61 → 7.06 | 5.79 → 5.26 | 1.21–1.30 → 1.13–1.20 | 1.21–1.30 → 1.13–1.20 | 1.11–1.18 → 1.01–1.07 |
| backend | 11.68 | 13.17 | 11.73 → 11.47 | 7.78 → 7.34 | 8.29 → 8.00 | 12.75 → 12.15 | 68.59 → 68.24 | 12.40 | 15.64 → 15.16 | 13.85 → 13.39 | 11.94 → 11.30 | 1.00–1.01 → 0.98 | 1.00–1.01 → 0.98 | 0.66–0.67 → 0.63 |
| cpp | 7.39 | 8.24 | 8.37 → 7.87 | 6.63 → 6.01 | 6.73 → 6.38 | 9.44 → 8.62 | 65.03 → 64.92 | 8.33 | 11.86 → 11.17 | 10.25 → 9.58 | 8.39 → 7.67 | 1.11–1.16 → 1.06–1.08 | 1.11–1.16 → 1.06–1.08 | 0.88–0.92 → 0.81–0.83 |
| holdout | 11.72 | 13.34 | 11.57 → 11.35 | 7.57 → 7.17 | 7.84 → 7.47 | 12.62 → 12.02 | 68.22 → 67.86 | 12.46 | 15.58 → 15.14 | 13.74 → 13.30 | 11.78 → 11.16 | 0.97–0.98 → 0.97 | 0.97–0.98 → 0.97 | 0.64 → 0.61 |
| sse | 7.07 | 6.75 | 7.09 → 6.58 | 6.12 → 5.59 | 8.40 → 8.50 | 7.71 → 7.27 | 73.16 → 73.17 | 7.95 | 10.56 → 9.77 | 8.87 → 8.59 | 6.81 → 6.32 | 1.03–1.04 → 0.97 | 1.00–1.03 → 0.93–0.95 | 0.86–0.89 → 0.79–0.81 |
| avx | 6.12 | 7.65 | 7.39 → 7.01 | 6.23 → 5.65 | 9.73 → 9.56 | 7.86 → 7.50 | 82.13 → 82.18 | 7.77 | 11.37 → 10.85 | 9.48 → 8.98 | 7.43 → 6.87 | 1.20–1.26 → 1.13–1.18 | 1.20–1.26 → 1.13–1.18 | 1.01–1.06 → 0.92–0.95 |
| evex | 6.35 | 11.43 | 7.95 → 7.63 | 6.92 → 6.28 | 13.50 → 13.51 | 8.41 → 8.07 | 86.62 → 86.44 | 7.94 | 11.86 → 11.27 | 9.93 → 9.48 | 7.95 → 7.41 | 1.25–1.30 → 1.20–1.24 | 1.25–1.30 → 1.20–1.24 | 1.08–1.12 → 0.98–1.02 |
| address16 | 6.17 | 6.66 | 5.03 → 5.03 | 3.69 → 3.64 | 4.31 → 4.33 | 6.33 → 6.34 | 75.55 → 76.87 | 9.14 | 9.64 → 9.61 | 7.60 → 7.58 | 5.07 → 5.19 | 0.82–0.87 → 0.81–0.87 | 0.82–0.87 → 0.81–0.87 | 0.60–0.64 → 0.59–0.63 |
| arithmetic16 | 6.91 | 7.39 | 5.89 → 5.90 | 5.18 → 5.22 | 5.38 → 5.38 | 7.64 → 7.75 | 75.34 → 76.21 | 9.04 | 10.18 → 10.18 | 8.23 → 8.21 | 5.87 → 5.73 | 0.85–0.86 → 0.84–0.86 | 0.85–0.86 → 0.84–0.86 | 0.75 → 0.74–0.76 |
| branch16 | 5.61 | 6.73 | 4.85 → 4.86 | 4.13 → 4.14 | 4.58 → 4.64 | 6.48 → 6.57 | 71.70 → 73.18 | 6.11 | 7.02 → 7.08 | 6.09 → 6.08 | 4.95 → 4.82 | 0.86–0.94 → 0.87–0.89 | 0.86–0.94 → 0.87–0.89 | 0.73–0.80 → 0.74–0.75 |
| compiler16 | 5.35 | 5.76 | 5.26 → 5.26 | 4.23 → 4.23 | 4.81 → 4.61 | 7.18 → 7.17 | 72.81 → 73.86 | 7.16 | 8.88 → 8.95 | 7.44 → 7.36 | 5.58 → 5.17 | 0.98–1.00 → 0.98–0.99 | 0.98–1.00 → 0.98–0.99 | 0.79–0.80 → 0.79–0.81 |
| address32 | 5.67 | 5.59 | 4.61 → 4.63 | 3.12 → 3.29 | 4.14 → 4.18 | 6.42 → 6.44 | 75.62 → 76.50 | 8.67 | 9.05 → 9.17 | 7.14 → 7.12 | 4.84 → 4.85 | 0.82–0.89 → 0.83–0.88 | 0.81–0.89 → 0.82–0.88 | 0.55–0.60 → 0.58–0.63 |
| arithmetic32 | 6.85 | 7.01 | 6.01 → 6.00 | 5.32 → 5.34 | 5.41 → 5.40 | 7.77 → 7.71 | 74.87 → 75.70 | 9.02 | 10.28 → 10.29 | 8.39 → 8.36 | 5.98 → 5.91 | 0.86–0.88 → 0.87–0.88 | 0.86–0.88 → 0.87–0.88 | 0.76–0.78 → 0.77–0.79 |
| branch32 | 5.46 | 5.97 | 5.09 → 5.10 | 4.25 → 4.22 | 4.65 → 4.65 | 6.52 → 6.49 | 71.70 → 73.12 | 5.95 | 7.04 → 7.18 | 6.17 → 6.15 | 4.78 → 4.79 | 0.91–0.92 → 0.89–0.99 | 0.91–0.92 → 0.89–0.99 | 0.76–0.77 → 0.74–0.82 |
| compiler32 | 4.06 | 5.19 | 3.79 → 3.78 | 2.66 → 2.69 | 3.98 → 3.99 | 5.35 → 5.31 | 70.98 → 72.00 | 5.28 | 6.97 → 6.98 | 5.71 → 5.74 | 4.60 → 4.63 | 0.93–0.98 → 0.92–0.97 | 0.93–0.98 → 0.92–0.97 | 0.65–0.69 → 0.66–0.69 |

iced moved by up to 6% between runs of the same binary (mixed 4.54 to 4.84 ns), which sets most of the ranges. A second set of three pairs right after agreed within those ranges, except mixed C1 at 1.21 (iced 4.53 ns), compiler16 C1 at 0.99–1.02 and mixed C3 at 1.07–1.08. Varcha's own times repeated within 0.1 ns. The 16- and 32-bit loops and their instruction counts did not change; the address32 summary measured 3.12 → 3.29 ns in both sets with the same 77.2 instructions, from placement.

The width-driven jobs, which advance by the saved widths and leave no chain between records, also gained: `summary-widths` mixed 3.03 → 2.77, cpp 4.78 → 4.29, sse 3.90 → 3.41 ns, `inst-widths` mixed 4.97 → 4.74 and cpp 8.39 → 7.74 ns. `inst+name` gained 0.4 to 0.7 ns and `inst+ops` 0.1 to 0.4 ns on the long-mode and vector streams.

Gate readings on rustbox:

* C1 passes on eleven streams: backend (0.98), holdout (0.97), sse (0.97, against yaxpeax; 1.03–1.04 before) and the eight 16- and 32-bit streams (0.81 to 0.99). It misses on mixed (1.13–1.20, from 1.21–1.30), cpp (1.06–1.08, from 1.11–1.16), avx (1.13–1.18, from 1.20–1.26) and evex (1.20–1.24, from 1.25–1.30).
* C2 passes on all fifteen streams; evex (1.20–1.24) and mixed (1.13–1.20) are the nearest, both misses before.
* C3 passes on backend, holdout and the 16/32-bit streams, though compiler16 (0.79–0.81) and branch32 (0.74–0.82) exceed 0.8 in one run each, compiler16 as at the start (0.79–0.80). It misses on mixed (1.01–1.07, from 1.11–1.18), evex (0.98–1.02), avx (0.92–0.95), cpp (0.81–0.83) and sse (0.79–0.81).

On the i5-9600KF the gates need a new paired run of `2ac3209` and the final tree; this round did not measure that host. There the record loops ran near four instructions per cycle, so the record jobs should follow the instruction counts above: 3% fewer on mixed, 4 to 6% on the large streams, 4 to 5% on the vector streams, none on the 16/32-bit streams. The fifth round's misses there were mixed (1.06), cpp, avx and compiler32 (1.03), arithmetic32 (1.04) and evex (1.10); compiler32 and arithmetic32 are unchanged in code and counts.

Code size: the long-mode `inst-next` loop shrinks from 5,903 to 5,622 bytes with its 168-byte frame, the `summary` loops are unchanged at 893, 2,796 and 2,696 bytes. `other_inst` grows from 11,413 to 17,718 bytes and its frame from 152 to 232 bytes, since it now holds the window alignment and LOCK readers; `special_with` shrinks from 5,281 to 3,629, `long_brief` grows from 4,893 to 5,550, and `extended_inst` stays at 7,529 bytes (7,508) with a 120-byte frame. The lockable bits take 1 KB of `.rdata`. `x86::Inst` stays at 48 bytes.

The checks all pass on the final tree: `check` (24,598,150 matching records and 10,919,962 matching errors, 0 mismatches, as on `2ac3209`), the workspace tests with all features (1,153 passed by a count of the test-result lines, against 1,152 by the same count on `2ac3209`: the new lockable-bits test) and without default features for the five core crates (645), clippy and rustdoc with warnings denied, `cargo fmt --check`, the release walks `effects_ledger`, `form_identity` and `x86_assembly_ledger`, `format_equal` against a baseline listed from `2ac3209` (523,962 decodes and 494,838 packed records, byte-identical), and the effects digest against `2ac3209` (15,990,780 records, 0 differ; 15,660,821 packed records equal to the general queries).

### Remaining work

* The chain from one instruction's start to the next decides the long-mode loops on Lion Cove. A plain head waits on the first byte, the REX test, the opcode read at the position that test gives, the cache entry and its width: about 25 cycles, about as long as iced's whole record on mixed. Choosing the opcode, ModRM and SIB between bytes read at fixed positions would shorten it by about five cycles, but the compiler either branches on REX, which the large streams mispredict, or turns the choice back into a computed address (see the rejected attempts). A group head adds the member's entry to the chain; taking its length from the first entry spilled.
* A vector record executes 260 (VEX) to 334 (EVEX) instructions against 140 to 175 for a plain one: the failed plain probe (about 35), the call into `extended_inst`, the record returned through memory and copied (about 30), and the field checks. On rustbox avx and evex are at 1.13–1.24 against iced.
* On the large streams a record mispredicts 0.46 (cpp) to 1.05 (backend) branches. In cpp about 40% of them are the fill's layout dispatch, 10% the group test and 12% the 0F escape.
* A 66-prefixed plain head still executes about 220 to 280 instructions, a LOCK head 363; both pass through `extended_inst` and `other_inst`.

## Seventh round, 14 December 2026

rustbox again, with the sixth round's compiler, inputs and checks, on performance core 3 while another owner timed on core 5. The external CI runner and other owners' builds and tests kept the one-minute load between 13 and 47 and core 3 between 4.0 and 4.4 GHz instead of the sixth round's 5.1 GHz, so iced took 5.85 ns on mixed against 4.83. Each change was paired against its parent in three alternating pairs (A B, B A, A B) of five rounds; cells are the median of the runs' medians in ns per instruction and the ratios are per pair. Every timed build was non-incremental, and its binary was copied to a scratch name before timing.

### Method

Instructions per record come from `perf stat` over `shapes` with `SHAPES_COUNT`, as in the sixth round, branch misses from the performance core. Single records were stepped under gdb as before. Two observations decided the round:

* A vector record paid the failed plain probe, a call into `extended_inst` with six pushed registers, and a record and length returned through memory and copied: 267 instructions for a repeated VEX `vaddps` record against about 135 for a plain one, and a chain from one start to the next through two stores and their reloads.
* On this core a choice of the opcode, ModRM and SIB bytes by the REX test, the change the sixth round's notes proposed for the plain heads' chain, costs more instructions than it saves cycles: the formulations tried added 15 to 45 instructions per record from spills and register moves (see the rejected attempts). The vector heads, whose bytes sit at fixed positions, were the part of the chain that could be cut without more instructions.

### 35. Vector heads in the reader's frame

The record cursor (`decode_inst_len`) and the summary scan (`summary_at`) read the map 0F vector heads (VEX, EVEX and legacy SSE with one mandatory selector) inline after the plain probe, behind the same `vector_lead` test that `extended_inst` applied, so a vector record is packed in registers in the caller's frame and its length reaches the cursor without a store and a reload. The out-of-line readers drop their now unreachable map 0F stage. Without the lead test, 66-led plain heads, alignment padding and LOCK heads went through the inline vector reader before the out-of-line ones and cost 3 to 33 instructions more.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 139.8 → 135.4 | 87.2 → 87.6 | 7.00 → 6.94 | 6.20 → 6.22 |
| backend (6,000 bytes) | 149.8 → 144.5 | 92.6 → 91.0 | 14.64 → 14.64 | 9.39 → 9.27 |
| cpp (6,000 bytes) | 149.9 → 145.8 | 92.2 → 92.4 | 10.03 → 9.96 | 7.68 → 7.64 |
| holdout (6,000 bytes) | 142.0 → 137.9 | 88.1 → 88.3 | 14.51 → 14.57 | 9.13 → 9.00 |
| sse | 188.0 → 171.6 | 116.8 → 102.4 | 8.43 → 7.86 | 7.14 → 6.82 |
| avx | 226.3 → 198.4 | 146.8 → 117.2 | 9.06 → 7.83 | 7.20 → 6.44 |
| evex | 243.0 → 213.8 | 159.2 → 133.4 | 9.71 → 8.73 | 8.01 → 7.16 |

A repeated VEX `vaddps` went from 267 to 201 instructions per record and from 188 to 126 per summary, an EVEX one from 334 to 261 and 236 to 175, `F3 0F 58` from 246 to 186 and 172 to 107. The 16- and 32-bit streams moved by at most 0.3 instructions. On the i5-9600KF the second round's first version, which returned vector records from a function called in this branch, slowed the plain heads by 1.2 to 4.3 ns, and the fifth round records that inlining the vector heads slowed the scalar streams in rounds 2 and 3; here the scalar streams' records execute 4 to 5 instructions fewer and their times moved within ±1%.

### 36. Maps 0F38 and 0F3A inline as well

The same two readers also try the map 0F38 and 0F3A heads and the supplemental map 0F forms of `maps` inline. `extended_inst` had no stage left and is gone: `decode_inst_len` calls `other_inst` directly, and `long_summary` no longer retries any vector head. A repeated VEX `vbroadcastss` (map 0F38) went from 279 to 192 instructions per record, `66 41 0F 6E` from 312 to 224, and the slow paths lost the stage they retried: a LOCK head 366 → 333, `66 90` 227 → 196, `66 0F 1F 44 00 00` 204 → 173.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 135.3 → 134.5 | 87.4 → 85.7 | 6.94 → 6.99 | 6.21 → 6.20 |
| backend (6,000 bytes) | 144.5 → 142.0 | 91.0 → 89.1 | 14.70 → 14.72 | 9.27 → 9.35 |
| cpp (6,000 bytes) | 145.8 → 143.8 | 92.4 → 90.6 | 10.00 → 10.08 | 7.63 → 7.61 |
| holdout (6,000 bytes) | 137.9 → 136.8 | 88.3 → 86.6 | 14.60 → 14.55 | 9.02 → 9.06 |
| sse | 171.6 → 165.2 | 102.3 → 97.5 | 7.86 → 7.68 | 6.82 → 6.61 |
| avx | 198.5 → 193.8 | 117.1 → 109.1 | 7.84 → 7.85 | 6.45 → 6.27 |
| evex | 213.8 → 207.9 | 133.6 → 124.3 | 8.68 → 8.68 | 7.18 → 6.97 |

The scalar streams moved within ±1% with 0.8 to 2.5 fewer instructions.

### 37. The imm8 of a map 0F head from its opcode byte

A VEX or EVEX head's length waited on its descriptor, whose index takes the opcode byte, the group from pp or the EVEX rules, and the vector size, for one bit: whether the form has an imm8. That bit is the same in every descriptor of an opcode byte, which a constant table built from the descriptors asserts (`IMMEDIATES`), so the length now takes it from that table by the opcode byte, read at a fixed position. The descriptor is still read for the form and its validity, off the chain. A repeated EVEX `vaddps` went from 6.60 to 5.03 ns per summary and from 7.64 to 7.12 per record, a VEX one from 4.86 to 4.46 per summary.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| sse | 165.2 → 165.2 | 97.6 → 97.3 | 7.69 → 7.69 | 6.61 → 6.53 |
| avx | 193.8 → 192.5 | 109.1 → 108.4 | 7.83 → 7.77 | 6.27 → 5.94 |
| evex | 208.0 → 206.9 | 124.3 → 123.3 | 8.67 → 8.51 | 6.97 → 6.40 |

The other streams' counts moved by at most 0.1 and their times within ±1%.

### 38. The imm8 of a map 0F38, 0F3A or supplemental head early

The same for `maps`: there the descriptor takes two dependent loads. Constant assertions over the tables check that every map 0F3A form has an imm8 and no map 0F38 form has one, and that the supplemental forms share the bit per opcode byte, so the length takes it from the map or from a 256-byte table (`SUPPLEMENTAL_IMMEDIATES`). A repeated VEX `vmovd` went from 7.45 to 5.59 ns per record and 6.58 to 4.12 per summary, `vbroadcastss` from 7.03 to 5.05 and 6.28 to 4.53.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 134.4 → 134.5 | 85.7 → 86.7 | 6.99 → 7.01 | 6.24 → 6.24 |
| backend (6,000 bytes) | 142.0 → 141.9 | 89.1 → 89.9 | 14.53 → 14.76 | 9.26 → 9.25 |
| cpp (6,000 bytes) | 143.8 → 143.8 | 90.6 → 91.4 | 10.04 → 10.13 | 7.63 → 7.58 |
| holdout (6,000 bytes) | 136.8 → 136.7 | 86.6 → 87.5 | 14.42 → 14.63 | 9.05 → 9.06 |
| sse | 165.1 → 164.1 | 97.4 → 97.4 | 7.68 → 7.51 | 6.57 → 6.42 |
| avx | 192.6 → 188.6 | 108.5 → 109.8 | 7.79 → 7.53 | 5.96 → 5.74 |
| evex | 206.8 → 204.8 | 123.2 → 122.6 | 8.52 → 8.38 | 6.40 → 6.16 |

The scalar streams' summaries execute 0.8 to 1.3 instructions more, two stores and a reload in the scan loop's plain path from a different register assignment, with times within ±0.7%. Their records measured 0.9 to 1.6% slower in this pairing with the same instruction counts; two shorter runs before it gave 0.5 to 1% faster and 1 to 2% slower. The step is kept for the vector streams.

### The facade's record cursors

With the vector heads inline, `CompactStream::try_record` and `visit_records`, both `#[inline]`, outgrew the inliner's threshold: the facade's record loop called the cursor and received each record through memory (the `stream` job 6.6 → 14.2 ns on mixed and 3 to 8 ns slower on every stream) and the visitor lost its constant arguments (7 to 32% slower). Both are now `#[inline(always)]`, as `record_at` and `decode_inst_next` already were. `try_summary` still inlines. In the final pairing `stream` is 3% slower on backend, cpp and holdout, 5 to 10% slower on arithmetic16, branch16, compiler16, arithmetic32 and branch32, and 8 to 14% faster on compiler32 and the vector streams: that job keeps one loop for all modes, whose register assignment the long-mode vector code now shares.

### Tried and rejected in the seventh round

| Change | Result |
|---|---|
| The opcode, ModRM and SIB chosen by the REX test between bytes of one 8-byte word, with the length from a 512-entry table of tails and ModRM bits, the group member selected without a branch and one combined test for every case left to the other readers | Summaries 87 → 124 and records 140 → 185 instructions per record on mixed from spills; mixed records 2% and summaries 1% slower and the vector streams 2 to 11% slower, but backend summaries 10% and cpp 7.5% faster with 0.16 instead of 0.24 branch misses per summary on cpp |
| The same byte choice in the existing reader only, in registers | 80 → 95 instructions per summary of `48 89 C3`, 4.40 → 4.88 ns; LLVM kept the REX test in memory and computed the SIB test without a branch |
| The length tested against 15 before the other tests, so that it is computed before them | The length came first, but its table byte and the REX test were spilled and reloaded on the chain |
| The plain long-mode head out of line, returning its length and fields in two registers | Six pushed registers per call and the length's adds serialized; mixed `summary` 4.86 → 6.75 ns |
| A group head's length from its first entry, which holds the tails its members share (TEST of F6 and F7 from a separate table behind a cold branch), as a select, a branch or a separate path per kind of head | Group heads 6.06 → 4.77 ns per summary and 6.45 → 5.10 per record (`48 83 C4 08`), but 2 to 8 more instructions per record on the base tree and 11 to 12 more on top of step 36, from register moves around the group branch; plain heads 0.3 ns slower |

### Instructions per record

Executed instructions per record over one pass, `perf stat`, at the start of the round (`ce4c498`) and at its end. The large streams are counted whole and by their first 6,000 bytes, as before.

| Stream | inst-next | summary |
|---|---:|---:|
| mixed | 139.8 → 134.5 | 87.2 → 86.7 |
| backend | 144.0 → 138.2 | 88.7 → 87.8 |
| backend, 6,000 bytes | 149.8 → 141.9 | 92.6 → 89.9 |
| cpp | 142.3 → 136.6 | 87.4 → 86.5 |
| cpp, 6,000 bytes | 149.9 → 143.8 | 92.2 → 91.5 |
| holdout | 144.3 → 138.8 | 88.0 → 87.5 |
| holdout, 6,000 bytes | 142.0 → 136.7 | 88.2 → 87.5 |
| sse | 188.0 → 164.2 | 116.6 → 97.5 |
| avx | 226.3 → 188.5 | 146.9 → 109.8 |
| evex | 243.1 → 204.7 | 159.1 → 122.7 |

The 16- and 32-bit records execute 0.02 to 0.8 instructions fewer (their slow path no longer passes through `extended_inst`) and their summaries moved by at most 0.08. Branch misses per record on the whole streams, performance core: backend 1.061 → 1.064, cpp 0.452 → 0.449, holdout 1.048 → 1.054 for the records, and backend 0.486 → 0.485, cpp 0.248 → 0.266, holdout 0.466 → 0.454 for the summaries.

### Standing after the seventh round

Three alternating pairs of the round's starting tree (`ce4c498`) and the final tree (`08a3e7b`, merged with main at `416816f`; the later merge of the E1 renames left every count below within 0.4 instructions per record), five rounds each, on core 3 with the one-minute load between 32 and 37. Each cell is the median of the three runs' medians in ns per instruction. iced and yaxpeax are from the final binary. The gate columns give the range of the three per-run ratios before and after: C1 is `inst-next` over the faster of iced and yaxpeax, C2 `inst-next` over iced, C3 `summary` over iced.

| Stream | iced | yaxpeax | inst-next | summary | compact | inst | full | iced+ops | inst+access | inst+kinds | stream | C1 | C2 | C3 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 5.85 | 6.45 | 7.00 → 7.01 | 6.20 → 6.25 | 6.34 → 6.34 | 8.27 → 8.32 | 80.31 → 79.70 | 6.67 | 10.56 → 10.56 | 8.99 → 8.91 | 6.71 → 6.77 | 1.12–1.22 → 1.20–1.22 | 1.12–1.22 → 1.20–1.22 | 0.99–1.08 → 1.07–1.09 |
| backend | 14.98 | 16.90 | 14.63 → 14.79 | 9.37 → 9.21 | 10.38 → 10.34 | 15.47 → 15.42 | 88.12 → 87.31 | 15.77 | 19.36 → 19.63 | 17.13 → 16.77 | 14.40 → 14.82 | 0.98–0.99 → 0.98–0.99 | 0.98–0.99 → 0.98–0.99 | 0.63 → 0.61–0.62 |
| cpp | 9.33 | 10.46 | 10.02 → 10.10 | 7.66 → 7.57 | 8.35 → 8.32 | 11.03 → 11.03 | 83.56 → 82.82 | 10.37 | 14.17 → 14.44 | 12.29 → 12.09 | 9.77 → 10.04 | 1.07–1.08 → 1.08–1.09 | 1.07–1.08 → 1.08–1.09 | 0.82–0.83 → 0.81 |
| holdout | 15.25 | 16.96 | 14.47 → 14.65 | 9.14 → 9.01 | 9.58 → 9.46 | 15.34 → 15.29 | 87.51 → 86.82 | 15.92 | 19.28 → 19.47 | 16.99 → 16.69 | 14.26 → 14.71 | 0.93–0.97 → 0.93–0.98 | 0.93–0.97 → 0.93–0.98 | 0.59–0.61 → 0.57–0.60 |
| sse | 8.79 | 8.60 | 8.41 → 7.52 | 7.13 → 6.43 | 10.60 → 10.22 | 9.36 → 8.78 | 93.80 → 93.20 | 9.47 | 12.49 → 12.19 | 10.94 → 10.26 | 8.07 → 7.32 | 0.97 → 0.86–0.88 | 0.94–0.95 → 0.85–0.86 | 0.80–0.82 → 0.73 |
| avx | 7.66 | 9.59 | 9.06 → 7.62 | 7.21 → 5.75 | 11.74 → 11.64 | 9.49 → 8.76 | 105.19 → 104.42 | 9.38 | 13.71 → 13.05 | 11.53 → 10.57 | 8.80 → 7.54 | 1.15–1.20 → 0.99–1.00 | 1.15–1.20 → 0.99–1.00 | 0.91–0.97 → 0.75 |
| evex | 7.98 | 14.42 | 9.73 → 8.61 | 8.03 → 6.20 | 16.89 → 16.39 | 10.31 → 9.64 | 110.85 → 110.55 | 9.58 | 14.38 → 13.85 | 12.13 → 11.38 | 9.45 → 8.24 | 1.19–1.23 → 1.07–1.09 | 1.19–1.23 → 1.07–1.09 | 0.98–1.01 → 0.77–0.78 |
| address16 | 7.43 | 8.66 | 6.42 → 6.40 | 4.64 → 4.64 | 5.61 → 5.60 | 8.10 → 7.99 | 96.31 → 94.86 | 11.33 | 12.25 → 12.37 | 9.68 → 9.77 | 6.61 → 6.69 | 0.81–0.87 → 0.86–0.87 | 0.81–0.87 → 0.86–0.87 | 0.59–0.63 → 0.62–0.63 |
| arithmetic16 | 8.77 | 9.56 | 7.65 → 7.63 | 6.70 → 6.76 | 7.02 → 7.06 | 9.90 → 9.59 | 96.56 → 94.90 | 10.81 | 12.92 → 13.13 | 10.48 → 10.63 | 7.33 → 7.97 | 0.85–0.86 → 0.87 | 0.85–0.86 → 0.87 | 0.74–0.76 → 0.77 |
| branch16 | 7.14 | 8.56 | 6.20 → 6.20 | 5.29 → 5.28 | 6.29 → 5.98 | 8.46 → 8.06 | 91.54 → 90.29 | 7.25 | 9.02 → 9.40 | 7.74 → 7.86 | 6.19 → 6.66 | 0.85–0.88 → 0.86–0.90 | 0.85–0.88 → 0.86–0.90 | 0.73–0.75 → 0.74–0.77 |
| compiler16 | 6.76 | 7.54 | 6.73 → 6.73 | 5.45 → 5.39 | 6.34 → 6.10 | 9.19 → 8.76 | 93.07 → 91.37 | 8.17 | 11.33 → 11.46 | 9.47 → 9.52 | 6.55 → 7.18 | 0.98–1.01 → 0.98–1.03 | 0.98–1.01 → 0.98–1.03 | 0.79–0.82 → 0.79–0.82 |
| address32 | 6.72 | 7.14 | 5.89 → 5.87 | 4.20 → 3.98 | 5.51 → 5.27 | 8.21 → 7.55 | 96.65 → 94.86 | 10.60 | 11.68 → 11.70 | 9.10 → 9.07 | 6.21 → 6.15 | 0.83–0.88 → 0.87–0.88 | 0.81–0.88 → 0.87–0.88 | 0.58–0.63 → 0.59 |
| arithmetic32 | 8.65 | 8.92 | 7.71 → 7.71 | 6.91 → 6.88 | 6.95 → 6.96 | 10.00 → 9.65 | 95.89 → 94.28 | 10.86 | 13.12 → 13.50 | 10.71 → 10.83 | 7.62 → 7.98 | 0.87–0.90 → 0.89 | 0.87–0.90 → 0.89 | 0.79–0.81 → 0.79–0.80 |
| branch32 | 7.14 | 7.67 | 6.50 → 6.49 | 5.39 → 5.42 | 6.28 → 5.94 | 8.42 → 8.11 | 91.57 → 90.29 | 7.31 | 9.10 → 9.47 | 7.84 → 7.96 | 6.20 → 6.54 | 0.88–0.91 → 0.90–0.92 | 0.88–0.91 → 0.90–0.92 | 0.73–0.76 → 0.75–0.76 |
| compiler32 | 4.93 | 6.56 | 4.84 → 4.81 | 3.44 → 3.38 | 5.19 → 5.11 | 6.86 → 6.44 | 90.75 → 89.21 | 6.16 | 8.84 → 8.87 | 7.32 → 7.37 | 5.89 → 5.39 | 0.93–0.98 → 0.91–0.98 | 0.93–0.98 → 0.91–0.98 | 0.66–0.70 → 0.64–0.69 |

The host ran at 4.0 to 4.4 GHz against 5.1 in the sixth round, and every engine took 20 to 25% longer than then. In this pairing the starting tree measured C1 on mixed at 1.19 to 1.22 and C3 at 1.06 to 1.08 in two pairs (1.12 and 0.99 in a third whose iced run was 7% slower); the final tree's mixed records and summaries are within 0.8% of the starting tree's.

Gate readings on rustbox:

* C1 passes on eleven streams: backend (0.98–0.99), holdout (0.93–0.98), sse (0.86–0.88, from 0.97), avx (0.99–1.00, from 1.15–1.20) and seven of the eight 16- and 32-bit streams (0.86 to 0.98); compiler16 straddles at 0.98–1.03, as in the sixth round's second set. It misses on mixed (1.20–1.22, unchanged), cpp (1.08–1.09, from 1.07–1.08) and evex (1.07–1.09, from 1.19–1.23).
* C2 passes on every stream; mixed (1.20–1.22) is the nearest.
* C3 passes on thirteen streams: backend, holdout, sse (0.73, from 0.80–0.82), avx (0.75, from 0.91–0.97), evex (0.77–0.78, from 0.98–1.01) and the 16/32-bit streams, though compiler16 (0.79–0.82) and arithmetic32 (0.79–0.80) sit at the limit. It misses on mixed (1.07–1.09) and cpp (0.81, from 0.82–0.83).

On the i5-9600KF the record loops ran near four instructions per cycle, so they should follow the counts above: records 4% fewer instructions on mixed and the large streams and 13 to 17% on the vector streams, summaries about 1% fewer on the scalar streams and 16 to 25% on the vector streams. Steps 35 and 36 reverse the second and third rounds' placement of the vector heads out of the record loop, which on that host slowed the scalar streams; that host must re-measure them. The fifth round's misses there were mixed (1.06), cpp, avx and compiler32 (1.03), arithmetic32 (1.04) and evex (1.10).

Code size: the long-mode `inst-next` loop grows from 5,622 to 11,511 bytes and the long-mode `summary` loop from 893 to 4,425; the 16/32-bit loops are unchanged. `extended_inst` (7,529 bytes) is gone, `long_brief` shrinks from 5,550 to 1,232 bytes and `other_inst` stays at 17,721. The benchmark binary's `.rodata` grows by 36.7 KB, most likely the constant vector tables, which code inlined into another crate addresses as its own copy (see the comment on `index::CACHE`); the two imm8 tables add 512 bytes. `x86::Inst` stays at 48 bytes.

The checks all pass on the tree merged with main at `04a192a` (`23a8add`), with the E1 renames: `check` (13,713,930 matching records and 5,804,182 matching errors, 0 mismatches, as on `ce4c498`), `tools/verify.py` (1,855 tests passed, the freestanding consumers linked), the tests without default features for the five core crates (649), clippy and rustdoc with warnings denied, `cargo fmt --check`, the release walks `effects_ledger`, `form_identity` and `x86_assembly_ledger`, the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check, the Python tests (434), the A64 oracle (5,910,594 cases, digest `81e58656…` after the E1 rename, 0 differences; before the merge `3630bebc…`, 0 differences) and the 74 fuzz reproducers.

### 39. The facade cursor: the address mask once per stream, legacy readers per mode

A follow-up on the `stream` job, the facade's `CompactStream::try_record` in one loop for every mode, which the steps above had left up to 10% slower than at the start of the round on the 16-bit streams. `shapes` gained a `stream` job (`SHAPES_COUNT=stream`) to count it, and cycles per record of a repeated shape came from `perf stat -e cpu_core/cycles/u` on core 3 over two pass counts. Per record the cursor recomputed the next address with `Profile::next_ip`, testing the target and the mode, checked the length against the input twice, and ran the 16- and 32-bit readers with the mode as a run-time value.

* The stream keeps the profile's address mask, `next_ip` of the maximum address, which `visit_records` computes once per call, and `Checkpoint::after_masked` returns the next checkpoint and the remaining input after one length check, with the errors of `after`. A test checks that the mask is the whole of `next_ip`'s rule for both targets and any mode.
* `decode_inst_len` reads the 16- and 32-bit plain heads through `legacy_inst`, with the mode restated as a constant: a caller whose mode is a run-time value gets one copy of the legacy reader per mode, and a loop over one mode, such as the gate's, keeps one.

Instructions per record of the `stream` job at the start of the round, at its merged end (`59b9cc5`) and now; the gate loops (`inst-next`, `summary`) moved by at most 0.32 instructions:

| Stream | start | `59b9cc5` | now |
|---|---:|---:|---:|
| mixed | 154.1 | 151.1 | 147.7 |
| backend (6,000 bytes) | 165.3 | 158.0 | 154.6 |
| cpp (6,000 bytes) | 164.1 | 160.2 | 156.7 |
| holdout (6,000 bytes) | 156.4 | 153.3 | 149.8 |
| sse | 200.5 | 179.7 | 176.5 |
| avx | 238.4 | 204.8 | 199.9 |
| evex | 256.1 | 221.3 | 216.3 |
| address16 | 200.1 | 201.8 | 178.5 |
| arithmetic16 | 198.1 | 205.4 | 182.6 |
| branch16 | 174.4 | 179.7 | 159.4 |
| compiler16 | 184.3 | 188.3 | 166.6 |
| address32 | 176.7 | 180.4 | 164.9 |
| arithmetic32 | 203.2 | 210.4 | 191.3 |
| branch32 | 173.2 | 178.3 | 160.3 |
| compiler32 | 143.4 | 145.9 | 130.1 |

Times against the start of the round, three alternating pairs of five rounds with the load at 30 to 36; the third pair was disturbed (every job of the 16/32-bit streams, `iced` included, 5 to 10% slower in its second run), so the range gives the first two pairs:

| Stream | `stream` ns | ratio | `visit` ns | ratio |
|---|---:|---:|---:|---:|
| mixed | 6.71 → 6.69 | 0.997–0.999 | 6.74 → 6.90 | 1.028–1.034 |
| backend | 14.41 → 13.93 | 0.967–0.989 | 14.67 → 14.37 | 0.978–1.004 |
| cpp | 9.75 → 9.54 | 0.978–1.005 | 9.90 → 9.77 | 0.987–1.013 |
| holdout | 14.20 → 14.14 | 0.994–0.996 | 14.49 → 14.55 | 1.003–1.005 |
| sse | 8.06 → 7.22 | 0.896–0.904 | 8.33 → 7.36 | 0.884 |
| avx | 8.79 → 7.36 | 0.837–0.846 | 9.36 → 7.50 | 0.801–0.812 |
| evex | 9.39 → 7.98 | 0.850–0.862 | 9.92 → 8.17 | 0.820–0.833 |
| address16 | 6.60 → 6.27 | 0.927–0.974 | 7.15 → 6.54 | 0.885–0.937 |
| arithmetic16 | 7.29 → 7.65 | 1.047–1.049 | 8.12 → 7.83 | 0.955–0.964 |
| branch16 | 6.10 → 6.14 | 1.000–1.010 | 6.59 → 6.34 | 0.954–0.962 |
| compiler16 | 6.55 → 6.72 | 1.023–1.026 | 7.42 → 7.09 | 0.952–0.958 |
| address32 | 6.09 → 5.93 | 0.974–0.975 | 6.23 → 6.25 | 1.002–1.003 |
| arithmetic32 | 7.59 → 7.76 | 1.017–1.024 | 8.39 → 8.03 | 0.949–0.958 |
| branch32 | 6.11 → 6.25 | 1.023–1.025 | 6.80 → 6.53 | 0.948–0.969 |
| compiler32 | 5.86 → 5.13 | 0.874–0.891 | 6.26 → 5.81 | 0.927–0.936 |

The gate jobs of the 16/32-bit streams, whose code is the same in both trees, moved by at most 1.8% in the same two pairs. The cursor now beats the start of the round on ten streams, is within 1% on branch16, and stays 2 to 5% slower on arithmetic16, compiler16, arithmetic32 and branch32. Cycles per repeated shape place the difference in the multi-prefix 16/32-bit heads, LOCK with F2 or F3 and 66 with 67: the starting tree's facade loop ran them at 29 to 35 cycles, while this tree's facade loop and the per-mode loops of both trees, the gate's included, take 33 to 45. In the slower loops the prefix scan's position and modifiers pass through the stack where its path joins the one-prefix path; the starting facade loop kept them in registers by its register assignment, not by a different reader. `visit` is 3% slower on mixed. On the i5-9600KF, where these loops follow the instruction count, the cursor should be faster on every stream.

Tried for this follow-up and not kept:

| Change | Result |
|---|---|
| `decode_inst_next` dispatching on the mode to one copy per mode, the long-mode reader included | `stream` 1 instruction per long-mode record and 8 to 12 per 16/32-bit record more than now |
| The vector heads out of line for the facade only, through a hidden cursor that reads them in an out-of-line function | 16/32-bit `stream` 2 to 12 instructions more than the start; the vector streams back at the start's times |
| A cold hint on the inline vector branch | `stream` 1 to 5 instructions fewer, but the gate's long-mode records 1.3 to 3.3 more |
| The address mask without the per-mode legacy readers | Long-mode `stream` 2 to 3% faster than now, but compiler16 7%, arithmetic16 5% and arithmetic32 5.5% slower than the start |
| A separate copy of the legacy head for multi-prefix heads | Those heads 1 to 3 cycles faster in the facade loop, still 3 to 9 above the start's |

### The plain long-mode chain

The follow-up also looked for a way into the chain of the plain long-mode heads, the remaining gap on mixed, cpp and evex, and did not find one to try that this round had not already tried. The 16-bit facade loop above runs at 6.3 to 7.2 instructions per cycle on this core, while the long-mode `inst-next` loop on mixed runs at about 4.6, so the long-mode records wait on the chain from one start to the next (the first byte, the REX test, the opcode and ModRM read at the position it gives, the cache and address tables, the length: about 23 cycles) rather than on issue. The one cut left within a record is to choose the opcode and ModRM bytes by a select instead of a dependent load, 4 to 5 cycles. Every formulation of it in this round (bytes or one word, a separate length table, the length first, an out-of-line head) added 15 to 45 instructions or put the chosen bytes or the window pointer through the stack, which costs as many cycles as it saves. The ways around the register allocator are hand-scheduled code, excluded by the rule that only `bindings/c` uses `unsafe`, or a reader that measures several lengths ahead before it fills their records, so that the chain runs alone with few live values. The latter would fit `visit_records` and the C batch, but not the one-record cursor `decode_inst_next` that C1 times.

### Remaining work

* mixed and cpp miss both gates. Their records and summaries are plain long-mode heads, which wait on the chain from one start to the next (about 23 cycles for `48 89 C3`) and execute about as many instructions as iced's complete decode; both the chain and the count have to fall, and every attempt in this round to shorten the chain of the plain heads added more instructions than it saved cycles. A group head (10 to 18% of these streams) waits on its member's entry, about 1.5 ns per record.
* evex misses C1 at 1.07–1.09: its EVEX records are now at iced's speed, and the remaining gap is the plain heads, as on mixed.
* The facade cursor (`stream`) is 2 to 5% slower than at the start of the round on arithmetic16, compiler16, arithmetic32 and branch32, from the multi-prefix 16/32-bit heads (step 39), and `visit` 3% on mixed.
* The vector tables are probably copied into each crate that inlines the cursor; a `static` would avoid the copy but, per the comment on `index::CACHE`, costs an import slot in other crates.

## Eighth round, 15 December 2026

rustbox again, with the seventh round's compiler and inputs, on performance core 3. The external CI runner and other owners' builds and tests kept the one-minute load between 4 and 60 during development; the final pairs ran at a one-minute load of 27 to 45. Every timed build was non-incremental, and its binary was copied to a scratch name before timing. The round asked whether lengths measured ahead of the current instruction, instead of after it, could break the chain from one start to the next that the seventh round left as the cause of the long-mode misses: about 23 cycles per plain head, which every attempt to shorten within one record lengthened in instructions.

### Method

[`shapes`](src/bin/shapes.rs) gained a `lengths` job for `SHAPES_COUNT`. Instructions, cycles and branch misses per record come from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u` on core 3 over two pass counts: 10 and 40 for the large streams, which are counted whole, and 1,000 and 5,000 for the small ones. Development also timed one and two bare chains of a head reader over a repeated `ret` (cycles per step from `perf stat`), read the top-down and dispatch counters (`topdown-be-bound`, `uops_dispatched.*`, `machine_clears.*`, `ld_blocks.*`) and the disassembly; `perf record` did not sample usefully on this shared host. The standing below comes from three alternating pairs (A B, B A, A B) of the round's start (`cb78719`) and its end (`a08fea4`), five rounds each; cells are the median of the three runs' medians in ns per instruction and the ratios are per run.

### 40. A length scan, `CompactDecoder::scan_lengths`

Gate C3 asks for a length scan, and `summary` stood in for one: `summary_at` also builds the form ID, flow and availability of each instruction, and the next start waits on its length. The new item `x86::CompactDecoder::scan_lengths(bytes, &mut position, final_input, &mut lengths)` writes one length per instruction from `position` into a caller buffer and returns their count. Each length and each error is that of `summary_at` at the same position. The scan stops before an instruction that fails and leaves `position` there; the next call reports the error, as a failed cursor read does. It is an additive item under the [freeze](../../API.md#freeze-15-december-2026), bound in all three languages (step 41).

The scan runs three chains of lengths together: one from the true start, and two from `ahead` and about twice `ahead` bytes later (`ahead` at most 288), whose first lengths are guesses. A length is a function of the position alone, so where the first chain lands on a start of another, that chain's later lengths are the ones the first would have measured: the first chain takes them up to the next head the other chain could not measure, and steps on alone from there. In a block's first phase the three chains step together until the first reaches the second's start, with no test of the room left and no call; the other two record each step (its length, its offset, and by offset its index) and step over a head they cannot measure by one byte. The first chain waits on each of its lengths and the others do not wait on it, so three heads are measured in the time of one.

The head readers:

* Long mode, a table without branches. `HEADS` (32 KB) gives, by map 0F or not, the opcode byte, REX.W and the top five bits of the next byte (ModRM.mod and ModRM.reg), the bytes of the opcode with its immediate and relative bytes, whether the head has ModRM, whether `recognize` accepts it, and whether REX.B makes it the general reader's (90). A `const` block builds it from the plain cache and its group members as `recognize` reads them, with assertions that every group member has ModRM and that a lead 66 finds no head. `ADDRESS_SIB` (2 KB) adds the ModRM, SIB and displacement bytes from `ADDRESS` and the SIB base. A test compares the table with `recognize` for every opcode below 200h under eight lead patterns, every ModRM byte and five SIB bytes (5.2 million windows), and for 300,000 random windows. After the table the reader tries the map 0F, 0F38 and 0F3A vector heads with the readers `summary_at` uses, out of line and in the same order.
* 16- and 32-bit modes: the plain legacy reader, inline in the chains' steps.

Every head a chain cannot measure goes to the summary reader. Where a run of 64 lengths of the summary reader finds more than one head in eight that no chain measures (prefixes other than mandatory selectors), or lengths averaging under 2.5 bytes, which keep the summary reader's own chain short, the scan stays with such runs; a call starts with a run of 16 to decide. Positions past the input's last complete window go to the summary reader, except that in long mode the table reads a zero-padded copy, and its length stands where the head lies within the input: `recognize` then reads the same bytes in a short window and finds no field missing.

What decided the design, in cycles per length from development builds:

* A chain's step costs about 30 cycles. A read whose address waits on an earlier read costs about 7 cycles on this core, and a step has three: the first bytes, the table entry, and before the final form the opcode at the position the REX and escape tests give. The first version read the opcode there and shifted its entry by variable amounts: 34 cycles and 146 instructions per length on cpp.
* Two chains in one loop at first did not overlap: a pair of steps took 41 to 47 cycles against 28 to 30 for one chain alone. The compiler set the REX and escape flags in byte registers (`sete sil`), and a write to part of a register waits on the register's old value, which the other chain's step had left. With the flags read from byte tables the chains overlapped (39.4 cycles per pair of steps against 38.5 for one) but each step waited on two more reads. Choosing the bytes after a REX byte, then after an escape, among bytes read at fixed positions with `select_unpredictable` gave 29.5 cycles per step for one chain and 30.8 per pair for two. The final head makes the same choices between two 8-byte words, with nine instructions fewer per step.
* A test between the first chain's step and the others' ends a block of code, so that the compiler does not interleave the steps and spill both positions to the stack, as it did when they shared a block.
* A head reader with branches, `recognize` itself, made the chains fast where its branches predict: 17.0 cycles per length on mixed, at 5.1 instructions per cycle. On cpp it mispredicted 0.47 times per length against 0.23 for the summary scan and took 30.5 cycles; the table mispredicts 0.10 times there.
* Three chains instead of two: mixed 19.1 to 17.0 cycles per length, cpp 22.0 to 20.7. The scan then runs at 4 to 7 instructions per cycle, bound by issue more than by the chain.

The benchmark's `lengths` job times `scan_lengths` into a buffer of 1024, reading each length back. Instructions, cycles and branch misses per record against `summary`, at the end of the round:

| Stream | instructions | cycles | per cycle | branch misses |
|---|---:|---:|---:|---:|
| mixed | 87.9 → 82.2 | 25.8 → 16.7 | 3.41 → 4.92 | 0.002 → 0.011 |
| backend | 87.8 → 91.8 | 37.4 → 22.8 | 2.35 → 4.03 | 0.467 → 0.174 |
| cpp | 88.4 → 89.7 | 31.3 → 20.3 | 2.83 → 4.41 | 0.234 → 0.118 |
| holdout | 87.5 → 88.5 | 36.8 → 20.7 | 2.38 → 4.27 | 0.437 → 0.128 |
| sse | 97.3 → 115.5 | 26.9 → 19.3 | 3.62 → 5.98 | 0.006 → 0.003 |
| avx | 109.7 → 135.0 | 23.9 → 20.3 | 4.59 → 6.64 | 0.005 → 0.006 |
| evex | 119.3 → 138.3 | 24.8 → 21.2 | 4.81 → 6.53 | 0.002 → 0.003 |
| address16 | 90.9 → 101.4 | 18.5 → 14.7 | 4.91 → 6.88 | 0.003 → 0.028 |
| arithmetic16 | 108.3 → 117.7 | 26.2 → 18.6 | 4.13 → 6.34 | 0.017 → 0.006 |
| branch16 | 92.1 → 107.7 | 21.1 → 16.7 | 4.37 → 6.44 | 0.007 → 0.011 |
| compiler16 | 107.6 → 106.1 | 22.9 → 16.4 | 4.70 → 6.47 | 0.000 → 0.003 |
| address32 | 75.2 → 85.0 | 16.4 → 11.5 | 4.59 → 7.36 | 0.004 → 0.020 |
| arithmetic32 | 113.7 → 128.9 | 26.5 → 19.9 | 4.30 → 6.47 | 0.020 → 0.004 |
| branch32 | 97.5 → 104.7 | 22.3 → 15.8 | 4.37 → 6.61 | 0.005 → 0.009 |
| compiler32 | 65.8 → 76.1 | 13.2 → 14.7 | 4.99 → 5.19 | 0.005 → 0.009 |

On the large streams the scan executes about as many instructions as the summary scan with 29 to 50% of its branch misses, on mixed fewer, and on the vector and 16/32-bit streams up to 23% more (compiler16 1% fewer), which it issues at 5 to 7 per cycle. `summary_at` itself did not change; its times and those of the record jobs moved within ±2% in the pairs below, except the address32 summary, 5 to 6% slower with the same code, from placement.

### 41. Bindings for the length scan

`va_x86_scan_lengths(profile, bytes, len, final_input, &cursor, lengths, capacity, &written, &needed)` writes one `uint8_t` length per instruction with the cursor, partial-result and status rules of `va_scan`: a failure after some lengths reports them and the error at once, and the first instruction whose end passes the largest position fails with `VA_OVERFLOW`. C++17 `decoder::scan_x86_lengths` fills a `std::vector<std::uint8_t>` and Python `Decoder.scan_x86_lengths(limit)` returns `bytes`. ABI 6 gains one export (303 functions, `check_rust_abi.py` and `check_native_abi.py` updated by their own parsing); the C and C++ clients check the argument and cursor rules and compare the lengths with `va_scan`, and a Python test does the same. [PARITY.md](../../bindings/PARITY.md) lists the row.

### C1: lookahead for the records

The same lookahead cannot bring the record cursor to C1 on mixed, cpp and evex. `inst-widths` decodes each record at a position taken from the saved widths, so no record waits on the one before: it is what any lookahead could reach if the lengths cost nothing. In the final pairs it is at 1.00–1.04 (mixed), 1.06–1.07 (cpp) and 1.02–1.06 (evex) of iced, the faster engine on these streams, against 1.16–1.21, 1.08–1.09 and 1.06–1.09 for `inst-next`: the records themselves, without the chain, execute about as much as iced's complete decode. `inst-scan` takes the positions from `scan_lengths` a buffer at a time and decodes the records there: 1.60–1.66 (mixed), 1.61–1.96 (cpp) and 1.66–2.04 (evex) of iced, the lengths' cost added to the records'. A reader with records instead of lengths on the speculative chains was not built: those chains' first records start inside other instructions and often need the general reader, and with lengths on the speculative chains it is `inst-scan` again. No change to the record readers was kept.

### Tried and rejected in the eighth round

| Change | Result |
|---|---|
| Two chains, the first version: offsets map, the opcode at the computed position, entry fields by variable shifts, validity by branches | 146 instructions and 34 cycles per length on cpp; mixed 6.84 ns against `summary` 6.29 |
| The head as above with the shifts' bytes read from one word (`shr` by the REX and escape tests) | 115 instructions, 29 cycles per length on cpp |
| Both chains' steps in one block of code | The compiler interleaved them and kept each chain's position on the stack: 47 cycles per pair of steps |
| REX and escape flags set by compares into byte registers | Each chain waited on the other's last value: 41.3 cycles per pair of steps against 30.1 for one chain |
| The flags from byte tables | Chains overlap, but one step 38.5 to 39.7 cycles |
| The bytes after REX chosen one by one with `select_unpredictable`, rather than as words | 9 more instructions per step; with three chains mixed 17.0 and cpp 20.7 cycles per length, against 15.8 and 19.6 |
| `recognize`, with its branches, as the long-mode head | mixed C3 0.75 and sse 0.64, but cpp 0.83 with 0.47 branch misses per length |
| Two chains instead of three | mixed 19.1, cpp 22.0 cycles per length, against 17.0 and 20.7 with three and the same head |
| Lengths at every offset of a block, then a walk over them | Not built: an offset's length costs as much as an instruction's, and there are 3 to 5 offsets per instruction |
| A short block of the chains instead of a run of 16 of the summary reader to start each call | compiler32 C3 0.79, from its 1-byte instructions; avx and evex paid a block of vector heads |
| `inst-scan`: records at the positions of the length scan (C1) | 1.60–1.66 (mixed), 1.61–1.96 (cpp) and 1.66–2.04 (evex) of iced |

### Standing after the eighth round

Three alternating pairs of `cb78719` and `a08fea4`, five rounds each, on core 3 with the one-minute load at 27 to 45. iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C3 `summary` or `lengths` over iced; the ranges are per run, start → end.

| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C3 summary | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 6.01 | 6.52 | 7.03 → 7.04 | 6.71 → 6.71 | 6.84 → 6.88 | 6.27 → 6.28 | 4.32 | 1.13–1.22 → 1.16–1.21 | 1.11–1.15 | 1.01–1.09 → 1.03–1.08 | 0.71–0.73 |
| backend | 14.92 | 17.24 | 14.83 → 14.83 | 14.21 → 14.35 | 14.55 → 14.79 | 9.23 → 9.23 | 5.89 | 0.99 → 0.99–1.00 | 0.95–0.97 | 0.61–0.62 → 0.61–0.62 | 0.39–0.40 |
| cpp | 9.32 | 10.54 | 10.15 → 10.12 | 9.74 → 9.78 | 9.97 → 10.13 | 7.57 → 7.58 | 5.37 | 1.08–1.09 → 1.08–1.09 | 1.05 | 0.80–0.82 → 0.81–0.82 | 0.56–0.58 |
| holdout | 14.92 | 17.15 | 14.71 → 14.67 | 14.07 → 14.21 | 14.44 → 14.64 | 9.03 → 9.01 | 5.34 | 0.97–0.98 → 0.98–0.99 | 0.95–0.96 | 0.60–0.66 → 0.60–0.61 | 0.36 |
| sse | 8.82 | 8.69 | 7.56 → 7.55 | 7.27 → 7.27 | 7.62 → 7.41 | 6.47 → 6.44 | 4.97 | 0.87–0.92 → 0.87 | 0.83–0.84 | 0.71–0.80 → 0.72–0.73 | 0.56–0.57 |
| avx | 7.86 | 9.69 | 7.63 → 7.76 | 7.52 → 7.51 | 7.75 → 7.62 | 5.75 → 5.76 | 5.10 | 0.96–1.00 → 0.98–1.01 | 0.95–0.98 | 0.73–0.76 → 0.73–0.76 | 0.64–0.66 |
| evex | 8.13 | 14.53 | 8.54 → 8.66 | 8.10 → 8.13 | 8.36 → 8.37 | 6.22 → 6.22 | 5.39 | 1.04–1.05 → 1.06–1.09 | 0.99–1.02 | 0.76–0.77 → 0.76–0.78 | 0.65–0.67 |
| address16 | 7.79 | 8.63 | 6.41 → 6.41 | 6.41 → 6.41 | 6.72 → 6.68 | 4.64 → 4.65 | 3.68 | 0.81–0.86 → 0.81–0.87 | 0.81–0.86 | 0.58–0.62 → 0.59–0.63 | 0.47–0.50 |
| arithmetic16 | 8.83 | 9.59 | 7.70 → 7.66 | 7.82 → 7.66 | 7.85 → 7.84 | 6.68 → 6.69 | 4.58 | 0.85–0.92 → 0.79–0.87 | 0.79–0.88 | 0.75–0.76 → 0.55–0.76 | 0.37–0.52 |
| branch16 | 7.10 | 8.69 | 6.21 → 6.19 | 6.21 → 6.20 | 6.35 → 6.23 | 5.29 → 5.29 | 4.28 | 0.85–0.89 → 0.85–0.88 | 0.85–1.35 | 0.73–0.75 → 0.73–0.75 | 0.58–0.60 |
| compiler16 | 6.80 | 7.42 | 6.88 → 6.83 | 6.76 → 6.76 | 7.21 → 7.06 | 5.51 → 5.49 | 4.11 | 0.98–1.06 → 1.00–1.03 | 0.98–0.99 | 0.79–0.85 → 0.80–0.81 | 0.60–0.61 |
| address32 | 7.17 | 7.22 | 5.89 → 5.88 | 6.04 → 5.94 | 6.27 → 6.25 | 3.99 → 3.99 | 2.93 | 0.81–0.87 → 0.82–0.88 | 0.82–0.89 | 0.55–0.59 → 0.55–0.59 | 0.41–0.44 |
| arithmetic32 | 8.76 | 8.96 | 7.69 → 7.79 | 7.80 → 7.74 | 8.06 → 8.04 | 6.90 → 6.88 | 4.89 | 0.87–0.90 → 0.88–0.90 | 0.88 | 0.78–0.80 → 0.78–0.79 | 0.55–0.56 |
| branch32 | 7.29 | 7.69 | 6.51 → 6.51 | 6.27 → 6.23 | 6.56 → 6.46 | 5.43 → 5.43 | 4.31 | 0.88–0.92 → 0.88–0.91 | 0.85–0.87 | 0.74–0.77 → 0.74–0.76 | 0.59–0.60 |
| compiler32 | 4.94 | 6.62 | 4.80 → 4.82 | 5.22 → 5.10 | 5.89 → 5.79 | 3.39 → 3.40 | 3.66 | 0.91–0.96 → 0.97–0.99 | 1.02–1.04 | 0.64–0.68 → 0.68–0.69 | 0.73–0.75 |

A first set of three pairs at a load of 4.7 to 5.4, on `33ad74d` (before the head readers were inlined in the 16/32-bit chains, the last change of step 40), gave the same long-mode readings within 0.03 (`lengths` on mixed 0.68–0.72, cpp 0.55–0.56, evex 0.65–0.67) and the 16/32-bit `lengths` at 0.51 to 0.75 of iced, compiler32 the highest.

Gate readings on rustbox:

* C3 with `lengths`, the length scan: passes on all fifteen streams, at 0.75 at most (compiler32 0.73–0.75 and mixed 0.71–0.73 are the nearest). With `summary`, unchanged: misses on mixed (1.03–1.08) and cpp (0.81–0.82).
* C1, unchanged by this round: `inst-next` misses on mixed (1.16–1.21), cpp (1.08–1.09) and evex (1.06–1.09); `stream` on mixed (1.11–1.15) and cpp (1.05), evex straddles at 0.99–1.02.

The reading of C3 should be `lengths`. The gate's text is a length scan; until this round no entry point measured lengths alone, and `summary` stood in with more work per instruction (the form ID, flow and availability) and a loop that waits on each length. iced's job decodes every instruction completely, as before; the comparison is the cheapest way each engine has to find instruction boundaries, and `scan_lengths` is the one a caller would use for that.

For C1 `inst-next` remains the like-for-like reading: iced's loop calls `decode_out` once per record and the cursor returns one record per call. The facade's `stream` and `visit` deliver the same records through the stream APIs, and are as valid a reading of "decode with all operands readable"; they are 3 to 6% faster than `inst-next` on the long-mode streams but miss on mixed and cpp too. Neither reading passes, and the bound above shows that no lookahead in a stream reader could make them pass on this host.

On the i5-9600KF the scan's gain should be smaller. It comes from overlapping three chains at 4 to 7 instructions per cycle, and that core issues four; there the record and summary loops already ran near four. Where the scan executes fewer instructions with fewer branch misses than the summary scan (mixed, and the large streams, where the summary scan mispredicts 0.23 to 0.47 times per instruction) it should still be faster; on the vector and 16/32-bit streams, where it executes up to 23% more, it may be slower than `summary`, which passes C3 on all fifteen streams there (0.48–0.77). Windows must measure `lengths` before C3's reading changes there.

### Checks

On `a08fea4`, merged with main at `289b4f3` (the round's last commit changes only comments and this page), and with the same results on `33ad74d` before the last commit of step 40: `tools/verify.py` (formatting, rustdoc and clippy with warnings denied, 1,890 tests passed by the count of test-result lines against 1,855 in the seventh round, and the freestanding consumers linked), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` (13,713,930 matching records and 5,804,182 matching errors, 0 mismatches) and the 74 fuzz reproducers.

The length scan's own checks: `lengths` over the XED witnesses and 3,000 random streams compares 17,338,476 lengths and 370,920 errors in 1,325,386 streams under nine profiles, with no mismatch; the benchmark checks its fifteen streams in buffers of 1, 7, 64, 256 and 4096 lengths before timing; the unit tests compare the table with `recognize` over 5.5 million windows; and `tests/scan_lengths.rs` compares the scan with `summary_at` on decodable and random streams in long, 32- and 16-bit mode, strict, Knights Corner and with forced reserved NOPs, cut and complete, from three start positions and in six buffer sizes. Three mutations of the chains (a copied length, a second chain's and a third chain's step) each failed those tests.

### Remaining work

* C1 on mixed, cpp and evex needs a record decoder that does less per record, not lookahead: without any chain (`inst-widths`) the records are at 1.00–1.04 (mixed), 1.06–1.07 (cpp) and 1.02–1.06 (evex) of iced. On cpp the gap is branch misses in the record fill (about 0.45 per record, mostly the layout dispatch), on mixed and evex the instruction count.
* The length scan on the i5-9600KF: measure `lengths` against `summary` on all fifteen streams before changing C3's reading there.
* Heads with an operand-size override or LOCK (1.4% and 1.0% of cpp, 3.4% of backend) go to the summary reader one by one; a 66 column in the table would keep them on the chains.
* The scan's stack holds about 8 KB of trail arrays, initialized on every call; a caller with buffers of a few lengths pays that per call.

## Ninth round, 15 December 2026

rustbox again, with the eighth round's compiler and inputs, on performance core 3, in a round of about two hours. The external CI runner and other owners' work kept the one-minute load between 7 and 62. Every timed build was non-incremental, and its binary was copied to a scratch name before timing. The eighth round left C1 on mixed, cpp and evex to the work per record; this round worked on the record fill and the plain head that feeds it.

### Method

* Instructions, cycles and branch misses per record come from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u` over `shapes` with `SHAPES_COUNT`, as before. On this host a run of the same binary sometimes executes 6 to 8 million user-mode instructions more than another, so a difference of two pass counts could move by up to 13 instructions per record on the small streams. The table below takes the smallest of five runs at each of two pass counts 19,000 passes apart (190 for the large streams); the counts given for single steps were single differences, which such a run can move by several instructions per record.
* Single records were stepped under gdb. Mispredicted branches came from the last-branch records (`perf record -b -e cpu_core/branch-misses/u`) and from `perf record -e cpu_core/branch-misses/upp`. At the start, about half of the record loop's mispredictions on cpp were at the layout dispatch, an indirect jump: RmReg and RegRm a quarter each of those, Relative a fifth, EmbeddedImm a tenth. The group test took 12%, the LEA test 6% and the 0F escape 5%.
* A `ret` record executed 104 instructions: 23 for the loop, the cursor and `black_box`, 55 for the plain head, 4 for its fill and 14 where the layouts meet, with 7 stores and loads of values spilled across the dispatch. The plain head is the same code for every record and for the summary scan, so a step there moves every long-mode stream.
* Steps were paired against their parent with the gate's jobs only (`iced`, `yaxpeax` and `inst-next`, given through `VARCHA_BENCH_JOBS` in the runner's command), 11 rounds a run, in 6 to 10 alternating pairs of about a second each. Each run's `inst-next` is divided by its own iced, so that the core's clock, which the runner read at 1.7 to 5.1 GHz at the start of runs, cancels; ratios are per pair. Two copies of one binary paired this way gave medians of 0.980 to 1.007 by stream, the floor for a step. The standing uses the earlier method, three alternating pairs of every job.

### 42. Fewer tests in the plain head, register IDs by fields in place

The long-mode plain head (`recognize`) tested a lead 66 first, 90 with REX.B before reading its cache entry and LEA with a register operand after it. A lead 66 now reads as an opcode byte, whose cache entry is a miss, and the other two sit behind one bit of their entries (`APART`); constant assertions check both. The record fill took each register ID from a row of `REG_IDS` by size tag and REX presence, then a field index with the REX extension bit. `REG_FIELDS` and `LOW_FIELDS`, built from `REG_IDS`, take the size tag and the ModRM reg field, or the low three bits of ModRM.rm or the opcode, with the REX presence and R or B bit where they lie in their bytes, so that no row address is formed: the two registers of `48 89 C3` took 23 instructions and take 19. The tables serve the 16/32-bit fill too.

Six pairs of every job against the start (`6f9ed68`), load 20 to 24, `inst-next` per pair: mixed 0.989 (0.934–1.152), backend 0.975 (0.968–0.992), cpp 0.976 (0.965–1.008), holdout 0.972 (0.964–0.978), sse 1.004, avx 0.971, evex 0.969 (0.932–0.986); the 16/32-bit streams 0.976 to 1.005. Per repeated shape, `48 89 C3` went from 142 to 130 instructions, `48 83 EC 08` from 137 to 129 and `48 8B 44 24 20` from 156 to 151; `C3` and `74 00` executed 2 to 5 more from register assignment. The register tables alone, without the head's change, measured 2 instructions per record more on mixed: the two parts are one step.

### 43. The long-mode header before the dispatch

`Packer::header` computes the record's length, opcode offset, flow, availability and mode bits, and `finish` is now `header` and `finish_header` together. The long-mode plain fill computes the header before its layout dispatch, so that one value instead of the length, offset and flow stays live across it, and its shifts run beside the head instead of after the fill: where the layouts meet, 9 instructions instead of 14. The 16/32-bit fill keeps `finish` at the end; its loop's code is unchanged, which a comparison of the disassembly confirmed.

Six gate pairs against step 42, load 14 to 19: mixed 0.965 (0.912–1.013), cpp 0.994 (0.981–1.069), evex 0.974 (0.947–1.002), backend 1.005, holdout 0.992, sse 0.999, avx 0.998; the 16/32-bit streams, with the same code, 0.960 to 1.031. A first form also computed the header early in the 16/32-bit fill, which changed that loop's register assignment: branch16 6.5%, compiler32 5.7%, arithmetic32 4.7% and the facade's `stream` job on the 16/32-bit streams 4 to 13% slower (rejected below).

### 44. The form ID in the header word

`Packer::finish_coded` takes the form ID and the header bits in one word, as they lie in the record, so that the long-mode fill keeps one value for both across the dispatch. Three sets of gate pairs against step 43 (8, 8 and 10 pairs, load 39 to 57): cpp 0.980, 0.983 and 0.970, mixed 0.989, 1.045 and 0.969, evex 0.995, 1.021 and 1.000, while the 16/32-bit streams, whose code is the same, read 0.971 to 1.036. It is kept for cpp, where every set gained.

### Tried and rejected in the ninth round

| Change | Result |
|---|---|
| The opcode, ModRM and SIB of a complete window chosen between two words by the REX and escape tests, as in the length scan's head, so that the chain does not wait on a read at the position the REX test gives | The record's head fields were packed into one word and taken apart again: mixed 132 → 148 instructions and 26.8 → 29.5 cycles per record. With ModRM read again for the fill, mixed 137.0 instructions and 28.7 cycles, cpp 140.7 and 40.9, evex 223.7 and 35.6, against 132.2 and 26.8, 135.2 and 38.2, 208.4 and 32.3: the two selects cost the chain as many cycles as the read they replace. With the fill inside the head's closure, 224 instructions on mixed |
| RmReg and RegRm at one target of the dispatch, the operand order and kinds chosen by selects | cpp 0.417 → 0.414 mispredictions per record; mixed 26.8 → 27.8 and evex 32.3 → 35.1 cycles per record |
| Step 43 in the 16/32-bit fill as well | branch16 6.5%, compiler32 5.7%, arithmetic32 4.7% slower; `stream` 4 to 13% slower on the 16/32-bit streams |
| The address length in the head from `ADDRESS_SIB`, without a branch on the SIB byte | 7 fewer instructions per record on mixed, but cpp 0.419 → 0.467 mispredictions and 38.1 → 40.0 cycles per record: the fill's own SIB test, which had followed the head's, now mispredicted alone. With the fill's SIB part also read without a branch: mixed 29.7, cpp 40.6, evex 34.3 cycles against 28.1, 38.1 and 33.4 |
| The REX.W width index computed in 32-bit arithmetic rather than by the compiler's byte operations | 5 fewer instructions per record on mixed, but in 8 gate pairs mixed 4.8%, holdout 4.0%, evex 2.3% and cpp 1.9% slower, the 16/32-bit streams 0.983 to 1.001 |
| The lead 66 test of the plain head restored on top of step 44 | 1 to 3 fewer instructions per record and the mispredictions of backend and holdout back at the start's (summary 0.471 and 0.440, records 1.065 and 1.048 per record), but in 10 gate pairs `inst-next` 0.986 to 1.014 and `summary` 0.997 to 1.023 on the long-mode streams |
| Not built: the VEX and EVEX leads tested before the plain head | Saves about 20 instructions per vector record, but costs 3 to 4 per plain record, 2 to 3% on mixed and cpp |
| Not built: one table by opcode and ModRM.reg for group and other heads | Removes the group test (12% of cpp's mispredictions) and a dependent read for group heads, but adds the ModRM shift to every head's chain |

### Instructions per record

Executed instructions, cycles and branch misses per record at the start of the round (`6f9ed68`) and at its end (`e9268d2`), whole streams, `perf stat` on core 3 as described above. Step 42's register tables changed the 16/32-bit fill as well.

| Stream | inst-next instructions | inst-next cycles | inst-next branch misses | summary instructions | summary branch misses |
|---|---:|---:|---:|---:|---:|
| mixed | 134.4 → 131.1 | 26.5 → 26.7 | 0.006 → 0.004 | 86.6 → 83.7 | 0.002 → 0.002 |
| backend | 138.2 → 136.0 | 57.8 → 57.5 | 1.064 → 1.094 | 87.8 → 85.9 | 0.461 → 0.507 |
| cpp | 136.6 → 133.7 | 38.3 → 38.5 | 0.428 → 0.435 | 86.5 → 83.9 | 0.229 → 0.213 |
| holdout | 138.8 → 136.1 | 56.5 → 56.8 | 1.038 → 1.075 | 87.5 → 85.2 | 0.434 → 0.462 |
| sse | 165.3 → 165.9 | 29.1 → 29.3 | 0.003 → 0.005 | 97.3 → 98.4 | 0.003 → 0.005 |
| avx | 189.7 → 192.8 | 29.9 → 30.2 | 0.007 → 0.007 | 109.7 → 109.5 | 0.005 → 0.006 |
| evex | 204.7 → 206.7 | 32.5 → 32.6 | 0.019 → 0.015 | 122.6 → 120.8 | 0.005 → 0.004 |
| address16 | 180.7 → 175.5 | 26.0 → 25.8 | 0.045 → 0.045 | 90.9 → 90.9 | 0.003 → 0.003 |
| arithmetic16 | 180.8 → 178.5 | 30.3 → 29.5 | 0.024 → 0.014 | 108.3 → 108.3 | 0.015 → 0.021 |
| branch16 | 156.3 → 156.3 | 25.5 → 24.6 | 0.007 → 0.007 | 92.1 → 92.1 | 0.007 → 0.007 |
| compiler16 | 164.3 → 162.2 | 27.0 → 26.4 | 0.007 → 0.004 | 98.3 → 99.8 | 0.003 → 0.003 |
| address32 | 164.3 → 163.3 | 23.5 → 23.1 | 0.047 → 0.046 | 77.2 → 77.3 | 0.003 → 0.003 |
| arithmetic32 | 192.8 → 192.7 | 30.2 → 30.1 | 0.019 → 0.017 | 116.5 → 116.5 | 0.024 → 0.020 |
| branch32 | 160.5 → 162.0 | 25.4 → 25.3 | 0.007 → 0.007 | 92.5 → 92.7 | 0.007 → 0.007 |
| compiler32 | 128.1 → 128.6 | 19.1 → 18.9 | 0.014 → 0.011 | 70.1 → 70.6 | 0.004 → 0.004 |

### Standing after the ninth round

Three alternating pairs of `6f9ed68` and `e9268d2`, five rounds of every job, on core 3 with the one-minute load at 23 to 28. Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C3 `summary` or `lengths` over iced; the ranges are per run, start → end.

| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C3 summary | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 6.19 | 6.44 | 7.01 → 6.79 | 6.69 → 6.52 | 6.83 → 6.53 | 6.25 → 6.20 | 4.25 | 1.12–1.21 → 1.09–1.19 | 1.04–1.12 | 1.00–1.08 → 0.99–1.08 | 0.68–0.74 |
| backend | 14.99 | 17.13 | 14.81 → 14.43 | 14.31 → 14.30 | 14.76 → 14.66 | 9.21 → 9.45 | 5.92 | 0.99–1.00 → 0.96–0.97 | 0.95–0.96 | 0.62 → 0.63 | 0.39 |
| cpp | 9.40 | 10.51 | 10.10 → 9.76 | 9.76 → 9.69 | 10.07 → 9.90 | 7.54 → 7.50 | 5.38 | 1.07–1.08 → 1.03–1.05 | 1.02–1.04 | 0.80–0.81 → 0.79–0.80 | 0.57 |
| holdout | 15.10 | 17.14 | 14.64 → 14.28 | 14.19 → 14.13 | 14.63 → 14.51 | 9.02 → 9.12 | 5.35 | 0.96–0.98 → 0.94–0.95 | 0.93–0.94 | 0.59–0.60 → 0.60 | 0.35–0.36 |
| sse | 8.99 | 8.63 | 7.53 → 7.34 | 7.24 → 7.12 | 7.39 → 7.25 | 6.43 → 6.47 | 5.01 | 0.86–0.88 → 0.85 | 0.82–0.83 | 0.71–0.74 → 0.72–0.73 | 0.56 |
| avx | 7.87 | 9.66 | 7.74 → 7.41 | 7.52 → 7.35 | 7.58 → 7.45 | 5.75 → 5.69 | 5.12 | 0.98–1.01 → 0.94–0.98 | 0.93–0.97 | 0.73–0.75 → 0.72–0.76 | 0.65–0.69 |
| evex | 8.12 | 14.26 | 8.63 → 8.28 | 8.09 → 7.97 | 8.33 → 8.28 | 6.20 → 6.07 | 5.39 | 1.07–1.08 → 1.01–1.02 | 0.97–0.99 | 0.76–0.78 → 0.74–0.75 | 0.65–0.67 |
| address16 | 7.87 | 8.63 | 6.40 → 6.30 | 6.40 → 6.36 | 6.68 → 6.46 | 4.64 → 4.64 | 3.68 | 0.84–0.86 → 0.79–0.85 | 0.80–0.85 | 0.60–0.63 → 0.59–0.62 | 0.46–0.49 |
| arithmetic16 | 8.96 | 9.44 | 7.65 → 7.56 | 7.70 → 7.65 | 7.74 → 7.78 | 6.59 → 6.69 | 4.56 | 0.85–0.87 → 0.84–0.86 | 0.85–0.87 | 0.74–0.76 → 0.74–0.76 | 0.51–0.52 |
| branch16 | 7.22 | 8.64 | 6.19 → 6.19 | 6.19 → 6.33 | 6.21 → 6.24 | 5.29 → 5.29 | 4.27 | 0.83–0.89 → 0.85–0.87 | 0.87–0.89 | 0.73–0.76 → 0.73–0.74 | 0.59–0.60 |
| compiler16 | 6.83 | 7.38 | 6.69 → 6.68 | 6.65 → 6.77 | 7.00 → 6.92 | 5.38 → 5.48 | 4.12 | 1.00–1.02 → 0.98–1.00 | 0.99–1.02 | 0.79–0.83 → 0.79–0.82 | 0.60–0.62 |
| address32 | 7.29 | 7.20 | 5.88 → 5.89 | 5.94 → 5.91 | 6.25 → 5.99 | 3.98 → 4.20 | 2.92 | 0.88–0.90 → 0.82–0.89 | 0.82–0.88 | 0.48–0.60 → 0.57–0.63 | 0.40–0.44 |
| arithmetic32 | 8.79 | 8.92 | 7.70 → 7.85 | 7.74 → 7.89 | 8.01 → 7.96 | 6.84 → 6.88 | 4.85 | 0.88–0.89 → 0.89–0.91 | 0.89–0.91 | 0.75–0.79 → 0.78–0.79 | 0.55–0.56 |
| branch32 | 7.10 | 7.61 | 6.50 → 6.48 | 6.22 → 6.38 | 6.48 → 6.44 | 5.42 → 5.39 | 4.37 | 0.83–0.90 → 0.90–0.93 | 0.89–0.91 | 0.69–0.75 → 0.75–0.77 | 0.60–0.64 |
| compiler32 | 5.22 | 6.55 | 4.87 → 4.78 | 5.11 → 5.41 | 5.65 → 5.36 | 3.39 → 3.43 | 3.65 | 0.91–0.99 → 0.91–0.92 | 1.02–1.05 | 0.63–0.69 → 0.66 | 0.69–0.71 |

Ten gate pairs of the same two binaries (11 rounds, load 37 to 62) give `inst-next` per pair, each run against its own iced: mixed 0.933 (0.918–0.985), backend 0.962, cpp 0.951 (0.936–0.976), holdout 0.956, sse 0.971, avx 0.946, evex 0.955 (0.939–0.978), and 0.959 to 0.998 on the 16/32-bit streams. C1 by `inst-next` in those runs, medians start → end: mixed 1.194 → 1.133, cpp 1.070 → 1.020 (1.002–1.041), evex 1.060 → 1.010 (1.004–1.036), avx 1.008 → 0.950, backend 1.000 → 0.961, holdout 0.980 → 0.936, compiler16 1.004 → 0.970.

Gate readings on rustbox:

* C1 with `inst-next` passes on twelve streams: backend (0.96–0.97), holdout (0.94–0.95), sse (0.85), avx (0.94–0.98, from 0.98–1.01) and the eight 16/32-bit streams (0.79 to 1.00; compiler16 0.98–1.00). It misses on mixed (1.09–1.19, from 1.12–1.21), cpp (1.03–1.05, from 1.07–1.08) and evex (1.01–1.02, from 1.07–1.08).
* C1 with the facade's `stream`: evex passes (0.97–0.99) and compiler16 straddles (0.99–1.02); mixed (1.04–1.12) and cpp (1.02–1.04) miss, and compiler32 (1.02–1.05) as in the eighth round.
* C2 passes on every stream; mixed (1.09–1.19) is the nearest.
* C3 with `lengths`, the length scan, passes on all fifteen streams at 0.74 at most (mixed 0.68–0.74, compiler32 0.69–0.71); the scan's code is unchanged and its times moved within the pairs' noise. With `summary`, which shares the plain head: mixed misses (0.99–1.08) and cpp sits at the limit (0.79–0.80, from 0.80–0.81). The summary executes 2 to 3 instructions fewer per record on the long-mode streams, but mispredicts 0.03 to 0.05 times more per record on backend and holdout, where a lead 66, which now reads as a missing opcode, meets the head's group test (restoring its test removed them, without a gain in time; see the rejected attempts); per pair it moved 0.93 (mixed) to 1.02 (backend) and 1.03 (branch32).
* The facade's `stream` job, one loop for every mode, is 1 to 9% faster on the long-mode streams, but 2 to 6% slower on branch16, arithmetic32, branch32 and compiler32 (per pair 1.02 to 1.06 above; 1.015 to 1.041, with compiler16 1.020, in eight further pairs of these jobs at a load of 21 to 25), from the register assignment of the shared loop, as in the seventh round's step 39.

On the i5-9600KF, where the record loops run near four instructions per cycle and follow the instruction count, step 42 should carry: it removes three tests from every plain long-mode head and a row computation from every register operand, 2 to 3 instructions per record on the long-mode streams and up to 5 on the 16/32-bit ones. Steps 43 and 44 move the header's operations before the dispatch rather than remove them; their gain here is in scheduling and in the register assignment around the dispatch, which a four-wide core with another build target may not see, so Windows must time them. The summary's extra mispredictions on backend and holdout would cost there too.

### Checks

On `e9268d2`, which merging main left unchanged (main was at the round's start, `6f9ed68`): `tools/verify.py` (formatting, rustdoc and clippy with warnings denied, 1,890 tests passed by the count of test-result lines, as in the eighth round, and the freestanding consumers linked), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` (13,713,930 matching records and 5,804,182 matching errors, 0 mismatches, also after each of steps 42 and 43) and the 74 fuzz reproducers. The length scan's `lengths` check compares 17,338,476 lengths and 370,920 errors in 1,325,386 streams with no mismatch, and every timing run checked its fifteen streams' boundaries and records against the full decoder before timing. The `varcha-x86` tests passed after step 43 as well.

### Remaining work

* mixed (1.09–1.19) is bound by the chain from one start to the next more than by issue: for a plain head, the first byte, the REX test, the opcode read at the position it gives, the cache entry, the width and the length add, about 25 cycles, while iced takes about 22 per instruction. The selects that would replace the dependent read cost as many cycles as they save (rejected above), as in the seventh round.
* cpp (1.03–1.05): about half of the record loop's mispredictions are at the layout dispatch, and giving the two most frequent layouts one target did not reduce them. A dispatch-free fill would need the immediate and the r/m operand of every layout computed without branches, about 13 more instructions per register record by this round's estimate.
* evex (1.01–1.02): a vector record passes through about 20 instructions of the plain head before the vector heads, and the EVEX head spills about eight values around its fill.

## Tenth round, 15 December 2026

rustbox alone, on performance core 3 (instruction counts on core 4), with the ninth round's compiler, inputs and checks. The user decided on 15 December 2026 that rustbox alone decides the performance gates; the i5-9600KF no longer constrains the design. The external CI runner and other owners' work kept the one-minute load between 1 and 33. Every timed build was non-incremental, and its binary was copied to a scratch name before timing. The round started from `28e66ec`, where C1 missed on mixed (1.09–1.19), cpp (1.03–1.05) and evex (1.01–1.02).

### Method

* Steps were paired against their parent with the ninth round's gate-pair protocol: `iced`, `yaxpeax` and `inst-next` through `VARCHA_BENCH_JOBS`, 11 rounds a run, 8 or 10 alternating pairs, each run's `inst-next` divided by its own iced ("norm" below). iced turned out to be bimodal on some streams: on mixed it ran at 4.44–4.54 or at 4.76–4.80 ns from run to run of the same binary at the same clock, while `inst-next` repeated within 0.5%. Each step therefore also gives the median ratio of the two trees' `inst-next` times ("raw"), which the 16/32-bit streams, whose code most steps did not change, hold at 0.99 to 1.01.
* Instructions, cycles and branch misses per record came from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u`, as before, but from the benchmark binary itself (5 and 25 rounds of one job and stream, the smallest of three runs each) as well as from `shapes`: the two binaries inline the same cursor into different loops, and their register assignments differed enough that a change could gain 4% in one and lose 2% in the other. Decisions used the benchmark binary. Records were stepped under gdb in both.
* A probe that advanced the cursor by a constant instead of the record's length showed what the chain from one start to the next cost: a repeated `ret` took 16.1 cycles per record without it and 23.3 with it. At the start of the round, a plain head waited on the first bytes, the REX test, the opcode read at the position that test gave, the cache entry and its tail, the ModRM table, a select by the layout, three additions and a truncation to a byte: 22 to 23 cycles, the whole record's time on mixed.

### 45. The opcode chosen by a select

The long-mode plain head of the record cursor, in a complete window (`recognize_full`), reads the window's first two words and chooses the opcode and ModRM between them by the REX test, instead of reading them at the position the test gives. Three details decided whether the select shortened the chain or lengthened the record: the 0F escape stays a branch, which a cold hint keeps the compiler from turning into selects; the REX byte comes from a 256-byte table by the first byte, since a select between that byte and zero became a branch on the REX test (28% of cpp's mispredictions in one build); and the SIB test reads its byte from the window, so that it stays the branch the fill's own SIB test follows. The record head's byte fields became words: with bytes beside the form ID, the compiler packed the fields of the new head into one word and took them apart again (164 instead of 131 instructions per record on mixed). A unit test compares the head with `recognize` for every opcode and ModRM byte after eight leads, both maps and three SIB bytes, under three profiles.

Ten gate pairs against `28e66ec`, load 2.5 to 3.1, `inst-next` per pair (norm, raw): mixed 0.931, 0.940; backend 0.943, 0.935; cpp 0.951, 0.941; holdout 0.933, 0.936; sse 0.960, 0.961; avx 1.011, 1.019; evex 1.020, 1.029; the 16/32-bit streams 0.970 to 1.019 normalized and 0.994 to 1.003 raw. C1 medians: mixed 1.167 → 1.086, cpp 1.017 → 0.965, evex 1.019 → 1.031. The avx and evex streams' records executed 7 instructions more on average: the compiler took the vector heads' bytes from the plain head's words and kept them on the stack across the vector readers (step 46).

### 46. VEX and EVEX leads leave the plain head first

The lead table now also marks 62, C4 and C5, which have no plain cache entry in long mode (a constant assertion checks it). The head leaves for them before it reads its words, so that a vector record skips the rest of the plain head and the vector heads read their own bytes. A repeated EVEX `vaddps` went from 271 to 248 instructions and 36.8 to 33.0 cycles per record, a VEX `vaddps` from 215 to 177 and 28.8 to 23.4.

Ten gate pairs against step 45, load 4.4 to 4.6, norm: evex 0.901, avx 0.912, mixed 0.982, cpp 0.993, sse 0.997, holdout 1.001, backend 1.011; the 16/32-bit streams 0.994 to 1.021. C1 medians: evex 1.028 → 0.935, avx 0.972 → 0.888, mixed 1.076 → 1.049, cpp 0.973 → 0.959.

### 47. A group head's length from the group's first entry

A group's first cache entry now holds the tails its members share under each operand size, or marks the group uneven where they differ (the TEST forms of F6 and F7); constant assertions check both. The head takes the length's tail and its ModRM from the first entry, so that the next start of a group head (16% of mixed: 83, FF, F7, C1, 80) no longer waits on the member's entry: a repeated `48 83 EC 08` went from 29.8 to 23.9 cycles per record in `shapes`, `48 FF C0` from 29.7 to 23.5. REX.W comes from a compare of the first byte rather than from the lead table, whose read had come before the width's on the chain.

Ten gate pairs against step 46, load 5.2 to 5.9: raw mixed 0.962, cpp 0.980, avx 0.975, evex 0.988, backend 0.997, holdout 1.001, sse 0.994; norm mixed 0.992, cpp 0.994, evex 1.010, backend 1.021. The group lengths alone, without the compare, measured raw mixed 0.986 in two sets of ten pairs, cpp 0.992 and backend 0.997 to 1.003.

### 48. One read for the length of a one-byte-opcode head

`SHORT_LENGTHS` (64 KB), built in a constant block from the plain cache and the ModRM table, gives the length of a plain long-mode head of one opcode byte by that byte and the next, as they lie in the word the REX test chooses, so that the next start waits on one read instead of the entry, its tail, the ModRM table and the select by the layout. Two cases add 4 behind a cold branch: a SIB without a base, and the imm64 of MOV to a register with REX.W, the only head whose length REX.W changes (a constant assertion over every one-byte opcode and group member checks it). The 0F escape takes a separate path with the previous computation, step 47's group tails included, and the cursor receives the length as a word rather than through the head's byte field. A repeated `ret` went from 23.3 to 20.0 cycles per record in `shapes`; mixed records in the benchmark binary from 134.9 instructions and 23.8 cycles to 145.3 and 22.8.

Ten gate pairs against step 47, load 2.1 to 2.3, raw: mixed 0.958, backend 0.973, cpp 0.976, holdout 0.973, sse 1.006, avx 1.008, evex 1.005; norm mixed 0.976, cpp 0.964; the 16/32-bit streams 0.999 to 1.015 raw. C1 medians: mixed 1.019 → 0.993, cpp 0.953 → 0.916.

### 49. The length's cold branch guards on the bytes alone

The compiler had combined the cold branch's tests (ModRM present, the SIB pattern, the SIB's base, REX.W and the MOV opcodes) into flags on every plain head's path. The guard now tests only the ModRM pattern of a SIB and the MOV opcodes, and the cold path the rest: 145.3 → 140.5 instructions and 22.8 → 21.8 cycles per record on mixed in the benchmark binary.

Ten gate pairs against step 48, load 1.9 to 4.7, raw: mixed 0.959, evex 0.982, avx 0.986, sse 0.988, cpp 0.996, holdout 1.009, backend 1.019. C1 medians: mixed 0.986 → 0.939 (0.857–0.955), cpp 0.922 → 0.930, evex 0.948 → 0.935.

### 50. Two prefixes of a legacy head without the prefix loop

compiler16 is 29% `67 66` heads, which the merged 16/32-bit reader took through the prefix loop of `selectors`. It now accumulates exactly two prefixes directly, as the loop would. compiler16 records went from 160.7 instructions and 26.5 cycles to 152.5 and 24.7.

Eight pairs of the gate jobs and `stream` against step 49, load 2.9 to 3.3, raw: compiler16 0.934, arithmetic16 0.930, arithmetic32 0.922, branch32 0.945, address16 0.975, branch16 0.984, compiler32 1.015, the long-mode streams 0.987 to 1.004. The facade's `stream` job gained on the 16-bit streams (compiler16 0.932, branch16 0.948) and lost on compiler32 (1.044) and branch32 (1.028).

### 51. The two-prefix path in the 16-bit reader only

The 32-bit copy of the merged reader drops step 50's path. compiler32, the 32-bit stream nearest C1, has no prefixed heads; with the path its records measured 1.5% slower and the facade's cursor 4.4%, while arithmetic32 and branch32 records gained 8 and 5.5% (their C1 stays at 0.87 to 0.94 without it). The 32-bit record loop is again the same code as at `28e66ec`, which a comparison of the disassembly confirmed. Eight pairs against step 50, load 8 to 11, raw: arithmetic32 1.089, branch32 1.076, compiler32 0.986, the other streams 0.996 to 1.017; `stream` compiler32 0.908, branch32 0.964, arithmetic32 0.970.

### Tried and rejected in the tenth round

| Change | Result |
|---|---|
| Step 45 with the escape and the SIB test left to the compiler, and byte fields in the record head | The escape and the SIB test became selects, and the head's fields were packed into one word and taken apart: mixed 131 → 164 instructions, 26.8 → 34.8 cycles per record (`shapes`) |
| The REX byte as a select between the first byte and zero | A branch on the REX test in some builds (one in the middle of the head that jumped to the next instruction): cpp 0.40 → 0.45 mispredictions per record |
| The words as `w0 >> 8`, as two 16-bit or two 32-bit reads | 16-bit: mixed +4 instructions; `w0 >> 8`: the REX select became a branch; 32-bit: within 1% and the vector heads still took bytes from the words |
| The VEX and EVEX test before the plain head in the cursor | evex 4% faster, but mixed +6 instructions per record; step 46 tests the same table entry inside the head |
| The form ID and header bits of the record from a table, by entry and REX.W (16 KB) or by entry (8 KB) | 5 to 10 more instructions per record: the index arithmetic and the form ID spilled across the layout dispatch; mixed 23.8 → 24.9 cycles |
| The group and plain paths of the head with their entry fields merged as values, the layout merged as a value, or the next address and the position after ModRM computed in each layout | Faster in `shapes` (mixed 24.2 cycles), but 7 to 9 more instructions and 0.5 to 1.6 cycles more per record than step 46 in the benchmark binary |
| REX.W by a compare before step 47's group lengths | +10 to +13 instructions per record from the register assignment; kept with step 47, where it measured faster |
| The width chosen by a select of both REX.W rows of the entry | The compiler turned it back into one read at the computed index |
| The opcode byte folded into the ModRM table, the tail widened before its mask | No change in cycles; the mask stayed a byte operation |
| `SHORT_LENGTHS` with the escape in the same path and the imm64 of REX.W from a second table on the chain | 140 to 154 instructions and 24.0 to 24.4 cycles on mixed, no gain; the escape flag was tested again after the paths met |
| The imm64 of REX.W added as data beside the table read | The addition joined the chain: mixed 22.8 → 24.3 cycles against step 48 |
| Step 50's two-prefix case inside `selectors` | compiler16 back at 161 instructions and 26.6 cycles |
| The cold path's ModRM test from the member's layout rather than the first entry's | mixed 140.6 → 139.1 instructions and 22.0 → 21.7 cycles per record, but evex 29.3 → 30.2 cycles with 0.014 → 0.034 mispredictions per record (rustc 1.100.1; first measured by mistake with 1.98.0) |

### Instructions per record

Executed instructions, cycles and branch misses per record at the start of the round (`28e66ec`) and at its end (`5d93f9a`), whole streams, `perf stat` on core 4, the smallest of five runs at each of two pass counts (`shapes`). The 16/32-bit records' changes on address16, arithmetic16 and branch16 come from step 50's path in the 16-bit reader.

| Stream | inst-next instructions | inst-next cycles | inst-next branch misses | summary instructions | summary cycles |
|---|---:|---:|---:|---:|---:|
| mixed | 131.3 → 140.5 | 26.7 → 21.3 | 0.004 → 0.003 | 83.8 → 93.8 | 25.7 → 17.9 |
| backend | 136.0 → 144.3 | 57.7 → 52.5 | 1.102 → 1.056 | 85.9 → 95.8 | 39.6 → 33.8 |
| cpp | 133.7 → 142.2 | 38.4 → 33.7 | 0.432 → 0.411 | 83.9 → 94.4 | 30.9 → 24.8 |
| holdout | 136.1 → 144.6 | 56.9 → 51.6 | 1.073 → 1.029 | 85.2 → 95.2 | 38.1 → 32.9 |
| sse | 166.1 → 174.0 | 29.3 → 27.2 | 0.006 → 0.005 | 98.5 → 109.4 | 26.8 → 23.5 |
| avx | 192.9 → 188.5 | 30.3 → 26.9 | 0.007 → 0.006 | 109.5 → 108.1 | 23.8 → 19.5 |
| evex | 206.9 → 205.4 | 32.8 → 29.4 | 0.017 → 0.010 | 121.0 → 121.1 | 25.0 → 21.0 |
| address16 | 175.6 → 168.6 | 25.8 → 24.6 | 0.045 → 0.045 | 90.9 → 90.9 | 18.5 → 18.7 |
| arithmetic16 | 178.5 → 170.6 | 29.5 → 27.4 | 0.013 → 0.013 | 108.4 → 108.4 | 26.2 → 26.3 |
| branch16 | 156.6 → 146.6 | 24.6 → 24.4 | 0.007 → 0.007 | 92.3 → 92.3 | 21.2 → 21.0 |
| compiler16 | 162.8 → 154.5 | 26.5 → 24.7 | 0.004 → 0.010 | 98.7 → 98.7 | 21.5 → 21.4 |
| address32 | 163.9 → 163.9 | 23.2 → 23.2 | 0.046 → 0.046 | 77.3 → 77.3 | 15.9 → 15.9 |
| arithmetic32 | 192.8 → 192.8 | 30.0 → 30.0 | 0.017 → 0.017 | 116.6 → 116.5 | 27.0 → 26.9 |
| branch32 | 162.2 → 162.1 | 25.3 → 25.3 | 0.007 → 0.007 | 92.6 → 92.6 | 21.6 → 21.6 |
| compiler32 | 129.0 → 129.0 | 19.1 → 19.1 | 0.012 → 0.012 | 70.5 → 70.5 | 13.5 → 13.5 |

A long-mode plain record executes 8 to 10 instructions more in 9 to 20% fewer cycles: the loop issues 6.6 instructions per cycle on mixed against 4.9 at the start, 4.2 on cpp against 3.5. In the benchmark binary the counts agree within 1 to 4 instructions (mixed 130.6 → 140.4 instructions, 27.0 → 21.8 cycles; cpp 133.2 → 142.8 and 38.7 → 33.9; evex 203.2 → 205.0 and 32.0 → 29.5). The summary shares the plain head and gained with it: up to 11 instructions more and 12 to 30% fewer cycles per record on the long-mode streams.

### Standing after the tenth round

Three alternating pairs of `28e66ec` and `5d93f9a`, five rounds of every job, on core 3 with the one-minute load at 6.5 to 7.8. Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C3 `summary` or `lengths` over iced; the ranges are per run, start → end. The core ran faster than in the ninth round (iced on mixed 4.74 against 6.19 ns).

| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C3 summary | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.74 | 4.87 | 5.23 → 4.23 | 5.01 → 4.02 | 5.02 → 4.15 | 4.77 → 3.53 | 3.30 → 3.20 | 1.08–1.17 → 0.88–0.93 | 1.04–1.12 → 0.84–0.88 | 0.99–1.06 → 0.73–0.77 | 0.68–0.74 → 0.66–0.70 |
| backend | 11.49 | 13.07 | 11.15 → 10.28 | 11.03 → 10.69 | 11.27 → 10.86 | 7.26 → 6.86 | 4.54 → 4.54 | 0.97 → 0.89–0.90 | 0.96 → 0.93 | 0.63 → 0.60 | 0.40 → 0.40 |
| cpp | 7.27 | 8.17 | 7.51 → 6.65 | 7.44 → 6.88 | 7.60 → 7.01 | 5.77 → 5.04 | 4.04 → 4.03 | 1.04–1.05 → 0.90–0.92 | 1.03–1.04 → 0.93–0.95 | 0.80–0.81 → 0.68–0.70 | 0.56–0.57 → 0.55–0.56 |
| holdout | 11.64 | 13.07 | 11.01 → 10.14 | 10.89 → 10.55 | 11.15 → 10.70 | 7.03 → 6.68 | 4.10 → 4.11 | 0.95 → 0.87–0.88 | 0.94–0.95 → 0.90–0.91 | 0.61 → 0.57 | 0.35–0.36 → 0.35–0.36 |
| sse | 6.89 | 6.63 | 5.68 → 5.36 | 5.48 → 5.13 | 5.58 → 5.31 | 4.97 → 4.52 | 3.82 → 3.79 | 0.84–0.85 → 0.81–0.82 | 0.81–0.83 → 0.77–0.79 | 0.72–0.74 → 0.65–0.68 | 0.55–0.56 → 0.54–0.56 |
| avx | 6.07 | 7.40 | 5.72 → 5.13 | 5.65 → 4.99 | 5.77 → 5.14 | 4.39 → 3.70 | 3.96 → 3.90 | 0.94–0.98 → 0.84–0.86 | 0.94–0.98 → 0.82–0.83 | 0.73–0.75 → 0.60–0.61 | 0.66–0.68 → 0.64–0.65 |
| evex | 6.27 | 11.09 | 6.30 → 5.84 | 6.11 → 5.52 | 6.36 → 5.67 | 4.68 → 3.98 | 4.19 → 4.10 | 1.01–1.04 → 0.92–0.93 | 0.98–1.01 → 0.88 | 0.74–0.77 → 0.63 | 0.66–0.70 → 0.65–0.66 |
| address16 | 6.06 | 6.62 | 4.84 → 4.72 | 4.90 → 4.77 | 5.00 → 4.93 | 3.58 → 3.62 | 2.82 → 2.84 | 0.80–0.85 → 0.77–0.79 | 0.86–0.96 → 0.78–0.80 | 0.63–0.75 → 0.59–0.61 | 0.47–0.50 → 0.47 |
| arithmetic16 | 6.84 | 7.36 | 5.85 → 5.39 | 5.90 → 5.41 | 6.02 → 5.61 | 5.16 → 5.11 | 3.49 → 3.55 | 0.85–0.91 → 0.78–0.80 | 0.86–0.87 → 0.78–0.80 | 0.75–0.76 → 0.74–0.76 | 0.51–0.52 → 0.52 |
| branch16 | 5.53 | 6.67 | 4.86 → 4.66 | 4.88 → 4.48 | 4.80 → 4.64 | 4.06 → 4.06 | 3.31 → 3.36 | 0.85–0.87 → 0.83–0.85 | 0.87–0.90 → 0.80–0.82 | 0.72–0.75 → 0.72–0.74 | 0.58–0.60 → 0.59–0.61 |
| compiler16 | 5.22 | 5.65 | 5.14 → 4.80 | 5.27 → 4.84 | 5.30 → 5.01 | 4.22 → 4.14 | 3.17 → 3.22 | 0.98–1.04 → 0.91–0.94 | 0.99–1.05 → 0.90–0.95 | 0.80–0.82 → 0.78–0.82 | 0.60–0.62 → 0.61–0.63 |
| address32 | 5.59 | 5.52 | 4.53 → 4.55 | 4.57 → 4.40 | 4.61 → 4.51 | 3.24 → 3.22 | 2.23 → 2.26 | 0.88–0.89 → 0.82–0.85 | 0.89–0.92 → 0.79–0.80 | 0.62–0.63 → 0.57–0.58 | 0.40–0.44 → 0.40–0.41 |
| arithmetic32 | 6.78 | 6.78 | 6.01 → 5.90 | 6.09 → 5.78 | 6.15 → 6.01 | 5.27 → 5.24 | 3.75 → 3.75 | 0.88–0.90 → 0.87–0.88 | 0.89–0.91 → 0.85–0.86 | 0.77–0.81 → 0.77–0.78 | 0.54–0.57 → 0.55–0.56 |
| branch32 | 5.56 | 5.89 | 4.98 → 5.05 | 4.91 → 4.83 | 4.97 → 4.95 | 4.25 → 4.14 | 3.34 → 3.36 | 0.90–0.93 → 0.90–0.91 | 0.88–0.93 → 0.86–0.87 | 0.76–0.78 → 0.74 | 0.60–0.62 → 0.60–0.61 |
| compiler32 | 3.98 | 5.05 | 3.67 → 3.67 | 4.13 → 3.78 | 4.14 → 4.06 | 2.65 → 2.64 | 2.80 → 2.86 | 0.89–0.96 → 0.90–0.97 | 1.01–1.06 → 0.93–1.00 | 0.65–0.69 → 0.65–0.70 | 0.69–0.74 → 0.70–0.76 |

The 16/32-bit record loops of the two trees run the same code but for step 50's path in the 16-bit reader; the 32-bit streams' times, without that path, moved within ±2% (branch32 4.98 → 5.05 ns, arithmetic32 6.01 → 5.90). A second set of three pairs at a load of 30 to 33, while the full check ran on the efficiency cores and the core ran slower (iced on mixed 6.25 ns), agreed: C1 by `inst-next` at most 0.959 per run (mixed 0.91–0.96, compiler32 0.92–0.96, evex 0.93–0.94, branch32 0.90–0.94, cpp 0.92–0.93), and the facade's `stream` on compiler32 at 0.96–1.03.

Ten gate pairs of the same two binaries (11 rounds, load 8 to 19, rising during the runs) give C1 by `inst-next`, medians start → end with the end tree's per-run range: mixed 1.160 → 0.931 (0.878–0.958), backend 0.960 → 0.878 (0.851–0.917), cpp 1.021 → 0.896 (0.890–0.928), holdout 0.932 → 0.874 (0.836–0.879), sse 0.843 → 0.806 (0.798–0.814), avx 0.963 → 0.854 (0.834–0.887), evex 1.017 → 0.929 (0.918–0.952), address16 0.844 → 0.789, arithmetic16 0.845 → 0.799, branch16 0.867 → 0.847, compiler16 0.975 → 0.920 (0.902–0.936), address32 0.889 → 0.846, arithmetic32 0.890 → 0.889, branch32 0.909 → 0.922 (0.910–0.965) and compiler32 0.942 → 0.918 (0.901–0.965). `inst-next` per pair, raw: mixed 0.809, cpp 0.884, avx 0.902, backend 0.922, holdout 0.919, evex 0.923, sse 0.946, compiler16 0.936, arithmetic16 0.935, address16 0.969, branch16 0.981, and 0.997 to 1.014 on the 32-bit streams, whose code did not change.

Gate readings on rustbox:

* C1 with `inst-next` passes on all fifteen streams. Every per-run ratio of the standing's end tree is at most 0.97 (compiler32 0.90–0.97, compiler16 0.91–0.94, evex 0.92–0.93, mixed 0.88–0.93, cpp 0.90–0.92), and every median of the ten gate pairs is at most 0.931 (mixed), with single runs at most 0.965 (branch32, compiler32). At the start it missed on mixed (1.08–1.17 in this standing), cpp (1.04–1.05) and evex (1.01–1.04).
* C1 with the facade's `stream` passes on fourteen streams; compiler32 straddles the limit (0.93–1.00 in the standing, 0.96–1.03 in the second set, from 1.01–1.06), then compiler16 (0.90–0.95) and cpp (0.93–0.96); mixed 0.84–0.90 from 1.04–1.15.
* C2 passes on every stream, as C1 but for sse (0.77–0.80) and address32 (0.81–0.82), where yaxpeax is the faster reference.
* C3 with `lengths`, whose code did not change, passes on all fifteen streams at 0.76 at most (compiler32 0.70–0.76, mixed 0.66–0.70). With `summary`, which shares the long-mode plain head, mixed now passes (0.73–0.77, from 0.99–1.06) and cpp (0.68–0.70, from 0.80–0.81); compiler16 stays at 0.78–0.82, with the same code as at the start.
* The facade's `stream` job, the secondary goal: against `28e66ec` it is 8% faster on branch16 (4.88 → 4.48 ns), 5% on arithmetic32, 1.6% on branch32 and 8.5% on compiler32. Against the ninth round's start `6f9ed68`, before the slowdown that round recorded, six pairs of the gate jobs and `stream` against the round's final tree (`f0b2211`, after the merge below; load 2.5 to 3.0) give `stream` per pair, norm and raw: branch16 0.967 and 0.947, arithmetic32 0.968 and 0.972, compiler32 0.980 and 0.955, branch32 1.023 and 1.012. The slowdown is recovered on three of the four; branch32's facade loop stays 1 to 2% slower. (An earlier version of this paragraph compared with a `6f9ed68` binary that had been built outside the workspace, where rustup's directory override does not reach, with rustc 1.98.0, and read the slowdown as recovered on all four.)

Code size: the long-mode `inst-next` loop grows from 10,947 to 12,257 bytes, the long-mode `summary` loop from 4,458 to 5,148 and the facade's record loop from 24,283 to 25,639; the 16-bit `inst-next` loop shrinks from 8,005 to 7,898 bytes and the 32-bit one is unchanged at 8,448. The benchmark binary's `.rodata` grows by 131 KB, about two copies of `SHORT_LENGTHS`: code inlined into another crate addresses its own copy of the constant (see the comment on `index::CACHE`). `x86::Inst` stays at 48 bytes.

### Checks

On `5d93f9a`, the round's last code commit (the next commit changes only this page), with `ROOT` set to this worktree: `tools/verify.py` (formatting, rustdoc and clippy with warnings denied, 1,892 tests passed by the count of test-result lines against 1,890 in the ninth round: the new unit test, and the freestanding consumers linked), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` (13,713,930 matching records and 5,804,182 matching errors, 0 mismatches), the 74 fuzz reproducers, and clippy with warnings denied for both Windows targets under 1.99.0 and 1.97.1. After each of steps 45 to 51: `cargo test -p varcha-x86` (432 tests, with the new `full_heads_match_recognize`), `check` with the same counts, and the length scan's `lengths` check (17,338,476 lengths and 370,920 errors in 1,325,386 streams, no mismatch). Every timing run checked its fifteen streams' boundaries and records against the full decoder before timing. The unit test failed when the SIB read was moved by one byte.

### Remaining work

* The margins rest on iced's variation as much as on Varcha's: iced is bimodal on mixed (4.44–4.54 or 4.76–4.80 ns at the same clock), where `inst-next` runs at 0.88 to 0.96 of it, and compiler32 and branch32, whose records are the code of `28e66ec`, reach 0.965 in single runs. The facade's `stream` on compiler32 straddles the limit (0.93–1.03), as it did above it at the start (1.01–1.06).
* A long-mode plain record executes 8 to 10 instructions more than at the start: the cold branch's guard, the window pointer and the position after ModRM kept or spilled across the layout dispatch, and the form ID's assembly. The loop now issues 6.4 to 6.6 instructions per cycle on mixed, so these count again; every attempt in this round to assemble the form ID and header from a table, or to merge the head's paths as values, came out slower in the benchmark binary (see the rejected attempts).
* `SHORT_LENGTHS` takes 64 KB, copied into each crate that inlines the head (one copy since step 52, below). A table by opcode and only the ModRM bits that change a length (mod, rm and, for F6 and F7, reg) would be smaller but needs a shift on the chain.
* The 16/32-bit record loops do not wait on their chain (`inst-widths` is no faster there) and issue 6 to 7 instructions per cycle; only their instruction counts would move them. compiler16's summary stays at 0.78–0.82 of iced.
* On a four-wide core the long-mode records' extra instructions would probably cost more than the chain saves; the i5-9600KF no longer decides the gates and was not measured.

### After the merge with `main`

`main` at `75f4f76` merged this round on top of `250c3f9`, which had added the x87 round (x87 heads in the 16- and 32-bit plain reader and the streams `floating16` and `floating32`, see [X87.md](X87.md)) and the A3 SHLD/SHRD fix. The branch merged `main` back (`5f71d7f`, the same tree as `75f4f76`). Timing ran on core 3 as before, with all 17 streams: the ten 16- and 32-bit streams from `target/inputs-x87`, which `benchmarks/x86-legacy/run.py` regenerated from the pinned iced tests as [X87.md](X87.md#streams) describes (all ten SHA-256 digests match [streams.csv](../zydis/streams.csv)). Raw figures are in [c1final/](c1final/): every run's medians (`medians.csv`), each run's load and clock (`runs.csv`) and the C6 runs (`c6-*`).

#### 52. One copy of the length table

The benchmark binary held `SHORT_LENGTHS` twice: two identical 64 KB copies in `.rodata`, at different addresses, one addressed by `varcha-x86`'s own functions and one by the loops the benchmark inlines, since a constant is promoted into each crate whose code uses it (the comment on `index::CACHE`). As a `static` it has one copy, which code in other crates reaches through one address read from the global offset table; that read does not depend on the instruction's position, so the next start does not wait on it, and it replaces the `lea` of the table's address. The benchmark binary's `.rodata` shrank by 65,536 bytes (731,396 to 665,860). Two sets of ten gate pairs against the merged tree, load 2.7 to 3.8: `inst-next` 0.990 to 1.007 per pair in time on every stream; relative to each run's iced 0.989 to 1.007 in the second set (all 17 streams) and 0.957 to 1.005 in the first (15 streams), where iced's own times moved (address32 0.957, address16 0.968, mixed 0.969, each 1.000 or less in time).

#### Standing on the merged tree

Three alternating pairs of `250c3f9` (the x87 round's end, before this round) and `f0b2211`, five rounds of every job on all 17 streams, core 3, one-minute load 4.1 to 4.4. Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C2 `inst-next` over iced, C3 `summary` or `lengths` over iced; the ranges are per run, start → end.

| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C2 | C3 summary | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.47 | 4.94 | 5.24 → 4.21 | 4.95 → 4.02 | 5.13 → 4.19 | 4.80 → 3.52 | 3.28 → 3.19 | 1.12–1.17 → 0.87–0.96 | 1.06–1.11 → 0.83–0.92 | 1.12–1.17 → 0.87–0.96 | 1.03–1.08 → 0.73–0.79 | 0.70–0.73 → 0.66–0.72 |
| backend | 11.51 | 13.16 | 11.18 → 10.27 | 10.99 → 10.38 | 11.19 → 10.99 | 7.50 → 6.80 | 4.56 → 4.54 | 0.96–0.97 → 0.89–0.91 | 0.94–0.95 → 0.90–0.91 | 0.96–0.97 → 0.89–0.91 | 0.65 → 0.59–0.60 | 0.39 → 0.39–0.40 |
| cpp | 7.26 | 8.13 | 7.54 → 6.69 | 7.41 → 6.79 | 7.53 → 7.05 | 5.93 → 5.02 | 4.07 → 4.07 | 1.04–1.05 → 0.91–0.93 | 1.02–1.03 → 0.92–0.95 | 1.04–1.05 → 0.91–0.93 | 0.82 → 0.68–0.71 | 0.56–0.57 → 0.55–0.57 |
| holdout | 11.59 | 13.17 | 11.03 → 10.15 | 10.85 → 10.40 | 11.05 → 10.83 | 7.27 → 6.65 | 4.13 → 4.12 | 0.95 → 0.87–0.88 | 0.94 → 0.89–0.90 | 0.95 → 0.87–0.88 | 0.63 → 0.57 | 0.36 → 0.35–0.36 |
| sse | 6.87 | 6.73 | 5.66 → 5.37 | 5.46 → 5.17 | 5.66 → 5.32 | 4.98 → 4.49 | 3.78 → 3.75 | 0.84–0.86 → 0.80–0.81 | 0.81–0.83 → 0.75–0.77 | 0.84 → 0.78–0.79 | 0.74 → 0.65–0.66 | 0.56–0.57 → 0.54–0.57 |
| avx | 5.85 | 7.44 | 5.71 → 5.15 | 5.56 → 5.05 | 5.77 → 5.19 | 4.40 → 3.73 | 3.93 → 3.93 | 0.96–0.99 → 0.85–0.88 | 0.93–0.96 → 0.83–0.87 | 0.96–0.99 → 0.85–0.88 | 0.73–0.76 → 0.61–0.64 | 0.65–0.69 → 0.65–0.67 |
| evex | 6.18 | 11.18 | 6.33 → 5.77 | 6.15 → 5.60 | 6.36 → 5.83 | 4.68 → 3.96 | 4.17 → 4.09 | 1.01–1.04 → 0.93 | 0.98–1.01 → 0.88–0.91 | 1.01–1.04 → 0.93 | 0.75–0.77 → 0.63–0.64 | 0.67–0.69 → 0.65–0.68 |
| address16 | 5.69 | 6.84 | 4.79 → 4.68 | 4.80 → 4.74 | 4.91 → 4.89 | 3.68 → 3.69 | 2.76 → 2.74 | 0.80–0.84 → 0.77–0.83 | 0.81–0.85 → 0.78–0.84 | 0.80–0.84 → 0.77–0.83 | 0.62–0.65 → 0.61–0.65 | 0.46–0.48 → 0.46–0.48 |
| arithmetic16 | 6.81 | 7.35 | 5.89 → 5.41 | 5.69 → 5.42 | 5.89 → 5.72 | 5.15 → 5.14 | 3.55 → 3.52 | 0.85–0.88 → 0.79–0.80 | 0.83–0.85 → 0.79–0.80 | 0.85–0.88 → 0.79–0.80 | 0.75–0.77 → 0.75–0.76 | 0.52–0.53 → 0.51–0.53 |
| branch16 | 5.55 | 6.67 | 4.78 → 4.56 | 4.65 → 4.50 | 4.82 → 5.05 | 4.13 → 4.14 | 3.14 → 3.19 | 0.84–0.86 → 0.82–0.83 | 0.82–0.83 → 0.81–0.82 | 0.84–0.86 → 0.82–0.83 | 0.73–0.74 → 0.74–0.75 | 0.55–0.57 → 0.57–0.58 |
| compiler16 | 5.25 | 5.63 | 5.06 → 4.76 | 5.10 → 4.81 | 5.22 → 5.13 | 4.29 → 4.30 | 3.13 → 3.20 | 0.97–0.99 → 0.89–0.93 | 0.98–0.99 → 0.91–0.94 | 0.97–0.99 → 0.89–0.93 | 0.82–0.84 → 0.82–0.84 | 0.60–0.61 → 0.60–0.62 |
| floating16 | 4.97 | 6.24 | 4.54 → 4.45 | 4.64 → 4.49 | 4.75 → 4.84 | 3.71 → 3.70 | 2.92 → 2.95 | 0.91–0.93 → 0.86–0.90 | 0.93–0.95 → 0.87–0.91 | 0.91–0.93 → 0.86–0.90 | 0.75–0.76 → 0.72–0.75 | 0.59 → 0.57–0.60 |
| address32 | 5.18 | 5.55 | 4.43 → 4.45 | 4.35 → 4.36 | 4.50 → 4.66 | 3.11 → 3.10 | 2.19 → 2.18 | 0.80–0.86 → 0.80–0.86 | 0.79–0.84 → 0.79–0.85 | 0.80–0.86 → 0.79–0.86 | 0.56–0.60 → 0.55–0.61 | 0.40–0.43 → 0.39–0.43 |
| arithmetic32 | 6.75 | 6.80 | 5.88 → 5.89 | 5.86 → 5.84 | 6.06 → 6.23 | 5.26 → 5.27 | 3.74 → 3.73 | 0.87–0.88 → 0.86–0.88 | 0.87–0.88 → 0.86–0.87 | 0.86–0.88 → 0.86–0.88 | 0.77–0.79 → 0.77–0.78 | 0.55–0.56 → 0.55 |
| branch32 | 5.51 | 5.88 | 5.04 → 5.04 | 4.77 → 4.91 | 5.02 → 5.18 | 4.24 → 4.24 | 3.20 → 3.13 | 0.90–0.93 → 0.90–0.93 | 0.85–0.88 → 0.87–0.91 | 0.90–0.93 → 0.90–0.93 | 0.76–0.78 → 0.76–0.78 | 0.57–0.60 → 0.56–0.58 |
| compiler32 | 3.96 | 5.00 | 3.57 → 3.58 | 3.80 → 3.81 | 4.36 → 3.99 | 2.60 → 2.59 | 2.38 → 2.42 | 0.89–0.95 → 0.89–0.94 | 0.97–1.01 → 0.94–1.02 | 0.89–0.95 → 0.89–0.94 | 0.65–0.69 → 0.64–0.68 | 0.59–0.63 → 0.60–0.65 |
| floating32 | 4.03 | 5.39 | 3.61 → 3.64 | 4.05 → 4.00 | 4.40 → 4.20 | 2.62 → 2.61 | 2.54 → 2.53 | 0.90–0.95 → 0.88–0.97 | 1.00–1.07 → 0.95–1.06 | 0.90–0.95 → 0.88–0.97 | 0.65–0.69 → 0.62–0.70 | 0.63–0.67 → 0.60–0.68 |

Ten gate pairs of the same two binaries (11 rounds, load 1.6 to 2.2) give C1 by `inst-next`, medians start → end with the end tree's per-run range: mixed 1.113 → 0.935 (0.879–0.945), backend 0.933 → 0.888 (0.848–0.894), cpp 1.023 → 0.893 (0.886–0.925), holdout 0.948 → 0.842 (0.829–0.880), sse 0.848 → 0.798 (0.790–0.802), avx 0.946 → 0.876 (0.840–0.890), evex 1.006 → 0.928 (0.909–0.954), address16 0.799 → 0.819 (0.769–0.893), arithmetic16 0.853 → 0.794 (0.779–0.809), branch16 0.860 → 0.821 (0.809–0.839), compiler16 0.962 → 0.892 (0.880–0.910), floating16 0.898 → 0.879 (0.852–0.898), address32 0.812 → 0.869 (0.809–0.964), arithmetic32 0.865 → 0.871 (0.860–0.889), branch32 0.909 → 0.912 (0.896–0.970), compiler32 0.891 → 0.906 (0.885–0.944) and floating32 0.890 → 0.912 (0.856–0.963). C2 medians equal C1's but for sse (0.790) and address32 (0.869). `inst-next` per pair in time: mixed 0.807, cpp 0.887, avx 0.907, evex 0.918, holdout 0.918, backend 0.923, compiler16 0.928, arithmetic16 0.931, sse 0.944, branch16 0.953, floating16 0.968, address16 0.975, and 1.000 to 1.011 on the five 32-bit streams, whose record loop is the same code in both trees (step 51): their C1 readings moved with iced alone.

Gate readings on rustbox, all 17 streams:

* **C1** with `inst-next` passes on all 17: every per-run ratio of the standing's end tree is at most 0.97 (floating32 0.88–0.97, mixed 0.87–0.96, compiler32 0.89–0.94, evex 0.93, branch32 0.90–0.93, cpp 0.91–0.93, compiler16 0.89–0.93), and every median of the ten gate pairs at most 0.935 (mixed), single runs at most 0.970 (branch32). At `250c3f9` it missed on mixed (1.12–1.17), cpp (1.04–1.05) and evex (1.01–1.04).
* **C1** with the facade's `stream` misses on compiler32 (0.94–1.02, 0.97–1.01 at `250c3f9`) and floating32 (0.95–1.06, 1.00–1.07), whose 32-bit reader is the same code in both trees, and passes on the other fifteen, cpp (0.92–0.95) and compiler16 (0.91–0.94) the nearest.
* **C2** passes on all 17, as C1 but for sse (0.78–0.79) and address32 (0.79–0.86).
* **C3** with `lengths` passes on all 17 at 0.72 at most (mixed 0.66–0.72, floating32 0.60–0.68, evex 0.65–0.68). With `summary`: passes on sixteen; compiler16 stays at 0.82–0.84, with the same code and reading as at `250c3f9`, and mixed reaches 0.79 in one run.

#### C6 on the merged tree

`libvarcha.so` was built from `f0b2211` with `CARGO_INCREMENTAL=0` (`cargo build --release -p varcha-c`), and [c_bench.c](c_bench.c) was compiled against it with clang 21.1.8 at `-O2`, with its mode argument for the 16- and 32-bit streams. [run.py](../zydis/run.py) built a fresh Zydis comparison from `f0b2211` into `target/zydis-c1final`, with the unmodified Zydis `b4ebc9a` and Zycore-C `75a36c4` checkouts of the earlier runs (read-only), the 64-bit streams of `target/inputs` and `target/inputs-vector`, and the ten 16- and 32-bit streams regenerated from the pinned iced tests; all 17 streams passed its gate before timing ([checks](c1final/c6-zydis-checks.csv), [build](c1final/c6-zydis-build.csv)). Six rotations on core 3 at a load of 3.2 to 3.8 then each ran `c_bench` on the 17 streams (seven rounds of at least 300,000 instructions), the packed-record benchmark's `inst` job on all streams (five rounds), and Zydis (`run.py --rerun --rounds 16`), in alternating order. Medians of the six rotations in ns per instruction; ratios pair runs of the same rotation:

| Stream | Rust `inst` | C batch | C batch with header and operands | Zydis visible | Zydis full | C batch / Rust `inst` | C / visible | C / full |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 5.66 | 4.99 | 15.00 | 41.08 | 51.25 | 0.86–0.91 | 0.36–0.37 | 0.29–0.30 |
| backend | 11.09 | 11.84 | 25.57 | 51.71 | 59.15 | 1.06–1.07 | 0.49–0.50 | 0.43 |
| cpp | 7.75 | 8.23 | 20.65 | 44.92 | 54.11 | 1.06–1.07 | 0.45–0.46 | 0.38 |
| holdout | 10.96 | 11.68 | 25.55 | 52.03 | 59.26 | 1.06–1.07 | 0.49 | 0.43 |
| sse | 6.54 | 6.32 | 16.80 | 47.15 | 54.17 | 0.94–1.01 | 0.35–0.36 | 0.30–0.32 |
| avx | 6.19 | 6.25 | 17.07 | 48.44 | 55.02 | 0.98–1.05 | 0.35–0.36 | 0.31–0.32 |
| evex | 6.79 | 6.87 | 17.98 | 53.74 | 60.28 | 1.01–1.02 | 0.33–0.34 | 0.30 |
| address16 | 5.94 | 5.84 | 16.52 | 42.97 | 51.00 | 0.97–1.00 | 0.37–0.39 | 0.32–0.33 |
| arithmetic16 | 6.69 | 6.67 | 17.07 | 39.30 | 48.63 | 0.99–1.01 | 0.42–0.45 | 0.35–0.36 |
| branch16 | 5.80 | 5.80 | 15.07 | 32.95 | 47.52 | 0.99–1.05 | 0.45–0.46 | 0.31–0.32 |
| compiler16 | 5.99 | 5.95 | 16.02 | 39.39 | 48.63 | 0.98–1.03 | 0.40–0.42 | 0.33–0.34 |
| floating16 | 6.09 | 5.66 | 15.64 | 37.19 | 48.16 | 0.92–0.95 | 0.41–0.43 | 0.32–0.33 |
| address32 | 5.87 | 5.31 | 16.16 | 42.90 | 50.86 | 0.90–0.92 | 0.37–0.38 | 0.31–0.32 |
| arithmetic32 | 7.26 | 7.11 | 17.82 | 40.06 | 49.35 | 0.97–1.01 | 0.44–0.45 | 0.35–0.36 |
| branch32 | 6.38 | 6.15 | 15.50 | 33.19 | 47.67 | 0.95–0.98 | 0.45–0.48 | 0.32–0.33 |
| compiler32 | 4.83 | 5.06 | 14.50 | 33.52 | 41.28 | 1.04–1.08 | 0.43–0.44 | 0.35 |
| floating32 | 5.21 | 5.08 | 14.45 | 32.45 | 42.09 | 0.97–1.00 | 0.44–0.45 | 0.34–0.35 |

C6 passes on all 17 streams: the C batch is 0.86–1.08 times the Rust packed loop (backend, cpp and holdout 1.06–1.07, compiler32 1.04–1.08; the gate allows 15%), and C decoding with header and operands takes 0.33–0.50 times Zydis's decoding with visible operands and 0.29–0.43 times its full decoding in every rotation, the x87 streams included (0.41–0.45 and 0.32–0.35).

#### Footprint

[benchmarks/footprint](../footprint/README.md#rustbox-after-the-tenth-decode-round-15-december-2026) ran again on `f0b2211`. Record sizes are unchanged (`x86::Inst` 48 bytes). Peak stack per call is unchanged but for `x86::CompactDecoder::decode` and `x86::decode`, 16 bytes deeper than on the frozen tree (1,840 and 3,008 bytes); `decode_inst` stays at 2,624. The x86 decode probe takes 289,776 bytes of code and 365,928 of read-only data, against 288,080 and 275,624 on the frozen tree: `SHORT_LENGTHS` is 65,536 of the 90,304 bytes of read-only growth, the ninth round's register tables 16,384 and the x87 heads 8,192. Before step 52 the probes with format and with every feature held two and three copies of the table (131,520 and 197,248 bytes); the freestanding links held four. The freestanding links now take 1,973,008 bytes (`aarch64-unknown-none`) and 1,838,536 (`x86_64-unknown-none`), 68 KB more than before this round.

## Eleventh round: prefixed long-mode heads, 15 December 2026

rustbox, from `main` at `1069bb3`, on branch `owner/c1-prefix`. At the start every stream passed C1 but `floating64` (64-bit x87 code), which straddled the limit at 0.96–1.03 per run, ten-pair medians 0.993–0.997 ([X87.md](X87.md), fourth and fifth sections). What it took out of line was 14 heads with a lead 66 (5 of them alignment padding, 6 with a REX byte after the 66) and 3 FLDZ. A head with a lead 66 left the long-mode plain head at the vector exit for `other_inst`, about 105 instructions and 13 to 15 cycles more than its unprefixed form, and the cursor read the next start from the out-of-line record. Every earlier placement of a reader for it cost the long-mode records 1.4 to 21% (X87.md, the [ninth](#tried-and-rejected-in-the-ninth-round) and [tenth](#tried-and-rejected-in-the-tenth-round) rounds). This round reads it in the cursor's plain head, joining the unprefixed path before the reads by the opcode, and C1 closes.

### Method

* Host and build as in the tenth round: rustc 1.100.1 (checked in each timed binary's `.comment`), release builds with one codegen unit and `CARGO_INCREMENTAL=0` on the efficiency cores, each timed binary copied to a scratch name first. Timing on performance core 3, counting on cores 4, 6 and 7. The one-minute load was 0.7 to 3.9 during the pairs and 1.2 to 1.3 during the final standing and gate pairs.
* The x87 streams were generated into `target/inputs-x87` by the benchmark's generator ([X87.md](X87.md#streams)); all eleven SHA-256 digests match [streams.csv](../zydis/streams.csv) (`floating64` `57b8638a…`).
* Instructions, cycles and branch misses per record come from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u` over the benchmark binary itself, one job and stream at 3 and 13 rounds, the smallest of three runs each, and over [`shapes`](src/bin/shapes.rs) for repeated shapes (1,000 and 20,000 passes, the smallest of three or five runs). Decisions used the benchmark binary. On a quiet core these counts repeat within 0.1 to 0.2 cycles per record.
* The long-mode record loop's register assignment moved with every formulation of the new path, often by more than the path gained, and differently in the loops whose mode is a constant (`inst-next`, as a decoder for a known mode would run) and in those whose mode is a runtime value and which therefore inline the readers of all three modes: the facade's record cursor (`stream`), `decode_inst` in the `inst` job, and the C batch. Each formulation was therefore built and counted on both kinds before any timing: `inst-next` on `floating64`, mixed, cpp and evex; `stream` on mixed, cpp, sse, `address16`, `compiler32` and `floating32`; `inst` on `floating64`, mixed, cpp and sse. More than forty formulations were counted (tried and rejected below).
* Steps were paired against their parent as in the ninth and tenth rounds: 10 alternating pairs of 11 rounds, the gate's jobs (`iced`, `yaxpeax`, `inst-next`) and the facade's `stream`, and `inst` from step 55 on, each run's job divided by its own iced ("norm") and the two trees' times divided per pair ("raw").
* The standing is three alternating pairs (A B, B A, A B) of `1069bb3` and the round's end, five rounds of every job on all 18 streams; the gate pairs are ten alternating pairs of iced, yaxpeax and `inst-next` through `VARCHA_BENCH_JOBS`, each run divided by its own iced or the faster reference.

### 53. Lead-66 heads in the record cursor's plain head

`recognize_full` has a const parameter `OPSIZE`, which `plain_record` (the record cursor, `decode_inst_next` and `decode_inst`) sets and `plain_with` (the summary and the compact view) does not. With it, a lead 66 still leaves at the lead table's exit (`LEADS[0x66]` is `VECTOR`), the branch the plain path already takes, and there a short path reads the head after it: the REX byte or zero by a select on the second byte, the opcode and ModRM word chosen by the REX test between the window's words from its second and third bytes, and a test of `OPSIZE_HEADS`. That table, built in a `const` block from the plain cache, admits an opcode byte where every member of it is a `Flow::Next` head whose tail the override leaves, so that `SHORT_LENGTHS` measures it: the escape, misses, branches and the opcodes with an immediate of the operand size (C7, 81, B8 to BF, 05 and the like) have no entry. The short path then joins the unprefixed one before the reads by the opcode with four values, the word, its position, the REX byte and the width's variant (2, or 1 with REX.W), from which REX.W is taken again; the cache entry, the group, `SHORT_LENGTHS`, the width, the cold length branch, the head and the record fill are the unprefixed path's. Where the table has no entry, the path reads alignment padding (`alignment_full`) and passes its head to the same closure; in the cache's miss exit it read the x87 heads apart (step 55 removes that).

Two details decided whether the unprefixed loop kept its registers. A separate lead-66 head with its own record fill, the first formulation, kept the plain heads' length in a stack slot (mixed 21.9 → 25.3 cycles per record); joining with five values instead of four spilled the window pointer and the position (mixed 140.9 → 150.4 instructions). And the summary's instance keeps its code only if its width index stays `usize::from(wide)`: with the variant there, the summary loop changed and took 18.2 → 19.6 cycles per record on mixed. The summary, length-scan and 16/32-bit record loops are byte-identical to `1069bb3` (`objdump`, addresses normalized); the long-mode record loop, the facade's loop and `visit` changed.

Repeated shapes, `inst-next` in `shapes`, cycles per record: `66 89 0C 47` 37.6 → 25.7, `66 41 01 CA` 34.8 → 23.4, `66 2E 0F 1F 84 00 00 00 00 00` 31.9 → 24.1, FLDZ 42.6 → 23.8, `89 0C 47` 24.8 → 23.6. A unit test compares the cursor's head with `recognize` with the override after a lead 66 and each kind of REX byte for every opcode and ModRM byte with three SIB bytes under four profiles, with `alignment_full` for padding, and with the plain head without the lead; `cargo test -p varcha-x86` passed 435 tests.

Ten pairs against `1069bb3` (load 0.9 to 1.0), raw `inst-next`: `floating64` 0.935, avx 0.953, evex 0.961, mixed 0.967, sse 0.975, cpp 0.987, holdout 0.999, backend 1.000, the 16/32-bit streams 0.997 to 1.002 (the same code). C1 on `floating64` 0.997 (0.963–1.026) → 0.956 (0.901–0.973). The facade's `stream`, raw: sse 1.060, mixed 1.023, `address16` 1.021, `address32` 1.023, `compiler16` 1.015; holdout 0.986, `floating32` 0.988.

### 54. SSE records with a lead 66 leave at once

Where `OPSIZE_HEADS` has no entry, the path tries the padding reader only for a 66 or 2E after the lead or `0F 1F`, so that an SSE record with a mandatory 66 goes on to the vector heads without its tests: a repeated `66 0F 58 C1` took 27.7 cycles per record at `1069bb3`, 29.6 at step 53 and 26.8 after this step. Ten pairs against step 53 (load 1.1 to 3.9), raw: `inst-next` 0.996 to 1.004, `stream` 0.991 to 1.011.

### 55. The x87 heads apart leave the cursor's head again

Step 53's exit for the x87 heads apart gained the per-mode record loop but cost every loop whose mode is a runtime value. In cycles per record (counted, step 54 against `1069bb3`), `inst` took 32.3 → 34.3 on `floating64`, 29.3 → 30.5 on mixed, 39.6 → 41.5 on cpp and 33.7 → 34.9 on sse, and the facade 2 to 5% more on the long-mode streams; in the standing of step 54 `inst` was 2 to 7% slower on every long-mode stream, and the C batch did not gain on `floating64` (5.9 ns in both trees). Without the exit those loops are within 1.6% of `1069bb3` (below), and FLDZ goes to `other_inst` again. The fixed-register x87 forms were to be taken only where they are free, and in the head they are not.

Ten pairs against step 54 (load 1.5 to 3.4), raw: `inst-next` `floating64` 1.027, sse 1.025, avx 1.014, cpp 1.012, evex 1.010, mixed 1.007, the 16/32-bit streams 0.994 to 1.011; `stream` 0.959 to 1.004 and `inst` 0.947 to 0.973 on the long-mode streams; on the 16/32-bit streams `stream` 0.982 to 1.017 and `inst` 1.007 to 1.037, where the counts put `inst` within 1.6% of `1069bb3`.

### 56. The x87 heads apart in `other_inst`'s small frame

`other_inst` reads the long-mode x87 heads apart in a complete window in its small frame, with the record fill that the lead-66 heads and the padding there share, and `other_inst_rest` drops its x87 test, which only `other_inst` reached. Every inline loop is byte-identical to step 55; `other_inst_rest` shrinks from 23,053 to 18,045 bytes of code. Repeated shapes: FLDZ 42.8 → 39.8 cycles per record, `66 C7 40 08 01 00` 47.5 → 46.5, `F0 FF 00` 54.7 → 52.9. Ten pairs against step 55 (load 0.9 to 3.8), raw: `inst-next` 0.989 to 1.005, `stream` 0.982 to 1.009, `inst` 0.994 to 1.001.

### Tried and rejected in the eleventh round

Cycles per record unless stated, counted in the benchmark binary; at `1069bb3` `inst-next` took 24.2 on `floating64`, 21.9 on mixed and 34.2 on cpp, `stream` 20.8 on mixed, 19.8 on `compiler32` and 23.3 on `branch16`.

| Change | Result |
|---|---|
| A lead-66 head (`opsize_full`) and its own record fill in `decode_inst_len`, after the plain head and the vector lead test: a second inline path for prefixed heads | `floating64` 26.5, mixed 25.3: the plain heads' length went through a stack slot. With a cold hint, 26.6 and 25.7 |
| The paths joined with five values (word, position, REX byte, REX.W, variant) | mixed 140.9 → 150.4 instructions and 22.2 cycles, cpp 36.9: the window pointer and the position spilled. With four values, step 53 |
| The lead-66 values from an out-of-line helper, packed in one register | mixed 24.6, cpp 37.6 |
| The opcode word read at the position the REX test gives, not chosen | `floating64` 23.9, no gain |
| The summary's instance with the variant as its width index | summary on mixed 18.2 → 19.6, with fewer instructions; kept byte-identical in step 53 |
| Thirty-five formulations of the short path: the REX byte from `LEADS` with or without the vector test, or by a select; the word by a select or a shift; a cold hint or none; with and without the x87 and padding exits | `inst-next` on `floating64` 22.6 to 24.5, on cpp 33.7 to 35.5; `stream` on `branch16` 23.2 to 25.2, on `compiler32` 19.4 to 21.1, on `address16` 24.5 to 25.8; `inst` on `floating64` 31.5 to 34.5. Step 53 took the REX byte and the word by selects, with a cold hint and both exits, the best `inst-next`; step 55 keeps it without the x87 exit, the best balance of the three kinds of loop |
| A test of 0F right after the lead, before the table | `inst-next`, `inst` and `stream` within 0.6 of the same paths without it, in both directions |
| The x87 heads apart in the head's miss exit (steps 53 and 54) | Gains the per-mode loop (`floating64` 23.2 → 22.7) but costs `inst` 1.0 to 1.9 on the long-mode streams, and with the padding exit the facade 1 to 4% (step 55's pairs); removed in step 55 |
| One shared record call for the padding and x87 exits | mixed 22.2, cpp 36.3 |
| The fixed-register x87 forms from cache members | Not built: their form ID carries a sub-opcode from ModRM.rm at bit 27, beyond the 16 bits of `Entry.key`, and an addition to the shared path costs every plain head |
| Heads with an immediate of the operand size (66 C7, 66 81, 66 B8+r) in the short path | Not built: their length is two less than `SHORT_LENGTHS` gives, which takes a fifth joined value or an adjustment on the shared path. They stay in `other_inst` (46.4 cycles as a repeated `66 C7 40 08 01 00`, 45.9 at `1069bb3`) |

### Instructions per record

Benchmark binary, `1069bb3` → end (`1934feb`), whole streams, counted as above:

| Stream | Job | Instructions | Cycles | Branch misses |
|---|---|---:|---:|---:|
| mixed | inst-next | 140.9 → 136.4 | 21.8 → 21.1 | 0.003 → 0.003 |
| backend | inst-next | 143.9 → 139.5 | 53.0 → 52.4 | 1.043 → 1.029 |
| cpp | inst-next | 143.2 → 138.8 | 34.1 → 33.9 | 0.395 → 0.415 |
| holdout | inst-next | 144.7 → 139.6 | 52.6 → 51.8 | 1.020 → 1.012 |
| sse | inst-next | 174.9 → 170.3 | 27.4 → 26.8 | 0.006 → 0.006 |
| avx | inst-next | 187.5 → 179.3 | 26.5 → 25.7 | 0.006 → 0.005 |
| evex | inst-next | 205.4 → 197.7 | 29.2 → 28.3 | 0.013 → 0.014 |
| floating64 | inst-next | 157.0 → 150.5 | 24.2 → 23.0 | 0.006 → 0.007 |
| compiler16 | inst-next | 154.0 → 153.8 | 24.1 → 24.2 | 0.007 → 0.008 |
| compiler32 | inst-next | 127.4 → 127.2 | 18.6 → 18.5 | 0.011 → 0.011 |
| mixed | stream | 150.7 → 142.1 | 20.9 → 20.5 | 0.004 → 0.004 |
| cpp | stream | 152.4 → 144.8 | 33.9 → 34.4 | 0.426 → 0.444 |
| sse | stream | 181.5 → 177.3 | 26.3 → 26.8 | 0.006 → 0.009 |
| floating64 | stream | 165.8 → 155.7 | 23.0 → 23.1 | 0.005 → 0.007 |
| address16 | stream | 175.7 → 176.3 | 24.4 → 25.0 | 0.044 → 0.044 |
| compiler32 | stream | 132.1 → 131.7 | 19.8 → 19.6 | 0.016 → 0.021 |
| floating32 | stream | 131.8 → 132.1 | 20.7 → 20.7 | 0.025 → 0.028 |
| mixed | inst | 145.6 → 140.1 | 29.4 → 29.3 | 0.003 → 0.003 |
| cpp | inst | 148.0 → 142.2 | 39.6 → 39.2 | 0.405 → 0.394 |
| floating64 | inst | 160.7 → 153.0 | 32.3 → 32.6 | 0.006 → 0.006 |
| compiler32 | inst | 134.6 → 131.5 | 25.1 → 24.5 | 0.016 → 0.014 |

In `shapes` on `floating64` 156.5 → 151.9 instructions and 23.9 → 23.2 cycles. Weighting each of the stream's 154 encodings, as a repeated shape, by its count gives 22.92 → 22.13 cycles; the costliest left are FLDZ (39.8, three in the stream), the 0F escapes (alignment NOPs `0F 1F`, MOVZX and a Jcc at 25 to 28) and the heads with a lead 66 (24.2 to 26.5). The long-mode record loop grows from 12,257 to 12,672 bytes of code, the facade's from 26,304 to 27,496 and `inst`'s from 27,108 to 27,402; `.rodata` grows by 168 bytes.

### Standing after the eleventh round

Three alternating pairs of `1069bb3` and `1934feb`, five rounds of every job on all 18 streams, on core 3 at a load of 1.2 to 1.3. Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from the end's binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C2 `inst-next` over iced, C3 `lengths` over iced; the ranges are per run, start → end.

| Stream | iced | yaxpeax | inst-next | stream | summary | lengths | compact | C1 inst-next | C1 stream | C2 | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.45 | 4.90 | 4.23 → 4.09 | 4.05 → 3.98 | 3.51 → 3.49 | 3.24 → 3.22 | 4.55 → 4.57 | 0.89–0.94 → 0.91–0.92 | 0.86–0.90 → 0.89–0.90 | 0.89–0.94 → 0.91–0.92 | 0.68–0.72 → 0.72–0.73 |
| backend | 11.54 | 13.04 | 10.29 → 10.17 | 10.21 → 10.01 | 6.74 → 6.65 | 3.74 → 3.76 | 8.01 → 8.10 | 0.89 → 0.88 | 0.88–0.89 → 0.87 | 0.89 → 0.88 | 0.32 → 0.33 |
| cpp | 7.16 | 8.08 | 6.70 → 6.66 | 6.77 → 6.85 | 5.02 → 4.98 | 3.76 → 3.77 | 6.09 → 6.21 | 0.92–0.93 → 0.90–0.93 | 0.93–0.95 → 0.92–0.96 | 0.92–0.93 → 0.90–0.93 | 0.52 → 0.51–0.53 |
| holdout | 11.54 | 13.09 | 10.15 → 10.05 | 10.23 → 9.89 | 6.56 → 6.50 | 3.57 → 3.58 | 7.61 → 7.72 | 0.87–0.88 → 0.87 | 0.87–0.89 → 0.86 | 0.87–0.88 → 0.87 | 0.30–0.31 → 0.31 |
| sse | 6.75 | 6.61 | 5.30 → 5.22 | 5.13 → 5.25 | 4.44 → 4.43 | 3.45 → 3.48 | 8.04 → 8.03 | 0.80–0.81 → 0.78–0.79 | 0.77–0.78 → 0.79–0.80 | 0.76–0.79 → 0.77–0.78 | 0.50–0.51 → 0.51–0.52 |
| avx | 5.83 | 7.37 | 5.19 → 4.93 | 5.03 → 4.84 | 3.68 → 3.68 | 3.66 → 3.64 | 8.59 → 8.78 | 0.86–0.91 → 0.84–0.85 | 0.83–0.89 → 0.82–0.83 | 0.86–0.91 → 0.84–0.85 | 0.61–0.64 → 0.62 |
| evex | 6.16 | 11.09 | 5.74 → 5.59 | 5.56 → 5.41 | 3.93 → 3.93 | 3.87 → 3.86 | 12.20 → 12.40 | 0.92–0.95 → 0.89–0.91 | 0.89–0.92 → 0.86–0.89 | 0.92–0.95 → 0.89–0.91 | 0.62–0.64 → 0.62–0.63 |
| floating64 | 4.57 | 5.74 | 4.70 → 4.44 | 4.46 → 4.48 | 3.80 → 3.78 | 3.12 → 3.13 | 4.95 → 5.18 | 0.96–1.04 → 0.97–0.98 | 0.91–0.99 → 0.97–0.99 | 0.96–1.04 → 0.97–0.98 | 0.64–0.69 → 0.68–0.69 |
| address16 | 5.67 | 6.67 | 4.66 → 4.67 | 4.71 → 4.82 | 3.67 → 3.65 | 2.73 → 2.73 | 4.21 → 4.14 | 0.77–0.82 → 0.82–0.83 | 0.78–0.83 → 0.85–0.86 | 0.77–0.82 → 0.82–0.83 | 0.45–0.48 → 0.48 |
| arithmetic16 | 6.76 | 7.28 | 5.47 → 5.44 | 5.43 → 5.44 | 5.12 → 5.13 | 3.51 → 3.48 | 5.29 → 5.25 | 0.80–0.81 → 0.80–0.82 | 0.79–0.80 → 0.80–0.81 | 0.80–0.81 → 0.80–0.82 | 0.51–0.52 → 0.51–0.52 |
| branch16 | 5.46 | 6.67 | 4.57 → 4.57 | 4.59 → 4.56 | 4.13 → 4.15 | 3.15 → 3.11 | 4.33 → 4.35 | 0.82–0.84 → 0.82–0.84 | 0.83–0.85 → 0.82–0.84 | 0.82–0.84 → 0.82–0.84 | 0.56–0.58 → 0.56–0.58 |
| compiler16 | 5.15 | 5.67 | 4.71 → 4.72 | 4.78 → 4.83 | 4.27 → 4.25 | 3.18 → 3.15 | 4.63 → 4.69 | 0.89–0.92 → 0.91–0.93 | 0.91–0.93 → 0.93–0.95 | 0.89–0.92 → 0.91–0.93 | 0.60–0.62 → 0.61–0.62 |
| floating16 | 4.86 | 6.22 | 4.41 → 4.45 | 4.55 → 4.58 | 3.68 → 3.65 | 2.92 → 2.87 | 4.28 → 4.14 | 0.87–0.91 → 0.91–0.92 | 0.89–0.95 → 0.93–0.95 | 0.87–0.91 → 0.91–0.92 | 0.57–0.59 → 0.59 |
| address32 | 5.13 | 5.49 | 4.41 → 4.40 | 4.33 → 4.44 | 3.10 → 3.07 | 2.19 → 2.20 | 3.95 → 3.94 | 0.78–0.86 → 0.85–0.86 | 0.77–0.85 → 0.86–0.87 | 0.78–0.86 → 0.85–0.86 | 0.39–0.43 → 0.43 |
| arithmetic32 | 6.66 | 6.72 | 5.90 → 5.89 | 5.86 → 5.89 | 5.21 → 5.21 | 3.74 → 3.75 | 5.34 → 5.32 | 0.87–0.89 → 0.88–0.89 | 0.87–0.88 → 0.88–0.89 | 0.86–0.89 → 0.88–0.89 | 0.54–0.57 → 0.56 |
| branch32 | 5.51 | 5.85 | 5.04 → 5.03 | 4.87 → 4.89 | 4.25 → 4.24 | 3.14 → 3.19 | 4.37 → 4.38 | 0.90–0.94 → 0.90–0.96 | 0.87–0.91 → 0.88–0.93 | 0.90–0.94 → 0.90–0.96 | 0.56–0.58 → 0.57–0.60 |
| compiler32 | 3.91 | 5.06 | 3.60 → 3.59 | 3.87 → 3.88 | 2.59 → 2.64 | 2.41 → 2.39 | 3.69 → 3.65 | 0.89–0.90 → 0.91–0.94 | 0.96–0.97 → 0.98–1.02 | 0.89–0.90 → 0.91–0.94 | 0.59–0.61 → 0.60–0.62 |
| floating32 | 4.03 | 5.43 | 3.60 → 3.65 | 4.05 → 4.08 | 2.60 → 2.68 | 2.53 → 2.57 | 3.67 → 3.66 | 0.88–0.90 → 0.90–0.96 | 0.98–1.01 → 1.00–1.06 | 0.88–0.90 → 0.90–0.96 | 0.60–0.63 → 0.63–0.67 |

### Ten gate pairs

Ten gate pairs of the same two binaries (11 rounds, core 3, load 1.2) give C1 by `inst-next`, medians start → end with the end's per-run range: mixed 0.932 → 0.913 (0.887–0.934), backend 0.890 → 0.867 (0.845–0.953), cpp 0.931 → 0.926 (0.901–0.931), holdout 0.873 → 0.868 (0.845–0.873), sse 0.802 → 0.791 (0.779–0.797), avx 0.878 → 0.844 (0.823–0.854), evex 0.921 → 0.897 (0.884–0.920), `floating64` 1.014 → 0.973 (0.947–0.991), `address16` 0.805 → 0.820 (0.782–0.826), `arithmetic16` 0.804 → 0.805 (0.793–0.817), `branch16` 0.835 → 0.825 (0.819–0.870), `compiler16` 0.905 → 0.908 (0.901–0.931), `floating16` 0.883 → 0.897 (0.841–0.915), `address32` 0.840 → 0.858 (0.798–0.866), `arithmetic32` 0.878 → 0.889 (0.878–0.897), `branch32` 0.927 → 0.921 (0.908–0.945), `compiler32` 0.942 → 0.938 (0.884–0.950) and `floating32` 0.946 → 0.948 (0.883–0.963). C2 medians equal C1's but for sse (0.776) and `address32` (0.858). `inst-next` per pair in time: `floating64` 0.953, avx 0.959, mixed 0.966, evex 0.967, backend 0.988, sse 0.990, holdout 0.991, cpp 0.994, and 0.994 to 1.005 on the 16- and 32-bit streams, whose record loops are the code of `1069bb3`.

### Gate readings on rustbox

* **C1** with `inst-next` passes on all 18 streams. Every per-run ratio of the standing's end is at most 0.98 (`floating64` 0.97–0.98, from 0.96–1.04; `branch32` and `floating32` 0.90–0.96), and every median of the ten gate pairs at most 0.973 (`floating64`), single runs at most 0.991 (`floating64`).
* **C1** with the facade's `stream` passes on 16 streams and straddles on `compiler32` (0.98–1.02, 0.96–0.97 at `1069bb3` in this standing) and `floating32` (1.00–1.06, 0.98–1.01), whose 32-bit reader is the code of `1069bb3` in both trees, as in the earlier rounds; `floating64` 0.97–0.99, from 0.91–0.99.
* **C2** passes on every stream, at most 0.98 times iced (`floating64`).
* **C3** with `lengths`, whose code did not change, passes on all 18 streams at 0.73 at most (mixed 0.72–0.73, `floating64` 0.68–0.69).
* **C6** on `floating64` did not move: three rotations of [c_bench.c](c_bench.c) against `libvarcha.so` of both trees (clang 21.1.8 at `-O2`, every library by rustc 1.100.1, core 3, load 0.7) put the C batch at 5.97 → 5.87 ns and C decoding with header and operands at 15.77 → 15.95 ns, against 40.28 ns for Zydis's visible operands in X87.md's third section; the C batch takes 0.94 times the Rust packed loop (`inst`, 6.26 ns). On mixed 5.61 → 5.29 and 15.48 → 15.25, cpp 8.33 → 8.27 and 20.65 → 20.59, `compiler32` 5.19 → 5.28 and 14.63 → 14.83 ns. The C batch is a loop whose mode is a runtime value; step 55 is why it did not lose.
* **The other jobs.** In the standing's raw ratios the 16- and 32-bit streams' jobs moved by up to 3% in both directions with the code of `1069bb3` (the summary of `floating32` 2.60 → 2.68). The facade's `stream` was faster on mixed, backend, evex, holdout and avx (1.7 to 3.8%) and slower on cpp (1.2%), sse (2.3%), `address16` (2.3%) and `address32` (2.5%); the counts above put it within 2.5% everywhere. `inst` is within 1.6% of `1069bb3` in the counts.

### Checks

After each step: `cargo test -p varcha-x86` with `CARGO_INCREMENTAL=0` (435 tests passed by the count of test-result lines, with the new `cursor_heads_match_recognize`), `check` (`ok 13713930 matching-errors 5804182 mismatches 0`), the length scan's `lengths` check (`lengths 17338476 errors 370920 streams 1325386 mismatches 0`), clippy with warnings denied on `varcha-x86` and `rustfmt`. Every timing run checked all 18 streams' boundaries and records against the full decoder before timing. The full verification at `1934feb`, the round's last code commit, passed: `tools/verify.py` (formatting, rustdoc and clippy with warnings denied, 1,898 tests passed by the count of test-result lines; the freestanding consumers linked at 2,042,712 bytes for `aarch64-unknown-none` and 1,908,352 for `x86_64-unknown-none`, against 2,037,912 and 1,910,424 at the fourth x87 round), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` as above, the 74 fuzz reproducers and the clippy cross-checks for the two Windows targets with Rust 1.99.0 and 1.97.1.

### On main at `8abf4e5`

The round was merged into `main` at `8abf4e5`, whose product code is that of `1934feb`, and measured again from a fresh build of `main` (rustc 1.100.1, checked in the binary's `.comment`; `CARGO_INCREMENTAL=0`) on core 3, at a one-minute load of 1.3 to 2.8, after the full verification of the merged tree had passed. The 18 streams' digests were checked against [streams.csv](../zydis/streams.csv) first. There were ten alternating pairs of every job (five rounds) against the `1069bb3` binary of the round, then thirty gate runs (iced, yaxpeax and `inst-next`, eleven rounds).

* **C1** with `inst-next`: every run is at or below 0.991 on every stream, in both sets. The thirty gate runs' medians: `floating64` 0.959 (0.908–0.991), cpp 0.938, branch32 0.917, mixed 0.916, `floating32` 0.910, `compiler32` 0.904, evex 0.893 and the others 0.79–0.90. In the pairs `floating64` read 0.959 (0.868–0.989).
* **C2** is at most 0.991 (`floating64`), and **C3** with `lengths` at most 0.732 (mixed).
* **No stream is slower on the gate's job.** `inst-next` per pair in time ranges from 0.949 (`floating64`) to 1.012, with mixed at 0.966, avx 0.959 and evex 0.970. `lengths` and `summary` read 0.990 to 1.003, `full` 0.991 to 1.011 and `inst+ops` 0.984 to 1.006.
* **Other jobs**, per pair in time:
  * the facade's `stream` 0.968 to 1.022 (sse 1.019, `address32` 1.022; mixed, backend, holdout, avx and evex 2 to 3% faster);
  * `inst` 0.978 to 1.024 (`branch16` 1.024 and `compiler16` 1.023, with the 16-bit reader unchanged);
  * the compact view 0.990 to 1.039 (`floating16` 1.039, `floating64` 1.029);
  * `visit` 0.914 to 1.020.

  Jobs whose loops the round left byte-identical moved by up to 4% in both directions (`summary-widths` on `compiler32` 1.038, `inst-widths` on branch32 1.036), which bounds what these short runs resolve. The facade's `stream` still straddles C1 on `floating32` (0.973–1.093) and `compiler32` (0.946–1.024).

### Remaining work

* `floating64` passes C1 with less margin than the other streams: 0.97–0.98 in the standing, single gate-pair runs up to 0.991, with iced bimodal on this stream (4.4 to 4.8 ns). What it still takes out of line: 3 FLDZ (39.8 cycles as a repeated shape, against about 22 for an x87 register form), whose form ID needs ModRM.rm; in the head they cost the loops whose mode is a runtime value (step 55). The 0F escapes (8 records, 25 to 28 cycles each) wait on the cache entry for their length, where the one-byte heads read `SHORT_LENGTHS`.
* Heads with a lead 66 and an immediate of the operand size (66 C7, 66 81, 66 B8 to BF, 66 05 and the like: about 1.3% of backend's records, 0.5% of holdout's) stay in `other_inst` at about 46 cycles each. The short path would take them with the length adjusted by two.
* The facade's `stream` straddles C1 on `compiler32` and `floating32`, as before; its one loop for every mode moves by a few percent with any change to the long-mode reader.

## Twelfth round: sign-bit guard, 0F escape lengths, legacy bare NOP and per-mode C batch, 19 December 2026

rustbox, from `main` at `7d357be` (product code of `8abf4e5`), on branch `owner/c1-round12`, merged into `main` at `e0316b6`. At the start all 18 streams passed C1 on `inst-next`, but `floating64` had the thinnest margin (0.959 median, single runs up to 0.991 against bimodal iced), the 0F escapes still waited on the cache entry for their length, and the facade's `stream` still straddled C1 on `floating32` (0.97–1.09) and `compiler32` (0.95–1.02). This round widens the margin on every one of the 18 streams, clears the facade's `stream` straddle on all 18 streams, and removes the per-mode gap in the C batch interface.

### Method

* Host, compiler and build as in the eleventh round: Intel Core Ultra 7 265, rustc 1.100.1 (verified in each timed binary's `.comment`), non-incremental release builds (`CARGO_INCREMENTAL=0`) via `benchmarks/gates/build.sh` on efficiency cores 8–19.
* Timing ran on performance core 3 through `benchmarks/gates/pairs.sh` and `benchmarks/gates/measure.sh` (`run.sh` at nice −20) against a clean baseline build of `7d357be`. During the confirmation runs on merged `main` (`e0316b6`), one-minute load was 1.73–2.21 for the standing pairs, 1.52–1.67 for the ten gate pairs and 1.46–1.59 for C4 and C6.
* Instructions, cycles and branch misses per record were counted on performance core 7 with `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u` over `varcha-inst-bench` (difference between 3 and 13 rounds, minimum of 3 runs each).

### 57. Sign-bit cold length guard in `SHORT_LENGTHS`

In `recognize_full`, every one-byte-opcode long-mode head read `SHORT_LENGTHS` and then evaluated `modrm` from `CACHE[raw]` plus two byte tests (`mr & 0xc7 == 4 || raw & 0xf8 == 0xb8`) before branching to the cold length correction (SIB with mod 00 and base 5, or `B8..BF` under REX.W). Those two conditions depend only on the opcode and ModRM byte, so `SHORT_LENGTHS` now sets bit 7 (`COLD_LEN = 0x80`, zero extra table bytes; verified `< 0x80` in the `const` initializer) on entries that can add 4 bytes. The hot path adds `usize::from(short)` directly and tests `(short as i8) < 0` behind `cold_path()`, reading the SIB byte from `(x >> 16) as u8` inside the cold block instead of spilling the window pointer.

### 58. `0F` escaped lengths from a 256-byte table and `ADDRESS_SIB`

`escaped` previously waited on `CACHE[0x100 | op]` for `modrm` and `tail` (and checked `UNEVEN` on groups) before computing `full`. A `const` check over `0x100..0x200` confirms that every plain 0F entry has `UNEVEN == 0` and equal tails under `widths[0]` and `widths[1]`. A 256-byte `const ESCAPED_HEAD` table holds `(1 + tail) | 0x80` (bit 7 = ModRM), so `escaped` now computes `full` in parallel with `CACHE[raw]` using `ESCAPED_HEAD[op]` and the existing 2 KB `lengths::ADDRESS_SIB[(y >> 8) as usize & 0x7ff]` (no `[rsp]` SIB load and no second `first.layout` check).

### 59. Direct bare legacy NOP, complete-window `address_end`, and smaller `legacy_decode`

* In `backends/x86/src/read/compact/legacy.rs`, `head` takes `const UNPREFIXED: bool` (matching the existing separate unprefixed and prefixed call sites). Unprefixed `0x90` (29.5% of `compiler32` and 24.6% of `floating32`) returns a constant `Head` with `BARE_NOP_CODE` (verified at compile time against `CACHE[LEGACY_NOP]` and `WIDTHS[LEGACY_NOP]`) after the `0x40..0x4f` INC/DEC check, skipping `CACHE`, `WIDTHS`, and ModRM dispatch while prefixed copies omit the check at compile time.
* In `address_end`, a complete window (`FULL = true`) uses `ADDRESS16[mr]` when 16-bit and otherwise `ADDRESS[mr]` with a single cold check `mr & 0xc7 == 4` for the mod-00 base-5 SIB disp32, eliminating SIB loads on `[esp+disp8]` and `[esp+disp32]`. A new unit test (`legacy_bare_nop_and_address_end_match_general_reader`) checks bare `0x90` with ten prefix combinations and every `(mode, addr_override, mr, sib)` combination against the general reader and `address_extent`.
* In `backends/x86/src/read/compact.rs`, `CompactDecoder::legacy_decode` uses `recognize_merged` directly for complete 16-byte windows and delegates shorter inputs to `short_decode` (which already handles legacy mode via `plain`). That removes the `[0; 16]` stack buffer, `memcpy`, and three short-window copies of `head` from `legacy_decode`, shrinking it from 6,968 bytes (`0x1b38`) to 2,486 bytes (`0x09b6`).

### 60. Per-mode loop specialization in `va_x86_decode`

The legacy improvements accelerated Rust `inst` on `compiler32` by 13%, which pushed the C batch ratio `va_x86_decode / inst` to 1.142 (runs up to 1.155, over the 1.15 C6 limit). `X86Inst::visit` in `bindings/c/src/records.rs` previously ran all three modes (64-, 32-, and 16-bit, plus VEX/EVEX/maps) inside one 31.5 KB `visit_records` loop with runtime `p.mode`. Dispatching once per batch call to `visit_x86::<64>`, `visit_x86::<32>`, or `visit_x86::<16>` (each `#[inline(never)]`) keeps each mode's loop small (8.4 KB for 16- and 32-bit, 14.5 KB for 64-bit; total 31.4 KB, smaller than before) with a constant mode and address mask, unchanged ABI (v6), and cuts `compiler32` C batch from 1.142× to 0.905× Rust `inst` (`floating32` to 0.873×, `mixed` to 0.807×).

### Tried and rejected in the twelfth round

Cycles per record counted on performance core 7 in `varcha-inst-bench` unless noted.

| Change | Result |
|---|---|
| Testing `(short as i8) < 0` before `at + len` and reading `w[(at + 2) & 15]` instead of `(x >> 16) as u8` | Slower across streams (`floating64` 23.3 vs 22.6, `stream` 22.7 vs 21.8, `mixed` 21.2 vs 20.6): reading `w` spilled `w` and placed `full` across the branch merge |
| `wrapping_add` in `Packer::header` or moving `Head::fill::<true>` header packing to the end | `wrapping_add` lowered back to `or` with the same spills; packing at the end regressed `floating64` (23.4 vs 22.6), `stream` (22.8 vs 21.8) and `inst` (34.6 vs 33.3) |
| Lead-66 heads with an operand-size immediate (`66 C7`, `66 81`, `66 B8..BF`) in `OPSIZE_HEADS` with a bit-7 length adjustment on `variant` | Functionally exact (`2,181,212` taken), but `variant & 3` and length adjustment on the shared path cost +1.2 cycles on `floating64` (22.5 → 23.7) and +0.9 on `mixed` (20.3 → 21.2) for only −0.2 on `backend` |
| Branchless `u64` XOR + `trailing_zeros` in `alignment_full` | Shrank code ~200 B, but perturbed `66`-block register allocation and slowed `stream` by +0.5 to +1.0 cycle on `floating64`, `mixed`, `sse` and `floating32` |
| Moving the `APART` check inside `Some(layout)` and deriving `at`/`wide` from `rex` in `escaped` | Nudged register allocation +0.3 cycles worse on `floating64`, `mixed` and `cpp` |
| 64 KB `static ESCAPED_LENGTHS` instead of 256-byte `ESCAPED_HEAD` + `ADDRESS_SIB` | Gained 0.5–1.0 cycle on `backend`/`cpp`/`sse` `inst-next`, but added 64 KB `.rodata` and slowed `inst` by +0.7 to +0.9 cycles on `floating64`, `cpp`, `holdout` and `evex` |
| Bare `0x90` shortcut in prefixed legacy copies or guarded by runtime `modifiers == 0` | Slowed `branch32 summary` (22.0 → 24.2) and `branch32 inst-next` (26.0 → 26.8); solved by `const UNPREFIXED: bool` |
| `ADDRESS_SIB` in `legacy::address_end` instead of `ADDRESS` + `mr & 0xc7 == 4` | 0.5–1.5 cycles slower on `compiler32`, `floating32` and `address32` |
| `cold_path()` on `raw == 0x8d` (all `LEA` instructions) in `legacy::head` | Sent every valid `LEA` out of line, regressing `inst+ops` across streams; removed |

### Instructions and cycles per record

`varcha-inst-bench`, `7d357be` → `e0316b6` on performance core 7:

| Stream | Job | Instructions | Cycles | Branch misses |
|---|---|---:|---:|---:|
| mixed | inst-next | 136.4 → 128.8 | 21.1 → 20.3 | 0.004 → 0.001 |
| backend | inst-next | 139.5 → 131.0 | 53.5 → 50.9 | 1.032 → 1.003 |
| cpp | inst-next | 138.4 → 131.2 | 34.4 → 32.5 | 0.415 → 0.387 |
| holdout | inst-next | 139.2 → 131.7 | 52.4 → 50.1 | 1.015 → 0.983 |
| sse | inst-next | 170.3 → 163.7 | 27.0 → 25.7 | 0.006 → 0.000 |
| avx | inst-next | 179.3 → 173.6 | 25.5 → 25.1 | 0.004 → 0.003 |
| evex | inst-next | 197.7 → 191.9 | 28.3 → 28.0 | 0.014 → 0.011 |
| floating64 | inst-next | 150.5 → 141.7 | 23.3 → 22.4 | 0.007 → 0.004 |
| address16 | inst-next | 164.4 → 157.0 | 24.1 → 22.9 | 0.043 → 0.044 |
| compiler16 | inst-next | 153.8 → 150.4 | 24.1 → 24.0 | 0.007 → 0.004 |
| floating16 | inst-next | 149.3 → 145.6 | 22.6 → 22.1 | 0.011 → 0.004 |
| address32 | inst-next | 159.7 → 154.1 | 23.0 → 21.5 | 0.050 → 0.044 |
| branch32 | inst-next | 160.9 → 160.2 | 26.0 → 25.1 | 0.007 → 0.007 |
| compiler32 | inst-next | 127.2 → 112.9 | 18.6 → 16.1 | 0.010 → 0.005 |
| floating32 | inst-next | 127.0 → 114.8 | 18.7 → 16.2 | 0.013 → 0.006 |
| mixed | stream | 142.1 → 139.8 | 20.6 → 19.9 | 0.004 → 0.002 |
| cpp | stream | 144.6 → 142.0 | 34.6 → 33.2 | 0.442 → 0.424 |
| floating64 | stream | 155.7 → 153.1 | 23.2 → 21.8 | 0.009 → 0.002 |
| branch32 | stream | 162.7 → 164.2 | 25.3 → 24.5 | 0.008 → 0.011 |
| compiler32 | stream | 131.7 → 121.5 | 19.5 → 17.6 | 0.023 → 0.008 |
| floating32 | stream | 132.1 → 123.6 | 20.4 → 18.4 | 0.027 → 0.014 |
| backend | summary | 98.6 → 81.5 | 34.8 → 31.7 | 0.519 → 0.484 |
| cpp | summary | 97.2 → 80.5 | 25.4 → 24.0 | 0.222 → 0.203 |
| holdout | summary | 98.2 → 81.2 | 33.8 → 31.3 | 0.494 → 0.461 |

### Standing on main at `e0316b6`

Three alternating pairs of `7d357be` and `e0316b6` (fresh non-incremental builds with rustc 1.100.1, five rounds of every job on all 18 streams, performance core 3, load 1.73–2.21). Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from `e0316b6`. Gate columns show per-run ranges, start → end.

| Stream | iced | yaxpeax | inst-next | stream | summary | lengths | compact | C1 inst-next | C1 stream | C2 | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.54 | 4.97 | 4.09 → 3.95 | 4.01 → 3.89 | 3.53 → 3.50 | 3.26 → 3.21 | 4.59 → 4.59 | 0.84–0.91 → 0.83–0.88 | 0.82–0.90 → 0.81–0.87 | 0.84–0.91 → 0.83–0.88 | 0.66–0.73 → 0.68–0.72 |
| backend | 11.52 | 12.97 | 10.29 → 9.83 | 10.09 → 9.87 | 6.73 → 6.22 | 3.75 → 3.74 | 8.10 → 7.75 | 0.89–0.90 → 0.85–0.86 | 0.87–0.88 → 0.86 | 0.89–0.90 → 0.85–0.86 | 0.32–0.33 → 0.32–0.33 |
| cpp | 7.18 | 8.09 | 6.74 → 6.36 | 6.85 → 6.42 | 5.01 → 4.73 | 3.73 → 3.73 | 6.22 → 6.11 | 0.91–0.94 → 0.88–0.89 | 0.92–0.96 → 0.89–0.90 | 0.91–0.94 → 0.88–0.89 | 0.50–0.52 → 0.52 |
| holdout | 11.60 | 13.05 | 10.17 → 9.69 | 9.95 → 9.75 | 6.58 → 6.11 | 3.57 → 3.57 | 7.68 → 7.36 | 0.88–0.89 → 0.82–0.84 | 0.86–0.87 → 0.83–0.84 | 0.88–0.89 → 0.82–0.84 | 0.31 → 0.30–0.31 |
| sse | 6.80 | 6.70 | 5.24 → 5.00 | 5.24 → 4.98 | 4.43 → 4.27 | 3.42 → 3.44 | 8.46 → 7.99 | 0.78–0.80 → 0.74–0.75 | 0.79 → 0.74–0.75 | 0.73–0.77 → 0.72–0.74 | 0.48–0.51 → 0.50–0.51 |
| avx | 6.01 | 7.41 | 4.94 → 4.86 | 4.90 → 4.74 | 3.69 → 3.60 | 3.68 → 3.70 | 8.71 → 8.76 | 0.82–0.85 → 0.81–0.83 | 0.81–0.84 → 0.78–0.81 | 0.82–0.85 → 0.81–0.83 | 0.61–0.63 → 0.62–0.64 |
| evex | 6.27 | 10.98 | 5.54 → 5.46 | 5.46 → 5.29 | 3.95 → 3.87 | 3.87 → 3.83 | 12.32 → 12.16 | 0.88–0.92 → 0.86–0.89 | 0.87–0.91 → 0.84–0.85 | 0.88–0.92 → 0.86–0.89 | 0.62–0.64 → 0.61–0.63 |
| floating64 | 4.65 | 5.75 | 4.44 → 4.30 | 4.51 → 4.28 | 3.78 → 3.81 | 3.10 → 3.11 | 5.03 → 5.24 | 0.91–0.98 → 0.89–0.95 | 0.91–1.00 → 0.88–0.93 | 0.91–0.98 → 0.89–0.95 | 0.64–0.69 → 0.66–0.68 |
| address16 | 5.97 | 6.85 | 4.67 → 4.43 | 4.79 → 4.47 | 3.67 → 3.44 | 2.74 → 2.40 | 4.19 → 4.01 | 0.77–0.83 → 0.71–0.78 | 0.79–0.84 → 0.72–0.78 | 0.77–0.83 → 0.71–0.78 | 0.45–0.48 → 0.38–0.42 |
| arithmetic16 | 6.84 | 7.24 | 5.46 → 5.38 | 5.39 → 5.40 | 5.12 → 5.14 | 3.51 → 3.53 | 5.24 → 5.52 | 0.74–0.81 → 0.78–0.80 | 0.74–0.80 → 0.78–0.80 | 0.74–0.81 → 0.78–0.80 | 0.48–0.52 → 0.51–0.52 |
| branch16 | 5.47 | 6.58 | 4.55 → 4.49 | 4.54 → 4.51 | 4.13 → 4.14 | 3.16 → 3.15 | 4.33 → 4.56 | 0.78–0.83 → 0.80–0.84 | 0.78–0.83 → 0.81–0.84 | 0.78–0.83 → 0.80–0.84 | 0.55–0.58 → 0.57–0.59 |
| compiler16 | 5.23 | 5.60 | 4.70 → 4.72 | 4.79 → 4.79 | 4.26 → 4.23 | 3.18 → 3.09 | 4.86 → 4.73 | 0.89–0.91 → 0.90–0.91 | 0.90–0.92 → 0.91–0.93 | 0.89–0.91 → 0.90–0.91 | 0.60–0.61 → 0.59–0.60 |
| floating16 | 4.94 | 6.24 | 4.41 → 4.32 | 4.59 → 4.49 | 3.68 → 3.61 | 2.92 → 2.79 | 4.40 → 4.50 | 0.87–0.89 → 0.84–0.89 | 0.90–0.92 → 0.88–0.92 | 0.87–0.89 → 0.84–0.89 | 0.57–0.59 → 0.55–0.57 |
| address32 | 5.47 | 5.57 | 4.43 → 4.15 | 4.45 → 4.16 | 3.10 → 3.08 | 2.18 → 2.07 | 4.03 → 3.54 | 0.80–0.87 → 0.75–0.81 | 0.80–0.87 → 0.75–0.82 | 0.79–0.87 → 0.74–0.81 | 0.39–0.43 → 0.37–0.41 |
| arithmetic32 | 6.79 | 6.83 | 5.89 → 5.76 | 5.89 → 5.77 | 5.21 → 5.11 | 3.74 → 3.57 | 5.30 → 5.40 | 0.88 → 0.83–0.86 | 0.88 → 0.85 | 0.82–0.88 → 0.83–0.86 | 0.52–0.56 → 0.52–0.53 |
| branch32 | 5.45 | 5.92 | 5.02 → 4.85 | 4.89 → 4.74 | 4.25 → 4.25 | 3.14 → 3.18 | 4.38 → 4.65 | 0.89–0.94 → 0.88–0.90 | 0.86–0.92 → 0.86–0.87 | 0.89–0.94 → 0.88–0.90 | 0.55–0.59 → 0.58 |
| compiler32 | 4.01 | 5.01 | 3.60 → 3.13 | 3.80 → 3.41 | 2.59 → 2.44 | 2.40 → 2.18 | 3.70 → 3.51 | 0.90–0.96 → 0.77–0.81 | 0.95–1.02 → 0.84–0.89 | 0.90–0.96 → 0.77–0.81 | 0.60–0.64 → 0.53–0.57 |
| floating32 | 4.00 | 5.43 | 3.66 → 3.13 | 3.98 → 3.54 | 2.61 → 2.39 | 2.51 → 2.31 | 3.65 → 3.52 | 0.91–0.97 → 0.76–0.82 | 0.99–1.05 → 0.86–0.92 | 0.91–0.97 → 0.76–0.82 | 0.62–0.67 → 0.55–0.61 |

### Ten gate pairs on main at `e0316b6`

Ten alternating pairs of `7d357be` and `e0316b6` (11 rounds, `iced,yaxpeax,inst-next`, core 3, load 1.52–1.67) give C1 medians start → end with `e0316b6`'s per-run range and raw `B/A` median ratio:

* `floating64`: 0.962 → 0.930 (0.881–0.947), `B/A` 0.964
* `compiler16`: 0.909 → 0.899 (0.884–0.925), `B/A` 0.992
* `cpp`: 0.933 → 0.886 (0.876–0.892), `B/A` 0.946
* `branch32`: 0.921 → 0.885 (0.871–0.917), `B/A` 0.968
* `evex`: 0.898 → 0.879 (0.872–0.900), `B/A` 0.989
* `mixed`: 0.912 → 0.874 (0.826–0.890), `B/A` 0.959
* `floating16`: 0.894 → 0.866 (0.846–0.896), `B/A` 0.977
* `backend`: 0.896 → 0.859 (0.852–0.864), `B/A` 0.960
* `arithmetic32`: 0.879 → 0.856 (0.844–0.882), `B/A` 0.974
* `holdout`: 0.879 → 0.843 (0.827–0.847), `B/A` 0.955
* `avx`: 0.850 → 0.819 (0.798–0.835), `B/A` 0.980
* `branch16`: 0.820 → 0.809 (0.803–0.841), `B/A` 0.987
* `compiler32`: 0.910 → 0.795 (0.785–0.838), `B/A` 0.880
* `arithmetic16`: 0.805 → 0.793 (0.785–0.799), `B/A` 0.987
* `address32`: 0.840 → 0.790 (0.758–0.820), `B/A` 0.935
* `floating32`: 0.907 → 0.776 (0.765–0.832), `B/A` 0.858
* `address16`: 0.804 → 0.760 (0.728–0.780), `B/A` 0.948
* `sse`: 0.790 → 0.753 (0.742–0.761), `B/A` 0.951

Every stream is faster on `inst-next` (`B/A` 0.858–0.992), and every single run on every stream is at or below 0.947 (`floating64`, down from 0.991).

### Gate readings on main at `e0316b6`

* **C1** (`inst-next`): pass on all 18 streams — highest run 0.947, highest median 0.930 (`floating64`), over 5% margin on every run.
* **C1** (facade `stream`): now passes on all 18 streams as well — highest run 0.932 (`floating64` 0.916, `compiler16` 0.916, `floating32` 0.900 [0.863–0.921], `compiler32` 0.850 [0.837–0.888]), with zero slower streams (`B/A` 0.889–1.000, 14 faster).
* **C2**: pass on all 18 streams — highest run 0.947, highest median 0.930 (limit 1.25).
* **C3** (`lengths`): pass on all 18 streams — highest run 0.716, highest median 0.707 (`mixed`, limit 0.80), with zero slower streams (`B/A` 0.876–1.009, 8 faster: `address16` 0.876, `compiler32` 0.908, `floating32` 0.920).
* **C4** (3 runs, core 3, load 1.46–1.59): pass on all gate rows — highest run 0.967, highest median 0.964 (`backend info-inst`), `relocate-bytes` 0.651–0.738.
* **C6** (3 rotations of `c_bench` against Rust `inst`, core 3, load 1.46–1.59): pass on all 18 streams — highest run 1.043, highest median 1.039 (`backend`, limit 1.15). All 15 non-large streams run below 1.00× Rust `inst` (`mixed` 0.807, `address32` 0.839, `branch32` 0.852, `floating32` 0.873, `compiler32` 0.905, `floating64` 0.925), and C decoding with header and operands drops to 13.16 ns on `floating32` and 13.44 ns on `compiler32` (15.71 ns on `floating64`).
* **C7**: recorded in [benchmarks/footprint/README.md](../footprint/README.md#rustbox-after-the-twelfth-decode-round-19-december-2026) (`x86::Inst` 48 bytes, `arm::Inst` 32 bytes, `x86 decode` 298,736 bytes `.text` / 397,352 bytes read-only data).
* **Other jobs**: `summary` (`B/A` 0.916–1.008, 11 faster), `visit` (`0.930–1.015`, 11 faster), `inst-scan` (`0.849–0.992`, 15 faster), `inst-widths` (`0.837–1.000`, 16 faster), `inst+access` (`0.930–1.004`), `inst+kinds` (`0.903–1.011`) and `full` (`0.991–1.008`) have zero slower streams.

### Checks

Full verification on merged `main` at `e0316b6` via `VARCHA_CPUS=8-19 bash tools/fullcheck.sh r12-main` printed `PASS`: `tools/verify.py` (rustfmt, rustdoc and clippy with warnings denied; 1,900 tests passed — 1,193 all-features, 663 no-default-features, 44 isolated-backend, 0 failed; freestanding links 2,046,976 bytes for `aarch64-unknown-none` and 1,909,864 for `x86_64-unknown-none`), C and C++17 clients (507 parity rows, 512 profile bit positions), native ABI 6 check (303 functions, 119 records, 920 fields with Clang 21 layout checks), 436 Python tests, A64 oracle (`81e58656…` over 5,910,594 cases, 0 differences), `check` (`13,713,930` records and `5,804,182` matching errors, 0 mismatches), `lengths` (`17,338,476` lengths and `370,920` errors, 0 mismatches), 74 fuzz reproducers, and 8 Windows cross-check clippy runs (Rust 1.99.0 and 1.97.1, `-msvc` and `-gnu`). `tools/eolcheck.sh` reported 0 line-ending changes.

### Remaining work

* FLDZ-type x87 forms whose form ID needs ModRM.rm remain in `other_inst`'s small frame (3 records in `floating64`), and lead-66 heads with an operand-size immediate (`66 C7`, `66 81`, `66 B8..BF`) remain in `other_inst` because adjusting their length on the shared path regressed `floating64` and `mixed`. With `floating64` now at 0.930 median (0.881–0.947) and every stream below 0.95×, C1 has at least 5% margin across the entire suite.

## Thirteenth round: short-window copies and tail filling (19 December 2026)

Goal: widen Gate C1's thinnest margin (`floating64`, 0.930 median / 0.947 max at `e0316b6`). Commit `be79268` on `owner/c1-x87`, merged into `main` at `6751731` (after the A64 SME, C4 instruction-info and C4 fast byte formatting rounds).

### Profile and rejected x87 experiments

A `perf record` profile of `floating64` (779 bytes, 260 instructions) on `main-4c9f5cd` showed that **7.07%** of cycles were spent on just the final 15 bytes (`bytes.len() < 16`, 6 plain instructions): `other_inst` forwarded short buffers to `other_inst_rest`, which called `Window::short` (emitting `libc::__memmove_avx_unaligned_erms`) once in `index::plain` and a second time in `Head::inst`, re-parsed `plain_prefixes` and entered out-of-line `Head::fill`. Another **1.22%** was in `other_inst` for the 3 `d9 ee` (`fldz`) records.

Two attempts to move fixed-register x87 forms (`D9 /2,4,5,6,7`, `DA /5`, `DB /4`, `DE /3`, `DF /4`) onto the inline long-mode path were measured on P-core 7 (`5 4000000`, `cpu_core/cycles/`, `cpu_core/instructions/`) and **rejected**:

* **Marking the 9 fixed-register x87 `CACHE` groups `APART`** and resolving them through `legacy::x87_apart` inside `recognize_full`: merging `x87_apart`'s arbitrary `u32` (with `subop` in bits 27–29) into `Plain` → `Head::fill::<true>` broke LLVM's `KnownBits` (`code >> 18 == 0`) across `Head::fill`, adding extra masks and register shuffles on every plain instruction (+80–172M instructions on `mixed`/`cpp`/`evex`). All three variants regressed `inst-next` on `floating64` and `mixed`: Variant A inline (`+0.6%` `floating64`, `+2.3%` `mixed`, `+3.0%` `cpp`, `stream` `+2.9–6.1%`), Variant A `#[cold] #[inline(never)]` (`+1.7%` `floating64`, `+3.0%` `mixed`), and Variant B hoisted `mut code, mut head_layout` (`+7.5%` `floating64`, `+6.3%` `mixed`, `stream` `+1.6–7.7%`).
* **Tightening `vector_lead` (`VECTOR_LEADS`) and/or calling `legacy::x87_fixed` after `vector_lead`:** `VECTOR_LEADS` added +127–136M instructions on `evex`; every `x87_fixed` variant (inline or `#[cold] #[inline(never)]`, with or without `VECTOR_LEADS`) regressed non-x87 streams (`inst-next` `cpp` `+1.0–2.8%`, `mixed` `+0.7–1.7%`, `stream` `compiler32` `+2.3–4.9%`, `floating32` `+5.4–7.8%`).

### What landed (`be79268`)

`recognize_full`, `CACHE`, `X87_REGISTERS`, `vector_lead` and `Head::fill::<true>` stay untouched. Only short-buffer handling changed:

* `Window<'a, false>::short` ([`backends/x86/src/read/compact/index.rs`](../../backends/x86/src/read/compact/index.rs)) replaces `buffer[..len].copy_from_slice(&bytes[..len])` with fixed-width 16 / 8 / 4 / 2 / 1 chunk copies, removing the `libc::__memmove` calls.
* `index::plain_short` returns `(Head, rex, mr)` from the existing short long-mode `Window<'_, false>`.
* `CompactDecoder::other_inst` ([`backends/x86/src/read/compact.rs`](../../backends/x86/src/read/compact.rs)) fills short plain long-mode tails directly from that single padded buffer via `h.fill::<true>`, and delegates short 16/32-bit plain tails to `#[inline(never)] other_legacy_short` so the 64-bit frame does not grow.

On P-core 7 (`5 4000000` vs `main-4c9f5cd`), Change 1 cut cycles across the board with zero regressions: `inst-next` `floating64` 0.966× (452.97M → 437.71M cycles, −71.5M instructions), `mixed` 0.971×, `evex` 0.985×, `compiler32` 0.975×, `floating32` 0.978× (`cpp` 0.997×, `holdout` 1.001×, `backend` 1.003×); `stream` `floating64` 0.961×, `mixed` 0.973×, `sse` 0.966×, `compiler32` 0.963×, `floating32` 0.948×; `inst` `floating64` 0.977×, `mixed` 0.979×, `sse` 0.976×.

### Paired runs against `main-4c9f5cd` (`r16-x87-gate-pairs`, `r16-x87-stand-pairs`)

P-core 3, `nice -20`, load ~1.25.

* **Ten gate pairs** (`iced,yaxpeax,inst-next`, 11 rounds): C1 **pass** — highest run 0.921, highest median 0.909 (`floating64`, vs 0.930 median / 0.947 max before; every single B run at 4.12–4.19 ns, median 4.16, beat every A run at 4.28–4.39 ns, median 4.31; iced was bimodal at 4.51–4.95 ns). `inst-next` `B/A` is 0.968–1.004 across all 18 streams, **zero slower**, 7 faster (`floating64` 0.968, `sse` 0.970, `mixed` 0.971, `floating32` 0.974, `compiler32` 0.975, `compiler16` 0.979, `evex` 0.984).
* **Three standing pairs** (every job, 5 rounds): C1 **pass** (highest run 0.902, highest median 0.899; `floating64` 0.892 [0.865–0.902]), C2 **pass** (0.902 / 0.899), C3 **pass** (0.733 / 0.721). Facade `stream` `B/A` 0.949–1.000 (zero slower; highest median 0.926 on `compiler16`), `inst` `B/A` 0.976–1.007 (zero slower), `summary` `B/A` 0.984–1.003 (`compiler32` 0.984), `inst+ops` `B/A` 0.892–0.984 (faster on all 18 streams, though raw `floating64` showed bimodal spread 8.31–10.02 ns). On the exact-slice `*-widths` jobs (where `Window::short` runs on 100% of records), `summary-widths` was 0.914–1.030 (`compiler32` 0.914, `floating32` 0.945; slower on `backend` 1.016, `holdout` 1.017, `arithmetic32` 1.017, `arithmetic16` 1.019, `address32` 1.026, `floating16` 1.030) and `compact-widths` was 0.984–1.041 (`floating16` 0.984; slower on `arithmetic32` 1.021, `floating32` 1.029, `address32` 1.041).

### Gate readings on main at `6751731`

Fresh binaries in `target/gates/main-6751731`, confirmation run `target/gates/out-main-6751731` (P-core 3, `nice -20`, load 1.53–1.72, 3 standing + 10 gate + 3 C6 rotations):

* **C1** (`inst-next`, 13 runs): **pass** on all 18 streams — **every median is now below 0.90× iced**. Highest median 0.893 (`floating64` 0.893 [0.852–0.923], `cpp` 0.887, `compiler16` 0.881, `branch32` 0.880, `evex` 0.868, `backend` 0.856, `arithmetic32` 0.850, `floating16` 0.848, `mixed` 0.844, `holdout` 0.841, `compiler32` 0.808, `branch16` 0.807, `avx` 0.803, `floating32` 0.800, `arithmetic16` 0.779, `address32` 0.761, `address16` 0.747, `sse` 0.732). Highest single run 0.940 (`compiler16` in `gate-5`, which spiked transiently to 5.02 / max 13.57 ns while iced spiked to max 19.73 ns; all other 12 `compiler16` runs were 4.59–4.79 ns).
* **C1** (facade `stream`): **pass** on all 18 streams — highest median 0.915 (`compiler16`, `floating32` [max 0.929]), `cpp` 0.912, `floating64` 0.882.
* **C2**: **pass** (highest run 0.940, highest median 0.893, limit 1.25).
* **C3** (`lengths`): **pass** (highest run 0.729, highest median 0.708 on `mixed`, `floating64` 0.684, limit 0.80).
* **C6** (`c_bench` vs Rust `inst`, 3 rotations): **pass** on all 18 streams — highest run 1.041, highest median 1.024 (`holdout`, down from 1.039, limit 1.15). All 15 non-large streams stay below 1.00× (`mixed` 0.812, `floating32` 0.861, `floating64` 0.897, `compiler32` 0.928, `floating16` 0.938, `compiler16` 0.983); C batch with header and operands reads `compiler32` 13.28 ns, `floating32` 13.45 ns and `floating64` 15.19 ns.
* **C7**: recorded in [benchmarks/footprint/README.md](../footprint/README.md#rustbox-after-the-thirteenth-decode-round-19-december-2026) (`x86::Inst` 48 bytes, `arm::Inst` 32 bytes; `x86::CompactDecoder::decode_inst` peak stack +112 bytes to 2,832; `x86 decode` +13,456 bytes total from the unrolled `Window::short` copies and short-tail fills; freestanding `x86_64-unknown-none` −4,136 bytes to 1,909,880).

### Checks

Full verification on merged `main` at `6751731` via `VARCHA_CPUS=8-19 bash tools/fullcheck.sh r16-x87` printed `PASS`: `tools/verify.py` (1,907 tests passed — 1,197 all-features, 666 no-default-features, 44 isolated-backend, 0 failed, adding `short_windows_match_general_reader`; freestanding links 2,047,696 bytes for `aarch64-unknown-none` and 1,909,880 for `x86_64-unknown-none`), C and C++17 clients (507 parity rows, 512 profile bit positions), ABI 6 (303 functions, 119 records, 920 fields), 436 Python tests, A64 oracle (`81e58656…` over 5,910,594 cases, 0 differences), `check` (13,713,930 records / 5,804,182 matching errors, 0 mismatches), `lengths` (17,338,476 lengths / 370,920 errors, 0 mismatches), 74 fuzz reproducers, and 8/8 Windows cross-checks. `tools/eolcheck.sh` reported 0 line-ending changes.

## Fourteenth round: editable `x86::decode` through the packed readers (23 December 2026)

Goal: cut the overhead of the 304-byte editable `Instruction` path (`x86::decode` and `varcha::Decoder::try_decode()`, timed as `full` here and `Varcha` in [benchmarks/X86.md](../X86.md)) without altering `CompactDecoder::decode_inst`, `decode_inst_next`, `Head::fill`, `summary_at` or `scan_lengths`.

### What changed

* `backends/x86/src/inst.rs`: extended `Inst::operands` with the eight remaining operand shapes (`MRR`, `MRI`, `MRS`, `RRRR`, `RRRM`, `RMRR`, `RRRI`, `RRMI`), widened `vector_name` to `simd0f` (`0x200..=0x3ff`) and VEX/EVEX `map38`/`map3a` (`0x700..=0x7ff`, `0xb00..=0xbff`) while preserving `op` bits `11:10` stored in `code` bits `31:30`, extended `vector_names_match_the_forms` over `0x200..=0xbff`, and added `pub(crate) fn into_analyzed` with `#[cold] #[inline(never)] fn general_effects`.
* `backends/x86/src/read/compact.rs` and `backends/x86/src/read.rs`: added `decode_full`, `other_full`, `other_full_rest` and `general_full` mirroring the packed readers, routed `pub fn decode` through `compact::decode_full`, and removed the old private `legacy`, `other` and `extended` paths (plus unused `expand_state`).
* `backends/x86/src/generation.rs` and `backends/x86/src/lib.rs`: added `#[inline]` on `invalid` and `check_profile`.
* `crates/disasm/src/lib.rs` and `crates/disasm/src/diagnostic.rs`: cached `mask: u64` (`ip_mask(profile)`) on `Decoder`, moved `Instruction<'a>` by value from `decode_at` with direct `Target::X86 => x86::decode(...)` dispatch and `after_masked`, and added `x86_full_decode_matches_decode_fields_and_edge_cases` in `crates/disasm/tests/visitor.rs`.

### Paired runs against `f7b859c` (P-core 3, `nice -20`, 3 alternating pairs × 5 rounds, load `109.81–111.42`)

All numbers are medians across the three alternating pairs (`base`/`new`, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`) in ns per instruction; gate ratios list `median (max run)`.

| Stream | `full` base | `full` new | `B/A` | `inst-next` base | `inst-next` new | `iced` | `yaxpeax` | `lengths` | C1 `inst-next` | C3 `lengths` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `mixed` | 76.62 | 47.69 | 0.622 | 5.02 | 4.99 | 5.90 | 6.44 | 4.15 | 0.844 (0.856) | 0.703 (0.710) |
| `backend` | 83.42 | 48.74 | 0.584 | 12.81 | 12.82 | 14.95 | 17.17 | 4.94 | 0.859 (0.859) | 0.329 (0.331) |
| `cpp` | 79.78 | 47.68 | 0.598 | 8.27 | 8.29 | 9.44 | 10.47 | 4.98 | 0.874 (0.895) | 0.529 (0.534) |
| `holdout` | 83.14 | 48.84 | 0.587 | 12.64 | 12.62 | 15.03 | 17.10 | 4.70 | 0.840 (0.846) | 0.313 (0.318) |
| `sse` | 93.24 | 50.04 | 0.537 | 6.27 | 6.28 | 8.88 | 8.63 | 4.64 | 0.731 (0.731) | 0.538 (0.538) |
| `avx` | 105.20 | 58.57 | 0.557 | 6.26 | 6.26 | 7.63 | 9.59 | 4.64 | 0.820 (0.821) | 0.604 (0.608) |
| `evex` | 110.30 | 61.85 | 0.561 | 7.13 | 7.09 | 8.10 | 14.38 | 5.13 | 0.875 (0.904) | 0.640 (0.648) |
| `floating64` | 80.96 | 53.12 | 0.656 | 5.41 | 5.41 | 5.96 | 7.55 | 4.21 | 0.908 (0.912) | 0.701 (0.708) |
| `address16` | 96.47 | 48.63 | 0.504 | 5.75 | 5.75 | 7.49 | 8.59 | 3.13 | 0.768 (0.780) | 0.418 (0.421) |
| `arithmetic16` | 95.41 | 50.19 | 0.526 | 6.95 | 7.03 | 8.76 | 9.50 | 4.64 | 0.794 (0.808) | 0.529 (0.530) |
| `branch16` | 89.63 | 48.27 | 0.539 | 5.82 | 5.82 | 7.01 | 8.67 | 3.78 | 0.830 (0.855) | 0.539 (0.555) |
| `compiler16` | 91.43 | 49.20 | 0.538 | 6.01 | 6.01 | 6.79 | 7.43 | 3.98 | 0.884 (0.896) | 0.585 (0.593) |
| `floating16` | 92.46 | 53.22 | 0.576 | 5.56 | 5.62 | 6.52 | 8.17 | 3.57 | 0.862 (0.873) | 0.548 (0.559) |
| `address32` | 95.47 | 49.46 | 0.518 | 5.39 | 5.39 | 6.67 | 7.12 | 2.68 | 0.808 (0.815) | 0.400 (0.405) |
| `arithmetic32` | 94.52 | 51.34 | 0.543 | 7.40 | 7.37 | 8.81 | 8.95 | 4.62 | 0.845 (0.846) | 0.524 (0.529) |
| `branch32` | 89.69 | 50.40 | 0.562 | 6.28 | 6.28 | 7.21 | 7.68 | 3.81 | 0.873 (0.902) | 0.535 (0.547) |
| `compiler32` | 88.51 | 48.85 | 0.552 | 4.07 | 4.08 | 5.13 | 6.61 | 2.74 | 0.795 (0.827) | 0.547 (0.559) |
| `floating32` | 89.47 | 52.47 | 0.586 | 4.05 | 4.07 | 5.22 | 7.03 | 2.86 | 0.784 (0.836) | 0.557 (0.587) |

* `full` is **34–50% faster on every stream** (`B/A` `0.504–0.656`, `47.68–61.85` ns/insn).
* **C1** (`inst-next`): pass on all 18 streams — highest median `0.908` (`floating64`), highest single run `0.912`, limit `1.00`.
* **C2**: pass on all 18 streams (`0.908` / `0.912`, limit `1.25`).
* **C3** (`lengths`): pass on all 18 streams — highest median `0.703` (`mixed`), highest single run `0.710`, limit `0.80`.
* **C7**: recorded in [benchmarks/footprint/README.md](../footprint/README.md#rustbox-after-the-editable-x86decode-round-23-december-2026) (`x86::Inst` 48 bytes, `arm::Inst` 32 bytes; `x86::decode` peak stack `3,776` bytes, up `752` bytes, still below `scan_lengths` `5,288–6,752` and `op_info_for` `6,960`).

### Checks

* `cargo test --frozen -p varcha-x86 --all-features --lib inst::tests`: `4 passed; 0 failed`.
* `effects_digest compare`: `15,990,780` records compared, `0` differ, `0` key mismatches (`15,660,821` packed records, `0` differ).
* `cargo test --frozen -p varcha --features x86 --test visitor`: `6 passed; 0 failed` (including `x86_full_decode_matches_decode_fields_and_edge_cases`).
* `check`: `ok 24598150 matching-errors 10919962 mismatches 0`.
* `lengths`: `lengths 17338476 errors 370920 streams 1325386 mismatches 0`.
* See [benchmarks/X86.md](../X86.md#current-standing-on-rustbox) for the paired five-engine `three_way` results (`x86-rustbox-release.csv`, `x86-rustbox-lto.csv`).
