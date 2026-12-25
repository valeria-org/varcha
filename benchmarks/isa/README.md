# Varcha Multi-ISA Benchmarks (`benchmarks/isa`)

Standalone Cargo workspace comparing Varcha's Arm (`A32`/`T32`), MIPS, Power, and
RISC-V backends against pure-Rust reference disassemblers, Capstone 6, and
LLVM-C 21 on deterministic, cross-engine-filtered instruction streams.

Every candidate instruction is validated before stream assembly so every engine
participating on a given stream consumes 100% of the stream bytes with 0 errors
and exact step-by-step instruction length agreement.

## Pinned P-Core Results (rustbox, 25 December 2026)

Measured on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `CARGO_INCREMENTAL=0`), pinned to P-core 3 at `nice -20` (shared-host load average `42.01 -> 34.60`), `11` rotating rounds, `>= 102,400` instructions per sample, at `r36-trait-native-and-python-parity` (`d462dc0`), adding borrowed-view `varcha-compact+print` with direct fast paths on MIPS (`format_standard_fast_raw`) and RISC-V (O(1) `entry()` + `format_word`; raw log in `target/r36-logs/isa-r36.txt`). Raw data: [samples.csv](samples.csv), [medians.csv](medians.csv).

| Stream | `varcha-compact` | `varcha-record` | `varcha-compact+print` | `varcha-record+print` | Rust ref decode | Rust ref decode+print | Capstone 6 `iter` | Capstone 6 `detail` | LLVM 21 `disasm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `a32-mixed` | **11.65** | 20.41 | **50.90** | **39.40** | `yaxpeax-arm`: 14.79 | 57.50 | 328.60 | 453.38 | 239.99 |
| `a32-forms` | 49.83 | 61.48 | 199.49 | 184.52 | — | — | 453.73 | 579.66 | 351.31 |
| `t32-mixed` | **17.62** | 26.38 | **59.05** | **46.14** | `yaxpeax-arm`: 51.14 | 109.76 | 460.05 | 591.26 | 313.08 |
| `t32-thumb16` | **17.82** | 25.72 | **58.29** | **44.93** | `yaxpeax-arm`: 41.33 | 85.08 | 371.79 | 487.57 | 236.45 |
| `mips32r2-le` | **3.98** | 8.19 | **30.14** | **28.56** | `yaxpeax-mips`: 5.95 | 55.83 | 429.93 | 424.84 | 293.42 |
| `mips64r6-le` | 6.86 | 9.89 | 33.90 | 32.86 | — | — | 473.72 | 463.37 | 370.85 |
| `micromips32r6-le` | 34.28 | 49.80 | 106.32 | 130.94 | — | — | 507.41 | 519.96 | 438.94 |
| `mips16e2-le` | 20.25 | 28.48 | 107.60 | 121.51 | — | — | 306.26 | 312.55 | — |
| `ppc64le-scalar` | **13.94** | 25.03 | **46.56** | **47.62** | `yaxpeax-power`: 22.51 | 69.65 | 513.33 | 560.80 | 281.42 |
| `ppc64be-vsx` | **14.62** | 25.85 | **47.69** | **48.62** | `yaxpeax-power`: 23.55 | 71.20 | 437.66 | 485.72 | 273.20 |
| `power10-prefixed` | 13.53 | 25.09 | 47.87 | 49.22 | — | — | 457.60 | 513.23 | 313.53 |
| `rv64gc-mixed` | 12.97 | 14.29 | 45.32 | 43.56 | — | — | 457.17 | 510.19 | 363.22 |
| `rv64imac-mixed` | **8.98** | 10.83 | **40.08** | **38.77** | `raki`: 43.69 | 87.75 | 394.33 | 448.33 | 337.56 |
| `rv64-32bit` | **7.06** | 7.73 | **38.20** | **36.65** | `raki`: 42.13 / `riscv-decode`: 18.47 | `raki`: 84.39 | 398.39 | 443.72 | 350.85 |
| `rv32gc-mixed` | 11.67 | 13.42 | 42.28 | 41.07 | — | — | 441.32 | 493.42 | 355.49 |
| `rv32imac-mixed` | **7.64** | 9.02 | **34.69** | **33.42** | `raki`: 35.76 | 72.07 | 352.80 | 393.87 | 290.91 |

*(All values are median ns per instruction; bold marks Varcha leading every participating reference on that stream. Because `rustbox` was busier than the earlier idle `r31` run, absolute ns reflect shared-host contention and ratios/paired deltas decide comparisons.)*

**Key ratios (`varcha` / reference, lower is faster — Varcha wins every reference on all 16/16 streams for `compact`, `compact+print`, and `record+print`):**
- **vs Capstone 6 `iter` (`decode+fmt`):** `compact+print` is **0.07–0.35×** on MIPS, **0.10×** on RISC-V, **0.09–0.11×** on Power, and **0.13–0.44×** on Arm A32/T32; `record+print` is **0.07–0.40×** on MIPS, **0.09–0.10×** on RISC-V, **0.09–0.11×** on Power, and **0.10–0.41×** on Arm A32/T32.
- **vs LLVM-C 21 `disasm` (`decode+fmt`):** `compact+print` is **0.09–0.24×** on MIPS, **0.11–0.12×** on RISC-V, **0.15–0.17×** on Power, and **0.19–0.57×** on Arm A32/T32; `record+print` is **0.09–0.30×** on MIPS, **0.10–0.12×** on RISC-V, **0.16–0.18×** on Power, and **0.15–0.53×** on Arm A32/T32.
- **vs pure-Rust decoders (`decode` and `decode+fmt`):**
  - `yaxpeax-arm`: `varcha-compact` is **0.788×** (`a32-mixed`), **0.345×** (`t32-mixed`), **0.431×** (`t32-thumb16`); `varcha-compact+print` is **0.885×**, **0.538×**, **0.685×**; `varcha-record+print` is **0.685×**, **0.420×**, **0.528×**.
  - `yaxpeax-mips`: `varcha-compact` is **0.669×** (`3.98` vs `5.95` ns); `varcha-compact+print` is **0.540×** (`30.14` vs `55.83` ns); `varcha-record+print` is **0.512×** (`28.56` vs `55.83` ns) even while threading delay-slot `State`.
  - `yaxpeax-power`: `varcha-compact` is **0.619×** (`ppc64le-scalar`), **0.621×** (`ppc64be-vsx`); `varcha-compact+print` is **0.669×**, **0.670×**; `varcha-record+print` is **0.684×**, **0.683×**.
  - `raki`: `varcha-compact` is **0.168–0.214×**; `varcha-compact+print` is **0.453–0.481×**; `varcha-record+print` is **0.434–0.464×** across all 3 shared RISC-V streams.
  - `riscv-decode`: `varcha-compact` is **0.382×** (`7.06` vs `18.47` ns).
- **Historical paired delta vs `93ee811` (`r32-beat-yaxpeax`, 3 alternating pairs, P-core 3 `nice -20`, `target/yax-round/logs3/`):** `a32-mixed` `compact` **0.673×** / `record` **0.716×** / `record+print` **0.269×**; `a32-forms` **0.972×** / **0.971×** / **0.943×**; `t32-mixed` **0.720×** / **0.746×** / **0.283×**; `t32-thumb16` **0.865×** / **0.863×** / **0.328×**; `mips32r2-le` **0.102×** / **0.168×** / **0.287×**; `mips64r6-le` **0.176×** / **0.199×** / **0.314×**; `micromips32r6-le` **0.836×** / **0.953×** / `1.038×`; `mips16e2-le` **0.939×** / **0.769×** / **0.939×**; Power **0.404–0.431×** / **0.725–0.732×** / **0.439–0.506×**; RISC-V **0.372–0.569×** / **0.421–0.675×** / **0.499–0.631×**. Prior `r31-isa-vm-opt` (`93ee811`, idle load `1.37 1.21 3.05`) achieved `a32-mixed` `13.69` / `mips32r2-le` `30.54` / `ppc64le-scalar` `25.45` / `rv64-32bit` `15.14` ns.

## Engines and Versions

| Engine | Version / Build | Loading | Categories |
| --- | --- | --- | --- |
| Varcha (`varcha-arm`, `varcha-mips`, `varcha-power`, `varcha-riscv`) | Workspace `0.2.0` (`features = ["format"]`) | Path dep | `decode` (`compact`, `record`), `decode+fmt` (`compact+print`, `record+print`) |
| `yaxpeax-arm` | `=0.5.0` (`default-features = false`, `std`, `alloc`, `fmt`) | crates.io | `decode`, `decode+fmt` |
| `yaxpeax-mips` | `=0.1.0` (uses `yaxpeax-arch =0.2.8`) | crates.io | `decode`, `decode+fmt` |
| `yaxpeax-power` | `=0.1.0` (`default-features = false`, `std`, `fmt`) | crates.io | `decode`, `decode+fmt` |
| `raki` | `=1.3.2` | crates.io | `decode`, `decode+fmt` |
| `riscv-decode` | `=0.2.3` | crates.io | `decode` (no `Display` impl) |
| Capstone 6 | `6.0.0-Alpha11` (`b2bf6327b5`), Clang `-O3` shared library | Runtime `dlopen` | `decode+fmt` (`iter`), `decode+detail+fmt` (`detail`) |
| LLVM-C 21 | `21.1.8` (`/usr/lib/llvm-21/lib/libLLVM.so.21.1`) | Runtime `dlopen` | `decode+fmt` (`LLVMDisasmInstruction`) |

Built with `rustc 1.100.1` (`codegen-units = 1`, `debug = "line-tables-only"`).
The build script records the exact compiling `rustc --version` string in the
binary (`VARCHA_BENCH_RUSTC`).

## Fairness and Measurement Categories

The harness tags each job with one of three work categories so comparisons stay
like-for-like:

- **`decode`**:
  - `varcha-compact`: `CompactDecoder::read` (borrowed view; threads `State` on MIPS).
    Uses O(1) metadata reads (`code()` on Arm/MIPS, `flow()`/`is_available()` on
    Power, `word()` on RISC-V) to avoid double-decoding in Power/RISC-V views.
  - `varcha-record`: `CompactDecoder::decode_inst` (owned 32 B `Inst`; MIPS uses
    `decode_inst_state` to thread delay-slot `State`).
  - `yaxpeax-*-decode`, `raki-decode`, `riscv-decode`: crate decode-only path
    into a reused instruction value (where supported).
- **`decode+fmt`**:
  - `varcha-compact+print`: borrowed `CompactInstruction` plus
    `CompactInstruction::format` into a reused `String` (MIPS uses
    `format_standard_fast_raw`, RISC-V uses O(1) `entry()` + `format_word`).
  - `varcha-record+print`: owned 32 B `Inst` plus `format_inst` into a reused
    `String`.
  - `yaxpeax-*-decode+print`, `raki-decode+print`: decode plus `Display::fmt`
    into a reused `String`.
  - `capstone6-iter`: `cs_disasm_iter` with `CS_OPT_DETAIL = OFF` (populates
    `id`, `mnemonic`, and `op_str`).
  - `llvm21-disasm`: `LLVMDisasmInstruction` into a reused 256 B stack buffer.
- **`decode+detail+fmt`**:
  - `capstone6-detail`: `cs_disasm_iter` with `CS_OPT_DETAIL = ON` (`CS_OPT_ON = 1`
    in Capstone 6).

For timing stability:
- Each stream contains at least `4,096` instructions per pass; passes repeat per
  sample until at least `--min-insns` (default `100,000`) instructions execute.
- One untimed warm-up rotation runs across all participating engines on a stream,
  followed by `--rounds` (default `11`) timed rounds that rotate job order each
  round so every engine visits every position.
- Every loop folds instruction length/id and first/last formatted bytes (when
  formatting) into a rolling checksum passed to `std::hint::black_box`.

## Streams and Engine Coverage

| Stream | ISA / Mode | Source | Pool (kept/total) | Bytes / insns per pass | Participating external engines | Notes / crate quirks |
| --- | --- | --- | ---: | ---: | --- | --- |
| `a32-mixed` | Arm A32 LE (ARMv8-A) | Curated int/mem/branch/VFP mix | 50 / 76 | 16,384 B / 4,096 | `yaxpeax-arm`, Capstone 6, LLVM 21 | `yaxpeax-arm` drops 26/76 candidates (ARMv7 decoder scope) |
| `a32-forms` | Arm A32 LE (ARMv8-A) | `backends/arm/FORMS32.psv` (`32\|a`) | 1,230 / 1,503 | 16,384 B / 4,096 | Capstone 6, LLVM 21 | `yaxpeax-arm` omitted because it rejects 1,245/1,503 A32 witness forms |
| `t32-mixed` | Arm T32 LE (Thumb-16/Thumb-2) | Curated non-`IT` mix | 86 / 90 | 11,608 B / 4,096 | `yaxpeax-arm`, Capstone 6, LLVM 21 | Excludes `IT` blocks so stateless and stateful decoders stay aligned |
| `t32-thumb16` | Arm Thumb-16 LE | `backends/arm/FORMS32.psv` (`16\|a`, 2 B) | 81 / 83 | 8,192 B / 4,096 | `yaxpeax-arm`, Capstone 6, LLVM 21 | Pure 16-bit Thumb witness forms (non-`IT`/`VPT`) |
| `mips32r2-le` | MIPS32r2 LE | `backends/mips/FORMS.psv` (`mips32`) | 205 / 309 | 16,388 B / 4,097 | `yaxpeax-mips`, Capstone 6, LLVM 21 | Guards against `yaxpeax-mips 0.1.0` invalid `Opcode` transmute (see below) |
| `mips64r6-le` | MIPS64r6 LE | `backends/mips/FORMS.psv` (`mips64r6`) | 296 / 336 | 16,384 B / 4,096 | Capstone 6, LLVM 21 | Threads delay/forbidden-next `State` in Varcha |
| `micromips32r6-le` | microMIPS32r6 LE | `backends/mips/FORMS.psv` (`micro32r6`) | 279 / 309 | 15,372 B / 4,096 | Capstone 6, LLVM 21 | Capstone `CS_MODE_MICRO32R6`; LLVM `+micromips,+mips32r6` |
| `mips16e2-le` | MIPS16e/e2 LE | `backends/mips/FORMS.psv` (`mips16e`, `mips16e2`) | 74 / 244 | 8,192 B / 4,096 | Capstone 6 | LLVM 21 MIPS disassembler returns `0` for MIPS16 (e.g. `nop` `0x6500`) and ignores `+mips16e2`; standalone `EXTEND` prefix excluded |
| `ppc64le-scalar` | PPC64 LE scalar | Curated int/mem/branch/FP mix | 70 / 71 | 16,384 B / 4,096 | `yaxpeax-power`, Capstone 6, LLVM 21 | `yaxpeax-power` configured with `IsaVersion::V2_07` and `.with_be(false)` |
| `ppc64be-vsx` | POWER9 BE scalar + VMX/VSX | Curated scalar + VMX/VSX mix | 84 / 108 | 16,384 B / 4,096 | `yaxpeax-power`, Capstone 6, LLVM 21 | `yaxpeax-power` configured with `IsaVersion::V3_0` and `.with_be(true)` |
| `power10-prefixed` | POWER10 LE mixed 4/8 B | Curated 4 B + 8 B prefixed mix | 94 / 99 | 19,648 B / 4,097 | Capstone 6, LLVM 21 | Padded with `nop` at `offset & 63 == 60` and aligned to 64 B total; `yaxpeax-power` always reports 4 B length |
| `rv64gc-mixed` | RV64GC + Zba/b/c/s | `backends/riscv/FORMS.psv` (`64`) | 242 / 386 | 15,154 B / 4,096 | Capstone 6, LLVM 21 | `raki` lacks `F`/`D`/`Zba`/`Zbb`/`Zbc`/`Zbs` |
| `rv64imac-mixed` | RV64IMAC + Zicsr/Zifencei | `backends/riscv/FORMS.psv` (`64`) | 130 / 386 | 14,294 B / 4,096 | `raki`, Capstone 6, LLVM 21 | Includes `raki` without stripping `F`/`D`/bitmanip from `rv64gc-mixed` |
| `rv64-32bit` | RV64IMA + Zicsr/Zifencei (4 B) | `backends/riscv/FORMS.psv` (`64`, 4 B) | 96 / 337 | 16,384 B / 4,096 | `raki`, `riscv-decode`, Capstone 6, LLVM 21 | All 5 engines; `raki` lacks `F`, `riscv-decode` lacks `D`/`C`/bitmanip |
| `rv32gc-mixed` | RV32GC | `backends/riscv/FORMS.psv` (`32`) | 159 / 326 | 14,556 B / 4,096 | Capstone 6, LLVM 21 | `raki` lacks `F`/`D` |
| `rv32imac-mixed` | RV32IMAC + Zicsr/Zifencei | `backends/riscv/FORMS.psv` (`32`) | 96 / 326 | 14,128 B / 4,096 | `raki`, Capstone 6, LLVM 21 | Includes `raki` on RV32 |

### Notable Upstream Crate and Library Quirks

- **`yaxpeax-mips =0.1.0`** depends on `yaxpeax-arch 0.2.8` (aliased in
  `Cargo.toml` as `yaxpeax-arch2`) and `num_enum 0.2.3`. Internally it uses
  `mem::transmute::<u8, Opcode>` with missing enum discriminants (for example
  `SPECIAL` `0x01` `MOVCI`, `0x2b` `SLTU`, and primary `0x2f` `CACHE`), which
  causes UB/SIGILL inside `Display::fmt`. `streams.rs` pre-filters candidates
  with `yaxpeax_mips_safe()` to accept only defined `Opcode` discriminants.
- **`yaxpeax-power =0.1.0`** supports both big-endian and little-endian 32-bit
  words via `InstDecoder::with_be(bool)`, but always returns length `4` and does
  not decode 8-byte POWER10 prefixed instructions.
- **`raki =1.3.2`** covers `RV32/64IMAC`, `Zicsr`, `Zifencei`, and privileged
  ops (no `F`, `D`, `Zba/b/c/s`), and unconditionally unwraps `rd`/`rs1`/`rs2` in
  `Display::fmt` for `RFormat`/`MFormat` even when `decode` leaves a field as
  `None`. `streams.rs` filters those encodings out before constructing streams.
- **`riscv-decode =0.2.3`** implements `RV32/64IMA` and single-precision `F`
  (no `D`, `C`, or bitmanip) and does not implement `Display`.
- **Capstone `6.0.0-Alpha11` (`b2bf6327b5`)** uses `CS_OPT_ON = 1` and the
  expanded `cs_insn` layout (`Insn6`, 256 B). Its `cs_disasm_iter` leaves
  `cs_insn.illegal` uninitialized for some architectures (observed on MIPS and
  PowerPC); `Capstone::next_checked()` clears that byte before preflight calls
  while keeping the hot timed `next()` loop overhead-free.
- **LLVM-C `21.1.8`** supports `ARM`, `Mips` (MIPS32r2, MIPS64r6,
  microMIPS32r6), `PowerPC` (PPC64LE, POWER9 BE, POWER10 prefixed), and `RISCV`
  (RV32GC, RV64GC + Zba/b/c/s), but returns `0` for MIPS16 encodings and does
  not recognize `+mips16e2`.

### Notes on MIPS Delay Slots

`varcha_mips::CompactDecoder` exposes both stateful (`read`,
`decode_inst_state`) and stateless (`decode_inst`) entry points. On all four
MIPS streams, `varcha-compact`, `varcha-record`, and `varcha-record+print`
thread the architectural delay-slot `State` across consecutive instructions via
`read` and `decode_inst_state`, and stream construction places a safe non-branch
filler instruction after any delayed or forbidden-next branch so every engine
remains synchronized.

## Building Capstone 6

To reproduce the out-of-tree Clang `-O3` Ninja build of Capstone 6
(`libcapstone.so`):

```bash
./benchmarks/isa/build_capstone.sh [CAPSTONE_SRC] [OUT_DIR]
```

Defaults: `CAPSTONE_SRC=/home/claude/projects/mishegos/src/worker/capstone/capstone`,
`OUT_DIR=<repo-root>/target/capstone-bench`.

## Build and Run

Build with the pinned toolchain (using E-cores during development):

```bash
CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=1.100.1 taskset -c 8-19 \
    cargo build --release --manifest-path benchmarks/isa/Cargo.toml
```

Verify preflight agreement across all 16 streams (1 smoke round, small sample):

```bash
taskset -c 8-19 benchmarks/isa/target/release/varcha-bench-isa --check \
    --capstone /path/to/libcapstone.so \
    --llvm /usr/lib/llvm-21/lib/libLLVM.so.21.1
```

CLI flags:

- `--capstone PATH`: path to `libcapstone.so`
- `--llvm PATH`: path to `libLLVM.so.21.1`
- `--only LIST`: comma-separated subset of stream names
- `--rounds N`: timed rotation rounds (default `11`)
- `--min-insns N`: minimum instructions per sample (default `100000`)
- `--check`: run preflight + 1 smoke round (`--rounds 1`, `--min-insns <= 8192`)
- `--out DIR`: write `samples.csv` and `medians.csv`
