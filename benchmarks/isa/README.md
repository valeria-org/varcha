# Varcha Multi-ISA Benchmarks (`benchmarks/isa`)

Standalone Cargo workspace comparing Varcha's Arm (`A32`/`T32`), MIPS, Power, and
RISC-V backends against pure-Rust reference disassemblers, Capstone 6, and
LLVM-C 21 on deterministic, cross-engine-filtered instruction streams.

Every candidate instruction is validated before stream assembly so every engine
participating on a given stream consumes 100% of the stream bytes with 0 errors
and exact step-by-step instruction length agreement.

## Pinned P-Core Results (rustbox, 23 December 2026)

Measured on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `CARGO_INCREMENTAL=0`), pinned to P-core 3 at `nice -20` (~3.44 GHz, idle host load `1.37 1.21 3.05`), `11` rotating rounds, `>= 102,400` instructions per sample, after the `r31-isa-vm-opt` fast-path polish (`0` regressions `>1.05×` across 3 alternating paired runs against `7f19987`; raw logs in `target/isa-vm-opt/logs3/`). Raw data: [samples.csv](samples.csv), [medians.csv](medians.csv).

| Stream | `varcha-compact` | `varcha-record` | `varcha-record+print` | Rust ref decode | Rust ref decode+print | Capstone 6 `iter` | Capstone 6 `detail` | LLVM 21 `disasm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `a32-mixed` | 13.69 | 21.96 | 111.16 | `yaxpeax-arm`: 10.88 | 44.41 | 252.32 | 350.54 | 184.71 |
| `a32-forms` | 39.05 | 48.55 | 149.99 | — | — | 350.48 | 450.23 | 271.48 |
| `t32-mixed` | **19.37** | 27.43 | 125.60 | `yaxpeax-arm`: 39.75 | 83.91 | 352.55 | 456.25 | 241.71 |
| `t32-thumb16` | **16.06** | 22.54 | 106.07 | `yaxpeax-arm`: 31.85 | 64.75 | 284.05 | 375.30 | 183.57 |
| `mips32r2-le` | 30.54 | 38.04 | 80.56 | `yaxpeax-mips`: 3.80 | 43.14 | 332.22 | 327.96 | 225.49 |
| `mips64r6-le` | 31.09 | 38.51 | 84.20 | — | — | 361.03 | 355.13 | 284.63 |
| `micromips32r6-le` | 31.21 | 43.62 | 96.76 | — | — | 391.98 | 391.33 | 339.55 |
| `mips16e2-le` | 16.02 | 26.67 | 92.09 | — | — | 235.51 | 237.69 | — |
| `ppc64le-scalar` | 25.45 | 25.56 | 71.01 | `yaxpeax-power`: 17.00 | 53.12 | 386.20 | 423.72 | 217.22 |
| `ppc64be-vsx` | 26.01 | 26.29 | 83.38 | `yaxpeax-power`: 17.95 | 54.23 | 330.35 | 367.35 | 211.00 |
| `power10-prefixed` | 25.15 | 25.23 | 73.42 | — | — | 345.27 | 388.41 | 242.42 |
| `rv64gc-mixed` | 17.44 | 16.94 | 64.28 | — | — | 352.90 | 393.44 | 279.24 |
| `rv64imac-mixed` | **15.02** | 14.39 | **49.70** | `raki`: 33.64 | 67.22 | 303.26 | 345.19 | 259.25 |
| `rv64-32bit` | 15.14 | 14.31 | **52.84** | `raki`: 33.24 / `riscv-decode`: 14.26 | `raki`: 65.79 | 316.09 | 358.25 | 270.43 |
| `rv32gc-mixed` | 15.91 | 15.42 | 61.78 | — | — | 339.93 | 380.34 | 272.99 |
| `rv32imac-mixed` | **13.89** | 13.48 | **46.72** | `raki`: 32.10 | 64.97 | 299.09 | 343.51 | 251.58 |

*(All values are median ns per instruction.)*

**Key ratios (`varcha` / reference, lower is faster):**
- **vs Capstone 6 `iter` (`decode+fmt`):** Varcha `record+print` is faster on all 16/16 streams: **0.16–0.18×** on RISC-V, **0.18–0.25×** on Power, **0.23–0.39×** on MIPS, and **0.36–0.44×** on Arm A32/T32.
- **vs LLVM-C 21 `disasm` (`decode+fmt`):** Varcha `record+print` is faster on all 15/15 supported streams: **0.19–0.23×** on RISC-V, **0.28–0.36×** on MIPS, **0.30–0.40×** on Power, and **0.52–0.60×** on Arm A32/T32.
- **vs pure-Rust decoders (`decode` and `decode+fmt`):** `varcha-compact` beats `yaxpeax-arm` by 2× on Thumb (**0.49×** `t32-mixed`, **0.50×** `t32-thumb16`) and narrows A32 to **1.26×** (`13.69` vs `10.88` ns, down from `2.52×`); beats `raki` on both decode (**0.43–0.46×**) and `decode+print` (**0.72–0.80×**) across all 3 shared RISC-V streams, and narrows `riscv-decode` to **1.06×** (`15.14` vs `14.26` ns, down from `1.33×`). Against minimal stateless decoders it sits at **1.45–1.50×** `yaxpeax-power` (no 8 B prefixed forms, down from `2.79–2.81×`) and **8.04×** `yaxpeax-mips` (no delay-slot state, invalid `Opcode` transmutes).
- **Paired delta vs `7f19987` (`r31-isa-vm-opt`, 3 alternating pairs, P-core 3 `nice -20`):** `a32-mixed` `compact` **0.501×** / `record` **0.518×** / `record+print` **0.710×**; `t32-mixed` **0.586×** / **0.544×** / **0.720×**; `t32-thumb16` **0.547×** / **0.518×** / **0.717×**; `a32-forms` `1.043×` / **0.849×** / **0.780×**; `mips32r2-le` **0.667×** / **0.706×** / **0.495×**; `mips64r6-le` **0.676×** / **0.715×** / **0.513×**; `micromips32r6-le` `1.001×` / `0.993×` / **0.739×**; `mips16e2-le` **0.454×** / **0.510×** / **0.688×**; Power **0.528–0.546×** / **0.451–0.453×** / **0.464–0.528×**; RISC-V **0.733–0.830×** / **0.707–0.777×** / **0.540–0.672×** (Power/MIPS/RISC-V paired medians from `logs2/`, Arm/microMIPS `compact` from `logs3/`). Prior 22 December 2026 run ran at shared-host load `147.75–153.40`.

## Engines and Versions

| Engine | Version / Build | Loading | Categories |
| --- | --- | --- | --- |
| Varcha (`varcha-arm`, `varcha-mips`, `varcha-power`, `varcha-riscv`) | Workspace `0.2.0` (`features = ["format"]`) | Path dep | `decode` (`compact`, `record`), `decode+fmt` (`record+print`) |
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
