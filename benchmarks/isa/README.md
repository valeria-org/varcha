# Varcha Multi-ISA Benchmarks (`benchmarks/isa`)

Standalone Cargo workspace comparing Varcha's Arm (`A32`/`T32`), MIPS, Power, and
RISC-V backends against pure-Rust reference disassemblers, Capstone 6, and
LLVM-C 21 on deterministic, cross-engine-filtered instruction streams.

Every candidate instruction is validated before stream assembly so every engine
participating on a given stream consumes 100% of the stream bytes with 0 errors
and exact step-by-step instruction length agreement.

## Pinned P-Core Results (rustbox, 25 December 2026)

Measured on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `CARGO_INCREMENTAL=0`), pinned to P-core 3 at `nice -20` (`load` `1.66` at end), `11` rotating rounds, `>= 102,400` instructions per sample, at `r37-owned-record-speed-and-cpp-parity` (`a1dfb61`), closing every remaining `>= 1.00×` owned-record (`32` B `Inst`) cell via Arm32 `decode_inst_legacy_packed`, MIPS `48` KB `FLAT_ZF`/`FLAT_CM` head-folding + `decode_inst_non_le_packed`, and Power `18.7` KB `u32` `CLASSIC_FAST` + scalar-arg `format_inst` (raw log in `target/r37-logs/isa-v5-r37.txt`). Raw data: [samples.csv](samples.csv), [medians.csv](medians.csv).

| Stream | `varcha-compact` | `varcha-record` | `varcha-compact+print` | `varcha-record+print` | Rust ref decode | Rust ref decode+print | Capstone 6 `iter` | Capstone 6 `detail` | LLVM 21 `disasm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `a32-mixed` | **9.21** | **10.29** | **39.13** | **25.93** | `yaxpeax-arm`: 11.51 | 45.28 | 251.51 | 347.87 | 184.31 |
| `a32-forms` | **37.97** | **38.07** | **153.03** | **138.02** | — | — | 350.67 | 452.22 | 270.71 |
| `t32-mixed` | **13.64** | **14.44** | **45.44** | **32.87** | `yaxpeax-arm`: 39.38 | 83.87 | 353.57 | 453.57 | 241.03 |
| `t32-thumb16` | **13.72** | **13.92** | **44.71** | **32.71** | `yaxpeax-arm`: 31.70 | 65.09 | 283.84 | 373.34 | 182.51 |
| `mips32r2-le` | **2.85** | **3.42** | **23.07** | **21.97** | `yaxpeax-mips`: 4.19 | 43.33 | 341.01 | 336.46 | 226.58 |
| `mips64r6-le` | **5.16** | **5.42** | **26.30** | **25.67** | — | — | 358.61 | 358.34 | 288.80 |
| `micromips32r6-le` | **26.73** | **35.53** | **82.54** | **98.41** | — | — | 392.52 | 392.36 | 341.65 |
| `mips16e2-le` | **15.51** | **21.72** | **82.62** | **91.96** | — | — | 236.19 | 238.25 | — |
| `ppc64le-scalar` | **10.16** | **14.99** | **34.49** | **38.33** | `yaxpeax-power`: 17.14 | 53.43 | 409.74 | 446.68 | 216.16 |
| `ppc64be-vsx` | **11.00** | **14.59** | **35.33** | **39.70** | `yaxpeax-power`: 17.95 | 54.36 | 350.24 | 387.66 | 209.87 |
| `power10-prefixed` | **10.06** | **15.14** | **35.64** | **39.06** | — | — | 361.51 | 403.46 | 240.56 |
| `rv64gc-mixed` | **9.81** | **11.14** | **34.70** | **33.42** | — | — | 350.92 | 391.27 | 279.66 |
| `rv64imac-mixed` | **6.87** | **8.22** | **30.57** | **30.03** | `raki`: 33.14 | 67.80 | 303.21 | 343.49 | 259.42 |
| `rv64-32bit` | **5.65** | **5.96** | **28.95** | **28.99** | `raki`: 32.76 / `riscv-decode`: 14.08 | `raki`: 67.00 | 316.45 | 356.28 | 270.99 |
| `rv32gc-mixed` | **8.99** | **10.45** | **32.17** | **31.42** | — | — | 338.56 | 378.42 | 273.04 |
| `rv32imac-mixed` | **6.56** | **8.34** | **30.32** | **29.69** | `raki`: 32.06 | 65.55 | 299.25 | 342.16 | 252.00 |

*(All values are median ns per instruction; bold marks Varcha leading every participating reference on that stream.)*

**Key ratios (`varcha` / reference, lower is faster — Varcha wins every reference on all 16/16 streams across all 4 columns: `compact`, `record`, `compact+print`, and `record+print`):**
- **vs Capstone 6 `iter` (`decode+fmt`):** `compact+print` is **0.068–0.350×** on MIPS, **0.091–0.101×** on RISC-V, **0.084–0.101×** on Power, and **0.129–0.436×** on Arm A32/T32; `record+print` is **0.064–0.389×** on MIPS, **0.092–0.099×** on RISC-V, **0.094–0.113×** on Power, and **0.093–0.394×** on Arm A32/T32.
- **vs LLVM-C 21 `disasm` (`decode+fmt`):** `compact+print` is **0.091–0.242×** on MIPS, **0.107–0.124×** on RISC-V, **0.148–0.168×** on Power, and **0.189–0.565×** on Arm A32/T32; `record+print` is **0.089–0.288×** on MIPS, **0.107–0.120×** on RISC-V, **0.162–0.189×** on Power, and **0.136–0.510×** on Arm A32/T32.
- **vs pure-Rust decoders (`decode` and `decode+fmt`):**
  - `yaxpeax-arm`: `varcha-compact` is **0.800×** (`a32-mixed`), **0.346×** (`t32-mixed`), **0.433×** (`t32-thumb16`); `varcha-record` is **0.894×**, **0.367×**, **0.439×**; `varcha-compact+print` is **0.864×**, **0.542×**, **0.687×**; `varcha-record+print` is **0.573×**, **0.392×**, **0.503×**.
  - `yaxpeax-mips`: `varcha-compact` is **0.680×** (`2.85` vs `4.19` ns); `varcha-record` is **0.816×** (`3.42` vs `4.19` ns); `varcha-compact+print` is **0.532×** (`23.07` vs `43.33` ns); `varcha-record+print` is **0.507×** (`21.97` vs `43.33` ns) even while threading delay-slot `State`.
  - `yaxpeax-power`: `varcha-compact` is **0.593×** (`ppc64le-scalar`), **0.613×** (`ppc64be-vsx`); `varcha-record` is **0.875×**, **0.813×**; `varcha-compact+print` is **0.646×**, **0.650×**; `varcha-record+print` is **0.717×**, **0.730×**.
  - `raki`: `varcha-compact` is **0.172–0.207×**; `varcha-record` is **0.182–0.260×**; `varcha-compact+print` is **0.432–0.463×**; `varcha-record+print` is **0.433–0.453×** across all 3 shared RISC-V streams.
  - `riscv-decode`: `varcha-compact` is **0.401×** (`5.65` vs `14.08` ns); `varcha-record` is **0.423×** (`5.96` vs `14.08` ns).
- **Paired deltas (`r37` `a1dfb61` vs `r36` `791a742`, 3 alternating pairs, reference-normalized, `target/r37-logs/isa-v{4,5}-*-pair-*`):**
  - Arm (`decode_inst_legacy_packed` returning `(meta_mods, word_code)` in registers, avoiding `sret` + 40 B XMM-to-GPR stall): `a32-mixed` `record` **0.667×** / `record+print` **0.870×**; `a32-forms` **0.805×** / **0.978×**; `t32-mixed` **0.684×** / **0.935×**; `t32-thumb16` **0.713×** / **0.954×** (`compact` `0.989–1.059×`, `compact+print` `1.003–1.016×`).
  - MIPS (deleted `FLAT_HEAD`, folded `MOD_PALETTE` into `FLAT_ZF`/`FLAT_CM` shrinking tables `64 → 48` KB, fast-pathed `(state.a | state.b) == 0`, unified `Inst::from_raw`, register-returned `decode_inst_non_le_packed`): `mips32r2-le` `compact` **0.970×** / `record` **0.544×** / `record+print` **0.993×**; `mips64r6-le` **0.926×** / **0.735×** / `1.009×`; `micromips32r6-le` **0.968×** / **0.924×** / **0.964×**; `mips16e2-le` **0.927×** / **0.913×** / **0.943×**.
  - Power (`18.7` KB `u32` `CLASSIC_FAST` with `4,680` entries, `< 40%` of 48 KB L1d, outlined `decode_inst_prefixed`, and scalar-arg `#[inline] format_inst`): `ppc64le-scalar` `compact` **0.970×** / `record` **0.790×** / `compact+print` **0.972×** / `record+print` `1.060×`; `ppc64be-vsx` **0.981×** / **0.753×** / **0.969×** / `1.081×`; `power10-prefixed` **0.972×** / **0.821×** / **0.967×** / `1.033×`. *(Accepted L1d-sharing trade-off: Power `record+print` stays `0.717–0.730×` `yaxpeax-power` and `0.162–0.189×` LLVM 21 while closing both `yaxpeax-power` owned-record cells.)*
- **Prior `r36` (`d462dc0`, busy load `42.01 → 34.60`, `target/r36-logs/isa-r36.txt`) & `r32` (`93ee811`) history:** `r36` beat every reference on `compact`, `compact+print`, and `record+print` (`a32-mixed` `11.65` / `50.90` / `39.40`, `mips32r2-le` `3.98` / `30.14` / `28.56`, `ppc64le-scalar` `13.94` / `46.56` / `47.62`, `rv64-32bit` `7.06` / `38.20` / `36.65` ns). Earlier 3-pair delta `r32` vs `r31` (`target/yax-round/logs3/`): `a32-mixed` `0.673×`/`0.716×`/`0.269×`, `mips32r2-le` `0.102×`/`0.168×`/`0.287×`, Power `0.404–0.431×`/`0.725–0.732×`/`0.439–0.506×`, RISC-V `0.372–0.569×`/`0.421–0.675×`/`0.499–0.631×`.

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
