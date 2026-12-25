# Benchmarks

All **10 active targets (`1..=10`)** are benchmarked on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, `codegen-units = 1`, P-core 3 at `nice -20`) against external disassemblers and live VMs. Ratios report `varcha / reference` (lower is faster).

## Standing vs next fastest implementation

| Backend | Suite | Next fastest reference(s) | Key `rustbox` P-core numbers (`varcha` / reference) |
| --- | --- | --- | --- |
| **x86** (16/32/64-bit) | [inst](inst/README.md), [X86](X86.md), [c4](c4/README.md), [zydis](zydis/README.md), [x86-native](x86-native/RESULTS.md) | `iced`, `yaxpeax-x86`, Zydis 5.0.0 | **Gates C1–C4, C6 Pass:** `inst-next` `3.13–9.83` ns (**0.725–0.897×** `iced` at `c7c688c`, max median `0.897×`, max run `0.919×`; `0.725–0.75×` `yaxpeax-x86` on `sse`); `scan_lengths` `2.07–3.83` ns (**0.30–0.716×** `iced`); `format-fast-bytes` `3.4–8.3` ns (**0.403–0.542×** `iced`); Intel/MASM/NASM/GAS `0.71–0.84×` `iced` (`0.73–0.94×` Zydis 5.0.0); `encode-inst` **0.827–0.841×** `iced` (**0.17–0.29×** Zydis); `info-inst` **0.786–0.822×** `iced`; `relocate-bytes` **0.648–0.772×** `iced`; editable `full` `47.68–61.85` ns (**34–50%** faster vs `f7b859c`); C6 batch **0.815–1.035×** Rust `inst` (`0.33–0.50×` Zydis visible). |
| **Arm A64** | [arm/c5](arm/c5/README.md), [arm/native](arm/native/README.md) | `fARM64`, LLVM 21, Capstone 6 | **Gate C5 Pass:** `r37` 3-run max **`0.872×`** `compact/farm` (`0.506–0.869×` med), **`0.847×`** `record/farm` (`0.504–0.845×` med), **`0.816×`** `record+print/farm+print` (`0.503–0.816×` med; **`0.133–0.277×`** LLVM 21; prior `a7875e3` Capstone 6 `0.06–0.20×`). |
| **Arm A32 / T32** | [isa](isa/README.md) | `yaxpeax-arm 0.5.0`, LLVM 21, Capstone 6 | `r37` `compact` `9.21–13.72` ns (**0.346–0.800×** `yaxpeax-arm`); **`record` `10.29–14.44` ns (`0.367–0.894×`)**; `compact+print` `39.13–45.44` ns (**0.542–0.864×**); `record+print` `25.93–32.87` ns (**0.392–0.573×** `yaxpeax-arm`, **0.136–0.510×** LLVM 21, **0.093–0.394×** Capstone 6 `iter`). |
| **MIPS** (R2/R6, micro, 16e2) | [isa](isa/README.md) | `yaxpeax-mips 0.1.0`, LLVM 21, Capstone 6 | `r37` `compact` `2.85` vs `4.19` ns (**0.680×** `yaxpeax-mips`, delay-slot `State` threaded); **`record` `3.42` vs `4.19` ns (`0.816×`)**; `compact+print` `23.07` (**0.532×**) / `record+print` `21.97` (**0.507×**) vs `43.33` ns (**0.089–0.288×** LLVM 21, **0.064–0.389×** Capstone 6 `iter`). |
| **Power** (LE, BE VSX, P10) | [isa](isa/README.md) | `yaxpeax-power 0.1.0`, LLVM 21, Capstone 6 | `r37` `compact` `10.06–11.00` ns (**0.593–0.613×** `yaxpeax-power`); **`record` `14.59–15.14` ns (`0.813–0.875×`)**; `compact+print` `34.49–35.64` (**0.646–0.650×**) / `record+print` `38.33–39.70` (**0.717–0.730×**) vs `53.43–54.36` ns (**0.148–0.189×** LLVM 21, **0.084–0.113×** Capstone 6 `iter`). |
| **RISC-V** (RV32/64 GC/IMAC) | [isa](isa/README.md) | `riscv-decode 0.2.3`, `raki 1.3.2`, LLVM 21 | `r37` `compact` `5.65` vs `14.08` ns (**0.401×** `riscv-decode`), **`record` `5.96` (`0.423×`)**; `compact` `0.172–0.207×` / `record` `0.182–0.260×` `raki`; `compact+print` `28.95–34.70` (**0.432–0.463×**) / `record+print` `28.99–33.42` (**0.433–0.453×**) vs `65.55–67.80` ns (**0.107–0.124×** LLVM 21, **0.091–0.101×** Capstone 6 `iter`). |
| **EVM** (contract, Osaka grid) | [vm](vm/README.md) | `evm-disassembler 0.6.0`, Capstone 6 | `r37` `compact` `2.51–3.15` ns (**0.158–0.209×** `evm-disassembler`, `1,552.8–1,743.6` MB/s); `inst` `0.352–0.381×`; `inst+print` `69.12–97.70` ns (**0.482–0.496×** `evm-disassembler+fmt`, **0.718–0.735×** Capstone 6 `iter`). |
| **WebAssembly** (MVP, SIMD, GC/EH) | [vm](vm/README.md) | `wasmparser 0.261.0` (`read`, `validate`), `fWASM 0.1.1`, LLVM 21 | `r37` `compact` `7.16–9.62` ns (**0.430–0.708×** `wasmparser-read`, **0.312–0.493×** `fWASM-decode`); `compact+print` `24.71–35.28` ns (**0.529–0.721×** `fWASM-decode+print`, **0.372–0.426×** LLVM 21); zero-heap `validate` **7.26** vs `7.57` ns/op (**0.959×**). *Visitor-only trade-off:* `wasmparser` zero-record `VisitOperator` `1.72–7.05` ns. |
| **CIL** (ECMA, Mono, CoreLib) | [vm](vm/README.md) | `cildec 0.1.0`, `fNET 0.1.0` | `r37` `compact` `6.36–8.16` ns (**0.360–0.420×** `fNET-decode` incl. `cil-mono`, **0.391–0.502×** `cildec`); `compact+print` `23.34–35.86` ns (**0.581–0.807×** `fNET-decode+print`); `cil-mono` `inst` **`8.32` ns (`0.470×`)** / `inst+print` **`22.30` ns (`0.612×`)**; PE walk `12.14` vs `17.93` ns (**0.677×** `cildec`). |
| **Lua / LuaJIT** (5.1/5.4, JIT) | [vm](vm/README.md) | `fLUA 0.1.0` | `r37` `compact` `2.21–2.46` ns (**0.153–0.175×** `fLUA-decode`, `1,552.3–1,727.1` MB/s); **`inst` `5.12–5.43` ns (`0.364–0.377×` `fLUA-decode`)**; `compact+print` `62.49–63.37` ns (**0.331–0.659×**) / `inst+print` `52.27–52.97` ns (**0.274–0.551×**); verified `Chunk::parse_and_visit` **12.43** vs `fLUA-chunk` `21.52` ns (**0.578×**). |
| **CPython** (3.11.16, 3.12.14) | [vm](vm/README.md) | Live CPython `dis` | `ctypes va_cpython_decode` `43.97–46.37` ns/logical insn (**0.19–0.27×** `dis._unpack_opargs`, **24.9–26.6× faster** than `dis.get_instructions` `1,094–1,235` ns); `r37` native Rust `compact` **`17.04–17.36` ns/insn (`64–71×` faster than `dis`)**. |

*Note on host load:* x86 `inst`/`c4`/`zydis` and live-CPython `ctypes` rows ran on quiet P-core 3 (load `0.7–4.6`); `r37` (`a1dfb61`) ran `isa-v5` (11 rounds, `load` `1.66` at end), `vm-v4` (11 rounds, `.NET 10.0.12`), and Gate C5 (3 runs × 7 rounds × 300k). All 16/16 ISA streams now beat every participating external reference across all four modes (`compact`, `record`, `compact+print`, `record+print`); Power `record+print` carries an accepted `1.033–1.081×` L1d-sharing paired delta vs `r36` while staying `0.717–0.730×` `yaxpeax-power`. See [isa/README.md](isa/README.md#pinned-p-core-results-rustbox-25-december-2026) and [vm/README.md](vm/README.md#pinned-p-core-results-rustbox-25-december-2026) for complete per-stream tables.

## Why Varcha runs faster

Six concrete engineering choices drive the numbers above without generators, `unsafe` in decoders, or heap allocation:

1. **Two-tier records.** Streaming APIs produce `32–48` B borrowed compact views (`CompactInstruction`) or owned packed records (`x86::Inst` `48` B, `arm::Inst` `32` B, all 8 other targets `32` B) instead of eagerly materializing the `304` B editable `Instruction` with full effects. Mnemonics, expanded operands, and flag/stack effects are computed only on request.
2. **Pre-validated compact decoders.** Each `CompactDecoder` checks target, mode, and all four profile words once at construction and fits in `<= 40` B across all 10 backends (`cil` `1` B, `wasm` `2` B, `evm` `4` B, `lua` `8` B, `power` `32` B, `x86`/`arm`/`mips`/`cpython`/`riscv` `40` B; `NativeDecoder` `48` B), keeping hot-loop dispatch branch-light and cache-resident.
3. **`const`-derived tables, no generators.** Hot dispatch and head tables (`CACHE`, `WIDTHS`, `X87_HEADS`, `REG_FIELDS`, `LOW_FIELDS`, `SHORT_LENGTHS`, `ADDRESS_SIB`, and EVEX/vector descriptors on x86; flat lookup tables on Arm32, MIPS, Power, and RISC-V) are built at compile time from explicit source rules. Latency-critical x86 tables stay per-crate `const` copies to avoid GOT indirection (up to `19%` regression as statics), while large or cold tables (`64` KB length table, `512`-entry packed register names, `effects` `INDEX`/`EFFECTS`) use a single `static` copy.
4. **Register-pair returns, cold outlining, and fixed-width copies.** Hot readers return compact values in registers—for example MIPS `read_subisa_packed` returning `(u64, u64)`—and isolate rare/legacy paths behind `#[cold] #[inline(never)]` helpers (Arm `legacy_span`, x86 `other_legacy_short`, fallback fills) so the fast path avoids `sret` memory escapes and store-to-load stalls. On x86, `Window::short` replaces `copy_from_slice` (`libc::__memmove`) with fixed-width `16/8/4/2/1` chunk copies.
5. **Direct stack-buffered formatters.** Instead of formatting operand-by-operand through `fmt::Write` trait dispatch, packed-record and borrowed-view formatters (`CompactRecordView::format_view`, `ViewText`, `NativeView::{format_into, format}`, `NativeViewText`) assemble text into `64–128` B stack buffers (`StackBuf` `[u8; 64]` in `mips`/`power`/`riscv`/`cil`, `[u8; 128]` in `wasm` core/`throw`/`try_table`/GC/SIMD and `cil::format_inst`, `128` B chunk in `x86::InstFormatter::format_bytes`), index precomputed register spellings (`static PACKED: [u64; 512]` in x86), and emit the finished line in a single `write_str`.
6. **Parallel x86 length scans and clean release codegen.** `x86::CompactDecoder::scan_lengths` (`scan_chains`) advances three length chains concurrently (`AHEAD = 255`, `STEPS = 256`, `REACH = 1024`, `BLOCK = 1040`, `[u8; REACH]` trail map) to break loop-carried latency. All `rustbox` figures build with `CARGO_INCREMENTAL=0` and `codegen-units = 1`, avoiding up to `1.65×` slowdowns caused by incremental release builds on path crates.

## Suite index

- **x86:** [inst/README.md](inst/README.md#current-standing-on-rustbox) (Gates C1–C3, C6, `full`), [X86.md](X86.md#current-standing-on-rustbox) (five-engine `three_way`), [c4/README.md](c4/README.md#current-standing-on-rustbox) (Gate C4), [zydis/README.md](zydis/README.md#current-standing-on-rustbox-gates-c4-and-c6) (Zydis 5.0.0 & C6), [x86-native/RESULTS.md](x86-native/RESULTS.md).
- **Arm A64:** [arm/c5/README.md](arm/c5/README.md#current-standing-on-rustbox) (Gate C5), [arm/native/README.md](arm/native/README.md).
- **Other native ISAs & VMs:** [isa/README.md](isa/README.md) (Arm A32/T32, MIPS, Power, RISC-V), [vm/README.md](vm/README.md) (EVM, WebAssembly, CIL, Lua/LuaJIT, CPython).
- **Footprint & facade overhead:** [footprint/README.md](footprint/README.md) (Gate C7), [native/README.md](native/README.md) (runtime selection & batches), [seek/README.md](seek/README.md), [snapshots/README.md](snapshots/README.md).
- **Historical Windows snapshots:** [comparison/COMPACT.md](comparison/COMPACT.md), [stages/results/README.md](stages/results/README.md), [stages/results/amd64/README.md](stages/results/amd64/README.md), [arm/README.md](arm/README.md), [comparison/sdk-fields/README.md](comparison/sdk-fields/README.md).

## Historical baseline

> **Day-0 Windows baseline (13 December 2026).** Measured on an unpinned Intel Core i5-9600KF, Windows x64, `rustc 1.100.1`, before compact records, packed `Inst` decoders, or the `rustbox` P-core suites above. Retained strictly as history; see [results.csv](results.csv) for FNV-1a stream hashes.

| Input | Bytes | Instructions | Varcha ns/insn | Reference ns/insn |
|---|---:|---:|---:|---:|
| x86-64 integer sequence · iced | 106,496 | 40,960 | 179.50 | 8.50 |
| A64 integer and branch · fARM64 | 81,920 | 20,480 | 36.98 | 11.80 |
| CIL arithmetic · fNET | 36,864 | 32,768 | 40.62 | 10.44 |
| MIPS32 LE · fMIPS | 81,920 | 20,480 | 47.14 | 160.68 |
| PowerPC64 BE · fPPC | 65,536 | 16,384 | 23.08 | 573.28 |
| Lua 5.1 · fLUA | 65,536 | 16,384 | 43.18 | 12.13 |
| x86-64 scalar ADD addressing · iced | 36,681 | 6,098 | 175.27 | 10.80 |
| x86-64 EVEX map 0F · iced | 30,708 | 4,665 | 367.83 | 16.30 |
| x86-64 EVEX map 0F38 · iced | 38,229 | 5,867 | 367.95 | 16.64 |
| x86-64 EVEX map 0F3A · iced | 11,568 | 1,555 | 385.14 | 17.23 |
| x86-64 EVEX map 5 · iced | 5,931 | 922 | 357.40 | 16.52 |
| x86-64 EVEX map 6 · iced | 6,114 | 948 | 358.47 | 19.51 |
| x86-64 x87 and WAIT fixtures · iced | 1,507 | 514 | 168.08 | 9.42 |
| x86-64 hints and lock elision · iced | 61,952 | 12,096 | 274.44 | 16.76 |
| CIL runtime method streams · fNET | 160,239 | 66,130 | 43.37 | 16.78 |
| A64 scalar FP · fARM64 | 65,536 | 16,384 | 34.38 | 15.23 |
| MIPS32 LE scalar FP · fMIPS | 65,536 | 16,384 | 52.10 | 743.77 |
| PowerPC64 BE scalar FP · fPPC | 65,536 | 16,384 | 37.89 | 3307.24 |

## What was measured

The historical [comparison harness](comparison/src/main.rs) visited every instruction boundary, consumed a numeric form ID, verified identical end offsets before timing, and reported the median of nine alternating 32-buffer samples (without `format` or `encode`, and with eager x86 effects enabled). The first six streams and last three FP streams repeat short fixtures 4,096 times and are not general throughput benchmarks; the EVEX, x87, hints, and CIL rows use pinned fixture sets (full notes live in [results.csv](results.csv) and [comparison/COMPACT.md](comparison/COMPACT.md)).

<a id="python-stream-apis"></a>

## Historical Python stream measurements

Measured on Windows x64 (CPython 3.11.9, isolated wheel, median ns/insn over 9 alternating passes including decoder construction, 1,024 repetitions per loop; raw data in [bindings.csv](bindings.csv)):

| Target | Bytes | Instructions | Iteration | Batch of 64 | Scan of 64 |
|---|---:|---:|---:|---:|---:|
| X86 | 26,624 | 10,240 | 19762.90 | 11257.94 | 1898.53 |
| ARM | 20,480 | 5,120 | 19840.76 | 12022.40 | 1749.22 |
| CIL | 9,216 | 8,192 | 15926.31 | 8062.21 | 1800.27 |

Iteration and batch construct full Python snapshots; scan returns summary entries only. For current `rustbox` Python/ctypes CPython 3.11/3.12 measurements, see [vm/README.md](vm/README.md#pinned-p-core-results-rustbox-25-december-2026). Run `python -I benchmarks/bindings.py` from the source root with the wheel installed.

<a id="reproduce"></a>

## Reproduce the active comparisons

The optional [comparison workspace](comparison/Cargo.toml) stays outside the product lockfile and links sibling reference checkouts (pinned Day-0 revisions: `iced eb021de2c929`, `fARM64 3cf05d4d9399`, `fNET 0a846ea4afda`, `fMIPS 4913ed8fa3af`, `fPPC 5a6781e74c1e`, `fLUA 83cef2a72d50`). See [comparison/MAP38.md](comparison/MAP38.md) and [comparison/src/bin/check_map3a.rs](comparison/src/bin/check_map3a.rs) for map-level checks:

```sh
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --bin varcha-comparison
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_map3a
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_map38
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_evex0f
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_fp16
```

Use `python tools/references.py --help` for optional x86 and A64 checks (`--llvm` selects LLVM MC). Check unsupported and skipped counts even on exit `0`; [STATUS.md](../STATUS.md) separates those from supported coverage.
