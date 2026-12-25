# Benchmarks

All **10 active targets (`1..=10`)** are benchmarked on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, `codegen-units = 1`, P-core 3 at `nice -20`) against external disassemblers and live VMs. Ratios report `varcha / reference` (lower is faster).

## Standing vs next fastest implementation

| Backend | Suite | Next fastest reference(s) | Key `rustbox` P-core numbers (`varcha` / reference) |
| --- | --- | --- | --- |
| **x86** (16/32/64-bit) | [inst](inst/README.md), [X86](X86.md), [c4](c4/README.md), [zydis](zydis/README.md), [x86-native](x86-native/RESULTS.md) | `iced`, `yaxpeax-x86`, Zydis 5.0.0 | **Gates C1–C4, C6 Pass:** `inst-next` `3.13–9.83` ns (**0.725–0.897×** `iced` at `c7c688c`, max median `0.897×`, max run `0.919×`; `0.725–0.75×` `yaxpeax-x86` on `sse`); `scan_lengths` `2.07–3.83` ns (**0.30–0.716×** `iced`); `format-fast-bytes` `3.4–8.3` ns (**0.403–0.542×** `iced`); Intel/MASM/NASM/GAS `0.71–0.84×` `iced` (`0.73–0.94×` Zydis 5.0.0); `encode-inst` **0.827–0.841×** `iced` (**0.17–0.29×** Zydis); `info-inst` **0.786–0.822×** `iced`; `relocate-bytes` **0.648–0.772×** `iced`; editable `full` `47.68–61.85` ns (**34–50%** faster vs `f7b859c`); C6 batch **0.815–1.035×** Rust `inst` (`0.33–0.50×` Zydis visible). |
| **Arm A64** | [arm/c5](arm/c5/README.md), [arm/native](arm/native/README.md) | `fARM64`, LLVM 21, Capstone 6 | **Gate C5 Pass:** `compact` `2.80–28.09` ns (**0.48–0.88×** `fARM64` at `a7875e3`; ABI 10 `0.502–0.875×`; `r32` 3-run median max **`0.872×`**); `record` `2.80–28.01` ns (**0.48–0.88×**, `r32` max **`0.858×`**); `record+print` `23.48–83.51` ns (**0.47–0.80×** `farm+print`, `r32` max **`0.822×`**; **0.12–0.28×** LLVM 21; **0.06–0.20×** Capstone 6 `336.89–499.11` ns). |
| **Arm A32 / T32** | [isa](isa/README.md) | `yaxpeax-arm 0.5.0`, LLVM 21, Capstone 6 | `r36` `compact` `11.65–17.82` ns (**0.345–0.788×** `yaxpeax-arm`; `a32-forms` `49.83` ns); `compact+print` `50.90–59.05` ns (**0.538–0.885×** `yaxpeax-arm`); `record+print` `39.40–46.14` ns (**0.420–0.685×** `yaxpeax-arm`, **0.15–0.53×** LLVM 21, **0.10–0.41×** Capstone 6 `iter`). |
| **MIPS** (R2/R6, micro, 16e2) | [isa](isa/README.md) | `yaxpeax-mips 0.1.0`, LLVM 21, Capstone 6 | `r36` `compact` `3.98` vs `5.95` ns (**0.669×** `yaxpeax-mips`, threading delay-slot `State`); `compact+print` `30.14` (**0.540×**) / `record+print` `28.56` (**0.512×**) vs `55.83` ns (**0.09–0.24×** LLVM 21, **0.07–0.35×** Capstone 6 `iter` for `compact+print`). |
| **Power** (LE, BE VSX, P10) | [isa](isa/README.md) | `yaxpeax-power 0.1.0`, LLVM 21, Capstone 6 | `r36` `compact` `13.94–14.62` vs `22.51–23.55` ns (**0.619–0.621×** `yaxpeax-power`); `compact+print` `46.56–47.69` (**0.669–0.670×**) / `record+print` `47.62–48.62` (**0.683–0.684×**) vs `69.65–71.20` ns (**0.15×** LLVM 21 on `power10-prefixed`, **0.09–0.11×** Capstone 6 `iter`). |
| **RISC-V** (RV32/64 GC/IMAC) | [isa](isa/README.md) | `riscv-decode 0.2.3`, `raki 1.3.2`, LLVM 21 | `r36` `compact` `7.06` vs `18.47` ns (**0.382×** `riscv-decode`); `7.06–8.98` vs `35.76–43.69` ns (**0.168–0.214×** `raki`); `compact+print` `34.69–40.08` (**0.453–0.481×**) / `record+print` `33.42–38.77` (**0.434–0.464×**) vs `72.07–87.75` ns (**0.11–0.12×** LLVM 21, **0.09–0.10×** Capstone 6 `iter`). |
| **EVM** (contract, Osaka grid) | [vm](vm/README.md) | `evm-disassembler 0.6.0`, Capstone 6 | `r35` `compact` `2.86–2.94` ns (**0.17–0.22×** `evm-disassembler`, `1,529.6–1,664.3` MB/s); `inst+print` `78.04–91.18` ns (**0.49–0.50×** `evm-disassembler+fmt`, **0.72–0.74×** Capstone 6 `iter`). |
| **WebAssembly** (MVP, SIMD, GC/EH) | [vm](vm/README.md) | `wasmparser 0.261.0` (`read`, `validate`), `fWASM 0.1.1`, LLVM 21 | `r35` `compact` `7.84–8.39` ns (**0.39–0.66×** `wasmparser-read`, **0.26–0.38×** `fWASM-decode`); `compact+print` `28.44–31.88` ns (**0.50–0.65×** `fWASM-decode+print`, **0.37–0.42×** LLVM 21); zero-heap `validate` **6.37** vs `wasmparser` `6.71` ns/op (**0.95×**). *Visitor-only trade-off:* `wasmparser` zero-record `VisitOperator` `2.35–6.32` ns. |
| **CIL** (ECMA, Mono, CoreLib) | [vm](vm/README.md) | `cildec 0.1.0`, `fNET 0.1.0` | `r35` `compact` `6.62–8.23` ns (**0.35–0.43×** `fNET-decode` incl. `cil-mono`, **0.42–0.49×** `cildec`); `compact+print` `28.13–35.48` ns (**0.72–0.89×** `fNET-decode+print`); `cil-mono` `inst` `16.07` ns (**0.84×**) / `inst+print` `36.41` ns (**0.93×**); PE walk `10.71` vs `15.92` ns (**0.67×** `cildec`). |
| **Lua / LuaJIT** (5.1/5.4, JIT) | [vm](vm/README.md) | `fLUA 0.1.0` | `r35` `compact` `2.04–2.40` ns (**0.15–0.17×** `fLUA-decode`, `1,589.7–1,871.1` MB/s); `compact+print` `57.98–63.89` ns (**0.34–0.68×**) / `inst+print` `55.01–58.61` ns (**0.33–0.60×** `fLUA-decode+print`); verified `Chunk::parse_and_visit` **14.63** vs unverified `fLUA-chunk` `19.52` ns (**0.75×**). |
| **CPython** (3.11.16, 3.12.14) | [vm](vm/README.md) | Live CPython `dis` | `ctypes va_cpython_decode` `43.97–46.37` ns/logical insn (**0.19–0.27×** `dis._unpack_opargs`, **24.9–26.6× faster** than `dis.get_instructions` `1,094–1,235` ns); native Rust `compact` `15.51–16.79` ns/insn quiet (`20.29–21.83` ns at load `18.40`). |

*Note on host load:* x86 `inst`/`c4`/`zydis` and Arm `a7875e3` / `r31` live-CPython tables ran on quiet P-core 3 (load `0.7–4.6`); `r32` C5 confirmation runs ran at load `42–47`; `r35` VM runs ran at load `18.36–18.40` (`.NET 10.0.12`); and `r36` ISA runs ran at load `42.01 → 34.60`, so paired ratios decide comparisons across runs. See [isa/README.md](isa/README.md#pinned-p-core-results-rustbox-25-december-2026) and [vm/README.md](vm/README.md#pinned-p-core-results-rustbox-25-december-2026) for complete per-stream tables.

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
