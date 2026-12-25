# Performance architecture and gates

Performance, correctness, coverage, and maintainability are enforced together under the [backend contract](CONTRACT.md) and [release ledger](STATUS.md). All **10 active targets (`1..=10`)** use compact representations and have pinned `rustbox` P-core benchmarks against external disassemblers.

## Current status

- **Gates C1–C7 Pass on `rustbox`** (covering x86 16/32/64-bit, Arm A64, C ABI batch overhead, and footprint).
- **Multi-ISA and VM suites active** across all remaining targets: [Arm A32/T32, MIPS, Power, and RISC-V](benchmarks/isa/README.md) beat every participating external reference on all 16/16 streams for both compact decoding and `record+print`; [EVM, WebAssembly, CIL, Lua/LuaJIT, and CPython](benchmarks/vm/README.md) now beat every non-visitor external reference across decoding, printing, `wasm-validate` (**0.95×** `wasmparser-validate`), `cil-pe-walk` (**0.67×** `cildec-pe-walk`), and structurally verified `lua54-chunk` (**0.75×** `fLUA-chunk`).
- **Summary & techniques:** see [benchmarks/README.md](benchmarks/README.md#standing-vs-next-fastest-implementation) and [Why Varcha runs faster](benchmarks/README.md#why-varcha-runs-faster).

## Representation and pipeline

Varcha separates lightweight streaming from full editable analysis while keeping `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies, zero generators, and no required allocator:

- **Tier 1 — compact views and packed records:** `x86::Inst` and `x86::CompactInstruction` occupy `48` bytes; `arm::Inst` occupies `32` bytes and `arm::CompactInstruction` `40` bytes; `mips`, `power`, `evm`, `lua`, `cpython`, `wasm`, `cil`, and `riscv` occupy `32` bytes each for both `Inst` and `CompactInstruction`. `NativeDecoder` is `48` bytes (every backend's `CompactDecoder` is static-asserted `<= 40` B: `cil` `1` B, `wasm` `2` B, `evm` `4` B, `lua` `8` B, `power` `32` B, `x86`/`arm`/`mips`/`cpython`/`riscv` `40` B), `NativeView` is `48` bytes, and `NativeRecord` is `56` bytes.
- **Tier 2 — editable `Instruction` (`304` bytes):** retains source spans, expanded operands, modifiers, and eager effects for editing, encoding, and block layout. On x86, `x86::decode` and `Decoder::try_decode()` route through `CompactDecoder` + `Inst::into_analyzed`, cutting `full` decode time by `34–50%` (`47.68–61.85` ns/insn).
- **Lazy metadata and shared validation:** ordinary streaming establishes identity, structural validity, length, availability, and operands needed for interpretation, deferring mnemonics, effects, implicit usage, and processor observations until requested. All projections share one validation rule set and preserve unusual/historical encodings, invalid `LOCK` forms, wide NOPs, and exact truncation/finality behavior.
- **Fast-path implementation:** dispatch and head tables derive at compile time from explicit source rules; hot readers use register-pair returns, cold `#[inline(never)]` outlining, and fixed-width short-window copies; direct formatters assemble lines into `64–128` B stack buffers; and `x86::CompactDecoder::scan_lengths` runs three length chains concurrently.

## Measurement rules

- **Deciding host (decided 15 December 2026):** `rustbox` (Intel Core Ultra 7 265, Linux 7.0, Lion Cove P-core 3 at `nice -20`, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, `codegen-units = 1`) decides all performance gates. Earlier Windows x64 (`i5-9600KF`) figures remain as historical snapshots and do not decide gates; Windows remains a supported platform cross-checked from `rustbox`.
- **Fairness and repeatability:** every comparison verifies identical byte consumption, zero unexpected rejections, and step-by-step boundary/length agreement before timing. Runs rotate job order, report raw samples and medians, include output checksums and host load averages, and separate decoding, operand access, analysis, formatting, encoding, relocation, language-boundary calls, stack depth, and code size.
- **Change discipline:** decoder changes are judged in alternating paired runs against their parent tree, accompanied by differential tests, independent reference checks, footprint readings ([benchmarks/footprint/README.md](benchmarks/footprint/README.md)), and explicit notes on any missing evidence or semantic trade-offs. External reference engines remain outside the product workspace and lockfile.

## Milestones achieved

1. **Baseline captured (13 December 2026):** the historical Windows [release comparison](benchmarks/X86.md) measured `221.65` ns/insn for full x86 records and `155.72` ns for scans (`iced` `10.87` ns, `yaxpeax` `13.27` ns).
2. **Compact records & shared scanner (14 December 2026):** `x86::Inst` (`48` B), `arm::Inst` (`32` B), and `CompactDecoder` replaced eager `304` B decoding on streaming paths.
3. **Gate C1–C7 closure on `rustbox` (15–20 December 2026):** parallel length scans (`scan_lengths`), `const`-derived tables, short-window copies, direct x86/A64 formatters, SME fast paths, and stack-footprint reductions brought all seven gates to **Pass**.
4. **10-target expansion & fast paths (20–25 December 2026):** all remaining backends moved to `32` B records; `r30` sped up editable `x86::decode` by `34–50%`; `r31`–`r32` closed every external reference gap across all 16 ISA streams; `r34` added direct Wasm/CIL view formatting and `Mono` fast paths; and `r35` closed `wasm-validate` (**0.95×** `wasmparser-validate`) and `lua54-chunk` (**0.75×** `fLUA-chunk`) while shrinking `lua::CompactDecoder` (`48 → 8` B).

## Backend comparison matrix

| Backend | Compact / owned record | External references |
| --- | --- | --- |
| x86 (16/32/64-bit) | `CompactInstruction` `48` B, `Inst` `48` B | `iced`, `yaxpeax-x86`, Zydis 5.0.0, Capstone 6, LLVM 21 |
| Arm (A64, A32, T32) | `CompactInstruction` `40` B, `Inst` `32` B | `fARM64`, `yaxpeax-arm`, LLVM 21, Capstone 6 |
| MIPS | `CompactInstruction` `32` B, `Inst` `32` B | `yaxpeax-mips`, LLVM 21, Capstone 6 |
| Power | `CompactInstruction` `32` B, `Inst` `32` B | `yaxpeax-power`, LLVM 21, Capstone 6 |
| RISC-V | `CompactInstruction` `32` B, `Inst` `32` B | `riscv-decode`, `raki`, LLVM 21, Capstone 6 |
| EVM | `CompactInstruction` `32` B, `Inst` `32` B | `evm-disassembler`, Capstone 6 |
| WebAssembly | `CompactInstruction` `32` B, `Inst` `32` B | `wasmparser`, `fWASM`, LLVM 21, Capstone 6 |
| CIL | `CompactInstruction` `32` B, `Inst` `32` B | `cildec`, `fNET` |
| Lua / LuaJIT | `CompactInstruction` `32` B, `Inst` `32` B | `fLUA` |
| CPython (3.11 / 3.12) | `CompactInstruction` `32` B, `Inst` `32` B | Live CPython `dis` |

Each comparison explicitly notes where APIs do different amounts of work (for example zero-record visitors, unverified chunk readers, or direct token printers vs full `Instruction` records). No speed result waives a correctness or contract requirement.
