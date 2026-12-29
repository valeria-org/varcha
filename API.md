# Public API map and stability policy

This page tracks gate E1 in the [release ledger](STATUS.md). It records the shape of the Rust API across all **10 active targets (`1..=10`)** and **14 workspace crates**, the stability rules from the `0.1` freeze through `0.2.0` / **C ABI `10`**, and the naming decisions taken before freezing. The [backend contract](CONTRACT.md) governs backend behavior; the [binding guide](bindings/README.md) covers C, C++17, and Python.

## Layers

| Layer | Crate(s) | Contents |
|---|---|---|
| Shared types | `varcha-core` | `Target`, `Profile`, `State`, `Error`, `Flow`, `Operand`, `Memory`, `Effects`, `Summary`, `Syntax`, generic `Instruction`, cross-backend traits (`PackedRecord`, `EncodeRecord`, `CompactRecordView`, `CompactBackend`, `InstText`), and printing helpers (`StackBuf`, `SliceWriter`, `HEX_LOWER`, `DEC_PAIRS`, `HEX_PAIRS`) |
| Backends (10) | `varcha-x86`, `varcha-arm`, `varcha-mips`, `varcha-power`, `varcha-evm`, `varcha-lua`, `varcha-cpython`, `varcha-wasm`, `varcha-cil`, `varcha-riscv` | Decoders, packed records and compact views, formatters, encoders, effects, and target queries |
| Layout | `varcha-layout` | Statements, labels, mappings, and block layout shared across all 10 active targets |
| Facade | `varcha` | Feature selection, runtime dispatch, streams, cursors, snapshots, layout, and relocation |
| C ABI | `varcha-c` | The only crate allowed to use `unsafe` |

## Instruction representations

| Representation | Size (x64) | Owns data | Operands | Effects | Role |
|---|---:|---|---|---|---|
| `x86::Inst` | `48` B | Yes | Packed, readable directly | On request (`analyze_inst`, `usage_inst`, `x86_effects`) | Default owned x86 record |
| `x86::CompactInstruction` | `48` B | Borrows | Re-derived from bytes | Through `expand` | Scanning and field offsets |
| `arm::Inst` | `32` B | Yes | Re-derived from word/halfword + tag | Included in `to_instruction` | Default owned Arm record (A64, A32, T32, Thumb-16) |
| `arm::CompactInstruction` | `40` B | Borrows | Re-derived from word/halfword | Through `expand` | Arm scanning |
| `{mips,power,evm,lua,cpython,wasm,cil,riscv}::Inst` | `32` B | Yes | Re-derived from packed words | On request (`effects_inst` / `va_*_inst_effects`) | Default owned records for the other 8 targets |
| `{mips,power,evm,lua,cpython,wasm,cil,riscv}::CompactInstruction` | `32` B | Borrows | Re-derived from packed slice/words | Through `expand` | Scanning views for the other 8 targets |
| `NativeView` / `NativeRecord` | `48` / `56` B | Borrows / Yes | Dispatched across all 10 targets | On request | Runtime-selected streaming (`NativeDecoder` `48` B) |
| `Instruction` | `304` B | Borrows bytes | Expanded | Stored eagerly | Interchange for editing, encoding, formatting, and layout |

Packed records omit profile pointers and source byte slices. Converting `x86::Inst` to `Instruction` and back is lossless (`0` mismatches over `24.6M` decodes in `check`).

## Streams

| API | Yields | Dispatch |
|---|---|---|
| `Decoder`, `visit`, `step` | `Decoded` wrapping `Instruction` | Direct target dispatch / function pointer chosen once |
| `CompactStream`, `visit_compact` | Compact views | Monomorphized per reader |
| `visit_records` with `RecordReader` | Packed records | Monomorphized per reader |
| `visit_summaries` | `Summary` | Compact reader when available |
| `x86::CompactDecoder::scan_lengths` | Instruction lengths into caller buffer | One reader per mode (three parallel chains in 64-bit) |
| `NativeDecoder` | `NativeView` / `NativeRecord` enum | Selected once per chunk |

All stream functions share one cursor contract: byte `0` of the input corresponds to `cursor.position`; failure leaves the cursor on the first unaccepted instruction; and `NeedMore` reports the minimum extra bytes required.

## Core design decisions

1. **Per-target packed records.** Records stay target-specific behind `RecordReader`, rather than one union record sized for the widest ISA.
2. **Derived data on demand.** Packed records compute mnemonics, effects, and expanded forms when asked.
3. **Lossless conversion.** Packing rejects any instruction it cannot reproduce exactly (`Error::Operand`).
4. **Opaque C records.** `va_x86_inst` (`48` B), `va_arm_inst` (`32` B), and the eight `32` B target records are read through accessors so internal packing can evolve independently of callers.
5. **`Instruction` stays complete.** The `304` B record retains eager effects for editing, encoding, and layout, while streaming loops and internal passes (such as x86 relocation) use packed records.
6. **Per-word feature modules.** `varcha_x86::{opt, ext, ext_1, ext_2}`, `varcha_arm::{opt, ext, ext_1}`, and `opt`/`ext` in promoted backends mirror the four 64-bit `Profile` words alongside presets.

## Pre-freeze checklist (historical, completed 15 December 2026)

Every item below closed before the `0.1` freeze at `5905e5a` (ABI `6`):

| Item | Resolution |
|---|---|
| `arm::Inst` owned A64 record | Completed (`14,513,460` records and `21,486,540` errors matched views). |
| Eager effects in `Instruction` | Kept on `Instruction`; fast paths and relocation use packed records. |
| `NativeRecord` runtime-dispatched record | Completed (extended to all 10 targets in ABIs `8`–`10`). |
| Cursor-owning record stream | Completed (`decode_inst_next`, `CompactStream::try_record`). |
| Rustdoc & `#![warn(missing_docs)]` | Enforced across `varcha-core`, `varcha-layout`, `varcha`, and active backends; verified with `RUSTDOCFLAGS="-D warnings"`. |
| Stream API naming review | Kept `visit`, `visit_summaries`, `visit_compact`, `visit_records`, and `try_decode`/`try_summary`/`try_record`/`try_snapshot`. |
| Inactive `wip-*` match arms | Initially kept inactive in `0.1`; fully promoted and `unexpected_cfgs` `wip-*` removed in ABI `10` (`6851bbc`). |
| Naming review before freeze | Applied in ABI `6`; see [naming decisions](#naming-decisions-14-december-2026). |
| Stability & form-ID policy | Enforced by append-only `FORMS.psv` locks and `tests/form_identity.rs`; see [stability](#stability). |
| Speed-gate API additions | `Mapping::scratch`, `x86::InstFormatter::format_bytes`, and `arm::format_inst` landed before the freeze. |

## Freeze, 15 December 2026

The `0.1` Rust API froze on 15 December 2026 at `5905e5a` under C ABI `6` (with `x86::CompactDecoder::scan_lengths` added immediately afterward as an additive item). The freeze is not a release: Varcha remains unreleased until the user requests packaging and release. Breaking updates since the freeze moved cleanly into **`0.2.0`** across ABIs `7`–`10` below.

<a id="naming-proposal-awaiting-approval"></a>

## Naming decisions, 14 December 2026

Accepted ahead of the `0.1` freeze under the [14 December 2026 decisions](STATUS.md#decided-on-14-december-2026): a name that shadows a prelude item or collides under documented glob imports changed before the freeze; module-qualified names stayed. Fifteen rows changed (`A1`, `A4`, `B1`, `C3`, `D1`, `D4`, `D5`, `D7`, `D8`, `E1`, `E2`, `E3`, `F1`, `F2`, `F3`), `D2`/`D10` added methods/`const fn`, `G4` renamed `FpcrRead::None` → `Never`, and seven rows (`A2`, `A3`, `C1`, `C2`, `D3`, `D6`, `D9`) kept their names.

- **Unchanged by renames:** no form ID, `FORMS.psv` row, mnemonic, profile bit position, or record layout changed. Only `Debug` output changed (`extensions_hi` → `extensions_1`), moving the A64 oracle digest from `3630bebc…` to `81e58656…` over `5,910,594` cases.
- **ABI `6`:** `A4` and `F2` renamed C fields (`va_profile.extensions_hi` → `extensions_1`, `va_extension_hi_at` → `va_extension_1_at`, `feature` → `options`, `streaming_feature` → `streaming_options`, `extension` → `extensions`) and `va_x86_mxcsr` added `ftz`.

### Key renames retained in `0.2.0`

| Group | Old → New (or kept) |
|---|---|
| `A1` / `A4` (`varcha-core`) | `Instruction::rflags()` → `effects()`; `extensions_hi` → `extensions_1` (Rust, C, C++17, Python); `Effects` (`read`/`written` vs `reads`/`writes`) and `State { a, b }` kept (`A2`, `A3`). |
| `B1` (`varcha`) | `varcha::Display` → `varcha::InstructionText`. |
| `C1`–`C3` (x86) | `CpuProfile` → `CpuModel`; `SHA`/`SM3`/`CLFSH` kept (per-word `x86::{opt,ext,ext_1,ext_2}` added in `0.2.0`). |
| `D1`–`D10` (x86) | `high_byte()` → `is_high8()`; added `is_xmm()`/`is_ymm()`/`is_zmm()`; `EvexCompare` variants drop `Eq`/`Gt` prefix; `Packed`/`EvexMove`/`ScalarFp` lowercase mnemonic suffixes; `OpFlags` typed newtype; `cpuid::Test`/`Register` → `CpuidTest`/`CpuidRegister`; `VectorForm::opcode_map`/`KncForm::opcode_map` `const fn`. |
| `E1`–`E3` (A64) | `SHA2` → `SHA256` (`"sha256"`); root masks `C`/`V`/`Z`/`N` → `CF`/`VF`/`ZF`/`NF`; `system::FLAGS` → `system::NZCV`. |
| `F1`–`F3` (accessors) | `feature()`/`option()`/`extension()` renamed to match their profile word (`options()`, `extensions()`, `extensions_1()`, `extensions_2()`); mnemonic-returning `name()` → `mnemonic()`. |
| `G4` (review) | `simd::scalar::FpcrRead::None` → `FpcrRead::Never`. Other qualified or compile-error-safe names (`G1`–`G3`, `G5`–`G7`, including `Operand::None` and `Syntax::Default`) kept. |

## Stability

- **Rust versions & enums.** All `14` workspace crates share `version = "0.2.0"` and **MSRV `1.97`** (`rustc 1.100.1` pinned on `rustbox`). Exhaustive public enums (`Error`, `Operand`, `Flow`, `Syntax`, `Statement`, `BranchPolicy`, `Expansion`, `TokenKind`, `Role`, `ReferenceKind`, `Radix`, `x86::OpKind`, `x86::Condition`) change only in minor releases; `Target`, `NativeDecoder`, `NativeView`, and `NativeRecord` are `#[non_exhaustive]`.
- **Append-only form-ID locks.** Published form IDs never change meaning or reuse numbers, and derive from encoding fields rather than table positions. Every backend enforces its lock file in `tests/form_identity.rs`:

| Backend | Lock file | Locked entries |
|---|---|---:|
| x86 | `backends/x86/FORMS.psv` | `17,417` (`4,598` 16-bit, `4,597` 32-bit, `8,222` 64-bit) |
| Arm | `backends/arm/FORMS.psv` + `FORMS32.psv` | `7,648` A64 + `7,866` A32/T32 |
| MIPS | `backends/mips/FORMS.psv` | `2,934` |
| Power | `backends/power/FORMS.psv` | `1,679` |
| EVM | `backends/evm/FORMS.psv` | `1,556` |
| CPython | `backends/cpython/FORMS.psv` | `770` |
| RISC-V | `backends/riscv/FORMS.psv` | `712` |
| WebAssembly | `backends/wasm/FORMS.psv` | `566` |
| CIL | `backends/cil/FORMS.psv` | `414` |
| Lua / LuaJIT | `backends/lua/FORMS.psv` | `409` |

- **Decoded results & records.** Decoded lengths, form IDs, operands, and availability change only to fix defects against independent references. In-memory packed records (`x86::Inst`, `arm::Inst`, `Snapshot`, `va_*_inst`, `to_bits`) are not a durable storage format; persist instruction bytes, profile, and IP instead.
- **C, C++17, and Python.** Always verify `va_version() == VA_ABI_VERSION` (currently **`10`**) and `va_instruction_size() == sizeof(va_instruction)`. `tools/verify.py` runs `check_rust_abi.py` (Rust ↔ header declarations) and `check_native_abi.py` (header ↔ Clang 21 layouts).

## 0.2 and ABI 7, 20 December 2026

Opened `version = "0.2.0"` and `VA_ABI_VERSION = 7u` (`303` functions, `119` records, `920` fields; `304` after additive `va_arm_inst_pack`):

1. **A64 Streaming SVE (`FEAT_FPRCVT`):** replaced `Streaming::RequiresFa64OrSme2p2` with `RequiresFa64OrFprcvt` (`= 3`), settling all `36` single-width scalar AdvSIMD conversions (`7,620/7,648` A64 forms complete, `0` specification-waiting unknowns across x86 and A64).
2. **Retired spec-gap variants:** removed A64 `SveFpStatus`, `SmeFpStatus`, `StreamingLegality` (added `Gap::Unclassified`; `5` variants) and x86 `MxcsrClass` (`22` variants).
3. **`CHKFEAT X16`:** modeled `x_read = x_written = 1 << 16` in `varcha_arm::scalar64::info`.
4. **Feature modules & owned-record symmetry:** added `varcha_x86::{opt, ext, ext_1, ext_2}`, `varcha_arm::opt`, `arm::ext::DEFAULT`, `arm::Inst::from_instruction`, `arm::encode_inst`, `varcha::arm_effects`, direct `NativeRecord` helpers, `{X86,Arm}InstText`/`NativeRecordText`, and additive `va_arm_inst_pack` (`arm::pack`, `Instruction.arm_pack`).

## Arm32 (A32/T32/Thumb-16), CIL and ABI 8, 20 December 2026

Promoted Arm A32/T32/Thumb-16 (`Target::Arm = 2`, modes `16`/`32`, `7,866` locked IDs in `FORMS32.psv`) and CIL (`Target::Cil = 9`, `414` locked IDs) under C ABI `8` (`390` / `152` / `1,170`). Isolated A64 hot paths via plain 16-byte `Span` variants (`A64`/`Legacy4`/`Legacy2`) and `#[cold] #[inline(never)]` legacy helpers.

Additive CIL completion (21 December 2026, `396` → `405` functions, `155` records, `1,187` fields) added zero-heap `cil::container::{Metadata, PeImage}`, `LocalSignature`, `analyze_stack_with_locals`, Partition III `verify_method`, `cil::CompactDecoder`, `32` B `cil::Inst`/`CompactInstruction`, `cil::exact`, `cil::Assembler`, bounded `Snapshot`/`diagnose` support, and `va_cil_{decode,inst_*,pe_*,method_def,parse_local_signature,analyze_stack_locals}`.

## EVM, Lua, CPython, WebAssembly, RISC-V and ABI 9, 22 December 2026

Promoted EVM (`5`), Lua/LuaJIT (`6`), CPython (`7`), WebAssembly (`8`), and RISC-V (`10`) across **12 crates** under C ABI `9` (`549` functions, `218` records, `1,584` fields, `75` presets):

- **`NativeView` signature update:** `NativeView::profile(&self)` returns `Profile` by value (still `const fn`, formerly `&'a Profile`); `code()`, `flow()`, and `modifiers()` are no longer `const fn`; `NativeView::snapshot` uses `Snapshot::try_capture` (`Error::Unsupported` for encodings `> 15` B).
- **Per-target parity:** every promoted backend added `#![no_std]` zero-heap `check_profile`, `opt`, `exact`, `select`, `FORMS.psv`, `32` B `CompactInstruction` and `Inst`, `BlockAssembler`, and `NativeDecoder`/`NativeView`/`NativeRecord` support, plus EVM `analyze`/`eof`, Lua `{chunk,jit}::Prototype::verify`, CPython `pyc`/`metadata::analyze_stack`, and RISC-V `auipc_addi`/`auipc_jalr` and branch expansion.

## MIPS, Power and ABI 10, 22 December 2026

Promoted MIPS (`Target::Mips = 3`, `17` presets, `2,934` locked IDs) and Power (`Target::Power = 4`, `8` presets, `1,588` locked IDs), bringing **all 10 target IDs `1..=10`** and **14 workspace crates** active with zero dormant backends:

- **C ABI `10`:** **`634` functions, `244` records, `1,799` fields**, **`100` presets**, **`890` parity rows** (`consumers/examples/parity.psv`), **`2,560` profile bit positions** (`41` CSV columns / `40` feature-word columns in `consumers/examples/profile-bits.csv`), and **`783` `coverage.py` rows**.
- **32-byte owned records & stateful MIPS decoding:** added `mips::Inst` (`va_mips_inst`, `va_mips_decode_state` threading delay-slot `State { a, b }`, `va_mips_select`, `va_mips_inst_*`) and `power::Inst` (`va_power_inst`, `va_power_decode`, `va_power_select`, `va_power_inst_*`), plus full standard/microMIPS/MIPS16/16e2/FP/FCSR/bank and Power integer/FP/vector/branch/ALU/extended/system/SPR/VLE/atomic/MMA bindings across C, C++17, and Python.
- **Post-ABI-10 alignment (`b554689`):** `r28` merged remaining `wip/` C++17/Python wrappers and removed obsolete `wip/` directories; `NativeRecord::Power::encode` returns `Err(Error::Profile)` on `!available` (matching `varcha::encode`); `r30` routed `x86::decode` through `CompactDecoder` + `Inst::into_analyzed`; `r31`–`r32` tightened `CompactDecoder <= 40` B on `mips` (`40` B), `power` (`32` B), and `riscv` (`40` B).

## Cross-backend traits and API parity, 24 December 2026

Landed in `r33-api-generalization` (`493be2d`) as strictly additive `0.2.0` traits, parity helpers, and internal deduplication under unchanged **C ABI `10`**:

- **Core traits (`varcha_core`, re-exported at `varcha::*`):** `PackedRecord`, unconditional `EncodeRecord` (implemented by all 10 backends under `feature = "encode"`, keeping `varcha-core`'s sole Cargo feature `format`), `CompactRecordView<'a>`, `CompactBackend`, and `#[cfg(feature = "format")] InstText<'a, R>`.
- **Shared `#![no_std]` stack formatting (`varcha_core::printing`):** `StackBuf<'a, const N: usize>`, `SliceWriter<'a>`, `HEX_LOWER`, `DEC_PAIRS`, and `HEX_PAIRS`, shared across hardware and VM formatters (binary two-pass Lua debug `Writer<'a>` stays local so it builds without `feature = "format"`).
- **Facade and backend parity:** all 10 root `<Target>Assembler` aliases (`X86Assembler`..`RiscvAssembler`) with `::mips::*` / `::power::*` module consistency; `NativeRecord::operands_ref(&self) -> [Operand<'_>; 5]` preserving inline `Operand::Bytes` (such as WebAssembly `v128.const`); `Inst::effects`, root `effects_inst`, and `CompactInstruction::{try_inst, to_inst, advance, opcode_offset}` parity helpers across backends; `power::exact` accepting empty `mnemonic` and normalizing `!decoded.available` to `Error::Profile`; and Python `CPythonInst` alias (`CPythonInst is CpythonInst`).
- **Deduplication (`-2,339` net lines across facade and bindings, `+2,425/-4,764`):** declarative 10-target dispatch macros (`dispatch.rs`) in `crates/disasm`, generic C packed-record helpers in `bindings/c/src/records.rs` (`3,060` → `2,715` L, ABI `10` declarations unchanged), C++17 `detail::` helpers in `bindings/cpp/include/varcha.hpp` (`5,508` → `5,134` L), and Python `bind_signatures` + `_PackedInstMixin` / `_CompactInstMixin` (`_abi.py` `2,275` → `1,955` L).

## Borrowed-view formatting and API parity (`r34`), 24 December 2026

Landed in `r34-view-format-and-parity` (`e2246b6`) under unchanged **C ABI `10`** (`634/244/1,799`):

- **Borrowed-view formatting across all 10 backends:** added `#[cfg(feature = "format")] CompactRecordView::format_view(&self, syntax: Syntax, out: &mut dyn core::fmt::Write) -> core::fmt::Result` and `ViewText<'a, V>` in `varcha_core` (re-exported at `varcha::*`), plus `NativeView::{format_into, format}` and `NativeViewText<'a>` in `varcha`.
- **API parity:** added `x86::Inst::{to_bits, from_bits}` (rejecting invalid mode encodings), `x86::checked(&Instruction<'_>) -> Result<Instruction<'static>>` (also reused by `bindings/c`), changed `mips::Inst` and `power::Inst` `operands`/`expand` receivers from `self` to `&self` to match the other 8 backends, and moved lock-file parsing/appending in `x86` and `power` `form_identity.rs` onto `tools/test_support.rs`.
- **Shrunk decoders & direct VM fast paths:** shrunk `cil::CompactDecoder` to `1` B (`tag: u8`) backed by a `const` Mono `0xF0` lookup table (`MONO_FAST` / `OP_TABLE`), direct `StackBuf::<64>` `cil::CompactInstruction::format`, and tagged `cil::Inst` `pack_decoded` / `format_inst`; shrunk `wasm::CompactDecoder` to `2` B (`tag: u16`) with direct `StackBuf::<128>` `wasm::CompactInstruction::format` covering core `< 0x100`, `0x08` `throw`, `0x1f` `try_table`, `0xfb` GC, and `0xfd` SIMD operators (with `br_table` empty-list spacing parity matching `crate::format`).

## Wasm validate, Lua chunk walk, and `CompactDecoder` parity (`r35`), 25 December 2026

Landed in `r35-validate-chunk-and-decoder-parity` (`f20a9aa`) under unchanged **C ABI `10`** (`634/244/1,799`):

- **Uniform `CompactDecoder <= 40` B:** shrunk `lua::CompactDecoder` from `48` B to `8` B (`Copy`, `(Dialect, tag: u8)`), added `assert!(size_of::<CompactDecoder>() <= 40)` across all 10 backends (`cil` `1` B, `wasm` `2` B, `evm` `4` B, `lua` `8` B, `power` `32` B, `x86`/`arm`/`mips`/`cpython`/`riscv` `40` B), and reported all 10 decoder sizes plus `NativeDecoder` (`48` B) in `varcha-footprint`.
- **Inherent `CompactInstruction` view parity:** ensured inherent `advance(&self) -> u64`, `opcode_offset(&self) -> u8`, and `#[cfg(feature = "format")] format(&self, Syntax, &mut dyn core::fmt::Write) -> core::fmt::Result` exist across all 10 backends without requiring `CompactRecordView` in scope (enforced in `crates/disasm/tests/generalization.rs`).
- **Additive single-pass Lua chunk API:** added `lua::chunk::Chunk::visit_prototypes(&self, f)` (single-pass postorder walk without root rescanning) and `lua::chunk::Chunk::parse_and_visit(bytes, f)` (full structural + `check_code` verification while visiting each validated `Prototype` in one pass; `Chunk::parse` delegates to it). Added word-level `check_code_lua54` backed by a 257-byte `Tags54` cache, preserving exact parity with `check_code_generic`.
- **Zero-heap WebAssembly validator fast paths:** added cached top control frames, `const`-derived `MEMORY_TABLE` / `NUMERIC_TABLE`, `divq`-free 1-byte MVP local/global/stack operations, in-place unary/binary numeric fast paths, and split `Read::leb` / `#[cold] leb_slow` while preserving exact `Diagnostic` offsets.

## Trait, NativeView, and Python 10-target parity (`r36`), 25 December 2026

Landed in `r36-trait-native-and-python-parity` (`d462dc0`) under unchanged **C ABI `10`** (`634/244/1,799`):

- **10/10 inherent and trait parity:** added `x86::Inst::advance`, `arm::Inst::advance`, `mips::Inst::opcode_offset`, and `power::Inst::opcode_offset`, defaulted `PackedRecord::{advance, opcode_offset}`, and `CompactRecordView::{opcode_offset, operands, operand_count, operand}` across all 10 backends.
- **Streaming `NativeView` and `NativeRecord` parity:** added `NativeView::{advance, operand_count, operand, try_record, format_to}` (streaming >128 B lines directly through `CompactRecordView::format_view` via `NativeViewText` / `NativeView::format` with zero `304` B `expand()` fallback) and `NativeRecord::{advance, opcode_offset}`.
- **Borrowed-view formatting fast paths:** routed `mips::CompactInstruction::format_view` directly through `format_standard_fast_raw` and switched `riscv::CompactInstruction::{code, flow, summary, to_inst, format_view}` to O(1) table-driven `entry()` + `entry_flow()` + `format_word()`, beating every participating external reference on `varcha-compact+print` across all 16 streams in `benchmarks/isa`.
- **Python 10-target packed-record parity:** added `Cls.pack(inst)`, `Instruction.<target>_pack()` / `Instruction.pack()`, `Decoder.decode_records(limit)`, missing `_batch` `@overload`s, and `__str__` on the 9 profile-free `*Inst` classes (all except `ArmInst`).

## Owned-record speed and C++17 parity (`r37`), 25 December 2026

Landed in `r37-owned-record-speed-and-cpp-parity` (`a1dfb61`) under unchanged **C ABI `10`** (`634/244/1,799`):

- **C++17 10-target packed-record parity (`bindings/cpp/include/varcha.hpp`):** added 10 `decoder::decode_records(std::vector<<target>_inst>&, std::size_t limit = 256)` overloads, 10 `instruction::pack(<target>_inst&) const noexcept` overloads, and 10 `varcha::pack(const instruction&, <target>_inst&) noexcept` overloads, exercised across all 10 targets in `consumers/examples/client.cpp`.
- **Internal owned-record fast paths (no public Rust signature changes):** Arm32 register-returned `decode_inst_legacy_packed`; MIPS `48` KB `FLAT_ZF`/`FLAT_CM` head-folding (deleted `FLAT_HEAD`), `(state.a | state.b) == 0` `slot_check` fast path, unified `Inst::from_raw`, and register-returned `decode_inst_non_le_packed`; Power `18.7` KB `u32` `CLASSIC_FAST` (`4,680` entries), outlined `decode_inst_prefixed`, and scalar-arg `#[inline] format_inst`; Lua `#[inline(always)] pack_decoded`/`decode_inst` + self-contained head decode; and CIL `#[cold] pack_prefixes`/`format_inst_prefixed` + `StackBuf::<64>` + `#[inline(always)] decode_inst`.

## Pre-1.0 Rust API normalization (`r38`), 25 December 2026

Landed in `r38-api-normalization` (`c9efdcf` + `9b31b8d`) while `publish = false` (`version = "0.2.0"`) under unchanged **C ABI `10`** (`634` functions, `244` records, `1,799` fields; zero changes to `bindings/c/include/varcha.h`):

- **Profile validation vs record-profile matching (`3.1`):** standalone `<backend>::check_profile`, `CompactDecoder::new`, `decode`, `InstEncoder::new`, `<backend>::select`, and `x86::select_vector` return `Err(Error::Unsupported)` on foreign targets (`p.target != Target::<Self>`) and `Err(Error::Profile)` for invalid mode/options/extensions on that target. Record-against-profile checks (`x86::encode_inst`, `arm::encode_inst`, `x86::effects_inst`, `arm::effects_inst`, `x86::usage*`, `EncodeRecord::encode_record`, `PackedRecord::effects`, `NativeRecord::{format_into, encode, effects}`, `varcha::arm_effects`, `va_x86_inst_expand`, `va_arm_inst_expand`, `va_arm_inst_format`, `va_cil_inst_expand`) check target and mode first and return `Err(Error::Profile)` (`VA_PROFILE`). `x86::write::plain::encode_inst` now rejects cross-mode `Inst` records (`Err(Error::Profile)` via `expanded`). `cil::mono::checked_operator` retains `Err(Error::Profile)` on foreign targets so `Error::Unsupported` continues to mean unassigned `F0` subopcode solely. All `10/10` C++17 `<target>::assembler` constructors now report `VA_UNSUPPORTED` on valid foreign-target profiles (aligned `arm::assembler` in `varcha.hpp`).
- **Uniform `!available` rejection (`3.2`):** direct `encode` and `encode_inst` across all `10` backends return `Err(Error::Profile)` on `!available` (including `power`, `evm`, `riscv` regardless of `STRICT`, and `arm` after round-trip operand validation so `UNALLOCATED_PSTATE` and constrained forms keep `Invalid`/`Operand`).
- **Uniform `CompactInstruction` & `CompactDecoder` (`3.3`, `3.4`, `3.8`):** `CompactInstruction::profile(&self) -> Profile` returns by value across all `10` backends; removed ambiguous `CompactInstruction::inst(&self)` (`try_inst(&self) -> Result<Inst>` on all `10`, `to_inst(&self) -> Inst` on infallible `arm`/`mips`/`power`/`riscv`); derived `Clone, Copy, Debug, PartialEq, Eq` on all `10` `CompactDecoder`s and `varcha::NativeDecoder`; required `CompactBackend: Copy + Eq + core::fmt::Debug`.
- **Uniform `Inst`, `encode_inst`, `format_inst`, `*InstText`, and `effects_inst` (`3.5`):** `mips::Inst` and `power::Inst` methods take `&self`, return `Option<Self>` from `from_bits`, drop redundant `available()` (canonical `is_available()` also dropped redundant `available()` on `evm::Inst` and `evm::CompactInstruction`), and replace 0-arg `to_instruction(self)` / `to_instruction_with` with 2-arg `to_instruction(profile, source)` + 0-arg `expand(&self)`. All `8` profile-embedding backends expose `encode_inst(&Inst, ip: u64, &mut [u8]) -> Result<usize>`, `format_inst(&Inst, &mut dyn Write) -> fmt::Result`, 1-arg `<Target>InstText<'a>(&'a <target>::Inst)` (updated `MipsInstText`/`PowerInstText`), and unconditional `effects_inst(&Inst) -> Effects` / `varcha::<target>_effects(&<target>::Inst) -> Effects` (`riscv::effect_inst(&Inst) -> Effect` remains under `#[cfg(feature = "info")]`).
- **Uniform `select` and facade `exact`/`select` (`3.6`):** standardized `select(profile, ip, mnemonic, operands)` across EVM, Lua, CPython, WebAssembly (`wasm::select_code` keeps `Option<u32>` code), and CIL (`cil::asm::select` takes `(p, ip, mnemonic, args, storage)` and root `cil::select` delegates to `asm::select_static`); added `x86::select_named` and `arm::select_named`; moved `arm::exact` to `#[cfg(feature = "encode")]`; and added target-neutral `varcha::exact<'a>(&Instruction<'a>) -> Result<Instruction<'a>>` (`encode`) and `varcha::select<'a>(profile, ip, mnemonic, operands) -> Result<Instruction<'a>>` (`asm`).
- **Kept unchanged by design (`3.7`):** `varcha_core::Effects` (`32` B including `pop`/`push: Option<u16>`).

## Microsoft Xenon VMX128 optional Power extension (`r39`), 29 December 2026

Strictly additive `0.2.0` addition under unchanged **C ABI `10`** (`634` functions, `244` records, `1,799` fields; `bindings/c/include/varcha.h` untouched):

- **Opt-in profile bit & preset:** added `varcha_power::VMX128` (`1 << 7`, `opt::VMX128`, option name `"vmx128"`), `varcha_power::XENON` (`PPC64.with_options(VMX128)`, preset `"ppc64-vmx128"` appended at index `8` of `Target::Power`), and `varcha_power::VR_HIGH: u16 = 200` (`v32..v127`). `check_profile` accepts `VMX128` in 32- and 64-bit modes (BE or LE, optionally with `VMX`) and rejects `VLE | VSX | POWER8 | POWER9 | POWER10`.
- **Separate module & form lock:** added `varcha_power::vmx128` (`vr`, `vr_index`, `Encoding`, `Effects` with `u128` register masks, `Op`, `forms`, `encoding`, `effects`, `assemble`) covering all `91` Xenon vector and `dcbz128` forms (`backends/power/FORMS.psv` `1,588` → `1,679` append-only entries, `consumers/examples/parity.psv` `890` → `898` rows, `100` → `101` named presets, `783` → `784` coverage rows). Standard IBM Power `vector::Level`, `vector::Op`, `vector::vr(0..32)`, and `system::forms()` stay unchanged.
- **Record & table packing:** shifted Power `Inst`/`CompactInstruction` `meta` flags up by 1 bit to accommodate the 8th option bit (`opt::MASK = 0xff`), and widened `fast.rs` `req` from `6` to `7` bits (`REQ_VMX128 = 1 << 6`) with zero overhead on non-`VMX128` streams.
