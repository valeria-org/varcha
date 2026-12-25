# Backend contract

This contract covers all **10 active targets (`1..=10`)** across **14 workspace crates** under **C ABI `10`**: x86, Arm (A64, A32, and T32), MIPS, Power, EVM, Lua/LuaJIT, CPython, WebAssembly, CIL, and RISC-V. Zero dormant backends remain ([WIP.md](WIP.md)). Each backend uses the [shared types](crates/core/src/lib.rs), `#![no_std]`, and `#![forbid(unsafe_code)]`. The engine accepts caller storage; keep allocation in explicit convenience layers, `unsafe` pointer handling in `varcha-c`, and external comparisons outside the product dependency graph.

The [performance requirements](PERFORMANCE.md) are part of this contract. All 10 targets expose compact views (`32–48` B) and owned packed records (`32–48` B) alongside the following expanded entry points:

```rust
pub fn decode(profile: Profile, bytes: &[u8], ip: u64, state: State,
              final_input: bool) -> Result<(Instruction<'_>, State)>;
#[cfg(feature = "encode")]
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize>;
#[cfg(feature = "format")]
pub fn format(i: &Instruction<'_>, syntax: Syntax,
              out: &mut dyn core::fmt::Write) -> core::fmt::Result;
#[cfg(feature = "format")]
pub fn render(i: &Instruction<'_>, out: &mut printing::Printer<'_, '_>)
              -> core::fmt::Result;
```

## Rendering

Call `Printer::begin` with the current target before emitting its first token. A printer may be reused across instructions. Offset zero is the first byte written through that printer. Successful spans are contiguous and nonempty, measured in UTF-8 bytes. A failing writer can retain a partial prefix; discard its incomplete result.

Set the slot with `operand` when entering an explicit operand and clear it before separators. Retain the original slot through reordered arguments and hidden operands. Mark nested fields (registers, shifts, indexes) where the backend distinguishes them. `None` marks text without an explicit operand; residual syntax can carry `Role::Keyword`. Backend-specific decorators and implicit text need explicit classification.

Offer explicit branch targets, known memory targets, and indexed switch entries to the optional resolver. Unresolved addresses keep their numeric rendering. Preserve supplied UTF-8 names literally and render signed addends separately. Integer constants, depths, and register numbers never trigger lookups. The caller owns name validity for the chosen dialect. Radix control covers supported integer fields; payload bytes and raw bit patterns retain their native spelling. Alias suppression covers selected A64/RISC-V display aliases; aliases baked into decoded forms remain.

## Stream and identity

Decode exactly one instruction starting at the current cursor. A successful record borrows a nonempty prefix of the bytes; `advance` counts logical address units in bytes. Return the updated state only on success. A stream caller retains unconsumed input and retries partial operands with more bytes using the same profile and IP. Validate the selected mode before accessing input. `check_profile` validates the complete profile, including dependencies between options and extension words. Unsupported or foreign targets return `Error::Unsupported`; invalid modes or incompatible feature combinations on that target return `Error::Profile`. Record-against-profile operations (such as `encode_inst`, `effects_inst`, `NativeRecord::encode`, and `va_*_inst_expand`) check target and mode compatibility and return `Error::Profile`. Decoder construction and runtime visitors validate even on an empty slice or zero limit.

`NativeDecoder` (`48` B) selects a validated compact reader at runtime. `visit` dispatches once per chunk and passes the incoming checkpoint with a borrowed `NativeView` (`48` B). A callback error leaves the cursor on the rejected instruction. All 10 backends implement `CompactRecordView::format_view` (wrapped by `ViewText`) and `NativeView::{format_into, format}` / `NativeViewText` for allocation-free borrowed-view formatting without building a `304` B `Instruction`. `CompactStream` mixes views, summaries, snapshots, and batches. A batch overwrites only the returned prefix of caller slots; on failure it returns `(count, fault)` at the first unaccepted instruction. Keep both input and decoder alive while holding views.

Rust `Snapshot` owns the profile, incoming checkpoint, and an inline copy of the exact native instruction bytes (up to `15` bytes via `Snapshot::try_capture`; longer encodings return `Error::Unsupported` without advancing). `NativeView::snapshot`, `Decoded::snapshot`, `Decoder::try_snapshot`, and `CompactStream::try_snapshot` require no allocator. Compact retention uses the summary reader. `Snapshot::replay` requires the original IP, even for unavailable forms. `Snapshot::view` decodes the retained span at its original checkpoint. In-memory layouts are private and may change between builds.

`checkpoint_at` verifies an offset against the complete buffer by scanning from the base IP while retaining required lookahead. A non-final buffer can return `NeedMore`. Interior offsets report `Alignment` at the containing instruction's start; offsets past the end report `Range` at the initial checkpoint. Seeking updates the live cursor only on success.

[Native stream diagnostics](crates/disasm/src/diagnostic.rs) accept the same suffix, checkpoint, and finality as a read. They report the first uncommitted position, IP, incoming state, and error. The optional evidence window preserves incomplete fragments; for other byte-dependent failures, it probes non-final prefixes in length order up to the architecture limit (`15` B x86, `4` B A64/MIPS/RISC-V, `8` B Power/Lua, `28` B CPython, `32` B CIL/Wasm, `33` B EVM). Invalid profiles and alignment failures return no evidence bytes. Diagnostics never infer resynchronization boundaries, reset stopped iterators, classify callback failures, or explain failed seeks.

Form identity is scoped by target and profile. Preserve distinct encodings independently of aliases. Document public code assignments and modifiers in each backend. Never derive a public ID from a table index that shifts on insertion, and never expose a new binding symbol per form. Decode, effects, printing, and encoding share explicit family rules; do not generate instruction source or import legacy tables.

## Operands and effects

When an implemented family has a known shape but violates a covered encoding rule, preserve its boundaries, prefix bytes, form, and operands by default. Keep nominal operation separate from profile availability, diagnostic reasons, privilege requirements, and faults. For example, an illegal x86 `LOCK` permits structural inspection and replay while canonical encoding rejects it. Stricter rejection is opt-in through target options. Unknown boundaries, impossible lengths, and incomplete input keep their existing errors.

Select processors independently of bitness; a feature mask can serve multiple cores while preserving model identity for observation queries. An architectural undefined bit stays undefined even when a model has a measured value or input dependency. Record scope and source of every refinement separately from architectural rules.

Keep all explicit operands contiguous from slot zero, followed by `Operand::None`. Variable tables may borrow validated slices. Use `Target` for absolute destinations and `Memory.target` for PC-relative memory. Remap internal direct branches and calls according to the edited form; data references stay absolute unless explicitly labeled. Mark unsupported movement with `Context` and provide group encoders where individual moves would be ambiguous.

Populate structural control flow even in decoder-only builds. Under `info`, `read`, `written`, `cleared`, `set`, and `undefined` describe target flags; `reads` and `writes` are operand bitmasks. For VM targets, `pop` and `push` count stack items (`None` means unknown arity). Document partial effects in each backend guide.

## Construction and validation

Classify control transfers from the edited form and address-bearing operand (flow metadata can go stale after an edit). A backend materializing an address in `Operand::Target` must distinguish it from control flow via the facade's `control_target` hook. Stream cursors advance in the selected address width (including 16/32-bit x86); block placement checks absolute output spans.

Call `Engine::validate_layout` on the sized map before emitting bytes. Resolve symbols and replacements with the same options used for emission. Reject direct targets inside grouped sequences (such as A64 MOPS or page pairs) and preserve contiguous group members within one block.

All 10 root `<Target>Assembler` aliases (`X86Assembler`, `ArmAssembler`, `MipsAssembler`, `PowerAssembler`, `CilAssembler`, `EvmAssembler`, `LuaAssembler`, `CPythonAssembler`, `WasmAssembler`, `RiscvAssembler`) and `BlockAssembler` share block building, labels, data, alignment, and placement. `varcha::exact` (`encode`) and `varcha::select` (`asm`) dispatch across all 10 targets using `select(profile, ip, mnemonic, operands)` (`x86::select_named` and `arm::select_named` for default modifiers/conditions). `exact` and `reference` validate and detach instructions; `push` borrows statements and preserves source provenance while checking matching profiles, reference slots, and alignment at insertion. Final encoding checks run during layout. Use explicit label bases when combining independent builders.

Stateful groups stay contiguous within one block (`group_len` and `encode_group`, fixed member widths up to five members). Standalone movement still calls `moving`. Update `layout_record_count`, `visit_layout`, and cross-language capacity tests whenever new expansions or address fields change record counts.

Constructed instructions carry an empty source span and encode from edited fields even if an old span exists. Direct `encode` and `encode_inst` across all 10 targets reject unavailable instructions (`!available`) with `Error::Profile`. Resolve relative operands against the supplied destination IP. Validate before emission and return `Capacity(exact_length)` for a legal instruction given an empty output slice. Return `Range` for unrepresentable displacements and `Alignment` for misaligned targets. Never silently discard high bits on an exact-width request.

All VM instructions in a layout share a single profile—version, byte order, grouping options, and extension masks—across all blocks, because internal references can cross block boundaries. Select the common feature set before constructing instructions and run separate layouts for distinct dialects. A conflict returns `Profile` at the first incompatible statement before writing output. Raw data and labels carry no profile.

Exercise every input split for representative families, plus negative encodings, exact-fit and undersized outputs, profile collisions, branch limits, stale replay, and state retry cases. Test independent examples alongside internal round trips, and update [STATUS.md](STATUS.md) and the backend guide together.
