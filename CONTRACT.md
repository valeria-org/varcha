# Backend contract

This contract covers all 10 active targets under C ABI 10: x86, Arm (A64, A32 and T32), MIPS, Power, EVM, Lua/LuaJIT, CPython, WebAssembly, CIL, and RISC-V. Zero dormant backends remain ([WIP.md](WIP.md)). Each active backend uses the [shared types](crates/core/src/lib.rs), `#![no_std]` and `#![forbid(unsafe_code)]`. The engine accepts caller storage. Keep allocation in explicit convenience layers, unsafe pointer handling in the C binding and external comparisons outside the product dependency graph.

The [performance requirements](PERFORMANCE.md) are part of this contract. Test architecture-specific compact records and lazy analysis before stabilizing the public interfaces. Keep the following expanded operations available for consumers that need them.

Each backend exports a default profile and these entry points.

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

Call `Printer::begin` with the current target before emitting its first token. A printer may be reused across instructions. Offset zero is the first byte written through that printer. Successful spans are contiguous and nonempty. Their offsets and lengths count UTF-8 bytes. A writer that fails can retain a partial prefix. Discard its incomplete result.

Set the slot with `operand` when entering an explicit operand and clear it before emitting separators. Retain the original slot through reordered arguments and hidden operands. Mark nested fields such as registers, shifts and indexes where the backend distinguishes them. A slot of `None` identifies text without an explicit operand. Residual syntax can have the `Keyword` role. Backend-specific decorators and implicit text need further classification.

Offer explicit branch targets, known memory targets and indexed switch entries to the optional resolver. An unresolved address retains its numeric rendering. Preserve the supplied UTF-8 name literally and render its signed addend separately. Integer constants, depths and register numbers do not trigger lookups. The caller owns name validity for the chosen dialect. Radix control covers integer fields where supported. Payload bytes and raw bit patterns retain their native spelling. Alias suppression covers selected A64 display aliases. Some aliases are part of the decoded form.

## Stream and identity

Decode exactly one instruction. The input begins at the current cursor. A successful record borrows a nonempty prefix of the bytes. Its `advance` counts logical address units in bytes. Return the new state only on success. A stream caller retains unconsumed input and can retry a partial operand with more bytes. Use the same profile and instruction address for a retry. Validate the selected mode before accessing input. `check_profile` validates the complete profile, including dependencies between options. An unsupported target returns `Error::Unsupported`. An unsupported mode or incompatible feature combination returns `Error::Profile`. Decoder construction and the runtime visitors check this even for an empty slice or a zero visit limit.

`NativeDecoder` selects a validated compact reader at runtime. `visit` dispatches once per chunk and presents the original checkpoint with a borrowed `NativeView`. A callback error leaves the cursor on the rejected instruction. A `CompactStream` can mix views, summaries, snapshots and batches. A batch overwrites only the returned prefix of the caller's slots. On failure it returns the completed count and a `Fault` at the first unaccepted instruction. The caller must keep both input and decoder alive while holding views.

Rust `Snapshot` owns the profile, incoming checkpoint and an inline copy of the exact native instruction bytes. `NativeView::snapshot`, `Decoded::snapshot`, `Decoder::try_snapshot` and `CompactStream::try_snapshot` work with no allocator. Compact retention uses the summary reader. Custom readers must report native boundaries and the incoming IP and position. Only a successful read advances the cursor. `Snapshot::replay` requires the original IP, including for unavailable forms. `Snapshot::view` decodes the retained span at its original checkpoint. The in-memory representation is private and can change between builds.

`checkpoint_at` verifies an offset against the complete available buffer. Scan from the original base IP, retaining any lookahead required by the last instruction. A non-final buffer can need more input. A position inside an instruction reports `Alignment` with the checkpoint at that instruction’s start. Positions beyond the buffer report `Range` at the initial checkpoint. Stream seeking changes the live cursor only on success.

[Native stream diagnostics](crates/disasm/src/diagnostic.rs) take the same remaining suffix, checkpoint and finality as a read. Report the first uncommitted position, IP, incoming state and error. The optional evidence window retains incomplete fragments. For other byte-dependent failures, try non-final prefixes in length order up to the architecture limit. Keep the shortest one reproducing the error or the bounded window if finality is required. Invalid profiles and address alignment failures require no evidence bytes. This operation does not infer a resynchronization boundary, reset a stopped iterator, classify user callback failures or explain failed seek requests.

Form identity is scoped by target and profile. Preserve distinct encodings independently of aliases. Document the public code assignment and modifiers in each backend. Never derive a public ID from a table index that can change with insertion. Avoid exposing a new binding symbol per form. Decode, effects, printing and encoding share explicit family rules. Do not generate instruction source or import legacy tables.

## Operands and effects

When an implemented family has a known shape but violates a covered encoding rule, preserve its boundaries, prefix bytes, form and operands by default. Keep the nominal operation separate from profile availability, diagnostic reasons, privilege requirements and faults. For example, an illegal x86 LOCK permits structural inspection and replay. Canonical encoding rejects it. A caller can request stricter rejection through the target options. Unknown boundaries, impossible lengths and incomplete input retain their existing errors.

Select processors independently of bitness. A decoder feature mask may be shared by different cores. Preserve the selected model identity separately for observation queries. An architectural undefined bit remains undefined even when a model has a measured value or a dependency on an input. Record the scope and source of every refinement. Decoder labels, speculative counter traces and measurements after successful execution are separate evidence.

Keep all explicit operands contiguous from slot zero. Follow them with `Operand::None`. Variable tables can borrow validated byte slices. Use `Target` for absolute destinations and `Memory.target` for PC-relative memory. Remap internal direct branches and calls according to the edited form. Data references must remain absolute unless explicitly labeled. Mark unsupported movement with `Context` and provide a group encoder where individual moves would be ambiguous.

Populate structural control flow even in decoder-only builds. Under `info`, `read`, `written`, `cleared`, `set` and `undefined` describe target flags. `reads` and `writes` are operand bitmasks. For VM targets, `pop` and `push` count stack items and return `None` for unknown arity. Document partial effects in the backend guide. Preserve the architectural contract separately from CPU-specific refinements.

## Construction and validation

Classify control transfers from the edited form and address-bearing operand. Flow metadata can be stale after an edit. A backend introducing a materialized address as an `Operand::Target` must distinguish it from a control transfer in the facade's `control_target` hook. The stream cursor advances in the selected address width, including 16/32-bit x86. Block placement uses checked absolute output spans.

Use `Engine::validate_layout` on the sized map before writing output. Resolve symbols and replacements with the same options used for emission. Check final direct targets against the interior of a grouped sequence. An A64 page pair associates the high and low fields with one label and addend. Preserve both members and reject direct transfers to the interior.

`arm::Assembler` and `x86::Assembler` use a common block builder. Their `exact` and `reference` methods validate and detach instructions. The `push` method borrows statements and preserves source locations. It checks matching profiles, reference slots and alignment at insertion. Final encoding checks run during layout. Use explicit label bases when combining independent builders.

Stateful groups must stay contiguous within one block. The facade uses `group_len` and `encode_group` to check original context and commit whole groups with fixed member widths, up to five members. Standalone movement still calls `moving`. Update `layout_record_count`, `visit_layout` and cross-language capacity tests whenever a new expansion or address field changes record counts.

Constructed instructions have an empty source span. Encode from the edited fields, even if an old span is present. Resolve relative operands against the supplied destination IP. Validate before emission and return `Capacity(exact_length)` for a legal instruction with an empty output slice. Layout relies on this behavior. Return `Range` for an unrepresentable displacement and `Alignment` for a misaligned target. An exact-width request must never silently discard high bits.

All VM instructions in a layout share a single profile, including version, byte order, grouping options and extension masks. This includes separate blocks because internal references can cross block boundaries. Select the common feature set before constructing the instructions, and use separate layout calls for independent dialects. A conflict returns `Profile` at the first incompatible statement before writing output. Raw data and labels carry no profile.

Exercise every input split for representative families. Include negative encodings, exact-fit and undersized output, profile collisions, branch limits, stale replay and state retry cases. Test independent examples alongside internal round trips. Update the [coverage report](STATUS.md) and backend guide together.
