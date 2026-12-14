# Public API map and freeze plan

This page tracks gate E1 in the [release ledger](STATUS.md). It records the shape of the Rust API, the decisions already taken, and the changes required before the 0.1 interface can be frozen. The [backend contract](CONTRACT.md) governs backend behaviour. The [binding guide](bindings/README.md) covers C, C++17 and Python.

## Layers

| Layer | Crate | Contents |
|---|---|---|
| Shared types | `varcha-core` | `Target`, `Profile`, `State`, `Error`, `Flow`, `Operand`, `Memory`, `Effects`, `Summary`, `Syntax`, the generic `Instruction` and the printing contract |
| Backends | `varcha-x86`, `varcha-arm` | Decoders, packed records and compact views, formatters, encoders, effects and target queries |
| Layout | `varcha-layout` | Statements, labels, mappings and block layout shared by both families |
| Facade | `varcha` | Feature selection, runtime dispatch, streams, cursors, snapshots, layout and relocation |
| C ABI | `varcha-c` | The only crate allowed to use `unsafe` |

## Instruction representations

| Representation | Size on x64 | Owns its data | Operands | Effects | Use |
|---|---:|---|---|---|---|
| `x86::Inst` | 48 bytes | Yes | Packed, readable without decoding again | On request via `x86_effects` | Default x86 record. Store, edit and stream it. |
| `x86::CompactInstruction` | 48 bytes | Borrows input and decoder | Re-derived from the bytes | Through `expand` | Scanning and field offsets |
| `arm::Inst` | 32 bytes | Yes | Re-derived from the stored word | Included in `to_instruction` | Default A64 record. Store, edit and stream it. |
| `arm::CompactInstruction` | 40 bytes | Borrows input and decoder | Re-derived from the word | Through `expand` | Scanning |
| `Instruction` | 304 bytes | Borrows its source bytes | Expanded | Stored in the record | Interchange for encoding, formatting and layout |

The packed record has no profile and no source bytes. Its mode is stored in two bits and its mnemonic is rebuilt from the form ID on request. Converting to `Instruction` and back is lossless, which the equality check verifies over 24.6 million decodes.

## Streams

| API | Yields | Dispatch |
|---|---|---|
| `Decoder`, `visit`, `step` | `Decoded` wrapping `Instruction` | Function pointer chosen once |
| `CompactStream`, `visit_compact` | Compact views | Monomorphized per reader |
| `visit_records` with `RecordReader` | Packed records | Monomorphized per reader |
| `visit_summaries` | `Summary` | Compact reader when available |
| `NativeDecoder` | `NativeView` enum | Once per chunk |

All stream functions share one cursor contract. The first byte of the input corresponds to `cursor.position`. A failure leaves the cursor on the first unaccepted instruction, and `NeedMore` reports the bytes still required.

## Decisions taken

1. **Per-target packed records.** Records live in the backend crates and stay target-specific. Shared code reaches them through `RecordReader`. A union record sized for every target is not used.
2. **Derived data on request.** The packed record computes its mnemonic, effects and expanded form when asked.
3. **Lossless conversion.** Packing refuses any instruction it cannot reproduce exactly, with `Error::Operand`.
4. **Opaque C records.** The C ABI treats `va_x86_inst` as opaque 48 bytes and reads it through accessors, so the packing can change without breaking C callers.
5. **`Instruction` stays complete.** The generic record keeps its eager effects. It is the interchange form for encoding, formatting and layout, and the full answer for callers who want everything. Code that streams many instructions should read records (`x86::Inst`, `arm::Inst`, `NativeRecord`) and ask for effects only where it needs them.

## Required before freezing

| Item | Status |
|---|---|
| `arm::Inst`, an owned A64 record holding the instruction word, form ID and modifiers, with a `RecordReader` implementation and C, C++ and Python access | Done. Across all 12 presets and 3,000,000 random words, 14,513,460 records matched their compact views and 21,486,540 errors matched. |
| Eager effects in the generic `Instruction` | Decided on 14 December: kept. `Instruction` stays the complete expanded form, effects included. Fast paths use the owned records, which compute effects on request, so removing the field would break about 186 call sites and the C record without speeding up any measured path. Internal consumers that never read effects skip them: x86 relocation decodes through `x86::Inst` and expands without effects, which took relocation decoding from about 78 to 45 ns per instruction. |
| `NativeRecord`, a runtime-dispatched owned record over both families | Done. `NativeDecoder` implements `RecordReader`. |
| A cursor-owning record stream, so the next read does not wait on the record's length field | Done. `x86::CompactDecoder::decode_inst_next` and `CompactStream::try_record`. The facade's `record_at` takes the length from the cursor. |
| Rustdoc on every public item, with `#![warn(missing_docs)]` enforced in the facade and both backends | Open. On 14 December the `missing_docs` lint reported 2,289 items in `varcha-x86`, 826 in `varcha-arm`, 191 in `varcha`, 162 in `varcha-core` and 56 in `varcha-layout`. Schedule this after the feature and performance owners finish, since it touches every file. Prune items that should not be public first. |
| Review names across the stream APIs (`visit`, `visit_compact`, `visit_records`, `visit_summaries`, `CompactStream`) and remove redundant entry points | Open |
| Decide whether the inactive `wip-*` match arms in shared files stay. [WIP.md](WIP.md) currently keeps them as inert integration points. | Open |
| A semver and form-ID stability policy. Form IDs are append-only today. | Open |
