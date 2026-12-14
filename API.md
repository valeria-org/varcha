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
| `x86::Inst` | 48 bytes | Yes | Packed, readable without decoding again | On request via `x86::analyze_inst`, `x86::usage_inst` and the facade's `x86_effects` | Default x86 record. Store, edit and stream it. |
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
| Rustdoc on every public item, with `#![warn(missing_docs)]` enforced in the facade and both backends | Partial. `varcha-core` has no undocumented item and enforces the lint. On 14 December, after the first pass, the lint reported 640 items in `varcha-x86`, 353 in `varcha-arm`, 69 in `varcha` and 56 in `varcha-layout`, all in files that the decode, layout and A64 owners held. A first pass found no public item that nothing outside its crate uses, so nothing was made private. Runnable crate examples cover decoding, formatting, editing and encoding, record streams, relocation and the assembler in each crate. |
| Review names across the stream APIs and remove redundant entry points | Reviewed on 14 December, names kept. Free visitors are named by what they deliver: `visit` for complete instructions, then `visit_summaries`, `visit_compact` and `visit_records`. Streams use the same nouns: `Decoder` and `CompactStream` offer `try_decode`, `try_summary`, `try_record` and `try_snapshot` where they apply. `NativeDecoder::visit` dispatches on the target at run time, while `visit_compact` takes a decoder type chosen at compile time, so neither duplicates the other. |
| Decide whether the inactive `wip-*` match arms in shared files stay | Decided on 14 December: they stay. The 378 arms name no Cargo feature, so they compile to nothing in every configuration, including `--all-features`. `unexpected_cfgs` lists their names, so a misspelt `cfg` still warns. They add no public item: `Target` omits IDs 3–9. Removing them would edit most shared layout files without changing any build. |
| Review the names the rustdoc pass flagged, before the freeze | Open. Nothing is renamed yet. Core: `Instruction::rflags()` returns the shared `Effects`; `Effects` pairs flag masks `read`/`written` with operand masks `reads`/`writes`; `State { a, b }`; the profile words `extensions_hi` and `extensions_2`. Facade: `varcha::Display` shadows `core::fmt::Display` under a glob import. x86: related features split across profile words (`SHA` and `SM3` in `options`, `SHA512` and `SM4` in `extensions`); `CLFSH` beside `CLFLUSHOPT`; `Register::high8` beside `high_byte`, and `is_*` tests missing for XMM, YMM and ZMM; `Simd3a::Pcmpestrm64`; `EvexCompare::Eq8`; `AddPs` against `Addph`; `OpFlags::LOCK` as a `u32`; the generic `cpuid::Test`, `Register` and `Exception`; `CpuProfile` beside `Profile`; non-`const` `opcode_map`; `D3NowOp::Pfrsqit1`. A64: `SHA2` for FEAT_SHA256; root constants `C`, `V`, `Z`, `N`; `system::FLAGS` for NZCV; feature accessors named `feature()`, `extension()`, `extensions()` or `option()`; mnemonic accessors named `name()` or `mnemonic()`. |
| A semver and form-ID stability policy | Done. See [Stability](#stability) below. Each backend's `tests/form_identity.rs` enforces the form-ID locks. |

## Stability

These rules apply from the 0.1.0 release.

**Rust versions.** All crates share one version and follow Cargo's rules for 0.x releases. A 0.1.x release adds items and fixes bugs; anything that breaks a caller waits for 0.2. Exhaustive public enums gain variants only in a minor release: `Error`, `Operand`, `Flow`, `Syntax`, `Statement`, `BranchPolicy`, `Expansion`, `TokenKind`, `Role`, `ReferenceKind`, `Radix`, `x86::OpKind` and `x86::Condition`. `Target`, `NativeDecoder`, `NativeView` and `NativeRecord` are `#[non_exhaustive]` and can gain variants in a patch release, so a new backend does not break callers. The minimum supported Rust version is 1.97. Rust 1.88 fails to build the product crates, and 1.97.1 is the oldest installed toolchain that builds them.

**Form IDs.** A published form ID keeps its meaning in every later release and is never reused. New forms take new IDs. Form IDs are built from encoding fields, not table positions, so adding a form cannot renumber others. [`backends/x86/FORMS.psv`](backends/x86/FORMS.psv) locks 17,416 x86 IDs: 4,598, 4,597 and 8,221 in 16-, 32- and 64-bit mode, each with the first dialect profile that has it and its mnemonic. [`backends/arm/FORMS.psv`](backends/arm/FORMS.psv) locks 7,648 A64 IDs, each with a representative word and its mnemonic. Rows may be appended and never changed or removed. `tests/form_identity.rs` in each backend resolves every row again. The x86 release-mode walk and the A64 effects ledger report forms that are not locked yet. Set `VARCHA_LOCK_APPEND` to append them. A form that becomes unavailable or reserved keeps its row.

**Decoded results.** A 0.1.x release changes decoded lengths, form IDs, operands or availability only to correct them against the independent references, and lists each change with its evidence. Formatted text is checked by reassembly, but its exact spelling is not frozen. Formatting options select the stable conventions.

**Records.** `x86::Inst`, `arm::Inst`, `Snapshot` and the C records `va_x86_inst` and `va_arm_inst` are in-memory values, not a storage format. Their layout, including the output of `arm::Inst::to_bits`, can change in any release. To keep an instruction, store its bytes, profile and address.

**C, C++ and Python.** Callers check `va_version() == VA_ABI_VERSION` before using the library, so a header always pairs with the library it came with. The ABI version, now 5, increases whenever a function, record or enum value changes or disappears. A 0.1.x release only adds exports and keeps the version. [`tools/verify.py`](tools/verify.py) runs [`check_rust_abi.py`](tools/check_rust_abi.py), which compares the header with the Rust definitions. [`check_native_abi.py`](tools/check_native_abi.py) separately compares the layouts a C compiler gives the header with the library's. The C++ header and the Python package follow the C ABI version they load.
