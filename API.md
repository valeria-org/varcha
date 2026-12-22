# Public API map and freeze plan

This page tracks gate E1 in the [release ledger](STATUS.md). It records the shape of the Rust API, the decisions already taken, and the changes required before the 0.1 interface can be frozen. The [backend contract](CONTRACT.md) governs backend behaviour. The [binding guide](bindings/README.md) covers C, C++17 and Python.

## Layers

| Layer | Crate | Contents |
|---|---|---|
| Shared types | `varcha-core` | `Target`, `Profile`, `State`, `Error`, `Flow`, `Operand`, `Memory`, `Effects`, `Summary`, `Syntax`, the generic `Instruction` and the printing contract |
| Backends | `varcha-x86`, `varcha-arm`, `varcha-mips`, `varcha-power`, `varcha-evm`, `varcha-lua`, `varcha-cpython`, `varcha-wasm`, `varcha-cil`, `varcha-riscv` | Decoders, packed records and compact views, formatters, encoders, effects and target queries |
| Layout | `varcha-layout` | Statements, labels, mappings and block layout shared by both families |
| Facade | `varcha` | Feature selection, runtime dispatch, streams, cursors, snapshots, layout and relocation |
| C ABI | `varcha-c` | The only crate allowed to use `unsafe` |

## Instruction representations

| Representation | Size on x64 | Owns its data | Operands | Effects | Use |
|---|---:|---|---|---|---|
| `x86::Inst` | 48 bytes | Yes | Packed, readable without decoding again | On request via `x86::analyze_inst`, `x86::usage_inst` and the facade's `x86_effects` | Default x86 record. Store, edit and stream it. |
| `x86::CompactInstruction` | 48 bytes | Borrows input and decoder | Re-derived from the bytes | Through `expand` | Scanning and field offsets |
| `arm::Inst` | 32 bytes | Yes | Re-derived from the stored word/halfword and tag | Included in `to_instruction` | Default Arm record (A64, A32, T32, Thumb-16). Store, edit and stream it. |
| `arm::CompactInstruction` | 40 bytes | Borrows input and decoder | Re-derived from the word/halfword | Through `expand` | Scanning |
| `mips::Inst`, `power::Inst`, `evm::Inst`, `lua::Inst`, `cpython::Inst`, `wasm::Inst`, `cil::Inst`, `riscv::Inst` | 32 bytes | Yes | Re-derived from packed words | On request via `effects_inst` / `va_*_inst_effects` | Default owned records for MIPS, Power, EVM, Lua/LuaJIT, CPython, Wasm, CIL, and RISC-V under ABI 10 |
| `Instruction` | 304 bytes | Borrows its source bytes | Expanded | Stored in the record | Interchange for encoding, formatting and layout |

The packed record has no profile and no source bytes. Its mode is stored in two bits and its mnemonic is rebuilt from the form ID on request. Converting to `Instruction` and back is lossless, which the equality check verifies over 24.6 million decodes.

## Streams

| API | Yields | Dispatch |
|---|---|---|
| `Decoder`, `visit`, `step` | `Decoded` wrapping `Instruction` | Function pointer chosen once |
| `CompactStream`, `visit_compact` | Compact views | Monomorphized per reader |
| `visit_records` with `RecordReader` | Packed records | Monomorphized per reader |
| `visit_summaries` | `Summary` | Compact reader when available |
| `x86::CompactDecoder::scan_lengths` | Instruction lengths into a caller buffer | One reader per mode; added after the freeze |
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
| Rustdoc on every public item, with `#![warn(missing_docs)]` enforced in the facade and both backends | Done on 14 December. Every public item of `varcha-core`, `varcha-layout`, `varcha`, `varcha-x86` and `varcha-arm` has rustdoc, and all five crates set `#![warn(missing_docs)]`, so `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps` fail on an undocumented item. The first count found 640 items in `varcha-x86`, 353 in `varcha-arm`, 69 in `varcha` and 56 in `varcha-layout`. When the last pass began, the facade, layout and 241 of the x86 items had been documented, and the lint reported 399 in `varcha-x86` and 353 in `varcha-arm` with `--all-features`, which reaches every item. The last pass documented all 752 from the code and the backend pages. It changed only doc comments, apart from splitting five one-line struct variants so that their fields can carry docs. Links that named a feature-gated item from ungated docs are now plain text, so the docs also build with `-D warnings` for each backend feature on its own and for the facade with one target or none. A first pass found no public item that nothing outside its crate uses, so nothing was made private. Runnable crate examples cover decoding, formatting, editing and encoding, record streams, relocation and the assembler in each crate. |
| Review names across the stream APIs and remove redundant entry points | Reviewed on 14 December, names kept. Free visitors are named by what they deliver: `visit` for complete instructions, then `visit_summaries`, `visit_compact` and `visit_records`. Streams use the same nouns: `Decoder` and `CompactStream` offer `try_decode`, `try_summary`, `try_record` and `try_snapshot` where they apply. `NativeDecoder::visit` dispatches on the target at run time, while `visit_compact` takes a decoder type chosen at compile time, so neither duplicates the other. |
| Decide whether the inactive `wip-*` match arms in shared files stay | Decided on 14 December: they stay. The 378 arms name no Cargo feature, so they compile to nothing in every configuration, including `--all-features`. `unexpected_cfgs` lists their names, so a misspelt `cfg` still warns. They add no public item: `Target` omits IDs 3–9. Removing them would edit most shared layout files without changing any build. |
| Review the names the rustdoc pass flagged, before the freeze | Decided on 14 December under the user's free hand. The proposal was accepted as recommended: 15 rows renamed or changed names, D2 added three methods, D10 made two methods `const` and 7 names were kept with their reasons. Group G was reviewed by the same rule: `FpcrRead::None` became `Never`, and the other items, including the prelude-shadowing variants of G7, keep their names. A4 and F2 rename C names, so the C ABI is now 6. See the [naming decisions](#naming-decisions-14-december-2026). |
| A semver and form-ID stability policy | Done. See [Stability](#stability) below. Each backend's `tests/form_identity.rs` enforces the form-ID locks. |
| API changes that the speed gates needed, made while nothing was frozen | Done on 15 December. Relocation keeps per-statement storage in `Mapping::scratch` (C4 fifth round), `x86::InstFormatter::format_bytes` lists packed records into a byte buffer (C4 sixth round) and `arm::format_inst` lists an owned A64 record (C5 printing round). The last C ABI 6 changes gave the C mirrors of the F1 accessors their Rust names and the MXCSR record an explicit `ftz` field. |

## Freeze, 15 December 2026

The 0.1 Rust API froze on 15 December 2026 at `5905e5a`, the merge of the last API change. Every item above is done, the [naming decisions](#naming-decisions-14-december-2026) are applied, and the C ABI is 6. Claude took the decision under the user's free hand ([STATUS.md](STATUS.md#decided-on-14-december-2026)): no open gate needs a breaking change, since the remaining work is speed on Windows, reference downloads that can only correct decoded results, and packaging.

From this commit the [Stability](#stability) rules for 0.1.x apply ahead of the 0.1.0 release. The eighth C1/C3 round added one item under them: `x86::CompactDecoder::scan_lengths`, the length scan of gate C3, with the C export `va_x86_scan_lengths`, C++ `decoder::scan_x86_lengths` and Python `Decoder.scan_x86_lengths`. A change adds items or fixes a bug against the independent references; a rename, removal, signature change or type change of a public item waits for 0.2. The C ABI stays 6 and only gains exports, as [Stability](#stability) describes, and the C++ header and the Python package follow it. The freeze is not a release: Varcha stays unreleased, and the README keeps its notice, until the user says otherwise.

<a id="naming-proposal-awaiting-approval"></a>

## Naming decisions, 14 December 2026

The rustdoc pass flagged these names and a proposal was drafted on 14 December. Claude took the decisions the same day under the user's free hand ([STATUS.md](STATUS.md#decided-on-14-december-2026)): the proposal is accepted as recommended, D2 and D10 land with the renames, and group G was reviewed by one rule. A name that shadows a prelude item, or that collides with a crate-root item under a glob import that the docs or tests use, changes before the freeze. A name that its module qualifies stays.

**What changed.** Fifteen rows renamed or changed names: A1, A4, B1, C3, D1, D4, D5, D7, D8, E1, E2, E3, F1, F2 and F3. D2 added methods, D10 made two methods `const`, and G4 renamed one variant. Seven rows kept their names: A2, A3, C1, C2, D3, D6 and D9. Each group landed as one mechanical commit that builds and passes the tests.

**What stayed fixed.** No rename changed a form ID, a `FORMS.psv` row, a mnemonic, a profile bit position or a record layout, and formatted text is unchanged. `Debug` output shows the new field names, so the [A64 oracle](benchmarks/arm/c5/src/bin/oracle.rs), which hashes `Debug` text of the expanded `Instruction`, gets a new digest: SHA-256 `81e58656…` over 5,910,594 cases. Reading `extensions_1` back as `extensions_hi` reproduces the previous digest `3630bebc…` with no differences. The [SDK feature ledger](consumers/examples/profile-bits.csv) follows the decisions in three cells. It labels its columns with the profile words, so `x86.extensions_hi` and `a64.extensions_hi` became `x86.extensions_1` and `a64.extensions_1`, and bit 10 of `a64.options` is named `sha256` (E1). Every bit keeps its position.

**ABI 6.** A4 and F2 rename C fields and a C function, so `VA_ABI_VERSION` is 6 and the C++ header and the Python package follow. The header still declares 302 functions and 119 records with 919 fields, checked against the Rust definitions and the compiler layouts. Nothing was published under ABI 5 with these names, so the change costs nothing outside this repository.

**How the renames were applied.** Distinct names were replaced as whole words and checked by building. Names that other items share, such as the flag masks `C` to `N` and the `name()` and `feature()` accessors, were kept for one build as `#[deprecated]` aliases, and every use the compiler reported was rewritten. Renamed fields were followed through the compiler's field errors. The Cargo workspace, the benchmark workspaces and the fuzzer were rebuilt this way. The dormant `wip-*` code compiles in no configuration, so it was renamed by text and is unchecked. The paired revision harnesses in `benchmarks/comparison` keep the old names on the archived side, which builds a tree from before the rename.

### A. Shared types in `varcha-core`

| Row | Decision | Old → new, or the reason to keep |
|---|---|---|
| A1 | Renamed | `Instruction::rflags()` → `Instruction::effects()`. It returns the whole `Effects` record on every target. |
| A2 | Kept | `Effects` keeps `read` and `written` (flag masks, `u32`) beside `reads` and `writes` (operand slots, `u8`). The types differ, so most mix-ups fail to compile, and each field's rustdoc states its unit. A rename would be the largest change in this list and would rename C and Python fields too. |
| A3 | Kept | `State { a, b }`. The words are target-defined: the dormant A32/T32 code keeps the IT and VPT states in them and the dormant MIPS code a delay slot. A descriptive name would fit one target only. |
| A4 | Renamed | `Profile::extensions_hi` and `with_extensions_hi` → `extensions_1` and `with_extensions_1`; x86 `DEFAULT_EXTENSIONS_HI` → `DEFAULT_EXTENSIONS_1`, `EXTENSION_HI_MASK` → `EXTENSION_1_MASK` and `Processor::extensions_hi` → `extensions_1`; `arm::EXTENSIONS_HI` → `EXTENSIONS_1`; `profile_extensions_hi` → `profile_extensions_1`. C `va_profile.extensions_hi` → `extensions_1` and `va_extension_hi_at` → `va_extension_1_at`, C++ `extension_hi_bit` → `extension_1_bit`, Python `profile_extensions_hi` and `Profile.extensions_hi` → `_1`. The words now read `extensions`, `extensions_1`, `extensions_2`. |

### B. Facade

| Row | Decision | Old → new, or the reason to keep |
|---|---|---|
| B1 | Renamed | `varcha::Display(&i, syntax)` → `varcha::InstructionText(&i, syntax)`. Under `use varcha::*` the old name hid the `core::fmt::Display` trait. |

### C. x86 profile and feature names

| Row | Decision | Old → new, or the reason to keep |
|---|---|---|
| C1 | Kept | `SHA` and `SM3` in `Profile::options`, `SHA512` and `SM4` in `Profile::extensions`. The options word is full, and moving bits would change raw profile words that C callers and `PROCESSORS.md` use. Each constant's rustdoc names its word. An `x86::ext` module like `arm::ext` is left for 0.2. |
| C2 | Kept | `CLFSH` beside `CLFLUSHOPT`. Profile constants follow CPUID flag names, and CLFSH is CPUID.01H:EDX[19]. |
| C3 | Renamed | `CpuProfile` → `CpuModel`, the measured processor model for flag refinements. C `va_x86_cpu` and Python `X86CPU` keep their names. |

### D. x86 registers and selector types

The typed selector enums are Rust-only, so D3 to D8 change no binding.

| Row | Decision | Old → new, or the reason to keep |
|---|---|---|
| D1 | Renamed | `Register::high_byte()` → `Register::is_high8()`, beside the constructor `high8` and the other `is_` tests. The C field `va_x86_register.high_byte` stays. |
| D2 | Added | `Register::is_xmm()`, `is_ymm()` and `is_zmm()`. A test checks every class test against its constructor over all register IDs. |
| D3 | Kept | `Simd3a::Pcmpestrm64` and `Pcmpestri64`. The W1 forms share the W0 mnemonic, and iced names them the same way. |
| D4 | Renamed | `EvexCompare::{Eq8, Eq16, Eq32, Gt8, Gt16, Gt32}` → `Pcmpeqb`, `Pcmpeqw`, `Pcmpeqd`, `Pcmpgtb`, `Pcmpgtw`, `Pcmpgtd`, the mnemonic without its V. |
| D5 | Renamed | `Packed`, `EvexMove` and `ScalarFp` variants spell the mnemonic as one word: `AddPs` → `Addps`, `MovDqa32` → `Movdqa32`, `AddSs` → `Addss` and so on, 44 variants. |
| D6 | Kept | `D3NowOp::Pfrsqit1`. PFRSQIT1 is AMD's mnemonic, not a misspelling. |
| D7 | Changed | The 16 `OpFlags` constants are `OpFlags` values instead of `u32`, `contains` takes an `OpFlags`, and `OpFlags` implements `BitOr`. The raw bits stay in `.0` and C `VA_X86_OP_*` is unchanged. |
| D8 | Renamed | `cpuid::Test` → `cpuid::CpuidTest` and `cpuid::Register` → `cpuid::CpuidRegister`, the C names without their prefix. The variants `Eax` to `Edx` stay. |
| D9 | Kept | `Exception`. It is the SDM's term for #UD and #GP, and no other public `Exception` exists. |
| D10 | Changed | `VectorForm::opcode_map()` and `KncForm::opcode_map()` are `const fn`, with the helpers `forms::key` and `knc::map`. |

### E. A64 names

| Row | Decision | Old → new, or the reason to keep |
|---|---|---|
| E1 | Renamed | `SHA2` → `SHA256` and its discovery name `sha2` → `sha256`, after FEAT_SHA256 like the other option constants. Callers that look the bit up by name through `va_option_at`, C++ or Python use `sha256`. LLVM's `+sha2` attribute strings in the tests are LLVM's names and stay. |
| E2 | Renamed | Root flag masks `C`, `V`, `Z`, `N` → `CF`, `VF`, `ZF`, `NF`, as x86 names its masks. A single capital letter in a pattern under `use varcha_arm::*` compared against the constant. `NZCV` keeps its name. |
| E3 | Renamed | `system::FLAGS` → `system::NZCV`, the architectural register name. `system.rs` names the root mask `crate::NZCV`. |

### F. Accessor conventions in both backends

| Row | Decision | Old → new, or the reason to keep |
|---|---|---|
| F1 | Renamed | Each feature accessor is named after the profile word it is tested against and returns the bits that must all be set there. A64: `feature()` → `options()` on `atomic::Form`, `branch64::Form`, `crypto::Op`, `integer::Form`, `mte::Op`, `pauth::forms::Form` and `simd::mixed::Form`; `option()` → `options()` on `mops::Form` and `system::forms::Form`; `extension()` → `extensions()` on `load::Op`, `mops::Form`, `ordered::Form`, `simd::mixed::Form` and `system::forms::Form`. x86: `extension()` → `extensions()` on `D3NowOp` and `PadLockOp`, `extension()` → `extensions_1()` on `CyrixOp`, `HistoricalOp` and `MsrOp`, and `AceOp::extension_2()` → `extensions_2()`. `system::operation::Operation::option()`, the barrier option text, is unrelated and stays. The C mirrors followed in a second round within ABI 6: `va_arm_mops_form { option, extension }` → `{ options, extensions }` and `va_x86_padlock_info.extension` and `va_x86_d3now_info.extension` → `extensions`, with the Python records and the clients. |
| F2 | Renamed | A64 fields holding `Profile::options` bits: `feature` → `options` in `atomic::Info`, `pauth::Info`, `simd::FpControls`, `simd::Saturation`, `simd::scalar::Status`, `sme::Info`, `sme::outer::Form`, `sve::Info` and `sve::fp::Description`; `streaming_feature` → `streaming_options` in `sve::Info` and `sve::fp::Description`; `FpControls::extension` → `extensions`. The C mirrors in 16 `va_arm_*` records and the Python records follow. |
| F3 | Renamed | `name()` → `mnemonic()` where it returns an assembler mnemonic: 16 A64 types (`branch64::Form`, `crypto::Op`, `integer::Form`, `lsui::Form`, `mops::Form`, `mte::Op`, `ordered::Form`, `pauth::forms::Form`, `simd::mixed::Operation` and `Form`, `sme::array::Arithmetic`, `sme::tiles::Form`, `sme::transfer::Transfer`, `sve::predicated::Arithmetic`, `system::forms::Form`, `system::operation::Operation`) and 12 x86 types (`AceOp`, `AmxOp`, `CyrixOp`, `DescriptorOp`, `Fixed01`, `HistoricalOp`, `KeyLockerOp`, `MaskOp`, `MpxOp`, `MsrOp`, `StateOp`, `SystemOp`). `name()` stays for ledger names, `Generation::name`, `system::Register::name(read)` and `VectorMnemonic::name`. C records keep their `va_name name` fields. |

### G. Names reviewed with the decisions

| Row | Decision | Old → new, or the reason to keep |
|---|---|---|
| G1 | Kept | `arm::simd::Effects` and `arm::load::Effects` beside `varcha_core::Effects`. No doc or test globs `simd::*` or `load::*` together with `varcha_core::*` or `varcha::*`. The two load tests glob `varcha_arm::{load::*, *}`, and the backend root has no `Effects`. Everywhere else the module qualifies the name, as in `simd::Effects` and in `simd::scalar::Info`, which holds a `simd::Effects` and a `varcha_core::Effects`. |
| G2 | Kept | The five `Shape` enums, the two `Arithmetic` enums and `Form` in many modules. Each is qualified by its module, and no doc or test globs two of those modules together. |
| G3 | Kept | `simd::Op::from_code`, `sve::Op::from_code` and `sme::Op::from_code` stay unchecked `const` constructors beside the catalogs' checked `from_code`, which return `Option`. The return type differs, so a caller that expects a check gets a type error, not a silent accept. These `Op` values are identities that assembly validates together with the operands, feature gates and arrangement, and an invalid code is rejected there with an error. A checked form would have to decode and could not stay `const`. |
| G4 | Renamed | `simd::scalar::FpcrRead::None` → `FpcrRead::Never`, beside `Conditional` and `Always`. "Never reads FPCR" says more than "none", and `sve::fpstatus` already imported it as `None as Never`. C `VA_ARM_FPCR_NONE` and Python `ArmFpcrRead.NONE` shadow nothing and stay. |
| G5 | Kept | The three selector shapes in x86 (mnemonic enums such as `Simd38`, operation enums such as `Bf16::Add`, constant structs such as `Simd0f::MOVLPS`) and the `SatCvtDs` variants that drop `Cvtt`, as in `Ps2Dqs`. Each variant is qualified by its enum, which names the family, so nothing shadows or collides. Unifying the shapes is an API redesign rather than a rename and is left for 0.2. |
| G6 | Kept | `BsrAccess::ReadGroups { a, b }` and `AceScale { a, b }`: A and B are the ACE specification's names for the two source matrices whose scale groups these select, and each field's rustdoc says so. `AceMxcsr { read, written }` keeps the names that `Effects` uses for the same meaning, bits read and bits that may be written, as A2 keeps them. |
| G7 | Kept | The other variants that a glob of their enum's variants lets hide a prelude name: `Operand::None` and `Syntax::Default` in `varcha-core`, `None` in `arm::audit::Coverage`, `arm::mte::{Tags, Block, DataWrite}`, `arm::sme::Orientation`, `arm::sve::{Policy, Address, Extend}`, x86 `effects::audit::Coverage` and `MandatoryPrefix`, `Default` in x86 `MemorySize`, and `Copy` in `arm::mops::Operation`. Each is the natural spelling of its concept. A glob that hides `None`, `Default` or `Copy` makes a use of the prelude item fail to compile at that use, because the variant has another type or is not a trait, rather than silently binding or comparing as the single-letter constants of E2 did. Renaming `Operand::None` would touch most of the code base and its C and Python mirrors for no change in behaviour. Decided on 15 December, with the second ABI 6 round. |

## Stability

These rules apply from the 0.1.0 release.

**Rust versions.** All crates share one version and follow Cargo's rules for 0.x releases. A 0.1.x release adds items and fixes bugs; anything that breaks a caller waits for 0.2. Exhaustive public enums gain variants only in a minor release: `Error`, `Operand`, `Flow`, `Syntax`, `Statement`, `BranchPolicy`, `Expansion`, `TokenKind`, `Role`, `ReferenceKind`, `Radix`, `x86::OpKind` and `x86::Condition`. `Target`, `NativeDecoder`, `NativeView` and `NativeRecord` are `#[non_exhaustive]` and can gain variants in a patch release, so a new backend does not break callers. The minimum supported Rust version is 1.97. Rust 1.88 fails to build the product crates, and 1.97.1 is the oldest installed toolchain that builds them.

**Form IDs.** A published form ID keeps its meaning in every later release and is never reused. New forms take new IDs. Form IDs are built from encoding fields, not table positions, so adding a form cannot renumber others. [`backends/x86/FORMS.psv`](backends/x86/FORMS.psv) locks 17,417 x86 IDs: 4,598, 4,597 and 8,222 in 16-, 32- and 64-bit mode, each with the first dialect profile that has it and its mnemonic. [`backends/arm/FORMS.psv`](backends/arm/FORMS.psv) locks 7,648 A64 IDs, each with a representative word and its mnemonic. Rows may be appended and never changed or removed. `tests/form_identity.rs` in each backend resolves every row again. The x86 release-mode walk and the A64 effects ledger report forms that are not locked yet. Set `VARCHA_LOCK_APPEND` to append them. A form that becomes unavailable or reserved keeps its row.

**Decoded results.** A 0.1.x release changes decoded lengths, form IDs, operands or availability only to correct them against the independent references, and lists each change with its evidence. Formatted text is checked by reassembly, but its exact spelling is not frozen. Formatting options select the stable conventions.

**Records.** `x86::Inst`, `arm::Inst`, `Snapshot` and the C records `va_x86_inst` and `va_arm_inst` are in-memory values, not a storage format. Their layout, including the output of `arm::Inst::to_bits`, can change in any release. To keep an instruction, store its bytes, profile and address.

**C, C++ and Python.** Callers check `va_version() == VA_ABI_VERSION` before using the library, so a header always pairs with the library it came with. The ABI version, now 10, increases whenever a function, record or enum value changes or disappears. A 0.1.x release only adds exports and keeps the version. [`tools/verify.py`](tools/verify.py) runs [`check_rust_abi.py`](tools/check_rust_abi.py), which compares the header with the Rust definitions. [`check_native_abi.py`](tools/check_native_abi.py) separately compares the layouts a C compiler gives the header with the library's. The C++ header and the Python package follow the C ABI version they load.

## 0.2 and ABI 7, 20 December 2026

The `0.1` API freeze ended to open `0.2.0` and C ABI version `7`, settling the remaining specification-waiting unknowns across x86 and A64 and retiring dead `0.1` gap variants:

1. **Workspace version and C ABI.** All workspace crates share `version = "0.2.0"`. `VA_ABI_VERSION` moves from `6u` to `7u` (`va_version() == 7`, Python `ABI_VERSION = 7`). The C header started ABI 7 at 303 functions, 119 records and 920 fields with unchanged binary layouts (304 functions after the additive `va_arm_inst_pack` export below); enum values change as listed below.
2. **A64 Streaming SVE mode (`FEAT_FPRCVT` gate).** `varcha_arm::simd::Streaming::RequiresFa64OrSme2p2` is replaced by `Streaming::RequiresFa64OrFprcvt` (`VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT = 3`, `ArmStreaming.REQUIRES_FA64_OR_FPRCVT = 3`), covering all 36 single-width scalar Advanced SIMD integer/FP conversions (`SCVTF`, `UCVTF`, `FCVTZS`, `FCVTZU` and `FCVTAS`..`FCVTPU`) per Arm's `2025-12` and `2026-03` A64 ISA XML. `backends/arm/EFFECTS.psv` moves from 7,584 to **7,620 of 7,648 forms complete**, with **0 specification-waiting unknowns** across both architectures (28 inherent/vendor A64 unknowns and 614 inherent/historical/PadLock x86 unknowns).
3. **Retired spec-gap variants.** `varcha_arm::audit::Gap` removes `SveFpStatus`, `SmeFpStatus` and `StreamingLegality` and adds ledger-rejected `Unclassified`, leaving 5 variants (`Exception = 1`, `SystemOperation = 2`, `Hint = 3`, `Vendor = 4`, `Unclassified = 5`; `VA_ARM_GAP_VENDOR = 4`, `VA_ARM_GAP_UNCLASSIFIED = 5`). `varcha_x86::audit::Gap` removes `MxcsrClass` and dead `mxcsr::unclassified`, leaving 22 variants (`VA_X86_GAP_UNCLASSIFIED = 22`). `RepeatF2` stays because `family()` returns it at runtime for `F2`-prefixed non-comparing string operations.
4. **A64 `CHKFEAT X16`.** `varcha_arm::scalar64::info` now reports `x_read = 1 << 16` and `x_written = 1 << 16` for `CHKFEAT X16` (`0xd503_251f`, `system::Hint` selector 40). `audit()` keeps the shared `HINT_ID` form as `Gap::Hint` because `ESB` and unallocated hint selectors share that form ID.
5. **x86 per-word feature modules.** `varcha_x86::{opt, ext, ext_1, ext_2}` re-export every single-bit constant for `Profile::options`, `extensions`, `extensions_1` and `extensions_2` alongside `DEFAULT` and `MASK` (and group masks `CYRIX`, `HISTORICAL`, `EARLY_16`, `GENERATIONS`), closing Row C1's `0.2` usability note. Flat root `varcha_x86::*` constants stay unchanged.
6. **A64 feature module & owned-record symmetry (additive within ABI 7).** `varcha_arm::opt` (with `DEFAULT` and `MASK`, matching `varcha_arm::ext::DEFAULT`) mirrors `varcha_x86::opt`. `arm::Inst::from_instruction`, `arm::encode_inst`, `varcha::arm_effects`, `NativeRecord::{from_instruction, next_ip, operand, operand_count, effects, format, format_into, encode}`, and the zero-heap `fmt::Display` adapters `X86InstText`, `ArmInstText` and `NativeRecordText` complete owned-record ergonomics. C ABI 7 adds `va_arm_inst_pack` (`304` functions, `119` records, `920` fields), wrapped as `arm::pack` in C++17 and `Instruction.arm_pack()` in Python.

## Arm32 (A32/T32/Thumb-16), CIL and ABI 8, 20 December 2026

Promoted Arm A32 (`mode == 32`), T32 (`mode == 16`, including 16-bit Thumb and Armv8.1-M MVE/Mainline) in `varcha-arm` (`Target::Arm = 2`) and CIL (ECMA-335 and Mono `F0` dialects) in `varcha-cil` (`Target::Cil = 9`) to first-class active targets:

1. **Workspace & C ABI 8.** Seven active workspace crates (`varcha-core`, `varcha-layout`, `varcha-x86`, `varcha-arm`, `varcha-cil`, `varcha`, `varcha-c`), zero external dependencies. `VA_ABI_VERSION` moves to `8u` (`va_version() == 8`, Python `ABI_VERSION = 8`) with **390 functions, 152 records and 1,170 fields**. Dormant target IDs `3..=8` remain reserved in [`WIP.md`](WIP.md).
2. **Arm A32/T32/Thumb-16.** Added `varcha_arm::ext_1` (for `Profile::extensions_1`), renamed `vfp`/`neon` `feature` fields to `options`, kept `arm::Inst` at 32 bytes and `arm::CompactInstruction` at 40 bytes (splitting `Span` into plain 16-byte `A64`/`Legacy4`/`Legacy2` variants with zero bit-packing and keeping legacy paths `#[cold] #[inline(never)]` so A64 hot paths stay isolated), added `CompactStream::try_snapshot` support for 2-byte Thumb instructions, and locked **7,866** A32/T32 form IDs in `backends/arm/FORMS32.psv` (alongside the **7,648** A64 IDs in `backends/arm/FORMS.psv`).
3. **CIL.** Added `varcha::cil` (`varcha-cil`, `Target::Cil = 9`) with `cil::opt`, `cil::check_profile`, `#![warn(missing_docs)]` (304 documented items), ECMA-335 and Mono `F0` dialects (10 presets), `checkpoint_at` support for non-compact active readers, and **414** locked form IDs in `backends/cil/FORMS.psv` (219 ECMA-335 + 195 Mono `F0`).

### CIL completion (additive within ABI 8), 21 December 2026

Brought `varcha-cil` to full active-target parity without breaking existing ABI 8 layouts (**396 functions, 153 records and 1,176 fields**):

1. **PE/metadata container and signatures.** Added `#![no_std]` zero-heap `cil::container::{Metadata, PeImage}` (PE32/PE32+, `BSJB`/`#~`/heaps, 45 ECMA-335 II.22 tables + Portable PDB `0x30..=0x37`, `validate_token`, `resolve_call_signature`, `resolve_local_count`, `token_name`, `method_body`, `method_def_body`, `analyze_method`), `LocalSignature::parse`, `Signature::parse_local_count`, `validate_field_signature`, `validate_type_spec`, and `parse_method_spec_arity`.
2. **Local bounds and Mono stack analysis.** Added `MethodBody::analyze_stack_with_locals` enforcing local slot bounds (including zero locals for tiny headers and fat headers without `local_signature`) and supporting Mono profiles without `RAW_PREFIXES`.
3. **Compact streams, 32-byte `Inst`, `exact`, diagnostics and snapshots.** Added `cil::CompactDecoder`, 32-byte `cil::CompactInstruction<'a>`, 32-byte owned `cil::Inst` (`format_inst`, `encode_inst`, `to_instruction`, `from_instruction`, `CilInstText`, `cil_effects`), `cil::exact`, `Snapshot::try_snapshot` / `Decoded::try_snapshot` (bounded 15-byte retention returning `Error::Unsupported` without advancing on oversized CIL items), `visit_summaries`/`checkpoint_at` compact paths, and `diagnose` bounded prefix evidence (up to 32 bytes).
4. **Block assembler and additive bindings.** Added `varcha::cil::Assembler` (`BlockAssembler`), C++17 `varcha::cil::assembler`, Python `CilAssembler`, `va_exact` and `va_check_item` support on `VA_CIL`, `va_cil_method_def`, and the six additive exports `va_cil_parse_local_signature`, `va_cil_pe_methods`, `va_cil_pe_method_body`, `va_cil_pe_token_name`, `va_cil_pe_analyze_method`, and `va_cil_analyze_stack_locals` (wrapped as `cil::parse_local_signature`, `cil_pe`, `cil_method::analyze_stack(..., local_count)` in C++17 and `cil_parse_local_signature`, `CilMethodInfo`, `CilPeImage`, `CilMethod.analyze_stack(..., locals=...)` in Python).

## EVM, Lua, CPython, WebAssembly, RISC-V and ABI 9, 22 December 2026

Promoted EVM (`Target::Evm = 5`), Lua/LuaJIT (`Target::Lua = 6`), CPython (`Target::CPython = 7`), WebAssembly (`Target::Wasm = 8`), and RISC-V (`Target::Riscv = 10`) to active targets (IDs `3` and `4` remain reserved for dormant MIPS and Power):

1. **Workspace and C ABI 9.** Twelve active workspace crates (`varcha-core`, `varcha-layout`, `varcha-x86`, `varcha-arm`, `varcha-cil`, `varcha-evm`, `varcha-lua`, `varcha-cpython`, `varcha-wasm`, `varcha-riscv`, `varcha`, `varcha-c`), zero external dependencies. `VA_ABI_VERSION` moves from `8u` to `9u` (`va_version() == 9`, Python `ABI_VERSION = 9`) with **549 functions, 218 records and 1,584 fields** and **75 presets**.
2. **`NativeView` signature update in `0.2.0`.** `NativeView::profile(&self)` returns `Profile` by value (still `const fn`, previously `&'a Profile`) so all eight targets share one zero-overhead projection. `NativeView::code()`, `flow()` and `modifiers()` are no longer `const fn`. `NativeView::snapshot` uses `Snapshot::try_capture`, returning `Error::Unsupported` for encodings longer than 15 bytes instead of panicking.
3. **Records, containers, verifiers and layout.** Every new backend supplies `#![no_std]` zero-heap `check_profile`, `opt`, `exact`, `select`, append-only `FORMS.psv`, 32-byte `CompactInstruction<'a>`, 32-byte owned `Inst` (`to_bits`/`from_bits`, `effects_inst`, `format_inst`, `encode_inst`), facade `BlockAssembler` and `NativeDecoder`/`NativeView`/`NativeRecord` wiring, plus EVM `analyze`/`eof`, Lua `{chunk,jit}::Prototype::verify`, CPython `pyc`/`metadata::analyze_stack`, and RISC-V `auipc_addi`/`auipc_jalr`, compressed branch widening and `b<cc>` direct expansion.

## MIPS, Power and ABI 10, 22 December 2026

Promoted MIPS (`Target::Mips = 3`, 17 presets) and Power (`Target::Power = 4`, 8 presets) to active targets. All 10 target IDs `1..=10` are now active with zero dormant backends:

1. **Workspace and C ABI 10.** Fourteen active workspace crates (`varcha-core`, `varcha-layout`, `varcha-x86`, `varcha-arm`, `varcha-mips`, `varcha-power`, `varcha-evm`, `varcha-lua`, `varcha-cpython`, `varcha-wasm`, `varcha-cil`, `varcha-riscv`, `varcha`, `varcha-c`), zero external dependencies. `VA_ABI_VERSION` moves from `9u` to `10u` (`va_version() == 10`, Python `ABI_VERSION = 10`) with **634 functions, 244 records and 1,799 fields**, **100 presets**, **890 parity rows** (`consumers/examples/parity.psv`), **41 CSV columns** (`40` feature-word columns = **2,560** profile bit positions in `consumers/examples/profile-bits.csv`), and **783 `coverage.py` rows**.
2. **32-byte owned records and stateful MIPS decoding.** Added `mips::Inst` (`va_mips_inst`, `va_mips_header`, `va_mips_select`, `va_mips_decode`, `va_mips_decode_state`, `va_mips_inst_*`) carrying delay-slot state (`a`, `b`) through `CompactDecoder::decode_inst_state`, and `power::Inst` (`va_power_inst`, `va_power_header`, `va_power_select`, `va_power_decode`, `va_power_inst_*`). C `va_exact` and byte-free Power metadata queries validate via round-trip `power::encode`/`decode`/`exact` without requiring the caller to maintain `va_instruction.mnemonic`.
3. **MIPS and Power detail APIs.** Activated all standard/microMIPS/MIPS16/MIPS16e2/FP/FCSR/bank queries and constructors and all Power integer/FP/vector/branch/ALU/extended/system/SPR/VLE/atomic/MMA queries and constructors across C, C++17 (`varcha.hpp`), and Python (`_mips.py`, `_power.py`), with 11 MIPS/Power Python test modules. `bindings/c/wip/` and `consumers/wip/` are merged and removed.
