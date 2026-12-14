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
| Rustdoc on every public item, with `#![warn(missing_docs)]` enforced in the facade and both backends | Done on 14 December. Every public item of `varcha-core`, `varcha-layout`, `varcha`, `varcha-x86` and `varcha-arm` has rustdoc, and all five crates set `#![warn(missing_docs)]`, so `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps` fail on an undocumented item. The first count found 640 items in `varcha-x86`, 353 in `varcha-arm`, 69 in `varcha` and 56 in `varcha-layout`. When the last pass began, the facade, layout and 241 of the x86 items had been documented, and the lint reported 399 in `varcha-x86` and 353 in `varcha-arm` with `--all-features`, which reaches every item. The last pass documented all 752 from the code and the backend pages. It changed only doc comments, apart from splitting five one-line struct variants so that their fields can carry docs. Links that named a feature-gated item from ungated docs are now plain text, so the docs also build with `-D warnings` for each backend feature on its own and for the facade with one target or none. A first pass found no public item that nothing outside its crate uses, so nothing was made private. Runnable crate examples cover decoding, formatting, editing and encoding, record streams, relocation and the assembler in each crate. |
| Review names across the stream APIs and remove redundant entry points | Reviewed on 14 December, names kept. Free visitors are named by what they deliver: `visit` for complete instructions, then `visit_summaries`, `visit_compact` and `visit_records`. Streams use the same nouns: `Decoder` and `CompactStream` offer `try_decode`, `try_summary`, `try_record` and `try_snapshot` where they apply. `NativeDecoder::visit` dispatches on the target at run time, while `visit_compact` takes a decoder type chosen at compile time, so neither duplicates the other. |
| Decide whether the inactive `wip-*` match arms in shared files stay | Decided on 14 December: they stay. The 378 arms name no Cargo feature, so they compile to nothing in every configuration, including `--all-features`. `unexpected_cfgs` lists their names, so a misspelt `cfg` still warns. They add no public item: `Target` omits IDs 3–9. Removing them would edit most shared layout files without changing any build. |
| Review the names the rustdoc pass flagged, before the freeze | Proposal drafted on 14 December, awaiting the user's decision. See the [naming proposal](#naming-proposal-awaiting-approval): 15 renames or changes before the freeze, 7 names kept and 2 changes that break no caller and can follow it. Nothing is renamed yet. |
| A semver and form-ID stability policy | Done. See [Stability](#stability) below. Each backend's `tests/form_identity.rs` enforces the form-ID locks. |

## Naming proposal, awaiting approval

Drafted on 14 December for the names that the rustdoc pass flagged. Nothing is renamed. Each group, and each row within it, can be approved or rejected on its own.

**Counts.** "Uses" counts references in the Cargo workspace across all targets and all features, including the defining crate and its tests. Each item was marked `#[deprecated]` in a scratch copy and the compiler's warnings were counted. Code outside the workspace (benchmarks, consumers, fuzz and tools) and the dormant `wip-*` code were searched with grep and are named where they have uses. "Rust-only" means that no C, C++ or Python name changes.

**What stays fixed.** No proposal changes a form ID, a `FORMS.psv` row, a ledger, a mnemonic, a profile bit position or a layout. The feature names in the facade's discovery tables also stay, except `sha2` in E1. Renaming a C field or function keeps the layout but changes the header, so under the [stability rules](#stability) it raises `VA_ABI_VERSION` to 6, and the C++ header and the Python package follow. Only A4 and F2 do that. They should land together, and since nothing is published, ABI 6 costs nothing outside this repository.

**When.** Most x86 rows edit files that the decoder owners are changing after the fuzzing campaign. Each approved group should land as one mechanical commit after those fixes have merged.

**Summary.** Rename or change before the freeze: A1, A4, B1, C3, D1, D4, D5, D7, D8, E1, E2, E3, F1, F2 and F3. Keep: A2, A3, C1, C2, D3, D6 and D9. Two rows are not breaking and can follow the freeze: D2 adds methods and D10 adds `const`.

### A. Shared types in `varcha-core`

| Row | Current | Proposal | Reason | Touches | Recommendation |
|---|---|---|---|---|---|
| A1 | `Instruction::rflags()` | `Instruction::effects()` | It returns the whole `Effects` record on every target, not RFLAGS. Its siblings `code()` and `mnemonic()` are named after the field they copy. | No caller besides its definition. Rust-only: C reads `va_instruction.effects`. | Rename. |
| A2 | `Effects` flag masks `read` and `written` beside operand masks `reads` and `writes` | Keep | The pairs have different types, `u32` flag bits and `u8` operand slots, so most mix-ups fail to compile, and each field's rustdoc states its unit. Any rename, such as `operands_read`, would be the largest change in this list. | `read` 124, `written` 255, `reads` 355 and `writes` 273 uses in 172 files of both backends. About 100 more in benchmarks, consumers and tools and about 290 in dormant backends. C `va_effects` and Python `Effects` mirror all four names, so a rename would need ABI 6. | Keep. |
| A3 | `State { a, b }` | Keep | The words are target-defined. The dormant A32/T32 code keeps the IT state in `a` and the VPT state in `b`, the dormant MIPS code keeps a delay slot, and the active backends keep no state. A descriptive name would fit one target only. | `a` 20 and `b` 19 uses. C `va_cursor { ip, a, b, position }` and the Python `Cursor` mirror them. | Keep. |
| A4 | `Profile::extensions_hi` and `with_extensions_hi`, beside `extensions_2` | `extensions_1` and `with_extensions_1`; `extensions_2` keeps its name | `_hi` reads as the upper half of a 128-bit `extensions`, but the word is independent. Numbered words read in order: `extensions`, `extensions_1`, `extensions_2`. | 183 field and 164 `with_` uses in 114 files, mostly x86, and the x86 constants `DEFAULT_EXTENSIONS_HI` and `EXTENSION_HI_MASK`. About 70 more in benchmarks, 3 in fuzz and tools and about 135 in dormant code. C `va_profile.extensions_hi` and `va_extension_hi_at`, C++ `extension_hi_bit`, and Python `profile_extensions_hi` and its `va_profile` mirror: ABI 6. | Rename, with F2 in the ABI 6 change. |

### B. Facade

| Row | Current | Proposal | Reason | Touches | Recommendation |
|---|---|---|---|---|---|
| B1 | `varcha::Display(&i, syntax)` | `varcha::InstructionText(&i, syntax)` | 28 facade test files, five benchmarks and the freestanding consumer `use varcha::*`. In such a module `impl Display for T` and `T: Display` name the struct, not the `core::fmt` trait, and a second glob of `core::fmt::*` makes the name ambiguous. x86 already names its OpCodeInfo display adapters `InstructionString` and `OpCodeString`. | 8 uses (4 in the facade, 4 in its tests and examples) and the README example. Rust-only: C formats through `va_format`. | Rename. |

### C. x86 profile and feature names

| Row | Current | Proposal | Reason | Touches | Recommendation |
|---|---|---|---|---|---|
| C1 | `SHA` and `SM3` in `Profile::options`; `SHA512` and `SM4` in `Profile::extensions` | Keep the names and the bits | The options word is full: `AMD_BRANCHES` is bit 63, so later features went to `extensions`. Moving bits would change raw profile words that C callers and the processor masks in `PROCESSORS.md` use, without changing a name. Each constant's rustdoc names its word. The risk remains that a bit in the wrong word silently selects another feature: `SHA512` in `options` is bit 29, `SHA`. The A64 convention, extension bits in a module of their own (`arm::ext`), would show the word at each call site as `x86::ext`, but it touches 399 uses in 44 files. | `SHA` 10, `SM3` 8, `SHA512` 6 and `SM4` 8 uses. The discovery names `sha`, `sm3`, `sha512` and `sm4` are unchanged. | Keep. Revisit `x86::ext` for 0.2. |
| C2 | `CLFSH` beside `CLFLUSHOPT` | Keep | Profile constants follow CPUID flag names, as `CX8`, `CX16`, `FXSR` and `SEP` do. CLFSH is CPUID.01H:EDX[19], which enumerates CLFLUSH. CLFLUSHOPT is both a flag and a mnemonic. | 6 and 7 uses. Discovery names `clfsh` and `clflushopt`. | Keep. |
| C3 | `CpuProfile` | `CpuModel` | It selects a measured processor model for flag refinements: five libLISA observers and one local Coffee Lake measurement. Beside `Profile`, the feature configuration, and `Processor`, a vendor preset that builds a `Profile`, the name suggests a third kind of profile. | 313 uses, counting variant paths: x86 95, its tests 194, the C binding 16 and facade tests 8. 2 in benchmarks. C `va_x86_cpu` and Python `X86CPU` are unchanged. | Rename. |

### D. x86 registers and selector types

PARITY.md records the typed selector enums as Rust-only: the bindings name the same forms by mnemonic and form ID. Rows D3 to D6 therefore change no binding.

| Row | Current | Proposal | Reason | Touches | Recommendation |
|---|---|---|---|---|---|
| D1 | `Register::high8(index)` beside `Register::high_byte()` | Keep `high8`; rename `high_byte()` to `is_high8()` | Constructors are named after the class (`st`, `mm`, `xmm`, `opmask`, `tmm`, `high8`), and class tests are `is_` and that name (`is_st`, `is_mm`, `is_opmask`, `is_tmm`, `is_bnd`, `is_segment`). `high_byte()` follows neither. | 12 uses, 1 in the C binding, and 3 in benchmarks. C `va_x86_high8` and the `va_x86_register.high_byte` field are unchanged. | Rename. |
| D2 | No `is_xmm`, `is_ymm` or `is_zmm` | Add `is_xmm()`, `is_ymm()` and `is_zmm()` | Completes the class tests. Callers now compare `bits()` and ID ranges. | Additive. No binding change: `va_x86_register_query` reports the class. | Add. It can follow the freeze. |
| D3 | `Simd3a::Pcmpestrm64` and `Pcmpestri64` | Keep | The W1 forms share the mnemonic of the W0 forms and take their lengths from RAX and RDX. iced names them the same way (`Pcmpestrm64_xmm_xmmm128_imm8`). | 5 uses. | Keep. |
| D4 | `EvexCompare::{Eq8, Eq16, Eq32, Gt8, Gt16, Gt32}` | `Pcmpeqb`, `Pcmpeqw`, `Pcmpeqd`, `Pcmpgtb`, `Pcmpgtw`, `Pcmpgtd` | The other selector enums name variants after the mnemonic without its V: `Simd3a::Permq` for VPERMQ, `MmxOp::Pcmpeqb`, `Packed::Paddb`. | 9 uses. | Rename. |
| D5 | `Packed::{AddPs, …}` (14 variants), `EvexMove::{MovUps, MovDqa32, …}` (12) and `ScalarFp::{AddSs, …}` (18) | `Addps`, `Movups`, `Movdqa32`, `Addss` and so on | These three enums split the mnemonic into words, while `Packed` itself spells `Paddb` and `Pxor` as one word, as do `Fp16::Addph`, `MmxOp::Paddb` and `Simd38::Sha256rnds2`. Parametrized families such as `Fp16::FmaPh(op, order)` keep their split, since they name a family and a shape. | 61 uses: 52 in x86, 9 in its tests. | Rename. |
| D6 | `D3NowOp::Pfrsqit1` | Keep | PFRSQIT1 is AMD's mnemonic, the first iteration step of the reciprocal square root, not a misspelling. iced uses `Pfrsqit1_mm_mmm64`. | 1 use. | Keep. |
| D7 | `OpFlags::LOCK` to `OpFlags::ZU`, 16 associated constants of type `u32`, and `OpFlags::contains(self, u32)` | Keep the names. Make the constants `OpFlags` values, make `contains` take an `OpFlags`, and add `BitOr` | `OpFlags::LOCK \| OpFlags::MASK` is a `u32` today and `flags == OpFlags::LOCK` does not compile. Typed constants let the newtype carry its meaning, and the raw bits stay in `.0`. | A type change, not a rename: 34 constant and 12 `contains` uses in x86 and its tests, and 29 in benchmarks. C `VA_X86_OP_*` is unchanged. | Change before the freeze, because the constants change type. |
| D8 | `cpuid::Test` and `cpuid::Register` | `cpuid::CpuidTest` and `cpuid::CpuidRegister` | `cpuid::Register`, the EAX to EDX output, has the name of `x86::Register`, and the tests glob-import `cpuid::Register::*` next to the crate root. `Test` says nothing outside its module. The new names are the C names without their prefix (`va_x86_cpuid_test`, `va_x86_cpuid_register`), and the C binding already calls its record `CpuidTest`. | `Test` has 42 mentions and `Register` 13, all in x86 and its tests, and `Register` 3 more in fuzz. The variant names `Eax` to `Edx` stay. No C change. | Rename. |
| D9 | `Exception` | Keep | It is the SDM's term for #UD and #GP, and no other public `Exception` exists in the workspace. | 70 uses, mostly tests. | Keep. |
| D10 | `VectorForm::opcode_map()` and `KncForm::opcode_map()` are not `const` | Keep the name; make both `const fn` | Their siblings `opcode`, `pp`, `w` and `is_mvex` are `const`, and the helpers behind them, `forms::key` and `knc::map`, are integer matches that can be `const` too. | 15 uses, unaffected. Adding `const` breaks no caller. | Change. It can follow the freeze. |

### E. A64 names

| Row | Current | Proposal | Reason | Touches | Recommendation |
|---|---|---|---|---|---|
| E1 | `SHA2`, the option bit for FEAT_SHA256, and its discovery name `sha2` | `SHA256` and `sha256` | The other A64 option constants are named after their FEAT_ feature: `SHA1`, `SHA512`, `SHA3`, `SM3`, `SM4`, `LSE`, `PAUTH_LR`. `SHA2` follows Linux's HWCAP_SHA2 instead, and LLVM's `sha2` also enables FEAT_SHA1, so the name suggests more than the bit covers. | 5 uses, 1 in the facade's discovery table. C (`va_option_at`), C++ and Python callers that look up `sha2` by name would need `sha256`; no caller in this repository does. Not an ABI record change. | Rename. |
| E2 | Root constants `C`, `V`, `Z` and `N`, the flag bits of the effects masks | `CF`, `VF`, `ZF` and `NF`; `NZCV` keeps its name | Under `use varcha_arm::*`, a single capital letter in a pattern, such as a `match` arm `N`, compares against the constant instead of binding a name. x86 names the same masks `CF`, `ZF`, `SF` and `OF`. | 221 uses in 27 files: 66 in `varcha-arm`, 155 in its tests. Rust-only: the C header describes the NZCV nibble in comments. | Rename. |
| E3 | `system::FLAGS` | `system::NZCV` | Its siblings use the architectural register names `FPCR`, `FPSR`, `RNDR` and `TPIDR_EL0`, and Arm names this register NZCV. A glob of both `varcha_arm::*` and `system::*` makes `NZCV` ambiguous with the root mask, which Rust reports at the use. | 3 uses. `system.rs` must then name the root mask `crate::NZCV`. | Rename. |

### F. Accessor conventions in both backends

| Row | Current | Proposal | Reason | Touches | Recommendation |
|---|---|---|---|---|---|
| F1 | Feature accessors. A64: `feature()` on 7 types and `option()` on 2 (`mops::Form`, `system::forms::Form`) return `Profile::options` bits; `extension()` on 5 types and `rcw::Form::extensions()` return `Profile::extensions` bits. x86: `extension()` returns an `extensions` bit on `D3NowOp` and `PadLockOp` but an `extensions_hi` bit on `CyrixOp`, `HistoricalOp` and `MsrOp`; `AmxOp` and `KeyLockerOp` use `extensions()`, and `AceOp` uses `extension_2()`. | Name each accessor after the profile word it is tested against: `options()`, `extensions()`, `extensions_hi()` (`extensions_1()` with A4) and `extensions_2()`. Each returns the bits that must all be set in that word, or zero. | The x86 `extension()` is a correctness risk: the same name must be tested against two different words. A64 has three names for the options word. `x86::Processor` already uses the field names `options`, `extensions` and `extensions_hi`. | A64 `feature()` 69 uses, `option()` 8, `extension()` 36 and `extensions()` 6. x86 `extension()` 37, 26 of them on the `extensions_hi` types, and `extension_2()` 3. 2 in fuzz. Rust-only. `system::operation::Operation::option()`, which returns the barrier option text, is unrelated and stays. | Rename. |
| F2 | Feature fields. A64 `feature` and `streaming_feature` hold `Profile::options` bits in 11 fields of the `atomic`, `pauth`, `simd`, `sve` and `sme` records, beside `extensions`, `streaming_extensions` and `FpControls::extension` | `options` and `streaming_options`; `FpControls::extensions` | The same rule as F1. | 110 uses of the `feature` fields and 1 of `FpControls::extension`. C mirrors `feature` in about 16 `va_arm_*` records, and Python in 17 structures with 72 attribute uses: ABI 6. | Rename, with A4 in the ABI 6 change. |
| F3 | Mnemonic accessors. `name()` on 16 A64 types (`branch64::Form`, `crypto::Op`, `integer::Form`, `lsui::Form`, `mops::Form`, `mte::Op`, `ordered::Form`, `pauth::forms::Form`, `simd::mixed::Operation` and `Form`, `sme::array::Arithmetic`, `sme::tiles::Form`, `sme::transfer::Transfer`, `sve::predicated::Arithmetic`, `system::forms::Form`, `system::operation::Operation`) and 12 x86 types (`AceOp`, `AmxOp`, `CyrixOp`, `DescriptorOp`, `Fixed01`, `HistoricalOp`, `KeyLockerOp`, `MaskOp`, `MpxOp`, `MsrOp`, `StateOp`, `SystemOp`) | `mnemonic()` for every accessor that returns an assembler mnemonic; `name()` only for other names | `Instruction`, both `Inst` records and compact views, `Avx10Aux`, `KncForm`, `VectorForm`, `VectorCandidate`, `apple::AmxOp`, `fpatomic::Form` and `rcw::Form` already use `mnemonic()`, and `sve::fp::Description` and `sme::outer::Form` have a `mnemonic` field. `name()` stays for ledger names (`audit::Source`, `Gap`, `Category`), `Generation::name`, the system register spelling `system::Register::name(read)` and `VectorMnemonic::name`, the name of a mnemonic value. The `named(text)` lookups stay. | A64 80 uses and x86 53, 20 of them in the C binding. C records keep their `va_name name` fields, so C, C++ and Python are unchanged. | Rename. |

### G. Also noticed, not yet assessed

The rustdoc pass met these names as well. They are listed for a later review and have no recommendation yet.

- `arm::simd::Effects` and `arm::load::Effects`, register masks, share the name of `varcha_core::Effects`. `simd::scalar::Info` holds one of each.
- Several types differ only by module: five `Shape` enums (`sve::perm`, `sve::mem`, `sve::predicated`, `sme::array`, `sme::tiles`), two `Arithmetic` enums and `Form` in many modules. A glob import of two such modules makes the names ambiguous.
- `sve::Op::from_code` and `sme::Op::from_code` are unchecked `const` constructors, while each catalog's `from_code` checks the word and returns an `Option`.
- `simd::scalar::FpcrRead::None` shadows `Option::None` under a glob import of its variants.
- x86 selectors come in three shapes: enums named after mnemonics (`Simd38`, `MmxOp`), enums of operations whose type is chosen elsewhere (`Bf16::Add`), and structs of constants (`Simd0f::MOVLPS`, `Xop::VPROTB`). `SatCvtDs` variants drop the `Cvtt` of their mnemonics, as in `Ps2Dqs`.
- `BsrAccess::ReadGroups { a, b }` and `AceScale { a, b }` use the terse field names of `State`, and `AceMxcsr { read, written }` reuses the flag-mask names of `Effects`.

## Stability

These rules apply from the 0.1.0 release.

**Rust versions.** All crates share one version and follow Cargo's rules for 0.x releases. A 0.1.x release adds items and fixes bugs; anything that breaks a caller waits for 0.2. Exhaustive public enums gain variants only in a minor release: `Error`, `Operand`, `Flow`, `Syntax`, `Statement`, `BranchPolicy`, `Expansion`, `TokenKind`, `Role`, `ReferenceKind`, `Radix`, `x86::OpKind` and `x86::Condition`. `Target`, `NativeDecoder`, `NativeView` and `NativeRecord` are `#[non_exhaustive]` and can gain variants in a patch release, so a new backend does not break callers. The minimum supported Rust version is 1.97. Rust 1.88 fails to build the product crates, and 1.97.1 is the oldest installed toolchain that builds them.

**Form IDs.** A published form ID keeps its meaning in every later release and is never reused. New forms take new IDs. Form IDs are built from encoding fields, not table positions, so adding a form cannot renumber others. [`backends/x86/FORMS.psv`](backends/x86/FORMS.psv) locks 17,417 x86 IDs: 4,598, 4,597 and 8,222 in 16-, 32- and 64-bit mode, each with the first dialect profile that has it and its mnemonic. [`backends/arm/FORMS.psv`](backends/arm/FORMS.psv) locks 7,648 A64 IDs, each with a representative word and its mnemonic. Rows may be appended and never changed or removed. `tests/form_identity.rs` in each backend resolves every row again. The x86 release-mode walk and the A64 effects ledger report forms that are not locked yet. Set `VARCHA_LOCK_APPEND` to append them. A form that becomes unavailable or reserved keeps its row.

**Decoded results.** A 0.1.x release changes decoded lengths, form IDs, operands or availability only to correct them against the independent references, and lists each change with its evidence. Formatted text is checked by reassembly, but its exact spelling is not frozen. Formatting options select the stable conventions.

**Records.** `x86::Inst`, `arm::Inst`, `Snapshot` and the C records `va_x86_inst` and `va_arm_inst` are in-memory values, not a storage format. Their layout, including the output of `arm::Inst::to_bits`, can change in any release. To keep an instruction, store its bytes, profile and address.

**C, C++ and Python.** Callers check `va_version() == VA_ABI_VERSION` before using the library, so a header always pairs with the library it came with. The ABI version, now 6, increases whenever a function, record or enum value changes or disappears. A 0.1.x release only adds exports and keeps the version. [`tools/verify.py`](tools/verify.py) runs [`check_rust_abi.py`](tools/check_rust_abi.py), which compares the header with the Rust definitions. [`check_native_abi.py`](tools/check_native_abi.py) separately compares the layouts a C compiler gives the header with the library's. The C++ header and the Python package follow the C ABI version they load.
