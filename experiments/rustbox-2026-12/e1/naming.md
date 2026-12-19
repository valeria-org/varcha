<a id="naming-proposal-awaiting-approval"></a>

## Naming decisions, 14 December 2026

The rustdoc pass flagged these names and a proposal was drafted on 14 December. Claude took the decisions the same day under the user's free hand ([STATUS.md](STATUS.md#decided-on-14-december-2026)): the proposal is accepted as recommended, D2 and D10 land with the renames, and group G was reviewed by one rule. A name that shadows a prelude item, or that collides with a crate-root item under a glob import that the docs or tests use, changes before the freeze. A name that its module qualifies stays.

**What changed.** Fifteen rows renamed or changed names: A1, A4, B1, C3, D1, D4, D5, D7, D8, E1, E2, E3, F1, F2 and F3. D2 added methods, D10 made two methods `const`, and G4 renamed one variant. Seven rows kept their names: A2, A3, C1, C2, D3, D6 and D9. Each group landed as one mechanical commit that builds and passes the tests.

**What stayed fixed.** No rename changed a form ID, a `FORMS.psv` row, a mnemonic, a profile bit position or a record layout, and formatted text is unchanged. Two ledger cells follow the decisions: the [SDK feature ledger](consumers/examples/profile-bits.csv) labels its columns with the profile words, so `x86.extensions_hi` and `a64.extensions_hi` became `x86.extensions_1` and `a64.extensions_1`, and bit 10 of `a64.options` is named `sha256` (E1). Every bit keeps its position.

**ABI 6.** A4 and F2 rename C fields and a C function, so `VA_ABI_VERSION` is 6 and the C++ header and the Python package follow. The header still declares 302 functions and 119 records with 919 fields, checked against the Rust definitions and the compiler layouts. Nothing was published under ABI 5 with these names, so the change costs nothing outside this repository.

**How the renames were applied.** Uses in compiled code were rewritten from the compiler's own reports: methods and constants were kept for one build as `#[deprecated]` aliases and every reported use was rewritten, and renamed fields were followed through the compiler's field errors. The Cargo workspace, the benchmark workspaces and the fuzzer were rebuilt this way. The dormant `wip-*` code compiles in no configuration, so it was renamed by text and is unchecked. The paired revision harnesses in `benchmarks/comparison` keep the old names on the archived side, which builds a tree from before the rename.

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
| F1 | Renamed | Each feature accessor is named after the profile word it is tested against and returns the bits that must all be set there. A64: `feature()` → `options()` on `atomic::Form`, `branch64::Form`, `crypto::Op`, `integer::Form`, `mte::Op`, `pauth::forms::Form` and `simd::mixed::Form`; `option()` → `options()` on `mops::Form` and `system::forms::Form`; `extension()` → `extensions()` on `load::Op`, `mops::Form`, `ordered::Form`, `simd::mixed::Form` and `system::forms::Form`. x86: `extension()` → `extensions()` on `D3NowOp` and `PadLockOp`, `extension()` → `extensions_1()` on `CyrixOp`, `HistoricalOp` and `MsrOp`, and `AceOp::extension_2()` → `extensions_2()`. `system::operation::Operation::option()`, the barrier option text, is unrelated and stays. Rust-only: C `va_arm_mops_form { option, extension }` and the x86 `va_x86_padlock_info.extension` and `va_x86_d3now_info.extension` keep their names. |
| F2 | Renamed | A64 fields holding `Profile::options` bits: `feature` → `options` in `atomic::Info`, `pauth::Info`, `simd::FpControls`, `simd::Saturation`, `simd::scalar::Status`, `sme::Info`, `sme::outer::Form`, `sve::Info` and `sve::fp::Description`; `streaming_feature` → `streaming_options` in `sve::Info` and `sve::fp::Description`; `FpControls::extension` → `extensions`. The C mirrors in 16 `va_arm_*` records and the Python records follow. |
| F3 | Renamed | `name()` → `mnemonic()` where it returns an assembler mnemonic: 16 A64 types (`branch64::Form`, `crypto::Op`, `integer::Form`, `lsui::Form`, `mops::Form`, `mte::Op`, `ordered::Form`, `pauth::forms::Form`, `simd::mixed::Operation` and `Form`, `sme::array::Arithmetic`, `sme::tiles::Form`, `sme::transfer::Transfer`, `sve::predicated::Arithmetic`, `system::forms::Form`, `system::operation::Operation`) and 12 x86 types (`AceOp`, `AmxOp`, `CyrixOp`, `DescriptorOp`, `Fixed01`, `HistoricalOp`, `KeyLockerOp`, `MaskOp`, `MpxOp`, `MsrOp`, `StateOp`, `SystemOp`). `name()` stays for ledger names, `Generation::name`, `system::Register::name(read)` and `VectorMnemonic::name`. C records keep their `va_name name` fields. |

### G. Names reviewed with the decisions

| Row | Decision | Old → new, or the reason to keep |
|---|---|---|
| G1 | Kept | `arm::simd::Effects` and `arm::load::Effects` beside `varcha_core::Effects`. No doc or test globs `simd::*` or `load::*` together with `varcha_core::*` or `varcha::*`. The two load tests glob `varcha_arm::{load::*, *}`, and the backend root has no `Effects`. Everywhere else the module qualifies the name, as in `simd::Effects` and in `simd::scalar::Info`, which holds a `simd::Effects` and a `varcha_core::Effects`. |
| G2 | Kept | The five `Shape` enums, the two `Arithmetic` enums and `Form` in many modules. Each is qualified by its module, and no doc or test globs two of those modules together. |
| G3 | Kept | `simd::Op::from_code`, `sve::Op::from_code` and `sme::Op::from_code` stay unchecked `const` constructors beside the catalogs' checked `from_code`, which return `Option`. The return type differs, so a caller that expects a check gets a type error, not a silent accept. These `Op` values are identities that assembly validates together with the operands, feature gates and arrangement, and an invalid code is rejected there with an error. A checked form would have to decode and could not stay `const`. |
| G4 | Renamed | `simd::scalar::FpcrRead::None` → `FpcrRead::Never`, beside `Conditional` and `Always`. Under a glob of its variants, `None` shadowed `Option::None`; `sve::fpstatus` already imported it as `None as Never`. C `VA_ARM_FPCR_NONE` and Python `ArmFpcrRead.NONE` shadow nothing and stay. |
| G5 | Kept | The three selector shapes in x86 (mnemonic enums such as `Simd38`, operation enums such as `Bf16::Add`, constant structs such as `Simd0f::MOVLPS`) and the `SatCvtDs` variants that drop `Cvtt`, as in `Ps2Dqs`. Each variant is qualified by its enum, which names the family, so nothing shadows or collides. Unifying the shapes is an API redesign rather than a rename and is left for 0.2. |
| G6 | Kept | `BsrAccess::ReadGroups { a, b }` and `AceScale { a, b }`: A and B are the ACE specification's names for the two source matrices whose scale groups these select, and each field's rustdoc says so. `AceMxcsr { read, written }` keeps the names that `Effects` uses for the same meaning, bits read and bits that may be written, as A2 keeps them. |

**Noticed while applying G4's rule, not changed.** Other public enums also have a variant that shadows a prelude item under a glob of their variants: `Operand::None` and `Syntax::Default` in `varcha-core`, `None` in `arm::audit::Coverage`, `arm::mte::{Tags, Block, DataWrite}`, `arm::sme::Orientation`, `arm::sve::{Policy, Address, Extend}`, x86 `effects::audit::Coverage` and `MandatoryPrefix`, `Default` in x86 `MemorySize`, and `Copy` in `arm::mops::Operation`. They were not in the reviewed list, `Operand::None` and `Syntax::Default` have C and Python mirrors, and renaming them is a separate decision.

