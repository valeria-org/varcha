# Rust and binding parity

This page tracks gate E2 in the [release ledger](../STATUS.md). It lists the public capabilities of the Rust facade (`varcha`), all 10 active targets (`x86`, `arm`, `mips`, `power`, `evm`, `lua`, `cpython`, `wasm`, `cil`, `riscv`) and the shared layout crate, and records whether the C ABI, the C++17 header and the Python package expose each one. The [binding guide](README.md) describes the calls. Rows group related functions. Enumeration variants and per-family typed constructors are one row each.

Audited on 14 December 2026 against the tree after the A64 B2 and B3 merge, with subsequent additions through ABI 10 on 22 December 2026 (all 10 active targets `1..=10`). The C ABI now has **634 functions, 244 records and 1,799 fields** (up from 549/218/1,584 in ABI 9, 390/152/1,170 at the start of ABI 8, and 304/119/920 in ABI 7). All of them are in the header, in [check_rust_abi.py](../tools/check_rust_abi.py) and in [check_native_abi.py](../tools/check_native_abi.py). C++17 wraps every C function except `va_layout`, `va_x86_padlock_query` and `va_x86_processor_at`, which have wrapped successors (`va_layout_ex`, `_query_for`, `_at_mode`). Python loads every export.

Legend: **Yes** is a direct binding. **C** in the C++ column means the raw C function is the C++ interface. **Partial** names what is missing. **No** is a gap. **Rust-only** gives the reason. Zero dormant targets remain in [WIP.md](../WIP.md). In ABI 10 (22 December 2026), MIPS and Power were promoted to active targets across C (**634 functions, 244 records, 1,799 fields**), C++17 (`varcha.hpp`), and Python (`_mips.py`, `_power.py`), adding 32-byte `va_mips_inst` / `va_power_inst`, `va_mips_decode_state`, `va_mips_select` / `va_power_select`, standard/microMIPS/MIPS16/MIPS16e2/FP/FCSR/bank APIs, and Power integer/FP/vector/branch/ALU/extended/system/SPR/VLE/atomic/MMA APIs, verified against 890 shared parity rows (`consumers/examples/parity.psv`), 2,560 profile-bit positions across 40 feature-word columns (`consumers/examples/profile-bits.csv`), and 783 `coverage.py` rows. Earlier, in ABI 9 (22 December 2026), EVM, Lua/LuaJIT, CPython, WebAssembly, and RISC-V were promoted to active targets across C (**549 functions, 218 records, 1,584 fields**), C++17 (`varcha.hpp`), and Python (`_evm.py`, `_lua.py`, `_cpython.py`, `_wasm.py`, `_riscv.py`), verified against 773 shared parity rows (`consumers/examples/parity.psv`), 2,048 profile-bit positions (`consumers/examples/profile-bits.csv`), and 696 `coverage.py` rows.

## Summary

The 140-row table below covers the core x86 and A64 capability matrix from the initial audit. Parity across the promoted backends (MIPS, Power, EVM, Lua/LuaJIT, CPython, WebAssembly, CIL, RISC-V) and Arm32 is verified by **890** shared rows in [`consumers/examples/parity.psv`](../consumers/examples/parity.psv), **2,560** profile-bit positions in [`consumers/examples/profile-bits.csv`](../consumers/examples/profile-bits.csv), and the **634 / 244 / 1,799** ABI 10 checks (`check_rust_abi.py` and `check_native_abi.py`).

| Area | Rows | All three | Partial | Missing | Rust-only |
|---|---:|---:|---:|---:|---:|
| Profiles and processors | 10 | 9 | 0 | 0 | 1 |
| Decoding and streams | 9 | 7 | 0 | 0 | 2 |
| Records and scans | 11 | 9 | 0 | 0 | 2 |
| Formatting | 8 | 4 | 0 | 0 | 4 |
| Encoding and exact construction | 6 | 6 | 0 | 0 | 0 |
| x86 selection and construction | 13 | 12 | 0 | 0 | 1 |
| x86 per-form metadata | 6 | 6 | 0 | 0 | 0 |
| Layout and relocation | 14 | 12 | 0 | 0 | 2 |
| x86 effects and queries | 18 | 17 | 0 | 0 | 1 |
| A64 selection and catalogs | 32 | 31 | 0 | 0 | 1 |
| A64 effects and metadata | 13 | 13 | 0 | 0 | 0 |
| Total | 140 | 126 | 0 | 0 | 14 |

The eighth C1/C3 round, on 15 December 2026, added one row and one export: the x86 length scan, `x86::CompactDecoder::scan_lengths`, bound as `va_x86_scan_lengths`, `decoder::scan_x86_lengths` and `Decoder.scan_x86_lengths`. Before it the table had 139 rows: 125 bound in all three languages and 14 Rust-only, and the C ABI had 302 functions.

The A4 round added one Rust-only row: the x86 per-operand options provider, `OperandOptionsProvider` with `format_with_provider` and `render_with_provider`. It added no export. Before it the table had 138 rows: 125 bound in all three languages and 13 Rust-only.

On 21 December 2026 nine more additive CIL exports and two records expanded ABI 8 to **`405` functions, `155` records and `1,187` fields** (`va_cil_decode`, `va_cil_inst_{header,operands,mnemonic,expand,pack,format,encode}`, `va_cil_pe_verify_method`, with `va_cil_inst` and `va_cil_header`), wrapped in C++17 (`cil_inst`, `cil_header`, `decoder::decode_cil`, `cil::{header,operands,mnemonic,expand,pack,format,encode}`, `cil_pe::verify_method`) and Python (`CilInst`, `Decoder.decode_cil`, `Instruction.cil_pack`, `CilPeImage.verify_method`), and unlocked A32/T32/Thumb-16 on `va_arm_inst_expand`, `va_arm_inst_format` and `ArmInst.len`. Earlier on 21 December 2026 six additive CIL exports and one record expanded ABI 8 to **`396` functions, `153` records and `1,176` fields** (`va_cil_method_def`, `va_cil_parse_local_signature`, `va_cil_pe_methods`, `va_cil_pe_method_body`, `va_cil_pe_token_name`, `va_cil_pe_analyze_method`, `va_cil_analyze_stack_locals`), enabled `va_exact` and `va_check_item` on `VA_CIL`, and added `varcha::cil::assembler` / `varcha::cil_pe` / `cil::parse_local_signature` in C++17 and `CilAssembler` / `CilPeImage` / `CilMethodInfo` / `cil_parse_local_signature` in Python (plus optional `local_count` / `locals=` on `analyze_stack`). Earlier on 20 December 2026 ABI 8 promoted Arm A32/T32/Thumb-16 (`Target::Arm = 2`, modes 16 and 32) and CIL (`Target::Cil = 9`, 10 presets) across Rust, C (`390` functions, `152` records, `1,170` fields, including `va_arm_transfer_query`, `va_arm_table_target`, 12 `Cil*` records and 25 `va_cil_*` functions), C++17 (`varcha.hpp`), and Python (`_abi.py`, `_engine.py`, `_vmabi.py`, `Target.CIL = 9`). All 38 active presets (`5` x86 + `23` Arm + `10` CIL), 685 shared parity rows (`consumers/examples/parity.psv`) and 768 profile-bit positions (`consumers/examples/profile-bits.csv`) are checked across Rust, C, C++17 and Python (including `va_exact` and detached rendering on `VA_CIL`). Earlier on 20 December 2026 Varcha 0.2.0 / ABI 7 replaced `VA_ARM_STREAMING_REQUIRES_FA64_OR_SME2P2` with `VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT`, shrank `va_arm_effect_gap` to 5 values (removing `SVE_FP_STATUS`, `SME_FP_STATUS` and `STREAMING_LEGALITY`, adding `UNCLASSIFIED`), removed `VA_X86_GAP_MXCSR_CLASS`, and added the Rust-only per-word feature modules `x86::{opt, ext, ext_1, ext_2}` and `arm::opt` (plus `arm::ext::DEFAULT`), `arm::encode_inst`, `arm_effects`, `NativeRecord` direct helpers, `X86InstText`/`ArmInstText`/`NativeRecordText`, and the additive export `va_arm_inst_pack` (`arm::pack`, `Instruction.arm_pack`; 304 functions total). Earlier, on 15 December 2026 the B2 and B3 round added `VA_A64_LITERAL_PAGE`, `VA_A64_LITERAL_IP0`, `VA_A64_LITERAL_IP1` and `VA_ARM_STREAMING_REQUIRES_FA64_OR_SME2P2` (superseded in 0.2.0), with their Python members. The function, record and field counts are unchanged. `va_arm_select_with` and `va_arm_select_arranged`, which the B3 row of the release ledger still listed as missing, have been bound in all three languages since the closing round.

The C5 printing round added one row and one export: `arm::format_inst`, bound as `va_arm_inst_format`, `arm::format` and `ArmInst.format`. Before it the table had 137 rows: 124 bound in all three languages and 13 Rust-only, and the C ABI had 301 functions.

A follow-up added four rows for the absolute references that the layout owner added after the closing round: the x86 address fields (`x86::AddressField`, `address_operand`, `set_address`, `address_span`), `Assembler::emit_reference`, references to absolute operands with the data addresses of moved code, and the `Engine` hooks behind them, which stay Rust-only. It added three exports and one record. Before it the table had 133 rows: 121 bound in all three languages and 12 Rust-only.

The closing round added eight rows for Rust APIs that appeared after the first audit: x86 processor generations and their models, `Mnemonic::of` and `Modifiers::of`, uses of packed x86 records, the x86 effects audit, MXCSR uses, A64 selection by arrangement and the scalable form index. Before it the table had 125 rows: 100 bound in all three languages, 8 partly, 5 not at all and 12 Rust-only. The earlier summary counted 124 and 99 because it missed one row of records and scans.

## Profiles and processors

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `default_profile`, `x86::DEFAULT`, `arm::A64` | `va_default` | `defaults` | `Profile.default` | |
| `check_profile` (facade, x86, arm) | `va_check_profile` | `check_profile` | `Profile.validate` | |
| `check_extensions` | – | – | – | Rust-only: `check_profile` performs the same checks. |
| `presets`, preset lookup | `va_preset_at` | `named_profile` | `presets`, `Profile.named` | C++ looks up by name. Enumerate with the raw C call. |
| `profile_options`, `profile_extensions`, `_1`, `_2` and the feature constants | `va_option_at`, `va_extension_at`, `va_extension_1_at`, `va_extension_2_at` | `option_bit`, `extension_bit`, `extension_1_bit`, `extension_2_bit` | `profile_options` and the three extension dictionaries | Feature bits are named at run time, not as header constants. |
| `x86::PROCESSORS`, `processor`, `Processor::profile(mode)` | `va_x86_processor_at_mode` | `x86_processor` | `x86_processors(mode)` | |
| `x86::PadLockModel::features` | `va_x86_padlock_features` | `x86::padlock_features` | `X86PadLockModel.features` | |
| `x86::Generation`, `generation`, `form_generation`, `profile_generation`, `NO_80186` to `NO_CPUID_FEATURES` | `va_x86_generation_query`, `va_x86_form_generation`, `va_x86_profile_generation`, `va_x86_generation_at`, `va_extension_2_at` | `instruction::x86_generation`, `x86_form_generation`, `x86_profile_generation`, `x86_generation_info` | `Instruction.x86_generation`, `x86_form_generation`, `x86_profile_generation`, `x86_generations`, `X86Generation` | Added in the closing round. The generation bits are named `no-80186` to `no-cpuid-features` in `extensions_2`. |
| `x86::GENERATION_MODELS`, `GenerationModel`, `generation_model` | `va_x86_generation_model_at` | `x86_generation_model` | `x86_generation_models(mode)` | Added in the closing round. A model that does not run at the mode returns `VA_PROFILE`. |
| ABI identity | `va_version`, `va_instruction_size` | `runtime_abi`, `compatible_abi` | `abi_version`, `instruction_size` | The Python loader also checks every export. |

## Decoding and streams

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `step`, `x86::decode`, `arm::decode` | `va_step` | `decoder::next` | `step`, `decode` | |
| `Decoder`, `Decoded`, `Checkpoint` | `va_step` and `va_batch` with `va_cursor` | `decoder` | `Decoder` | |
| `Decoder::batch` | `va_batch` | `decoder::batch` | `Decoder.batch` | |
| `visit_summaries`, `Summary`, `x86::decode_summary` | `va_scan` | `decoder::scan` | `Decoder.scan` | |
| `checkpoint_at`, `Decoder::seek`, `Fault` | `va_seek` | `decoder::seek` | `Decoder.seek` | |
| `diagnose`, `Diagnostic` | `va_diagnose` | `decoder::diagnose` | `diagnose`, `Decoder.diagnose` | |
| `Snapshot`, `Decoded::replay` | the record borrows its bytes | `instruction::replay` over an owned buffer | `Instruction.replay` | Added in the closing round. Replay returns `VA_CONTEXT` without source bytes or at another IP. |
| `visit` | – | – | – | Rust-only: a closure over borrowed views. `va_batch` returns the same records. |
| `NativeDecoder`, `NativeView`, `backend`, `Step` | – | – | – | Rust-only: runtime-dispatched borrowed views and a higher-ranked function pointer. The batch calls cover them. |

## Records and scans

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `x86::Inst` decode and header, operands, mnemonic | `va_x86_decode`, `va_x86_inst_header`, `va_x86_inst_operands`, `va_x86_inst_mnemonic` | `decoder::decode_x86`, `x86::header`, `x86::operands`, `x86::mnemonic` | `Decoder.decode_x86`, `X86Inst` | |
| `Inst::to_instruction`, `x86_effects` | `va_x86_inst_expand` | `x86::expand` | `X86Inst.expand` | The CL count of `x86_effects` stays unknown. Use `va_x86_details` for a known count. |
| `Inst::from_instruction` (x86, Arm and CIL) | `va_x86_inst_pack`, `va_arm_inst_pack`, `va_cil_inst_pack` | `x86::pack`, `arm::pack`, `cil::pack` | `Instruction.x86_pack`, `Instruction.arm_pack`, `Instruction.cil_pack` | `va_arm_inst_pack` added within ABI 7; `va_cil_inst_pack` added within ABI 8 (405 functions). Edit through the general record. |
| `usage_inst`, `usage_inst_with_stack` | `va_x86_inst_usage` | `x86::usage` | `X86Inst.usage` | Added in the closing round. Uses of a packed record without expanding the common integer and SSE move forms. `analyze_inst` is the effects path of `va_x86_inst_expand`. |
| `arm::Inst` decode, header, operands, mnemonic and expansion | `va_arm_decode`, `va_arm_inst_header`, `va_arm_inst_operands`, `va_arm_inst_mnemonic`, `va_arm_inst_expand` | `decoder::decode_arm`, `arm::header`, `arm::operands`, `arm::mnemonic`, `arm::expand` | `Decoder.decode_arm`, `ArmInst` | Covers A64, A32, T32 and Thumb-16 (`ArmInst.len` reports `2` or `4`). The C record holds `Inst::to_bits`. Words the library did not produce return `VA_INVALID`. `Inst::set_operand` stays Rust-only. |
| `cil::Inst` decode, header, operands, mnemonic, expand, format, encode and `PeImage::verify_method` | `va_cil_decode`, `va_cil_inst_header`, `va_cil_inst_operands`, `va_cil_inst_mnemonic`, `va_cil_inst_expand`, `va_cil_inst_format`, `va_cil_inst_encode`, `va_cil_pe_verify_method` | `decoder::decode_cil`, `cil::header`, `cil::operands`, `cil::mnemonic`, `cil::expand`, `cil::format`, `cil::encode`, `cil_pe::verify_method` | `Decoder.decode_cil`, `CilInst`, `CilPeImage.verify_method` | Added within ABI 8 (405 functions, 155 records, 1,187 fields). `va_cil_inst` holds `cil::Inst::to_bits`; forged words return `VA_INVALID`. `switch` returns `VA_UNSUPPORTED`. |
| `x86::form_name` | `va_x86_form_name` | `x86::form_name` | `x86_form_name` | Added in this audit. |
| `x86::decode_fields`, `Fields`, `Span` | `va_x86_scan_fields`, `va_x86_details` | `decoder::scan_x86_fields`, `instruction::x86_details` | `Decoder.scan_x86_fields`, `Instruction.x86_details` | |
| `x86::CompactDecoder::scan_lengths` | `va_x86_scan_lengths` | `decoder::scan_x86_lengths` | `Decoder.scan_x86_lengths` | Added in the eighth C1/C3 round. One length per instruction, as `va_scan` measures them, with its cursor and partial-result rules. In Rust a failure after some lengths is reported by the next call. |
| `x86::mnemonics`, `Mnemonic::named` | `va_x86_mnemonic_at` | `x86::mnemonic_at` | `x86_mnemonics` | |
| `visit_records`, `RecordReader` | – | – | – | Rust-only: a trait over generic readers. `va_x86_decode` is the concrete reader. |
| `CompactStream`, `visit_compact`, `CompactReader`, `CompactView`, `x86::CompactInstruction`, `arm::CompactInstruction` | – | – | – | Rust-only: borrowed views tied to the input and decoder. The scans and packed records cover them. |

## Formatting

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `format`, `format_into`, `format_owned`, `Syntax` | `va_format` | `instruction::format` | `Instruction.format` | |
| `render`, `render_owned`, `printing::Options`, `Formatted`, tokens and symbols | `va_render` | `instruction::render` | `Instruction.render` | The bindings take a sorted address table. A resolver that picks a name by reference kind is the `Resolver` callback, Rust-only below. On x86 and A64 the kind is a target or memory address, never a switch element, and each token reports its role and operand slot. |
| `arm::format_inst` | `va_arm_inst_format` | `arm::format` | `ArmInst.format` | Added with the C5 printing round. Lists an owned A64 record without expanding it; the text equals `format` of `Inst::to_instruction` under the same profile. |
| `x86::FormatOptions` and its enumerations, `format_with`, `format_inst`, `format_inst_with`, `InstFormatter`, `render_with` | `va_x86_format_options`, `va_x86_format_defaults`, `va_format_with`, `va_x86_inst_format_with`, `va_render_with` | `x86::format_options`, `x86::text`, `instruction::format_with`, `x86::format`, `instruction::render_with` | `X86FormatOptions`, `X86NumberBase`, `X86Immediates`, `X86MemorySize`, `Instruction.format_with`, `X86Inst.format`, `Instruction.render(x86=)` | Added with the second formatter round. The options struct is versioned by its leading size. `InstFormatter`'s per-form cache stays Rust-only, so each binding call rebuilds the mnemonic. `InstFormatter::format_bytes`, added in the sixth C4 round, is its form for a caller byte buffer, which `va_x86_inst_format_with` already writes through the `(out, cap, needed)` protocol. `render_with`, spans with explicit x86 options, was added in the closing round. |
| `x86::OperandOptionsProvider`, `OperandOptions`, `format_with_provider`, `render_with_provider` | – | – | – | Rust-only: a trait object or closure that the formatter calls back for each operand, iced's `FormatterOptionsProvider`. `va_x86_format_options` sets every one of these options for a whole listing. |
| `listing::tokens`, `Tokens`, `TokenKind` | – | – | – | Rust-only: lexical tokens are superseded by the semantic `va_token` spans. |
| `printing::Printer`, `Resolver`, `listing::InstructionText` | – | – | – | Rust-only: trait objects and `fmt::Display` adapters. |
| `listing::write_listing`, `with_symbols` | – | – | – | Rust-only: `std::io::Write` and closures. `va_render` covers the output. |

## Encoding and exact construction

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `encode` | `va_encode` | `instruction::encode` | `Instruction.encode` | |
| `x86::exact`, `arm::exact`, `cil::exact` | `va_exact` | `instruction::exact` | `Instruction.exact` | |
| `x86::from_code` | `va_exact` on a record with `code` and operands | `instruction(profile, code)` and `exact` | `Instruction.build(...).exact()` | |
| Edit and decode again | `va_encode` and `va_step` | `instruction::normalized` | `Instruction.normalized` | |
| `x86::shorten`, `x86::promote`, `x86::set_relative_ip_width` | `va_x86_shorten`, `va_x86_promote`, `va_x86_set_relative_ip_width` | `x86::shorten`, `x86::promote`, `x86::set_relative_ip_width` | `Instruction.x86_shorten`, `x86_promote`, `x86_set_relative_ip_width` | Added in this audit. |
| `x86::encode_fields` | `va_x86_encode_fields` | `instruction::x86_encode_fields` | `Instruction.x86_encode_fields` | Added in the closing round. The fields arrive in a `va_x86_field_summary` at position zero. |

## x86 selection and construction

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `x86::select`, `Mnemonic`, `Modifiers` | `va_x86_select`, `va_x86_select_flags` | `x86::select` | `x86_select`, `X86Modifiers` | `VA_X86_EVEX` follows the extended `Modifiers::EVEX`: it promotes any operation with an APX EVEX form. |
| `Mnemonic::of`, `Modifiers::of` | `va_x86_select_query` | `x86::select_query` | `x86_select_query` | Added in the closing round. Returns the selector name and flags that rebuild a decoded scalar record. |
| `construct.rs` builders: `alu`, `add`, `ccmp`, `ctest`, `mov`, `lea`, `nop`, `ret`, `jump`, `call`, `jcc`, `cmov`, `setcc`, the push and pop pairs, `jmpabs`, `cfcmov`, `cmov_ndd`, `setzu`, `xbegin`, `string`, `x87`, `segment_stack`, `far_call`, `far_jmp`, `far_indirect` | `va_x86_select` by mnemonic | `x86::select` | `x86_select` | One checked selector replaces the per-form builders. |
| `push_flags`, `pop_flags`, `retf`, `mov_moffs`, `reserved_nop` | `va_x86_push_flags`, `va_x86_pop_flags`, `va_x86_retf`, `va_x86_mov_moffs`, `va_x86_reserved_nop` | same names in `x86::` | `x86_push_flags`, `x86_pop_flags`, `x86_retf`, `x86_mov_moffs`, `x86_reserved_nop` | |
| `packed`, `evex_packed`, `evex_move`, `evex_compare`, `evex_scalar_fp`, `scalar_fp` | `va_x86_select_vector` | `x86::select_vector` | `x86_select_vector` | Reached by mnemonic and options. |
| Typed vector and system enums: `Simd0f`, `Simd38`, `Fma`, `Simd3a`, `Evex0f`, `Evex38`, `Bf16`, `Fp16`, `MmxOp`, `Avx10Aux`, `AvxConvert`, `Int4Convert`, `AvxInterleave`, `Bmm`, `SatCvtDs`, `Xop`, `MaskOp`, `Comx`, `MovZxc`, `AmxOp`, `MpxOp`, `MsrOp`, `SystemOp`, `StateOp`, `DescriptorOp`, `KeyLockerOp`, `D3NowOp`, `PadLockOp`, `AceOp` | `va_x86_select`, `va_x86_select_vector`, `va_x86_vector_make` | same | same | Rust-only as typed enums: the bindings use mnemonics and form IDs, which name the same forms. |
| `select_vector`, `VectorCandidate`, `VectorMnemonic`, `VectorOptions` | `va_x86_select_vector`, `va_x86_vector_candidates`, `va_x86_vector_lookup`, `va_x86_vector_options_query` | `x86::select_vector`, `vector_candidates`, `vector_lookup`, `vector_options_of` | `x86_select_vector`, `x86_vector_candidates`, `x86_vector_implicit_immediate`, `VectorOptions.of` | `VectorIndexStorage` is Rust-only scratch. The C library keeps its own index. |
| `VectorForm` (AVX10, ACE, AMX-AVX512), `evex_options`, `bfly_control`, `bsr_access`, `ace_*` | `va_x86_vector_at`, `va_x86_vector_query`, `va_x86_vector_make` | `x86::vector_at`, `vector_query`, `vector_make` | `x86_vector_forms`, `x86_vector_info`, `VectorForm.build` | |
| Knights Corner `KncForm`, `MvexOptions`, `select_knc` | `va_x86_knc_at`, `va_x86_knc_query`, `va_x86_knc_make`, `va_x86_select_knc` | `x86::knc_at`, `knc_query`, `knc_make`, `select_knc` | `x86_knc_forms`, `x86_knc_info`, `KncForm.build`, `x86_select_knc` | Selection by published name was added in the closing round. |
| `Register` constructors, `Register::bits`, `index`, `is_*`, `RegisterClass::of` | `va_x86_gpr`, `_high8`, `_st`, `_mm`, `_xmm`, `_ymm`, `_zmm`, `_opmask`, `_tmm`, `_cr`, `_dr`, `_tr`, `_bnd`, `_segment`, `_bsr0`, `va_x86_register_query` | same names in `x86::`, `x86::register_info` | `x86_gpr` and the other constructors, `x86_register_info` | The register query was added in the closing round. Each `is_*` predicate is a `VA_X86_CLASS_*` value. |
| `x86_asm::Assembler`, `emit_vector`, `emit_knc` | `va_item` arrays and `va_check_item` | `x86::assembler`, `emit_vector`, `emit_knc` | `X86Assembler`, `vector`, `knc` | The typed `jcc`, `call`, `sub` and `cmp` helpers are mnemonic calls in C++ and Python. |
| `x86_asm::Assembler::emit_reference` | `va_x86_select`, then a `VA_REFERENCE` item checked by `va_check_item` | `x86::assembler::emit_reference` | `X86Assembler.emit_reference` | Added in the follow-up. Selects a scalar form by name and binds one operand to a label: a direct target, IP-relative memory or an absolute operand. |
| `Argument`, `Arguments` | – | – | – | Rust-only: generic argument traits. |

## x86 per-form metadata

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `forms(p)` | `va_x86_forms` | `x86::forms` | `x86_forms` (cached per profile) | Added in this audit. About a second per profile. |
| `op_info(p, code)` | `va_x86_op_info_from_code` | `x86::op_info` | `x86_op_info` | The C name has a suffix because `va_x86_op_info` is the record type. |
| `op_info_for(&i)` | `va_x86_op_info_for` | `x86::op_info_for`, `instruction::x86_op_info` | `Instruction.x86_op_info` | Keeps the 67h modifier and operand shape. |
| `OpInfo` fields, `Encoding`, `OpcodeMap`, `MandatoryPrefix`, `WBit`, `VectorLength`, `OperandKind`, `RegisterClass`, `Field`, `OpFlags`, `mode16/32/64` | `va_x86_op_info`, `va_x86_op_kind` and the `VA_X86_ENCODING_*`, `MAP_*`, `PREFIX_*`, `W*`, `L*`, `KIND_*`, `CLASS_*`, `FIELD_*`, `OP_*` and `MODE*` values | `x86::op_info_record` | `X86OpInfo`, `X86OpOperand` and enums | |
| `OpInfo::op_code_string`, `instruction_string`, `cpuid` | `va_x86_op_code_string`, `va_x86_instruction_string`, `va_x86_op_cpuid` | `x86::op_code_string`, `instruction_string`, `op_cpuid` | `X86OpInfo.op_code_string`, `instruction_string`, `cpuid` | |
| `representative`, `OperandShape` | `va_x86_representative` | `x86::representative` | `x86_representative` | `OpInfo::representative` is reachable through the same call with the record's shape. |

## Layout and relocation

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `assemble`, `assemble_with`, `assemble_owned*`, `Options`, `Symbol` | `va_layout`, `va_layout_ex` | `assemble` | `assemble` | |
| `assemble_with_pairs`, `PagePair`, `PageTarget` | `va_layout_pairs`, `va_page_pair` | `assemble_with_pairs`, `page_pair` | `assemble(pairs=)`, `PagePair` | `PagePair::address` is not bound. |
| `Block`, `Statement`, `Label`, `Failure` | `va_block`, `va_item`, `va_result.statement` | `block`, `item` | `Block`, `Reference`, `Bind`, `Align`, `Label` | |
| `Statement::Reference` to an absolute memory address, an address immediate or a far-pointer offset, `FieldKind::Absolute`, and data addresses in [moved code](../backends/x86/BLOCKS.md#data-addresses-in-moved-code) | `VA_REFERENCE` items, `va_check_item`, `VA_FIELD_ABSOLUTE` records, `va_relocate` | `item::reference`, `x86::assembler::reference`, `relocate` | `Reference`, `Assembler.reference`, `Fixup`, `relocate` | Added in the follow-up. The C layout already passed these statements and the moved-code rules through. Python checks reference slots itself and now accepts the operands that `Instruction.x86_address_operand` reports, as Rust's builder does. The C, C++ and Python tests bind each kind in 16-, 32- and 64-bit code (far pointers in 16 and 32) and relocate moved code, including RIP- and EIP-relative targets that follow a moved instruction start. |
| `x86::AddressField`, `address_operand`, `set_address`, `address_span` | `va_x86_address_operand`, `va_x86_set_address`, `va_x86_address_span`, `va_x86_address`, `VA_X86_ADDRESS_FIELD_*` | `x86::address_operand`, `set_address`, `address_span`, `x86::address_info` | `Instruction.x86_address_operand`, `x86_set_address`, `x86_address_span`, `X86AddressField`, `X86Address` | Added in the follow-up. The queries read the record's current fields, edits included. The span takes the `va_x86_field_summary` of the same encoding, from `va_x86_scan_fields` or `va_x86_encode_fields`. |
| `BranchPolicy`, `Expansion` | `va_branch_policy`, `va_expansion` | same enums | `BranchPolicy`, `Expansion` | The A64 literal expansions `A64LiteralPage`, `A64LiteralIp0` and `A64LiteralIp1` (11 to 13) were added on 15 December 2026 in all three. |
| `Mapping` | `va_mapping` | `mapping` | `Mapping` | `expansion` is reported on each part record (`va_record.expansion`, `Part.expansion`) because `va_mapping` is frozen. `Mapping::scratch` (`Scratch`) is layout's per-statement working storage, which holds nothing for callers and compares equal to every value. It has no counterpart: the library keeps it in the Rust map behind each call, and `va_mapping` keeps its layout. |
| `Record`, `Part`, `Fixup`, `PartKind`, `FieldKind`, `visit_layout*`, `layout_record_count` | `va_layout_options.records`, `va_record` | `result.records` | `Assembly.parts`, `Assembly.fixups` | The visitor closure is replaced by a record array. |
| `a64_veneer_info`, `A64Veneer` | `va_a64_veneer_info` | `a64_veneer_info` | `a64_veneer_info` | |
| `BlockAssembler`, `Builder` | `va_check_item` per item | `detail::block_builder` | `Assembler` | Python checks reference slots itself instead of calling `va_check_item`. |
| `map_offset`, `CodeBlock::map_offset` | `va_map_offset`, `va_stream_map_offset` | `map_offset`, `stream_map_offset` | `Assembly.map_offset`, `Assembly.map_stream_offset` | Added in this audit. |
| `relocate`, `relocate_with`, `relocate_with_pairs`, `relocate_owned*`, `CodeBlock`, `CodeBlock::decode_in` | `va_relocate`, `va_code_block` | `relocate`, `code_block` | `relocate`, `CodeBlock` | Added in the closing round. The library decodes each stream with `CodeBlock::decode_in` and returns the outputs of `va_layout_pairs`. `va_batch` gives the decoded records. |
| `varcha_layout::Engine`, `prepare`, `layout`, `resolve`, `lookup_label` | – | – | – | Rust-only: engine internals behind `assemble`. |
| `Engine::moved_address`, `bind_address`, `follows_data`, `translation_invariant` | – | – | – | Rust-only: hooks of the `Engine` trait, which only a custom engine implements and which no binding can supply. The x86 implementations run inside `va_layout_ex` and `va_relocate`. `bind_address` is `x86::set_address`, and `moved_address` is `x86::address_operand` for memory in the code segment. |

## x86 effects and queries

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `analyze`, `Effects` | `va_instruction.effects` | `view().effects` | `Instruction.effects` | |
| `flags`, `flags_for`, `CpuModel`, `FlagInfo` | `va_x86_details` | `instruction::x86_details` | `Instruction.x86_details`, `X86CPU` | |
| `flags_with`, `FlagInputs`, observations | `va_x86_observe`, `_observe_result`, `_observe_operand` | `x86_observe`, `x86_observe_result`, `x86_observe_operand` | `Instruction.x86_observe` | |
| `double_shift_overflow`, `_cl` | `va_x86_double_shift_overflow`, `_cl` | yes | `x86_double_shift_overflow` | |
| `condition`, `conditional_effects`, `conditional_compare`, `Condition::inverse`, `condition_reads`, `width` | `va_x86_conditional`, `va_x86_traits.condition`, `condition_reads`, `operand_bits` | `x86_conditional`, `instruction::x86_traits`, `x86::inverse` | `x86_conditional`, `X86Traits.condition`, `inverse_condition`, `condition_reads`, `operand_bits` | The inverse of condition code `c` is `c ^ 1`. |
| `conditional_move_effects` | `va_x86_conditional_move` | yes | yes | |
| `usage`, `usage_with_stack`, `usage_with_repeat` | `va_x86_usage`, `_with_stack`, `_with_repeat` | `x86_usage`, `x86_usage_with_repeat` | `x86_usage` | The visitor is replaced by an array. |
| `virtual_address`, `masked_memory_use`, `mvex_masked_memory_use`, `bit_string_use` | `va_x86_virtual_address`, `va_x86_masked_memory_use`, `va_x86_mvex_masked_memory_use`, `va_x86_bit_string_use` | yes | yes | |
| `cpuid::requirements`, `requirements_for` | `va_x86_cpuid`, `va_x86_cpuid_for` | `x86_cpuid` | `x86_cpuid` | `Requirements::evaluate` is Rust-only: it takes a closure. `X86CpuidTest.matches` covers it. |
| `diagnostics`, `diagnostics_with`, `hint_status`, `hle` | `va_x86_diagnose`, `va_x86_diagnose_with` | `x86_diagnostics` | `x86_diagnostics` | |
| `string_info`, `padlock_info_for`, `d3now_op`, `legacy38_implicit` | `va_x86_string_query`, `va_x86_padlock_query_for`, `va_x86_d3now_query`, `va_x86_legacy38_implicit` | yes | yes | |
| `x87_condition`, `x87_stack`, `x87_state`, `X87State` | `va_x87_condition`, `va_x87_stack`, `va_x87_state_query` | yes, `instruction::x87_state` | yes, `Instruction.x87_state` | The state query was added in the closing round. |
| `audit::audit`, `Audit`, `Category`, `Coverage`, `Source`, `Gap` | `va_x86_audit`, `va_x86_effect_audit` | `instruction::x86_audit` | `Instruction.x86_audit`, `X86EffectAudit` | Added in the closing round. |
| `mxcsr`, `Mxcsr`, `MXCSR_*` | `va_x86_mxcsr_query`, `VA_X86_MXCSR_*` | `instruction::x86_mxcsr` | `Instruction.x86_mxcsr`, `X86MxcsrFlag` | Added in the closing round. |
| Decoded modifier bits `NF`, `NDD`, `REX2`, `EVEX`, `LOCK`, `ADDR_OVERRIDE`, `REL_IP_OVERRIDE`, `SEGMENT_MASK`, EVEX decorators, `PPX`, `ZU`, `SCC`, `DFV`, `HINT_*`, `INVALID_ENCODING`, `INVALID_LOCK` | `VA_X86_MOD_*`, `VA_X86_INVALID_LOCK` | same | `X86Decoded` | Added in this audit and asserted against the Rust constants at build time. |
| Operation classifiers `system_op`, `loaded_segment`, `state_op`, `descriptor_op`, `msr_op`, `mpx_op`, `fixed01_op`, `historical_op`, `cyrix_op`, `key_locker_op`, `is_amx`, `amx_destination_pair` | `va_x86_operation` by `va_x86_operation_family`, `va_x86_traits.loaded_segment`, `amx`, `amx_pair` | `instruction::x86_operation`, `x86_traits` | `Instruction.x86_operation`, `X86OperationFamily`, `X86Traits` | Added in the closing round. Each classifier reports its operation's name, which is also its selector. |
| Helpers `far_pointer`, `far_offset_bits`, `is_jmpabs`, `is_xbegin`, `relative_target_bits`, `is_xop`, `is_simd0f`, `address_bits`, `branch_bits` | `va_x86_traits_query`, `va_x86_relative_target_bits` | `instruction::x86_traits`, `x86_relative_target_bits` | `Instruction.x86_traits`, `x86_relative_target_bits` | Added in the closing round. `relative_target_bits` equals `branch_bits` except on XBEGIN. |
| `Requirements::evaluate` | – | – | – | Rust-only: closure over register values. |

## A64 selection and catalogs

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `arm::select` | `va_arm_select` | `arm::select` and operand helpers | `arm_select` | |
| `arm::select_with`, `Addressing` | `va_arm_select_with`, `va_arm_addressing` | `arm::select_with`, `plain`, `pre_index`, `post_index`, `index`, `assembler::emit_with` | `arm_select(addressing=)`, `ArmAddressing`, `ArmAssembler.instruction(addressing=)` | Added in this audit. |
| `arm::select_arranged`, `Arrangement`, `Arrangement::of` | `va_arm_select_arranged`, `va_arm_arrangement`, `va_arm_arrangement_query` | `arm::select_arranged`, `elements`, `uniform`, the `with_*` helpers, `assembler::emit_arranged`, `instruction::arm_arrangement` | `arm_select_arranged`, `ArmArrangement`, `ArmAssembler.arranged`, `Instruction.arm_arrangement` | Added in the closing round. |
| `ScalableIndex`, `ScalableIndexStorage` | `va_arm_scalable_forms` | `arm::scalable_forms` | `arm_scalable_forms` | Added in the closing round. `ScalableIndexStorage` is Rust-only scratch. The C library keeps its own index, as for the x86 vector catalog. |
| `arm_asm::Assembler`, `literal`, Arm32/Thumb methods (`branch32`, `thumb16`, `thumb16_branch`, `adr32`) and typed `Gpr`, `Addend`, `Condition` helpers | `va_item` arrays, `va_arm_branch32_make`, `va_arm_thumb16_make`, `va_arm_adr32`, `va_arm_thumb_imm_make` | `arm::assembler` (`literal`, `branch32`, `thumb16`, `thumb16_branch`, `adr32`) | `ArmAssembler` (`literal`, `branch32`, `thumb16`, `thumb16_branch`, `adr32`) | Unlocked for A32, T32 and M-profile presets within ABI 8 (no ABI change). `Gpr`/`Addend`/`Condition` remain A64 typed helpers; C++ and Python use mnemonic or code-based calls. |
| `integer::forms`, `Form::assemble` | `va_arm_integer_at`, `va_arm_integer_make` | yes | `arm_integer_forms`, `ArmIntegerForm.make` | |
| `integer::Form::of`, `from_code` | `va_arm_integer_from_code` | `arm_integer_from_code` | `arm_integer_from_code`, `Instruction.arm_integer_form` | Added in this audit. |
| `branch64::forms`, `Form::assemble`, `compare` | `va_arm_branch64_at`, `_make`, `va_arm_compare_branch` | yes | `arm_branch64_forms`, `ArmBranch64Form.make`, `arm_compare_branch` | |
| `branch64::Form::of`, `from_code`, `example` | `va_arm_branch64_from_code`, `va_arm_branch64_example` | `arm_branch64_from_code`, `arm_branch64_example` | `arm_branch64_from_code`, `Instruction.arm_branch64_form`, `ArmBranch64Form.example` | Added in this audit. |
| `crypto::forms`, `Op::from_code`, `mnemonic`, `options`, `operation` | `va_arm_crypto_at`, `va_arm_crypto_from_code` | `arm_crypto_at`, `arm_crypto_from_code` | `arm_crypto_forms`, `arm_crypto_from_code`, `Instruction.arm_crypto_form` | Added in this audit. |
| `crypto::assemble`, `simd::assemble`, saturating and FP conversion ops | `va_arm_crypto_make`, `va_arm_simd_make`, `va_arm_saturation_make`, `va_arm_fp_conversion_make` | yes | yes, `ArmCryptoForm.make` | |
| `load::forms`, `Op::example`, `assemble`, `resolve_address` | `va_arm_load_at`, `_make`, `_address` | yes | `arm_load_examples`, `arm_load_make`, `Instruction.arm_load_address` | |
| `load::Op::single`, `pair`, `literal` | via `va_arm_select_with` and `va_arm_load_make` | via `arm::select_with` | via `arm_select(addressing=)` | The typed transfer selectors return form IDs that the bindings reach by name and addressing or from the load catalog, as for the x86 typed enums. |
| `ordered`, `atomic`, `lsui`, `rcw`, `fpatomic` catalogs, selectors and builders | `va_arm_ordered_*`, `va_arm_atomic_*`, `va_arm_lsui_*`, `va_arm_rcw_*`, `va_arm_fpatomic_*` | yes | yes | |
| `mte` | `va_arm_mte_*` (7) | yes | yes | |
| `mops` including groups and scans | `va_arm_mops_*` (12) | yes, `arm_mops_stream` | yes, `ArmMopsSequence` | |
| `pauth` | `va_arm_pauth_*` (7) | yes | yes | |
| `system::forms`, `operations`, `Register`, `apple` register names | `va_arm_system64_*`, `va_arm_system_op_*`, `va_arm_system_register*`, `va_arm_system_id` | yes | yes | |
| `system::Hint::assemble` | `va_arm_hint_make` | yes | yes | |
| `system::Hint::from_immediate`, `of`, `spelling` | `va_arm_hint_at`, `va_arm_hint_query` | `arm_hint_at`, `instruction::arm_hint` | `arm_hint`, `Instruction.arm_hint`, `ArmHint` | Added in this audit. |
| `FpView`, `fp_register`, `fp_immediate`, `simd::scalar::assemble` | `va_arm_fp_register`, `va_arm_fp_identify`, `va_arm_fp_constant`, `va_arm_fp_assemble` | yes | yes | |
| `simd::mixed` | `va_arm_mixed_*` (7) | yes | yes | |
| SVE unary, arithmetic, permutation, transfer, integer, FP and extra catalogs, `sve::assemble`, registers and kinds | `va_arm_sve_*` | yes | yes | |
| `sve::float` and `Element` typed selectors | `va_arm_select_arranged`, or `va_arm_sve_fp_at` and `va_arm_sve_make` codes | `arm::select_arranged` | `arm_select_arranged` | Selection by name and element arrangement reaches every SVE and SME form, so the typed element selectors are covered. |
| SVE `movprfx` | `va_arm_movprfx_*` (4) | yes | yes | |
| SME tile, outer, array and transfer catalogs, `sme::assemble`, `tile` | `va_arm_sme_*` | yes | yes | |
| `apple::assemble`, `apple::operation`, `AmxOp` | `va_arm_amx_make`, `va_arm_amx_query` | `arm_amx_make`, `instruction::arm_amx_operation` | `arm_amx_make`, `Instruction.arm_amx_operation`, `ArmAmxOp` | Added in this audit. |
| `page::Head`, `page::Pair` | – | – | – | Rust-only: layout internals behind page pairs. |
| `arm::encode_group`, `check_move` | `va_arm_mops_encode_group` | yes | yes | `check_move` is internal to encoding. |
| `arm::exact` | `va_exact` | yes | yes | |
| `system::UNALLOCATED_PSTATE` | `VA_ARM_UNALLOCATED_PSTATE` | same | `ARM_UNALLOCATED_PSTATE` | Added in this audit. Decodes as an unavailable trap. |
| Decoded modifier bits `WRITEBACK`, `POST_INDEX`, `PAGE`, `SCALABLE`, `LINK`, `INDEXED`, `COPY_UNUSED`, `MATRIX` and the SBZ, SBO and unprivileged bits | `VA_ARM_MOD_*` and the existing SBZ, SBO and `VA_ARM_UNPRIVILEGED` constants | same | `ArmDecoded` and `ARM_*` constants | Added in this audit and asserted against the Rust constants. |

A64 has no per-form metadata query comparable to `x86::op_info` in Rust. Each family has its own catalog, listed above.

## A64 effects and metadata

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `audit::audit`, `Audit`, `Category`, `Coverage`, `Source`, `Gap` | `va_arm_audit`, `va_arm_effect_audit` | `instruction::arm_audit` | `Instruction.arm_audit`, `ArmEffectAudit` | Added in this audit. |
| `scalar64::info`, `info_with_nzcv`, `condition_holds` | `va_arm_scalar64_query`, `va_arm_condition_holds` | yes | yes | |
| `arm::condition` | `va_arm_condition` | `instruction::arm_condition` | `Instruction.arm_condition` | Added in this audit. |
| `simd::effects`, `load::effects` | `va_arm_vector_effects`, `va_arm_load_query` | yes | yes | |
| `simd::info`, `status`, `fp_controls`, `fp_arithmetic`, `fp_bf16`, `fp_complex`, `fp_conversion`, `saturation` | `va_arm_fp_query` and the other `va_arm_fp_*_query` calls, `va_arm_saturation_query` | yes | yes | |
| `sve::fp_controls`, `sme::fp_controls` | `va_arm_sve_fp_controls_query`, `va_arm_sme_fp_controls_query` | `instruction::arm_sve_fp_controls`, `arm_sme_fp_controls` | `Instruction.arm_sve_fp_controls`, `arm_sme_fp_controls` | Added in this audit. |
| `simd::streaming`, `Streaming` | `va_arm_streaming_query` | `instruction::arm_streaming` | `Instruction.arm_streaming`, `ArmStreaming` | Added in this audit. `RequiresFa64OrFprcvt` (3) replaced `RequiresFa64OrSme2p2` in Varcha 0.2.0 / ABI 7 on 20 December 2026 in all three. |
| `sve::info` | `va_arm_sve_query`, `va_arm_sve_query_ex` | yes | yes | |
| `sme::info`, `transition`, `minimum_svl` | `va_arm_sme_query`, `_query_ex`, `va_arm_sme_transition`, `va_arm_sme_minimum_svl` | yes | yes | |
| `atomic::info`, `ordered`, `lsui`, `rcw`, `fpatomic`, `mte`, `mops`, `pauth` queries | the matching `_query` calls | yes | yes | |
| `apple::operation`, `transfer`, `AmxOp::effects` | `va_arm_amx_effects`, `va_arm_amx_transfer` | yes | yes | |
| `system::Register` lookups | `va_arm_system_register*` | yes | yes | |
| `sme::tile_index`, `accepts_length` | `va_arm_sme_tile_index`, `va_arm_sme_accepts_length` | `arm_sme_tile_index`, `instruction::arm_sme_accepts_length` | `arm_sme_tile_index`, `Instruction.arm_sme_accepts_length` | Added in the closing round. |

## Remaining differences

No capability is partly bound or missing. The bound rows keep these documented differences:

1. The bindings name addresses through a sorted table. The `Resolver` callback, which also sees the reference kind, stays Rust-only with the other trait objects, as does the x86 `OperandOptionsProvider`, which changes options per operand. The bindings set the same options for a whole listing.
2. Typed Rust selectors and helpers (the x86 vector and system enums, the A64 load selectors and the `Gpr`, `Addend` and `Condition` assembler helpers) are mnemonic or form-ID calls in C++ and Python.
3. `PagePair::address`, `Inst::set_operand`, `InstFormatter`'s per-form cache and `Requirements::evaluate` stay Rust-only, as their rows note.
4. The layout `Engine` and its hooks, including `moved_address`, `bind_address` and `follows_data`, stay Rust-only. The bindings reach the x86 engine through layout and relocation, and its address rule through the x86 address fields.
