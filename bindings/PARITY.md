# Rust and binding parity

This page tracks gate E2 in the [release ledger](../STATUS.md). It covers the Rust facade (`varcha`), all **10 active targets (`1..=10`)**, and `varcha-layout` across C (**ABI `10`**), C++17 (`varcha.hpp`), and Python (`varcha`). See [bindings/README.md](README.md) for API usage.

Current **C ABI `10`** totals (zero dormant targets remain; [WIP.md](../WIP.md)): **`634` functions, `244` records, `1,799` fields**, **`100` named presets**, **`890` parity rows** (`consumers/examples/parity.psv`), **`2,560` profile bit positions** (`41` CSV columns / `40` feature-word columns in `consumers/examples/profile-bits.csv`), **`783` `coverage.py` rows**, and **`625` Python tests**. Every export and record layout is verified by [check_rust_abi.py](../tools/check_rust_abi.py) and [check_native_abi.py](../tools/check_native_abi.py) (Clang 21 layouts). C++17 wraps every C function except `va_layout`, `va_x86_padlock_query`, and `va_x86_processor_at` (which have wrapped successors `va_layout_ex`, `_query_for`, and `_at_mode`); Python loads every export.

Legend: **Yes** = direct binding; **C** = raw C function is the C++ interface; **Rust-only** = documented reason why no binding exists.

## Summary

The `140`-row capability matrix below covers the audited x86 and A64 surface. Parity across Arm32 (A32/T32), MIPS, Power, EVM, Lua/LuaJIT, CPython, WebAssembly, CIL, and RISC-V is verified by the `890` shared rows in [parity.psv](../consumers/examples/parity.psv), `2,560` profile bit positions in [profile-bits.csv](../consumers/examples/profile-bits.csv), and ABI `10` checks (`634/244/1,799`).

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
| **Total** | **140** | **126** | **0** | **0** | **14** |

### ABI progression

| ABI | Functions / Records / Fields | Presets / Parity rows / Profile bits | Key additions |
|---|---|---|---|
| `6` (`5905e5a`) | `303` / `119` / `920` | `17` / `507` / `512` | E1 renames, `va_x86_mxcsr.ftz`, additive `va_x86_scan_lengths` (`140` matrix rows) |
| `7` (`8f51f0a`) | `304` / `119` / `920` | `17` / — / — | `0.2.0`: `RequiresFa64OrFprcvt`, retired gap variants, additive `va_arm_inst_pack` |
| `8` (`6e5264b`) | `405` / `155` / `1,187` | `38` / `685` / `768` | Promoted Arm32 (A32/T32/Thumb-16) and CIL/Mono (`va_cil_inst`, `va_cil_pe_*`, verifier, `arm32-select`) |
| `9` (`afafd63`) | `549` / `218` / `1,584` | `75` / `773` / `2,048` | Promoted EVM, Lua/LuaJIT, CPython, WebAssembly, RISC-V (`va_*_inst`, containers, verifiers) |
| **`10` (`b554689`)** | **`634` / `244` / `1,799`** | **`100` / `890` / `2,560`** | Promoted MIPS and Power (`va_mips_inst`, `va_mips_decode_state`, `va_power_inst`, full ISA APIs); `r28` added C++17 `python_adaptive`/`wasm_threads` tests and `625` Python tests |

## Profiles and processors

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `default_profile`, `x86::DEFAULT`, `arm::A64` | `va_default` | `defaults` | `Profile.default` | |
| `check_profile` (facade, x86, arm) | `va_check_profile` | `check_profile` | `Profile.validate` | |
| `check_extensions` | – | – | – | Rust-only: `check_profile` performs the same checks. |
| `presets`, preset lookup | `va_preset_at` | `named_profile` | `presets`, `Profile.named` | C++ looks up by name. Enumerate with the raw C call. |
| `profile_options`, `profile_extensions`, `_1`, `_2` and feature constants | `va_option_at`, `va_extension_at`, `va_extension_1_at`, `va_extension_2_at` | `option_bit`, `extension_bit`, `extension_1_bit`, `extension_2_bit` | `profile_options` and three extension dictionaries | Feature bits are discovered at runtime, not as header constants. |
| `x86::PROCESSORS`, `processor`, `Processor::profile(mode)` | `va_x86_processor_at_mode` | `x86_processor` | `x86_processors(mode)` | |
| `x86::PadLockModel::features` | `va_x86_padlock_features` | `x86::padlock_features` | `X86PadLockModel.features` | |
| `x86::Generation`, `generation`, `form_generation`, `profile_generation`, `NO_80186`..`NO_CPUID_FEATURES` | `va_x86_generation_query`, `va_x86_form_generation`, `va_x86_profile_generation`, `va_x86_generation_at`, `va_extension_2_at` | `instruction::x86_generation`, `x86_form_generation`, `x86_profile_generation`, `x86_generation_info` | `Instruction.x86_generation`, `x86_form_generation`, `x86_profile_generation`, `x86_generations`, `X86Generation` | Generation bits live in `extensions_2`. |
| `x86::GENERATION_MODELS`, `GenerationModel`, `generation_model` | `va_x86_generation_model_at` | `x86_generation_model` | `x86_generation_models(mode)` | Models incompatible with `mode` return `VA_PROFILE`. |
| ABI identity | `va_version`, `va_instruction_size` | `runtime_abi`, `compatible_abi` | `abi_version`, `instruction_size` | Python loader also verifies every export. |

## Decoding and streams

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `step`, `x86::decode`, `arm::decode` | `va_step` | `decoder::next` | `step`, `decode` | |
| `Decoder`, `Decoded`, `Checkpoint` | `va_step`, `va_batch` with `va_cursor` | `decoder` | `Decoder` | |
| `Decoder::batch` | `va_batch` | `decoder::batch` | `Decoder.batch` | |
| `visit_summaries`, `Summary`, `x86::decode_summary` | `va_scan` | `decoder::scan` | `Decoder.scan` | |
| `checkpoint_at`, `Decoder::seek`, `Fault` | `va_seek` | `decoder::seek` | `Decoder.seek` | |
| `diagnose`, `Diagnostic` | `va_diagnose` | `decoder::diagnose` | `diagnose`, `Decoder.diagnose` | |
| `Snapshot`, `Decoded::replay` | record borrows its bytes | `instruction::replay` | `Instruction.replay` | Replay returns `VA_CONTEXT` without source bytes or at another IP. |
| `visit` | – | – | – | Rust-only: closure over borrowed views; use `va_batch`. |
| `NativeDecoder`, `NativeView`, `backend`, `Step` | – | – | – | Rust-only: runtime-dispatched borrowed views and HRTB pointer; use batch calls. |

## Records and scans

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `x86::Inst` decode, header, operands, mnemonic | `va_x86_decode`, `va_x86_inst_header`, `va_x86_inst_operands`, `va_x86_inst_mnemonic` | `decoder::decode_x86`, `x86::header`, `x86::operands`, `x86::mnemonic` | `Decoder.decode_x86`, `X86Inst` | |
| `Inst::to_instruction`, `x86_effects` | `va_x86_inst_expand` | `x86::expand` | `X86Inst.expand` | Use `va_x86_details` for a known CL count. |
| `Inst::from_instruction` (all 10 targets) | `va_*_inst_pack` | `<target>::pack` | `Instruction.*_pack` | Edit through the general record. |
| `usage_inst`, `usage_inst_with_stack` | `va_x86_inst_usage` | `x86::usage` | `X86Inst.usage` | Fast path without expanding common integer/SSE moves. |
| `arm::Inst` decode, header, operands, mnemonic, expand | `va_arm_decode`, `va_arm_inst_header`, `va_arm_inst_operands`, `va_arm_inst_mnemonic`, `va_arm_inst_expand` | `decoder::decode_arm`, `arm::{header,operands,mnemonic,expand}` | `Decoder.decode_arm`, `ArmInst` | Covers A64, A32, T32, Thumb-16 (`ArmInst.len` is `2` or `4`). `Inst::set_operand` is Rust-only. |
| `cil::Inst` decode, header, operands, mnemonic, expand, format, encode, `PeImage::verify_method` | `va_cil_decode`, `va_cil_inst_{header,operands,mnemonic,expand,pack,format,encode}`, `va_cil_pe_verify_method` | `decoder::decode_cil`, `cil::{header,operands,mnemonic,expand,pack,format,encode}`, `cil_pe::verify_method` | `Decoder.decode_cil`, `CilInst`, `CilPeImage.verify_method` | `switch` returns `VA_UNSUPPORTED`. |
| `x86::form_name` | `va_x86_form_name` | `x86::form_name` | `x86_form_name` | |
| `x86::decode_fields`, `Fields`, `Span` | `va_x86_scan_fields`, `va_x86_details` | `decoder::scan_x86_fields`, `instruction::x86_details` | `Decoder.scan_x86_fields`, `Instruction.x86_details` | |
| `x86::CompactDecoder::scan_lengths` | `va_x86_scan_lengths` | `decoder::scan_x86_lengths` | `Decoder.scan_x86_lengths` | One length byte per instruction. |
| `x86::mnemonics`, `Mnemonic::named` | `va_x86_mnemonic_at` | `x86::mnemonic_at` | `x86_mnemonics` | |
| `visit_records`, `RecordReader` | – | – | – | Rust-only: generic trait; use `va_*_decode`. |
| `CompactStream`, `visit_compact`, `CompactReader`, `CompactView`, `*::CompactInstruction` | – | – | – | Rust-only: borrowed views tied to input/decoder. |

## Formatting

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `format`, `format_into`, `format_owned`, `Syntax` | `va_format` | `instruction::format` | `Instruction.format` | |
| `render`, `render_owned`, `printing::Options`, `Formatted`, tokens, symbols | `va_render` | `instruction::render` | `Instruction.render` | Bindings take a sorted address table; `Resolver` callback is Rust-only. |
| `arm::format_inst` | `va_arm_inst_format` | `arm::format` | `ArmInst.format` | Lists owned Arm records without expanding. |
| `x86::FormatOptions`, `format_with`, `format_inst`, `format_inst_with`, `InstFormatter`, `render_with` | `va_x86_format_options`, `va_x86_format_defaults`, `va_format_with`, `va_x86_inst_format_with`, `va_render_with` | `x86::format_options`, `x86::text`, `instruction::format_with`, `x86::format`, `instruction::render_with` | `X86FormatOptions`, `X86NumberBase`, `X86Immediates`, `X86MemorySize`, `Instruction.format_with`, `X86Inst.format`, `Instruction.render(x86=)` | `InstFormatter`'s per-form cache stays Rust-only. |
| `x86::OperandOptionsProvider`, `OperandOptions`, `format_with_provider`, `render_with_provider` | – | – | – | Rust-only: per-operand callback trait object. |
| `listing::tokens`, `Tokens`, `TokenKind` | – | – | – | Rust-only: superseded by semantic `va_token` spans. |
| `printing::Printer`, `Resolver`, `listing::InstructionText` | – | – | – | Rust-only: trait objects and `fmt::Display` adapters. |
| `listing::write_listing`, `with_symbols` | – | – | – | Rust-only: `std::io::Write` and closures. |

## Encoding and exact construction

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `encode` | `va_encode` | `instruction::encode` | `Instruction.encode` | |
| `exact` (all 10 targets) | `va_exact` | `instruction::exact` | `Instruction.exact` | |
| `x86::from_code` | `va_exact` on record with `code` + operands | `instruction(profile, code)` + `exact` | `Instruction.build(...).exact()` | |
| Edit and decode again | `va_encode` + `va_step` | `instruction::normalized` | `Instruction.normalized` | |
| `x86::shorten`, `x86::promote`, `x86::set_relative_ip_width` | `va_x86_shorten`, `va_x86_promote`, `va_x86_set_relative_ip_width` | `x86::{shorten,promote,set_relative_ip_width}` | `Instruction.{x86_shorten,x86_promote,x86_set_relative_ip_width}` | |
| `x86::encode_fields` | `va_x86_encode_fields` | `instruction::x86_encode_fields` | `Instruction.x86_encode_fields` | |

## x86 selection and construction

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `x86::select`, `Mnemonic`, `Modifiers` | `va_x86_select`, `va_x86_select_flags` | `x86::select` | `x86_select`, `X86Modifiers` | `VA_X86_EVEX` promotes APX EVEX forms. |
| `Mnemonic::of`, `Modifiers::of` | `va_x86_select_query` | `x86::select_query` | `x86_select_query` | |
| `construct.rs` builders | `va_x86_select` by mnemonic | `x86::select` | `x86_select` | Single checked selector. |
| `push_flags`, `pop_flags`, `retf`, `mov_moffs`, `reserved_nop` | `va_x86_{push_flags,pop_flags,retf,mov_moffs,reserved_nop}` | same in `x86::` | `x86_{push_flags,pop_flags,retf,mov_moffs,reserved_nop}` | |
| `packed`, `evex_packed`, `evex_move`, `evex_compare`, `evex_scalar_fp`, `scalar_fp` | `va_x86_select_vector` | `x86::select_vector` | `x86_select_vector` | |
| Typed vector & system enums (`Simd0f`, `Evex0f`, `Bf16`, `Fp16`, `Xop`, `AmxOp`, `MsrOp`, etc.) | `va_x86_select`, `va_x86_select_vector`, `va_x86_vector_make` | same | same | Typed Rust enums map to mnemonics/form IDs. |
| `select_vector`, `VectorCandidate`, `VectorMnemonic`, `VectorOptions` | `va_x86_select_vector`, `va_x86_vector_{candidates,lookup,options_query}` | `x86::{select_vector,vector_candidates,vector_lookup,vector_options_of}` | `x86_select_vector`, `x86_vector_candidates`, `x86_vector_implicit_immediate`, `VectorOptions.of` | `VectorIndexStorage` stays Rust-only scratch. |
| `VectorForm` (AVX10, ACE, AMX-AVX512), decorators | `va_x86_vector_{at,query,make}` | `x86::{vector_at,vector_query,vector_make}` | `x86_vector_forms`, `x86_vector_info`, `VectorForm.build` | |
| `KncForm`, `MvexOptions`, `select_knc` | `va_x86_knc_{at,query,make}`, `va_x86_select_knc` | `x86::{knc_at,knc_query,knc_make,select_knc}` | `x86_knc_forms`, `x86_knc_info`, `KncForm.build`, `x86_select_knc` | |
| `Register` constructors, `bits`, `index`, `is_*`, `RegisterClass::of` | `va_x86_{gpr,high8,st,mm,xmm,ymm,zmm,opmask,tmm,cr,dr,tr,bnd,segment,bsr0}`, `va_x86_register_query` | same in `x86::`, `x86::register_info` | `x86_*`, `x86_register_info` | |
| `x86_asm::Assembler`, `emit_vector`, `emit_knc` | `va_item`, `va_check_item` | `x86::assembler`, `emit_vector`, `emit_knc` | `X86Assembler`, `vector`, `knc` | |
| `x86_asm::Assembler::emit_reference` | `va_x86_select` + `VA_REFERENCE` + `va_check_item` | `x86::assembler::emit_reference` | `X86Assembler.emit_reference` | |
| `Argument`, `Arguments` | – | – | – | Rust-only: generic argument traits. |

## x86 per-form metadata

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `forms(p)` | `va_x86_forms` | `x86::forms` | `x86_forms` (cached) | ~1 s first call per profile. |
| `op_info(p, code)` | `va_x86_op_info_from_code` | `x86::op_info` | `x86_op_info` | |
| `op_info_for(&i)` | `va_x86_op_info_for` | `x86::op_info_for`, `instruction::x86_op_info` | `Instruction.x86_op_info` | Preserves 67h and operand shape. |
| `OpInfo` fields & enums | `va_x86_op_info`, `va_x86_op_kind`, `VA_X86_*` | `x86::op_info_record` | `X86OpInfo`, `X86OpOperand`, enums | |
| `op_code_string`, `instruction_string`, `cpuid` | `va_x86_{op_code_string,instruction_string,op_cpuid}` | `x86::{op_code_string,instruction_string,op_cpuid}` | `X86OpInfo.{op_code_string,instruction_string,cpuid}` | |
| `representative`, `OperandShape` | `va_x86_representative` | `x86::representative` | `x86_representative` | |

## Layout and relocation

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `assemble`, `assemble_with`, `assemble_owned*`, `Options`, `Symbol` | `va_layout`, `va_layout_ex` | `assemble` | `assemble` | |
| `assemble_with_pairs`, `PagePair`, `PageTarget` | `va_layout_pairs`, `va_page_pair` | `assemble_with_pairs`, `page_pair` | `assemble(pairs=)`, `PagePair` | `PagePair::address` is not bound. |
| `Block`, `Statement`, `Label`, `Failure` | `va_block`, `va_item`, `va_result.statement` | `block`, `item` | `Block`, `Reference`, `Bind`, `Align`, `Label` | |
| Absolute x86 `Reference`, `FieldKind::Absolute`, moved data addresses | `VA_REFERENCE`, `va_check_item`, `VA_FIELD_ABSOLUTE`, `va_relocate` | `item::reference`, `x86::assembler::reference`, `relocate` | `Reference`, `Assembler.reference`, `Fixup`, `relocate` | |
| `x86::AddressField`, `address_operand`, `set_address`, `address_span` | `va_x86_{address_operand,set_address,address_span,address}` | `x86::{address_operand,set_address,address_span,address_info}` | `Instruction.{x86_address_operand,x86_set_address,x86_address_span}`, `X86AddressField`, `X86Address` | |
| `BranchPolicy`, `Expansion` | `va_branch_policy`, `va_expansion` | same enums | `BranchPolicy`, `Expansion` | Includes `A64Literal{Page,Ip0,Ip1}`. |
| `Mapping` | `va_mapping` | `mapping` | `Mapping` | `expansion` sits on `va_record`/`Part`; `Mapping::scratch` is internal. |
| `Record`, `Part`, `Fixup`, `PartKind`, `FieldKind`, `visit_layout*`, `layout_record_count` | `va_layout_options.records`, `va_record` | `result.records` | `Assembly.{parts,fixups}` | |
| `a64_veneer_info`, `A64Veneer` | `va_a64_veneer_info` | `a64_veneer_info` | `a64_veneer_info` | |
| `BlockAssembler`, `Builder` | `va_check_item` | `detail::block_builder` | `Assembler` | Python validates reference slots directly. |
| `map_offset`, `CodeBlock::map_offset` | `va_map_offset`, `va_stream_map_offset` | `map_offset`, `stream_map_offset` | `Assembly.{map_offset,map_stream_offset}` | |
| `relocate`, `relocate_with*`, `relocate_owned*`, `CodeBlock` | `va_relocate`, `va_code_block` | `relocate`, `code_block` | `relocate`, `CodeBlock` | |
| `varcha_layout::Engine`, `prepare`, `layout`, `resolve`, `lookup_label` | – | – | – | Rust-only: internal engine API. |
| `Engine::{moved_address,bind_address,follows_data,translation_invariant}` | – | – | – | Rust-only: trait hooks invoked inside `va_layout_ex`/`va_relocate`. |

## x86 effects and queries

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `analyze`, `Effects` | `va_instruction.effects` | `view().effects` | `Instruction.effects` | |
| `flags`, `flags_for`, `CpuModel`, `FlagInfo` | `va_x86_details` | `instruction::x86_details` | `Instruction.x86_details`, `X86CPU` | |
| `flags_with`, `FlagInputs`, observations | `va_x86_observe`, `_observe_result`, `_observe_operand` | `x86_observe`, `_result`, `_operand` | `Instruction.x86_observe` | |
| `double_shift_overflow`, `_cl` | `va_x86_double_shift_overflow`, `_cl` | yes | `x86_double_shift_overflow` | |
| `condition`, `conditional_effects`, `conditional_compare`, `Condition::inverse`, `condition_reads`, `width` | `va_x86_conditional`, `va_x86_traits.condition`, `condition_reads`, `operand_bits` | `x86_conditional`, `instruction::x86_traits`, `x86::inverse` | `x86_conditional`, `X86Traits.condition`, `inverse_condition`, `condition_reads`, `operand_bits` | Inverse of condition `c` is `c ^ 1`. |
| `conditional_move_effects` | `va_x86_conditional_move` | yes | yes | |
| `usage`, `usage_with_stack`, `usage_with_repeat` | `va_x86_usage`, `_with_stack`, `_with_repeat` | `x86_usage`, `x86_usage_with_repeat` | `x86_usage` | |
| `virtual_address`, `masked_memory_use`, `mvex_masked_memory_use`, `bit_string_use` | `va_x86_{virtual_address,masked_memory_use,mvex_masked_memory_use,bit_string_use}` | yes | yes | |
| `cpuid::requirements`, `requirements_for` | `va_x86_cpuid`, `va_x86_cpuid_for` | `x86_cpuid` | `x86_cpuid` | `Requirements::evaluate` is Rust-only. |
| `diagnostics`, `diagnostics_with`, `hint_status`, `hle` | `va_x86_diagnose`, `va_x86_diagnose_with` | `x86_diagnostics` | `x86_diagnostics` | |
| `string_info`, `padlock_info_for`, `d3now_op`, `legacy38_implicit` | `va_x86_{string_query,padlock_query_for,d3now_query,legacy38_implicit}` | yes | yes | |
| `x87_condition`, `x87_stack`, `x87_state`, `X87State` | `va_x87_{condition,stack,state_query}` | yes, `instruction::x87_state` | yes, `Instruction.x87_state` | |
| `audit::audit`, `Audit`, `Category`, `Coverage`, `Source`, `Gap` | `va_x86_audit`, `va_x86_effect_audit` | `instruction::x86_audit` | `Instruction.x86_audit`, `X86EffectAudit` | |
| `mxcsr`, `Mxcsr`, `MXCSR_*` | `va_x86_mxcsr_query`, `VA_X86_MXCSR_*` | `instruction::x86_mxcsr` | `Instruction.x86_mxcsr`, `X86MxcsrFlag` | Includes explicit `ftz`. |
| Decoded modifier bits | `VA_X86_MOD_*`, `VA_X86_INVALID_LOCK` | same | `X86Decoded` | Asserted against Rust constants at build time. |
| Operation classifiers | `va_x86_operation`, `va_x86_traits.{loaded_segment,amx,amx_pair}` | `instruction::{x86_operation,x86_traits}` | `Instruction.{x86_operation,x86_traits}`, `X86OperationFamily` | |
| Trait helpers (`far_pointer`, `is_jmpabs`, `is_xbegin`, `relative_target_bits`, etc.) | `va_x86_traits_query`, `va_x86_relative_target_bits` | `instruction::{x86_traits,x86_relative_target_bits}` | `Instruction.{x86_traits,x86_relative_target_bits}` | |
| `Requirements::evaluate` | – | – | – | Rust-only: closure over register values. |

## A64 selection and catalogs

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `arm::select` | `va_arm_select` | `arm::select` | `arm_select` | |
| `arm::select_with`, `Addressing` | `va_arm_select_with`, `va_arm_addressing` | `arm::{select_with,plain,pre_index,post_index,index}`, `assembler::emit_with` | `arm_select(addressing=)`, `ArmAddressing`, `ArmAssembler.instruction(addressing=)` | |
| `arm::select_arranged`, `Arrangement` | `va_arm_select_arranged`, `va_arm_arrangement`, `va_arm_arrangement_query` | `arm::{select_arranged,elements,uniform,with_*}`, `assembler::emit_arranged`, `instruction::arm_arrangement` | `arm_select_arranged`, `ArmArrangement`, `ArmAssembler.arranged`, `Instruction.arm_arrangement` | |
| `ScalableIndex`, `ScalableIndexStorage` | `va_arm_scalable_forms` | `arm::scalable_forms` | `arm_scalable_forms` | Scratch storage stays Rust-only. |
| `arm_asm::Assembler`, `literal`, Arm32/Thumb methods | `va_item`, `va_arm_{branch32_make,thumb16_make,adr32,thumb_imm_make}` | `arm::assembler` | `ArmAssembler` | Supports A64, A32, T32, M-profile. |
| `integer::forms`, `Form::assemble`, `of`, `from_code` | `va_arm_integer_{at,make,from_code}` | yes | `arm_integer_forms`, `arm_integer_from_code`, `ArmIntegerForm.make`, `Instruction.arm_integer_form` | |
| `branch64::forms`, `assemble`, `compare`, `of`, `from_code`, `example` | `va_arm_branch64_{at,make,from_code,example}`, `va_arm_compare_branch` | yes | `arm_branch64_*`, `arm_compare_branch`, `Instruction.arm_branch64_form` | |
| `crypto::forms`, `Op::from_code`, `mnemonic`, `options`, `operation`, `assemble` | `va_arm_crypto_{at,from_code,make}` | yes | `arm_crypto_*`, `Instruction.arm_crypto_form` | |
| `simd::assemble`, saturating and FP conversion ops | `va_arm_{simd,saturation,fp_conversion}_make` | yes | yes | |
| `load::forms`, `example`, `assemble`, `resolve_address` | `va_arm_load_{at,make,address}` | yes | `arm_load_examples`, `arm_load_make`, `Instruction.arm_load_address` | |
| `load::Op::{single,pair,literal}` | via `va_arm_select_with` / `va_arm_load_make` | via `arm::select_with` | via `arm_select(addressing=)` | |
| `ordered`, `atomic`, `lsui`, `rcw`, `fpatomic` catalogs | `va_arm_{ordered,atomic,lsui,rcw,fpatomic}_*` | yes | yes | |
| `mte`, `mops`, `pauth` | `va_arm_mte_*` (7), `va_arm_mops_*` (12), `va_arm_pauth_*` (7) | yes (`arm_mops_stream`) | yes (`ArmMopsSequence`) | |
| `system::forms`, `operations`, `Register`, `apple`, `Hint` | `va_arm_system64_*`, `va_arm_system_op_*`, `va_arm_system_register*`, `va_arm_system_id`, `va_arm_hint_{at,make,query}` | yes | yes | |
| `FpView`, `fp_register`, `fp_immediate`, `simd::scalar::assemble` | `va_arm_fp_{register,identify,constant,assemble}` | yes | yes | |
| `simd::mixed` | `va_arm_mixed_*` (7) | yes | yes | |
| SVE catalogs, `sve::assemble`, `movprfx` | `va_arm_sve_*`, `va_arm_movprfx_*` (4) | yes | yes | |
| `sve::float`, `Element` selectors | via `va_arm_select_arranged` / `va_arm_sve_fp_at` | `arm::select_arranged` | `arm_select_arranged` | |
| SME catalogs, `sme::assemble`, `tile` | `va_arm_sme_*` | yes | yes | |
| `apple::{assemble,operation}`, `AmxOp` | `va_arm_amx_{make,query}` | `arm_amx_make`, `instruction::arm_amx_operation` | `arm_amx_make`, `Instruction.arm_amx_operation`, `ArmAmxOp` | |
| `page::Head`, `page::Pair` | – | – | – | Rust-only: layout internals. |
| `arm::encode_group`, `arm::exact` | `va_arm_mops_encode_group`, `va_exact` | yes | yes | |
| `system::UNALLOCATED_PSTATE` & modifier bits | `VA_ARM_UNALLOCATED_PSTATE`, `VA_ARM_MOD_*` | same | `ARM_UNALLOCATED_PSTATE`, `ArmDecoded` | |

## A64 effects and metadata

| Rust | C | C++17 | Python | Notes |
|---|---|---|---|---|
| `audit::audit` | `va_arm_audit`, `va_arm_effect_audit` | `instruction::arm_audit` | `Instruction.arm_audit`, `ArmEffectAudit` | |
| `scalar64::{info,info_with_nzcv,condition_holds}`, `arm::condition` | `va_arm_scalar64_query`, `va_arm_condition_holds`, `va_arm_condition` | yes | yes | |
| `simd::effects`, `load::effects` | `va_arm_vector_effects`, `va_arm_load_query` | yes | yes | |
| `simd::{info,status,fp_controls,fp_arithmetic,fp_bf16,fp_complex,fp_conversion,saturation}` | `va_arm_fp_*_query`, `va_arm_saturation_query` | yes | yes | |
| `sve::fp_controls`, `sme::fp_controls` | `va_arm_{sve,sme}_fp_controls_query` | `instruction::arm_{sve,sme}_fp_controls` | `Instruction.arm_{sve,sme}_fp_controls` | |
| `simd::streaming`, `Streaming` | `va_arm_streaming_query` | `instruction::arm_streaming` | `Instruction.arm_streaming`, `ArmStreaming` | Includes `RequiresFa64OrFprcvt` (`3`). |
| `sve::info`, `sme::{info,transition,minimum_svl,tile_index,accepts_length}` | `va_arm_sve_query{,_ex}`, `va_arm_sme_{query,query_ex,transition,minimum_svl,tile_index,accepts_length}` | yes | yes | |
| `atomic`, `ordered`, `lsui`, `rcw`, `fpatomic`, `mte`, `mops`, `pauth` queries | matching `*_query` calls | yes | yes | |
| `apple::{operation,transfer}`, `AmxOp::effects`, `system::Register` lookups | `va_arm_amx_{effects,transfer}`, `va_arm_system_register*` | yes | yes | |

## Remaining differences

Zero capabilities are partially bound or missing. The `14` Rust-only rows reflect closures/trait objects (`Resolver`, `OperandOptionsProvider`, `Requirements::evaluate`), borrowed zero-copy views (`visit`, `NativeView`, `CompactStream`, `RecordReader`), scratch storage (`ScalableIndexStorage`, `VectorIndexStorage`), `PagePair::address`, `Inst::set_operand`, `InstFormatter`'s cache, and internal layout `Engine` hooks.
