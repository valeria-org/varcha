# Varcha C and C++17 bindings (ABI 10)

Use the [C header](c/include/varcha.h) directly or include [varcha.hpp](cpp/include/varcha.hpp) for C++17. The installed CMake package exports `Varcha::varcha` (shared) and `Varcha::static` (static) on Windows and [GNU/Linux](../cmake/LINUX.md). The [example clients](../consumers/examples/) consume an installed SDK without Cargo sources; [Python](python/README.md) loads the same C ABI via `ctypes`.

All **10 active targets (`1..=10`)** are exposed with zero reserved IDs: `VA_X86 = 1`, `VA_ARM = 2` (modes `64`/`32`/`16`), `VA_MIPS = 3`, `VA_POWER = 4`, `VA_EVM = 5`, `VA_LUA = 6`, `VA_CPYTHON = 7`, `VA_WASM = 8`, `VA_CIL = 9`, and `VA_RISCV = 10`. **ABI `10`** exposes **`634` functions, `244` records, `1,799` fields**, and **`100` named presets** (`5` x86, `23` Arm, `17` MIPS, `8` Power, `11` EVM, `6` Lua, `5` CPython, `11` Wasm, `10` CIL, `4` RISC-V), verified against **`890` parity rows** and **`2,560` profile bit positions**. See [PARITY.md](PARITY.md) for the full matrix and the 14 documented Rust-only rows.

## ABI compatibility and verification

**Rebuild native clients and reinstall matching wheels when upgrading from ABI 1–9.** Always verify `va_version() == VA_ABI_VERSION` (`10`) and `va_instruction_size() == sizeof(va_instruction)` in C, or `varcha::compatible_abi()` / `varcha::runtime_abi()` in C++17, before exchanging records. Earlier ABI history (ABI `6` E1 renames from [`API.md`](../API.md#naming-decisions-14-december-2026), ABI `7` `0.2.0` enums and `va_arm_inst_pack`, ABI `8` Arm32 + CIL + container/verifier exports, ABI `9` EVM/Lua/CPython/Wasm/RISC-V) is summarized in [PARITY.md#abi-progression](PARITY.md#abi-progression).

Offline and compiler checks:
- [tools/check_rust_abi.py](../tools/check_rust_abi.py) compares Rust C modules against `varcha.h` (signatures, pointer types, array lengths, ordered `repr(C)` fields).
- [tools/check_native_abi.py](../tools/check_native_abi.py) validates header declarations, Python exports, and (with `--clang clang`) compiler-reported sizes, alignments, and offsets.
- [tools/check_package_docs.py](../tools/check_package_docs.py) verifies archived headers and Python binding files match source.

### `va_profile` layout (`40` bytes)

| Field | Offset | C type | Meaning |
|---|---:|---|---|
| `target` | 0 | `uint16_t` | Target identifier (`1..=10`) |
| `reserved` | 2 | `uint16_t` | Must be zero |
| `mode` | 4 | `uint32_t` | Target-specific mode |
| `options` | 8 | `uint64_t` | Primary feature/policy mask (`va_option_at`) |
| `extensions` | 16 | `uint64_t` | First extension mask (`va_extension_at`) |
| `extensions_1` | 24 | `uint64_t` | Second extension mask (`va_extension_1_at`) |
| `extensions_2` | 32 | `uint64_t` | Third extension mask (`va_extension_2_at`) |

Initialize with `va_default` or `va_preset_at` (C++: `defaults`, `named_profile`, `option_bit`, `extension_bit`, `extension_1_bit`, `extension_2_bit`) and validate with `va_check_profile` / `varcha::check_profile`. Nonzero `reserved`, invalid modes, or unknown bits return `VA_PROFILE`; unknown targets return `VA_UNSUPPORTED`. Bit `0` can mean different features in different words—always keep word and mask paired.

## Core decoding, streams, and packed records

- **`va_step`** borrows immutable input; initialize `va_cursor` (`position = 0`, set `ip`) and `dest.size = sizeof(va_instruction)`. Advance your pointer by the returned length. Raw C records borrow input bytes; C++17 `varcha::decoder` owns a shared byte buffer kept alive by copied instructions.
- **`va_batch` / `va_scan`** fill caller arrays (`va_instruction` or pointer-free `va_summary`) using `stride = sizeof(*out)` and `capacity`. On failure, `written` gives the committed prefix, `cursor` points at the failing instruction, and `VA_MORE` sets `needed`. C++17 `decoder::batch` and `decoder::scan` replace the supplied `std::vector` with the committed prefix.
- **`va_seek`** (C++ `decoder::seek(pos, &offset)`) verifies a byte boundary by scanning from the base IP. Interior offsets fail without moving the cursor and report the containing instruction's start; offsets past end return `VA_RANGE` with offset `0`.
- **Incremental C++17 decoding:** pass `final_input = false` to `varcha::decoder`, check `profile_status()` even on empty input, inspect `needed()` on `VA_MORE`, and call `feed(bytes, is_final)`. Call `feed({}, true)` to close input; subsequent `feed` calls return `VA_CONTEXT`.

### Owned packed records (all 10 targets)

Every target provides an owned, pointer-free packed record filled in batches with the same cursor/stride/partial-result rules as `va_scan`:

| Target | Decode batch | Record (`bytes`) | Common accessors & helpers |
|---|---|---|---|
| x86 | `va_x86_decode` | `va_x86_inst` (`48`) | `va_x86_inst_{header,operands,mnemonic,expand,pack,usage,format_with}` |
| Arm (A64/A32/T32) | `va_arm_decode` | `va_arm_inst` (`32`) | `va_arm_inst_{header,operands,mnemonic,expand,pack,format}` |
| MIPS | `va_mips_decode`, `va_mips_decode_state` | `va_mips_inst` (`32`) | `va_mips_inst_{header,operands,mnemonic,expand,pack,format,encode,effects,profile,next_ip,operand_count,to_bits,from_bits}` |
| Power | `va_power_decode` | `va_power_inst` (`32`) | `va_power_inst_{header,operands,mnemonic,expand,pack,format,encode,effects,profile,next_ip,operand_count,to_bits,from_bits}` |
| EVM | `va_evm_decode` | `va_evm_inst` (`32`) | `va_evm_inst_{header,operands,mnemonic,expand,pack,format,encode,effects,is_short,push_value,to_bits,from_bits}` |
| Lua / LuaJIT | `va_lua_decode` | `va_lua_inst` (`32`) | `va_lua_inst_{header,operands,mnemonic,expand,pack,format,encode,effects,capture_bytes,companion_word,to_bits,from_bits}` |
| CPython | `va_cpython_decode` | `va_cpython_inst` (`32`) | `va_cpython_inst_{header,operands,mnemonic,expand,pack,format,encode,effects,arg,cache_bytes,reconstruct_bytes,target,to_bits,from_bits}` |
| WebAssembly | `va_wasm_decode` | `va_wasm_inst` (`32`) | `va_wasm_inst_{header,operands,mnemonic,expand,pack,format,encode,effects,to_bits,from_bits}` |
| CIL | `va_cil_decode` | `va_cil_inst` (`32`) | `va_cil_inst_{header,operands,mnemonic,expand,pack,format,encode}` (`switch` returns `VA_UNSUPPORTED`) |
| RISC-V | `va_riscv_decode` | `va_riscv_inst` (`32`) | `va_riscv_inst_{header,operands,mnemonic,expand,pack,format,encode,effects,fields,to_bits,from_bits}` |

In-memory record encodings are private to the library build; forged bit words return `VA_INVALID`. C++17 wraps each as `decoder::decode_<target>` and `<target>::{header,operands,mnemonic,expand,pack,format,encode}`.

In `va_instruction`, `VA_REG` stores a target-specific register ID, `VA_SIGNED` stores two's-complement bits, `VA_MEM` stores base/index/width/scale/displacement (plus absolute `value` if `has_target`), `VA_BYTES` borrows `(data, len)`, `VA_TARGET` holds an absolute address, and negative stack counts mean unknown.

### Stream diagnostics

After a failed read or partial batch, `va_diagnose` inspects the uncommitted suffix using the same profile and `final_input` flag without advancing the cursor. It returns `VA_OK` for a valid next read, `VA_END` at final EOF, or the failing status with `cursor.position`/`ip`, `needed` (for `VA_MORE`), and `evidence_len` bytes of context (never a suggested skip length). C++17 `decoder::diagnose()` preserves `last_status()`; Python's [stream diagnostic example](python/README.md#stream-diagnostics) shows retry after `NeedMore`.

### Reusing, editing, and replaying forms

- **`va_exact(&src, &copy)`** (C++ `instruction::exact`) validates code, profile, modifiers, and operands, refreshes derived metadata, and strips source spans (x86 resets IP to `0`; A64 keeps IP for address checks). Initialize both `size` fields.
- **`edited.normalized(out, ip)`** (C++17) validates, encodes at `ip`, and re-decodes into an owning instruction for byte-based analysis (`va_x86_details`).
- **`instruction::replay(ip, out)`** (C++17) copies the original span at its original IP even after `edit()`, returning `VA_CONTEXT` if missing bytes or IP differs.
- **`va_check_item(profile, &item)`** validates `VA_INSTRUCTION`, `VA_REFERENCE`, and power-of-two `VA_ALIGN` items before block assembly.

## Formatting, spans, and x86 listing options

- **`va_format`** formats using the `(out, cap, needed)` protocol (no trailing NUL).
- **`va_render`** emits UTF-8 text and `va_token` spans (`offset`, `len`, `VA_T_*` role, original operand slot or `-1`). Pass zero-initialized `va_format_options` with `size` set and optional strictly-increasing `va_address_name` entries. Probe capacities with `NULL, 0` and retry on `VA_CAPACITY`:

```c
va_format_options opts = {0};
opts.size = sizeof opts;
va_render_counts counts;
int32_t status = va_render(&instruction, &opts, NULL, 0, NULL, 0, &counts);
```

```cpp
varcha::format_options options;
options.names.emplace(0x1002, varcha::address_name{"entry", 4});
options.flags = VA_UPPER_MNEMONICS;
varcha::formatted display;
if (branch.render(display, options) == VA_OK) {
    auto label = display.spelling(display.tokens.at(2)); // "entry"
}
```

- **x86 listing options:** initialize `va_x86_format_options` (`size = sizeof`) with `va_x86_format_defaults(syntax, &o)`, edit flags (`VA_X86_FMT_*`), `number_base`, `immediates`, `memory_size`, `conditions`, or affix `va_span`s, then call `va_format_with`, `va_x86_inst_format_with`, or `va_render_with` (C++: `x86::format_options`, `x86::text`, `instruction::format_with`, `x86::format`, `instruction::render_with`). Defaults match `va_format` verbatim. `InstFormatter`'s per-form cache stays Rust-only.

## Layout, relocation, and A64 movement policies

- **`va_layout_ex`** (C++ `assemble`) packs blocks with `va_layout_options` (`size`, `branches`, external `symbols`, optional `records`). Policies: `VA_WIDEN` (default), `VA_EXACT`, `VA_DIRECT`, `VA_ALLOW_INDIRECT`, `VA_RELAX{,_DIRECT,_INDIRECT}`, `VA_A64_{VENEER,BTI}_{IP0,IP1}`. Query required byte and record counts with `NULL, 0` on `VA_CAPACITY`. VM layouts require one identical profile across all blocks (`VA_PROFILE` on mismatch).
- **`va_relocate`** (C++ `varcha::relocate`) decodes `va_code_block` streams and lays them out in one call with `va_layout_pairs` semantics.
- **`va_map_offset` / `va_stream_map_offset`** (C++ `map_offset`, `stream_map_offset`) translate source instruction boundaries (including 16/32-bit x86 IP wrap) to output offsets; interior offsets return `VA_CONTEXT`.
- **`va_record`** reports `statement`, output `offset`/`len`, `ip`, `address_bits`, `target`, and `expansion`; `VA_FIELD_INSTRUCTION` needs backend encoding; `group_len`/`group_index` describe contiguous groups (such as A64 MOPS or page pairs). Hosted C layout allocates temporary working storage internally (use Rust for fully caller-buffered layout).

### A64 branch veneers

For A64-only layouts, `VA_A64_VENEER_IP0`/`IP1` authorize `X16`/`X17` on taken indirect paths; `VA_A64_BTI_IP0`/`IP1` additionally require a compatible explicit `BTI` in the supplied layout ([VENEERS.md](../backends/arm/VENEERS.md)). `va_record.expansion` tags `VA_A64_PAGE_IP0`/`IP1` (`ADRP`+`ADD`), `VA_A64_WIDE_IP0`/`IP1` (4 move-wides), and `VA_A64_LITERAL_{PAGE,IP0,IP1}` (allow up to 13 records per branch or query `record_count`). Inspect scratch clobbers and `return_ip` with `va_a64_veneer_info(&branch, mapping.ip, record.expansion, &info)` (C++ `varcha::a64_veneer_info`).

### A64 page associations

`va_layout_pairs` (C++ `assemble_with_pairs`) accepts `va_page_pair` entries binding an `ADRP` item index to its immediate `LO12` consumer inside the same block (`VA_PAGE_LABEL`, `VA_PAGE_ABSOLUTE`, or `VA_PAGE_SOURCE` with signed `addend`). Allow 4 records per pair; direct jumps into the second member fail with `VA_CONTEXT`. See [PAGE_PAIRS.md](../backends/arm/PAGE_PAIRS.md) and [Python example](python/README.md#a64-page-associations).

## x86 extensions

### Selection, registers, and absolute references

- **Scalar selection:** `va_x86_mnemonic_at`, `va_x86_select(profile, ip, name, flags, args, count, &out)` (supports opcode-qualified names like `reservednop_0f1f`, alternates like `sal_r6`/`test_r1`/`_82`, and `VA_X86_EVEX` APX promotion), `va_x86_select_query` (recovers selector + flags), `va_x86_{push_flags,pop_flags,retf,mov_moffs,reserved_nop}`, and `va_x86_{shorten,promote,set_relative_ip_width}`.
- **Registers:** `va_x86_{gpr,high8,st,mm,tmm,cr,dr,tr,bnd,segment,xmm,ymm,zmm,opmask,bsr0}` and `va_x86_register_query` (`CR`/`DR` IDs: 32-bit `269–300`, 64-bit `301–332`; `TMM` `261–268`; `TR3–TR7` need `mov-tr` in `extensions_1`). Prefix flags: one segment (`VA_X86_ES..GS`), `HINT_{TAKEN,NOT_TAKEN}`, `NOTRACK`, `BND`, `BRANCH{16,32,64}`, `NEAR`, `OPERAND_OVERRIDE`, `FULL_IMMEDIATE`.
- **Absolute references:** `VA_REFERENCE` binds labels to disp16/32/moffs memory, address immediates, and far-pointer offsets (`VA_FIELD_ABSOLUTE`). Query/edit/locate with `va_x86_{address_operand,set_address,address_span}` (C++ `x86::assembler::emit_reference`). Moved code follows iced's data-address rule for code-segment RIP/EIP-relative and absolute addresses targeting moved instruction starts ([BLOCKS.md](../backends/x86/BLOCKS.md#data-addresses-in-moved-code)).

### x86 vector selection

`va_x86_select_vector` takes Intel-order operands and `va_x86_vector_options` (optional prefix, explicit `bits`, EVEX decorators, `VA_VECTOR_ADDRESS_OVERRIDE`, segments). Enumerate forms with `va_x86_vector_candidates`, recover constraints with `va_x86_vector_options_query`, and check Knights Corner with `va_x86_{knc_at,knc_query,knc_make,select_knc}`. See [VECTOR-SELECT.md](../backends/x86/VECTOR-SELECT.md).

### x86 vector and tile construction

The [AVX10](../backends/x86/AVX10.md) / [ACE](../backends/x86/ACE.md) catalog exposes 504 forms under 195 names via `va_x86_vector_at`, `va_x86_vector_make` (with `va_evex_options`), and `va_x86_vector_query` (reporting BSR0 access, scale groups, paired sources, MXCSR masks, butterfly control, and `avx10_version`). C++17 drops the `va_` prefix.

### Metadata, scans, dependencies, effects, and processors

- **Per-form metadata:** `va_x86_forms` (cache result, ~1 s per profile), `va_x86_op_info_from_code`, `va_x86_op_info_for`, `va_x86_{op_code_string,instruction_string,op_cpuid,representative,form_name}`, `VA_X86_MOD_*`, `va_x86_encode_fields`.
- **Compact physical fields & length scan:** `va_x86_scan_fields` (`48` B `va_x86_field_summary`, `255` = absent ModRM/SIB) and `va_x86_scan_lengths` (`uint8_t` array, parallel chains; returns `VA_UNSUPPORTED` on Arm).
- **Data dependencies:** `va_x86_usage{,_with_stack,_with_repeat}`, `va_x86_{masked_memory_use,mvex_masked_memory_use,bit_string_use,virtual_address,string_query,legacy38_implicit,padlock_query_for,d3now_query}`.
- **Flags, x87, MXCSR, CPUID, audit, traits:** `va_x86_details`, `va_x86_observe{,_result,_operand}`, `va_x86_double_shift_overflow{,_cl}`, `va_x86_conditional{,_move}`, `va_x87_{condition,stack,state_query}`, `va_x86_mxcsr_query` (incl. `ftz`), `va_x86_cpuid{,_for}`, `va_x86_diagnose{,_with}`, `va_x86_audit`, `va_x86_operation`, `va_x86_traits_query`, `va_x86_relative_target_bits`.
- **Processors & generations:** `va_x86_processor_at_mode`, `va_x86_padlock_features`, `va_x86_generation_{at,query}`, `va_x86_{form,profile}_generation`, `va_x86_generation_model_at`. Early 16-bit dialects live in `x86-16-early` / `extensions_2` (`pop-cs`, `early-*`); historical/Cyrix switches live in `extensions_1`.

## Arm extensions (A64, A32, T32, Thumb-16)

All C++17 helpers sit in `varcha::` (dropping `va_`) and auto-initialize `size` fields. Enumerators end at `VA_END`.

```cpp
#include <varcha.hpp>

int main() {
    using namespace varcha;
    profile p{};
    if (defaults(VA_ARM, p)) return 1;
    arm::assembler code(p);
    constexpr std::uint32_t done = 7;
    result image;
    if (code.profile_status() ||
        code.emit("add", {arm::x(0), arm::x(1), arm::immediate(4096)}) ||
        code.branch("cbz", done, {arm::w(2)}) ||
        code.emit("cmp", {arm::x(0), arm::immediate(0)}) ||
        code.branch("b", done, {}, 1) ||
        code.emit("nop") || code.bind(done) || code.emit("ret") ||
        code.assemble(0x1000, image)) return 2;
    return image.output.size() == 24 ? 0 : 3;
}
```

- **Scalar & explicit addressing:** `va_arm_select` (condition `-1` or `0..=15`; `arm::w`/`x`/`wsp`/`sp`, `arm::mem`, `arm::indexed`), `va_arm_select_with` (`PLAIN`, `PRE_INDEX`, `POST_INDEX`, `INDEX`), `va_arm_select_arranged` (`va_arm_arrangement`, `va_arm_scalable_forms`), `arm::assembler::literal`.
- **Arm32 / Thumb-16 / M-profile:** `va_arm_decode` / `va_arm_inst_*` cover modes `16` and `32` (`2` or `4` B); `arm::assembler` supports `branch32`, `thumb16`, `thumb16_branch`, and `adr32` via `va_arm_{branch32_make,thumb16_make,adr32,thumb_imm_make,transfer_query,table_target}`.
- **Catalogs (`_at`, `_make`, `_query`):** `integer` (`159`), `branch64` (`51` + `compare_branch`), `crypto`, `load` (`_address`), `ordered`, `atomic` (`237`), `fpatomic` (`120`, LSFE), `rcw` (`64`), `mte` (`25`, `_resolve`), `mops` (`132` stages / `44` triplets, `_decode_group`/`_check_group`/`_scan`/`_encode_group`, C++ `arm_mops_stream`), `pauth` (`51` + `14` hint aliases), `system64`, `system_op`, `system_register{,_named}`, `system_pair_register`, `hint` (`128`), `amx` (Apple), `mixed` (`107`).
- **FP & SIMD queries:** `va_arm_fp_{register,identify,constant,assemble,query,status_query,controls_query,bf16_query,complex_query,arithmetic_query,conversion_query,conversion_make}`, `va_arm_saturation_{query,make}`, `va_arm_simd_make`, `va_arm_vector_effects`, `va_arm_streaming_query` (incl. `VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT = 3`).
- **Audit & conditions:** `va_arm_audit` (5 `va_arm_effect_gap` values, `UNCLASSIFIED = 5`), `va_arm_condition`, `VA_ARM_UNALLOCATED_PSTATE`, `VA_ARM_MOD_*`.

### A64 unprivileged transfers

`va_arm_lsui_{at,select,make,query}` covers the 64 [LSUI forms](../backends/arm/LSUI.md) (requires `lsui` in `profile.extensions`; Q pairs also require FP). `effective_order` reflects discarded atomic results; `constrained` flags overlaps/SBO violations.

### A64 scalar effects

`va_arm_scalar64_query(&item, nzcv, &detail)` and `va_arm_condition_holds(cond, nzcv, &passed)` report W/X aliases, SP/ZR, implicit links, flow, path-specific flags (`VA_ARM_NZCV_UNKNOWN` for nominal), CRC32, system transfers, and integer memory operations ([SCALAR64.md](../backends/arm/SCALAR64.md)).

### SVE MOVPRFX pairs

`va_arm_movprfx_{make,prepend,query,encode_pair}` validates adjacent prefix/consumer pairs (`COMPATIBLE`, `REJECTED` with conflicting slot, or `UNVERIFIED`), returning `VA_CONTEXT`/`VA_UNSUPPORTED` on rejected/unverified `prepend` or `encode_pair` ([MOVPRFX.md](../backends/arm/MOVPRFX.md)).

### Explicit SVE policies

Use `va_arm_sve_form` (C), `arm_sve_make` (C++17), or `ArmSveKind.form` (Python) with `VA_SVE_` prefixes: `BRKA_{ZERO,MERGE}`, `BRKB_{ZERO,MERGE}` (`8`-bit), `CPY_IMM_{ZERO,MERGE}` (`8/16/32/64`-bit), `CPY_IMM_{ZERO,MERGE}_LSL8` (`16/32/64`-bit), and `FEXPA` (`16/32/64`-bit; alt `a64-sme2` + `ssve-fexpa`). Other SVE/SME catalogs: `sve_{intx,unary,extra,perm,arithmetic,fp,transfer,query,query_ex,fp_controls_query}` and `sme_{query,query_ex,transition,minimum_svl,accepts_length,tile_index,tile,tile_*,array_*,transfer_*,outer_*,fp_controls_query}`.

## MIPS, Power, RISC-V, and VM extensions (ABI 10)

All eight additional targets follow the same `(out, cap, needed)` and `VA_END` conventions; C++17 wrappers sit under `varcha::` in [varcha.hpp](cpp/include/varcha.hpp).

### MIPS (`VA_MIPS = 3`)

- **Decode & select:** `va_mips_decode`, `va_mips_decode_state` (threads delay-slot `State { a, b }`), `va_mips_select`, `va_mips_pc_relative`, `va_mips_bank_{id,register}`, `va_mips_{fpr,fp_register,fp_effects,fcsr_effects}`.
- **Sub-ISAs:** `va_mips_standard_{make,effects}`, `va_mips_micro_{make,multiple,effects}` (microMIPS32/64).

<a id="mips16e"></a>

#### MIPS16e and MIPS16e2

`va_mips16_{form_at,make,branch,jump,register_jump,stack,with_slot,effects}` and `va_mips16e2_{form_at,example,effects}` expose MIPS16e/MIPS16e2 form catalogs, branch/jump/stack frame constructors, explicit delay-slot pairing (`with_slot`), and effect queries. See [backends/mips/README.md](../backends/mips/README.md).

### Power (`VA_POWER = 4`)

- **Decode & select:** `va_power_decode`, `va_power_select`, `va_power_{branch_query,integer_effects,fp_effects,vector_effects}`.
- **Catalogs & sub-ISAs:** `va_power_{classic,extended,system,spr}_{at,select,make,query}`, `va_power_vle_{make,branch,context_query}`, `va_power_atomic{,_query}`, `va_power_{move_acc,ger,mma_query}`.

<a id="power-fixed-point-arithmetic"></a>

#### Power fixed-point arithmetic

`va_power_alu_{at,select,make,query}` enumerates, selects, constructs, and inspects Power fixed-point ALU forms and XER/CR side effects (`va_power_integer_effects`). See [backends/power/INVENTORY.md](../backends/power/INVENTORY.md).

### RISC-V (`VA_RISCV = 10`)

`va_riscv_decode`, `va_riscv_select`, `va_riscv_inst_fields`, `va_riscv_{auipc_addi,auipc_jalr}` (paired PC-relative helpers), `va_riscv_{reg_name,csr_name,effects}`.

### EVM (`VA_EVM = 5`)

`va_evm_decode`, `va_evm_{opcode,make,select,push,value,dependency,declare_jump}`, static control/stack analysis (`va_evm_{build_jumpdests,is_jumpdest,validate_jumps,analyze_stack}`), and EOF v1 (`va_evm_{parse_eof,validate_eof}`).

### Lua and LuaJIT (`VA_LUA = 6`)

PUC Lua (`5.1–5.4`): `va_lua_{decode,read,select,capture_at,arithmetic,for_loop,word_lines,splice,splice_with_debug,rewrite_with_debug,verify}`. LuaJIT v2: `va_jit_{read,patch,recover_snapshot,snapshot_for,for_loop,debug_locals,splice,splice_with_debug,rewrite_with_debug,verify}`.

### CPython (`VA_CPYTHON = 7`)

`va_cpython_decode`, `va_python_{read,make,select,canonical,opcode_info,operand_spec,compiler_window,compare,load_attr,stack_io,deoptimize,deoptimize_stream,monitoring_event,resolve_monitoring,remap,splice}`, plus zero-heap `.pyc` and stack analysis (`va_python_{pyc_header,pyc_codes,analyze_stack}`).

### WebAssembly (`VA_WASM = 8`)

`va_wasm_decode`, `va_wasm_{operators,from_encoding,select,read,check_body,validate,depths,br_table,with_depths,with_labels,remap,replace,replace_tags}`, `va_wasm_{simd,atomic}`, `va_wasm_{gc,gc_immediate_of,gc_make,ref_eq}`, and exception handling (`va_wasm_{catches,exception,tag_types}`).

### CIL and Mono (`VA_CIL = 9`)

`va_cil_decode` / `va_cil_inst_*` (32 B records), `va_cil_{operators,mono_operator,select,simple,constant,variable,branch,raw_prefix,switch,reference,effects}`, prefix/token/switch rewriting (`va_cil_{prefixes,with_prefixes,switch_targets,with_switch_targets,tokens,token_sites,with_tokens,method_tokens,method_token_sites,method_replace_tokens,replace}`), signatures and stack analysis (`va_cil_{parse_signature,parse_local_signature,analyze_stack,analyze_stack_locals}`), and PE/metadata container + Partition III verifier (`va_cil_pe_{methods,method_body,token_name,analyze_method,verify_method}`).
