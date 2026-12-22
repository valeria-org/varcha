# Varcha preview ABI 10

Use the [C header](c/include/varcha.h) directly or include [varcha.hpp](cpp/include/varcha.hpp) for C++17. The installed CMake package exposes `Varcha::varcha` for the shared library and `Varcha::static` for the static library on Windows and [GNU/Linux](../cmake/LINUX.md). The [example clients](../consumers/examples/) consume an installed SDK and share no Cargo source. Python uses the same [C ABI](python/README.md) via the standard library.

The SDK supports all 10 active targets under ABI 10: x86 (`VA_X86 = 1`), Arm (`VA_ARM = 2`, modes 64/32/16), MIPS (`VA_MIPS = 3`, standard/microMIPS/MIPS16e/MIPS16e2), Power (`VA_POWER = 4`, classic/POWER10 prefixed/VLE), EVM (`VA_EVM = 5`), Lua/LuaJIT (`VA_LUA = 6`), CPython (`VA_CPYTHON = 7`), WebAssembly (`VA_WASM = 8`), CIL (`VA_CIL = 9`), and RISC-V (`VA_RISCV = 10`). Use `va_preset_at` to discover all 100 supported configurations (5 x86, 23 Arm, 17 MIPS, 8 Power, 11 EVM, 6 Lua, 5 CPython, 11 Wasm, 10 CIL, 4 RISC-V). Zero target IDs in `1..=10` remain reserved.

**Rebuild native clients and reinstall the matching wheel when upgrading from ABI 1–9.** ABI 10 promotes MIPS and Power to active targets (with 32-byte owned `va_mips_inst` and `va_power_inst` records, `va_mips_decode_state` for stateful delay-slot decoding, `va_mips_select`, `va_power_select`, standard/microMIPS/MIPS16/MIPS16e2/FP/FCSR/bank APIs, and Power integer/FP/vector/branch/ALU/extended/system/SPR/VLE/atomic/MMA APIs), exposing **634 functions, 244 records and 1,799 fields** (checked against 890 parity rows and 2,560 profile-bit positions across 40 feature-word columns). Earlier, ABI 9 promoted EVM, Lua/LuaJIT, CPython, WebAssembly, and RISC-V to active targets (with 32-byte owned `va_{evm,lua,cpython,wasm,riscv}_inst` records, `select`, `va_riscv_{auipc_addi,auipc_jalr,reg_name,csr_name,effects}`, EVM jump/stack/EOF helpers, Lua/JIT `verify`, CPython `.pyc`/stack helpers, and `VA_FIELD_BIG_ENDIAN`), exposing **549 functions, 218 records and 1,584 fields** (checked against 773 parity rows and 2,048 profile-bit positions). Earlier, ABI 8 promoted Arm A32/T32/Thumb-16 and CIL to active targets and, with the additive CIL container/local-signature, owned-record and Partition III verifier exports (`va_cil_method_def`, `va_cil_parse_local_signature`, `va_cil_pe_*`, `va_cil_analyze_stack_locals`, `va_cil_decode`, `va_cil_inst_*`), exposes **405 functions, 155 records and 1,187 fields** (checked against 685 parity rows and 768 profile-bit positions). `va_exact` and `va_check_item` now accept `VA_CIL`. Earlier, ABI 7 (Varcha 0.2.0) kept 303 functions, 119 records and 920 fields with unchanged binary layouts (304 functions after adding `va_arm_inst_pack`), replaced `VA_ARM_STREAMING_REQUIRES_FA64_OR_SME2P2` with `VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT` (= 3), shrank `va_arm_effect_gap` to 5 values (`VA_ARM_GAP_VENDOR` = 4, `VA_ARM_GAP_UNCLASSIFIED` = 5), and removed `VA_X86_GAP_MXCSR_CLASS` (`VA_X86_GAP_UNCLASSIFIED` = 22). Earlier, ABI 6 renamed the second extension word of `va_profile` from `extensions_hi` to `extensions_1` and its discovery function from `va_extension_hi_at` to `va_extension_1_at`. In the 16 A64 records that carry them, it renames `feature` to `options`, `streaming_feature` to `streaming_options` and `va_arm_fp_controls.extension` to `extensions`. `va_arm_mops_form` names its masks `options` and `extensions`, and `va_x86_padlock_info` and `va_x86_d3now_info` name theirs `extensions`. `va_x86_mxcsr` gains an `ftz` byte between `daz` and `exceptions`, following the [naming decisions](../API.md#naming-decisions-14-december-2026). ABI 5 removed the disabled targets’ exports. The active target IDs and the 40-byte profile retain their values and layout. Before passing any records, check `va_version() == VA_ABI_VERSION` and `va_instruction_size() == sizeof(va_instruction)` in C or call `varcha::compatible_abi()` in C++17. Replace an older prebuilt library and its headers together, even within ABI 8. The C++17 helper `varcha::runtime_abi()` reports `version` and `instruction_size`. It leaves the size at zero when the version differs. Its `compatible()` method checks these two values only. A missing imported function can cause a link or load failure before the program runs.

The [parity table](PARITY.md) records which Rust capabilities each language exposes and which stay Rust-only.

On first native use, Python also checks for every export required by the wheel. The [build-host check](../tools/check_package_docs.py) compares both archived headers and the Python binding files with the current sources. These checks cannot identify a change in behavior that leaves the ABI and exports unchanged.

The [offline Rust and C declaration check](../tools/check_rust_abi.py) compares the exported signatures, pointer types, array lengths and ordered fields of the enabled Rust C modules with the public header. It recognizes the two borrowed span names that share a representation. It also checks that mutations such as reordered fields and a missing `repr(C)` are rejected. The compiler and installed-client tests below check the actual builds.

The [ABI check](../tools/check_native_abi.py) compares function declarations and record fields in the installed C header with the loaded Python wheel. It compares the loader's required exports with the header and resolves every declared entry point. Run `python -I tools/check_native_abi.py /path/to/include/varcha.h --clang clang` to also compare compiler-reported record sizes, alignments and field offsets. The compiler option is independent of the Rust engine and optional during installation. The installed C and C++17 clients exercise native calls separately.

| `va_profile` member | Byte offset | C type | Meaning |
|---|---:|---|---|
| `target` | 0 | `uint16_t` | Target identifier |
| `reserved` | 2 | `uint16_t` | Must be zero |
| `mode` | 4 | `uint32_t` | Target-specific mode |
| `options` | 8 | `uint64_t` | Primary feature and policy mask |
| `extensions` | 16 | `uint64_t` | Independent target-specific feature mask |
| `extensions_1` | 24 | `uint64_t` | Second target-specific extension mask |
| `extensions_2` | 32 | `uint64_t` | Third target-specific extension mask |

The profile occupies 40 bytes. Use `va_default` or a named preset to initialize all fields. A nonzero reserved word or an unknown bit in any extension word returns `VA_PROFILE`. To migrate a custom profile, preserve the existing masks and initialize new words to zero. Copy every word when retaining a named preset.

`va_step` borrows the immutable input. Supply a pointer at the current position. Initialize the cursor to zero and set its IP. Set the destination's size to `sizeof(va_instruction)`. Advance your byte pointer by the returned length after success. All byte pointers in the result are valid as long as that byte storage stays alive and unchanged. Raw C structs do not retain references. The C++ decoder owns a shared byte vector, and copying an instruction retains that buffer. External payloads added through `edit()` remain caller-owned.

A record stores its original location, opcode offset, operands and modifiers. For `VA_REG`, `value` carries a target-specific register ID. For `VA_SIGNED` it carries the two's complement bit pattern. `VA_MEM` uses base, index, width, scale and displacement. If `has_target` is set, `value` is the absolute data address. `VA_BYTES` borrows `data` and `len`. `VA_TARGET` carries an absolute address. Operand read and write masks refer to operand indices. Negative stack counts mean unknown.

`va_x86_decode` fills an array of 48-byte `va_x86_inst` packed records. Each record holds every explicit operand and borrows neither the input nor the library state. Copy and store records freely. The layout is private to the library build, so read records with `va_x86_inst_header`, `va_x86_inst_operands` and `va_x86_inst_mnemonic`. For effects, formatting and encoding, `va_x86_inst_expand` produces a full `va_instruction`, optionally borrowing the original bytes. `va_x86_inst_usage(profile, &record, stack_bits, &info, out, capacity, &needed)` reports the uses of a packed record under the rules of `va_x86_usage` without expanding the common integer and SSE move forms. The profile must have the record's mode, and zero stack bits select the code width. C++17 offers `x86::usage(profile, record, info, uses)` and Python `X86Inst.usage(profile)`. The cursor, stride and partial-result rules match `va_scan`. C++17 offers `decoder::decode_x86` and the `x86::header`, `x86::operands`, `x86::mnemonic` and `x86::expand` helpers. Python offers `Decoder.decode_x86()`, which returns `X86Inst` values. Their `operands`, `mnemonic` and `expand()` call the library on request.

`va_arm_decode` fills 32-byte `va_arm_inst` Arm records (A64, A32, T32 and Thumb-16) under the same rules. Read them with `va_arm_inst_header`, which includes the instruction word, `va_arm_inst_operands`, `va_arm_inst_mnemonic` and `va_arm_inst_expand` (which validates mode matching and allows 2-byte Thumb-16 input). `va_arm_inst_format` lists a record without expanding it, with the `(out, cap, needed)` protocol of `va_format`. Its text equals `va_format` on the record that `va_arm_inst_expand` gives under the same profile, which names system registers. The four words come from the library. A forged record returns `VA_INVALID`. C++17 offers `decoder::decode_arm` and the `arm::header`, `arm::operands`, `arm::mnemonic`, `arm::expand` and `arm::format` helpers. Python offers `Decoder.decode_arm()` and `ArmInst`, with `ArmInst.format(profile)` and `ArmInst.len` (`2` for narrow Thumb-16, `4` otherwise). `va_cil_decode` fills 32-byte `va_cil_inst` records for non-`switch` ECMA-335 and Mono instructions (`switch` returns `VA_UNSUPPORTED`), with `va_cil_inst_{header,operands,mnemonic,expand,pack,format,encode}` and `va_cil_pe_verify_method` (`strict` `0` for execution-engine validity, `1` for verifiable IL).

`va_batch` fills an array of `va_instruction` records, and `va_scan` fills pointer-free `va_summary` index entries. Set the stride to `sizeof(*out)` and capacity to the number of records. The library initializes the used entries. On decode failure `written` counts the committed prefix, `cursor` points at the failing instruction and `VA_MORE` reports the minimum additional input in `needed`. For the next call, advance the byte pointer by the change in `cursor.position`. C++ `decoder::batch` and `decoder::scan` replace the supplied vector with the completed prefix, even on a decode error. Returned instructions retain the underlying byte buffer.

`va_x86_mnemonic_at` and `varcha::x86::mnemonic_at` enumerate the scalar selector. C++ names are `std::string_view` values valid while the native library remains loaded. Use `va_x86_gpr` for general registers, `va_x86_segment` for ES through GS and `va_x86_select` for a checked instruction without source bytes. Set the output size first. C++ offers `x86::select` and the label-aware `x86::assembler`. Check `profile_status()` and each method's returned status. `snapshot(base, block)` produces a block for combined layout. See the [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) clients for working examples.

Use [opcode-qualified selectors](../backends/x86/SCALAR-SELECT.md#opcode-qualified-selectors) for ambiguous encodings. For example, `x86::select(p, "reservednop_0f1f", {eax, ebx}, out, VA_X86_REPNE)` requests `F2 0F 1F D8`. The profile must permit that exact assignment. The dedicated `va_x86_reserved_nop` helper continues to require `force-reserved-nop`. Zero-operand `undoc_d9d7` and the seven related selectors use `cyrix-fpu` in legacy modes.

The [alternate group encodings](../backends/x86/SCALAR-SELECT.md#alternate-immediate-and-shift-encodings) include `sal_r6`, `test_r1` and the eight legacy `_82` names. Pass `VA_X86_FULL_IMMEDIATE` to keep a shift count of one as a byte. `VA_X86_EVEX` is a 32-bit unsigned mask that requires an APX EVEX encoding, like the `{evex}` pseudo prefix. The selector first chooses the ordinary operation, width and direction, then keeps an EVEX form already implied by NF, a new data destination, ZU or extended registers, or rebuilds the same form in the promoted map. For example, `add eax, ebx` with `VA_X86_EVEX` encodes as `62 F4 7C 08 01 D8`. The flag requests neither NF nor a new data destination, and operations without an EVEX form return `VA_OPERAND`.

For [x87 status-word conditions](../backends/x86/INSTRUCTION-INFO.md#x87-status-word-conditions), call `va_x87_condition(&i, &fsw)` or C++17 `i.x87_condition(fsw)` with a `va_x87_condition_info` output. The masks use `VA_X87_C0` through `VA_X87_C3`. `if_complete` identifies results that require a clear output C2. For FPREM1 these are the quotient bits in C0, C3 and C1. `fsw.c1` describes the C1 dependency, including stack faults and rounding. `VA_UNSUPPORTED` leaves the output unchanged.

Use `va_x86_st(index, &operand)` or C++17 `x86::st(index, operand)` for x87 stack positions 0 through 7 relative to TOP. The [scalar selector](../backends/x86/SCALAR-SELECT.md) accepts all 95 x87 and WAIT names. For example, `x86::select(p, "fsubp", {st3}, out)` selects ST(3) minus ST(0) followed by a pop. An explicit memory operand can take one `VA_X86_ES`, `VA_X86_CS`, `VA_X86_SS`, `VA_X86_DS`, `VA_X86_FS` or `VA_X86_GS` flag. Use the same flags for string sources and XLAT. `VA_X86_HINT_TAKEN` and `VA_X86_HINT_NOT_TAKEN` select conditional branch hints. `VA_X86_NOTRACK` selects 3Eh on indirect CALL and JMP. These share the segment prefix slot and cannot be combined. Choose a control-transfer width with `VA_X86_BRANCH16`, `VA_X86_BRANCH32` or `VA_X86_BRANCH64`. `VA_X86_NEAR` controls the displacement form separately. `VA_X86_OPERAND_OVERRIDE` selects an alternate operand size for memory descriptor operations.

`va_x86_mm` and `va_x86_tmm` take indices 0 through 7 for MMX and AMX tile registers respectively. C++ offers `x86::mm` and `x86::tmm`. Tile IDs run from 261 to 268. Their width is zero because the active tile configuration determines the shape.

`va_x86_cr(index, width, &operand)` and `va_x86_dr(index, width, &operand)`
create control and debug register fields. C++ offers `x86::cr` and `x86::dr`
with an output reference. Use width 64 in long mode and 32 in both legacy
modes. Indices 0 through 31 at width 64 and 0 through 15 at width 32 include reserved fields so callers can compare
decoded operands. For example, `0F 20 C9` names CR1. The default profile
reports the instruction unavailable and the diagnostic marks the invalid
operand. Strict decoding rejects it, as does checked MOV assembly.

`va_x86_tr(index, &operand)` and `x86::tr(index, operand)` name the 32-bit test-register fields 0 through 7. The generic profile recognizes [historical transfers](../backends/x86/SYSTEM.md). To assemble TR3 through TR7, select a 16- or 32-bit profile and set the `mov-tr` bit of `extensions_1`.

Use `va_x86_processor_at_mode(index, mode, &cpu)` or `varcha::x86_processor(name, cpu, mode)` for a [processor baseline](../backends/x86/PROCESSORS.md). The shorter forms default to 64 bits. Repeat the lookup when changing modes to obtain the corresponding feature masks.

The [processor generations](../backends/x86/GENERATIONS.md) before CPUID are `va_x86_generation` values from `VA_X86_GEN_8086` to `VA_X86_GEN_CPUID`, and `VA_X86_GEN_FEATURE` covers every later form. `va_x86_generation_at` names each one with the `extensions_2` bit that excludes its additions and the bits of a processor of that generation. `va_x86_generation_query`, `va_x86_form_generation` and `va_x86_profile_generation` report the generation of an instruction, of a form ID under a profile's mode, and the newest one a profile admits. `va_x86_generation_model_at(index, mode, &model)` enumerates the models from the 8086 to the 80486 with CPUID and their decode profiles. The 8086 to 80286 models are 16-bit only and return `VA_PROFILE` at another mode. C++17 offers `instruction::x86_generation`, `x86_form_generation`, `x86_profile_generation`, `x86_generation_info` and `x86_generation_model(name, model, mode)`. Python offers `Instruction.x86_generation()`, `x86_form_generation`, `x86_profile_generation`, `x86_generations()` and `x86_generation_models(mode)`.

| Width | CR IDs | DR IDs |
| ---: | --- | --- |
| 32 | 269–284 | 285–300 |
| 64 | 301–316 | 317–332 |

`va_x86_legacy38_implicit` and C++ `instruction::x86_legacy38_implicit` report implicit EAX and XMM access for covered legacy 0F 38 Key Locker, blend and SHA instructions. Bit n in each XMM mask refers to XMMn. Writes include conditional updates and clobbers. Read explicit operand access from the instruction effects. The query accepts original bytes or a checked constructed instruction and returns `VA_UNSUPPORTED` when no implicit operands are modeled for that form.

`va_x86_cpuid` returns CPUID requirements for classified [scalar](../backends/x86/CPUID-SCALAR.md), [legacy and vendor-specific](../backends/x86/CPUID-LEGACY.md), [APX](../backends/x86/APX-CENSUS.md#cpuid-requirements) and [vector](../backends/x86/CPUID-VECTOR.md) encodings. Call with `NULL,0` for the test count. The C++ wrapper is `instruction::x86_cpuid(std::vector<va_x86_cpuid_test> &out)`. Group numbers start at zero. A match needs every test in at least one group. For each test, read the named output register at the given leaf and subleaf from the caller's CPU data. Compare the masked value to the expected value, using `>=` when `at_least` is set. `VA_UNSUPPORTED` means the encoding has no classification here. Python `Instruction.x86_cpuid()` returns grouped tests or `None`. A Python test accepts a 32-bit register value through `test.matches(value)`.

For prefetch instructions, `va_x86_cpuid_for` takes `VA_X86_VENDOR_INTEL` or `VA_X86_VENDOR_AMD` after the view. C++ accepts the vendor before the output vector. Python accepts `i.x86_cpuid(vendor=cpu.vendor)`. The [enumeration rules](../backends/x86/README.md) apply to the decoded operation. They preserve the caller's choice of aliases.

`va_x86_string_query` accepts a decoded instruction, count and RFLAGS. It returns index and count register IDs, widths, a signed step, source segment and iteration bounds where defined. C++ offers `instruction::x86_string_info`. For ENTER, `va_x86_details` exposes both `immediate` and `immediate2` spans. Use `VA_X86_BND` for the MPX prefix and `VA_X86_BRANCH16` for a 16-bit target on supported profiles.

`va_format` uses the original bytes when present and can also format a selected x86 instruction before placement. `va_x86_details` requires original bytes for field offsets. After editing a record, use `va_encode` and decode the new bytes to refresh the derived fields. For x86 details, `cl=-1` keeps the count unresolved. A nonzero guard mask makes the separate observation conditional on a nonzero masked count. `source` points at a static evidence URL or a path within the source archive. No CPU profile is selected automatically.

`va_x86_details` reports architectural flags and constant observations. `va_x86_observe` exposes the [processor-specific rules](../backends/x86/README.md#undefined-flags), including bits that retain incoming values (`from_prior`) or depend on the low half of a product (`from_product`). Supply pointers to known values to resolve those masks into `set` and `cleared`. Pass NULL to keep a dependency explicit. All masks use architectural RFLAGS bit positions. The six named samples have separate scopes. `VA_UNSUPPORTED` means there is no corresponding rule. The C++ method takes the result by reference first, followed by the processor, optional CL and optional input pointers.

`va_x86_observe_result` also exposes `from_result` in a new `va_x86_result_observation`. Its `flags` field holds the original ABI 4 observation. For [selected Ryzen BMI forms](../backends/x86/FLAGS.md#result-parity) the new mask contains PF. Pass the destination value to resolve it or NULL to retain the dependency. The C++17 call is `insn.x86_observe_result(out, cpu, &value)`.

For [immediate shifts](../backends/x86/FLAGS.md#immediate-shifts) and measured [register](../backends/x86/FLAGS.md#immediate-register-rotates) and [direct memory](../backends/x86/FLAGS.md#immediate-memory-rotates) rotates, use `va_x86_observe_operand` or `insn.x86_observe_operand(out, cpu, &original, &prior)`. For memory, `original` holds the little-endian value read before the shift or rotate. `va_x86_operand_observation.result` holds the existing result observation. The additional fields describe OF when a value is missing. XOR the selected bits of the original operand in `overflow_operand_mask`, incoming CF if `overflow_carry` is set, and `overflow_invert`. If the mask and carry are both zero, consult the existing flag masks. Older calls omit symbolic OF, retain representable bits such as shift AF, and report `VA_UNSUPPORTED` if nothing remains. For CL-count rotates of [registers](../backends/x86/FLAGS.md#register-rotates-by-cl) or [direct memory](../backends/x86/FLAGS.md#memory-rotates-by-cl), supply the original low byte in `cl`. Use -1 for an unknown count. The expression accounts for overlap with CL, ECX and RCX.

For [immediate double shifts](../backends/x86/FLAGS.md#immediate-double-shifts) use `va_x86_double_shift_overflow(&i, cpu, destination, source, &out)` or C++17 `i.x86_double_shift_overflow(cpu, destination, source, out)`. Pass the original values in Intel order, including the loaded value of a memory destination. The immediate supplies the count and no prior flags are needed. Success writes a byte containing zero or one. Missing evidence, a defined or preserved OF and inconsistent self-register inputs return `VA_UNSUPPORTED` with unchanged output. SHLD and same-register SHRD also expose their destination-only mask through `va_x86_observe_operand`.

For [SHRD by CL](../backends/x86/FLAGS.md#overflow-with-a-known-cl) use `va_x86_double_shift_overflow_cl(&i, cpu, destination, source, cl, &out)` or C++17 `i.x86_double_shift_overflow_cl(cpu, destination, source, cl, out)`. The same result and error rules apply. Pass the original CL byte, matching the full low byte of any ECX or RCX data operand. A memory base of RCX imposes no constraint on a loaded value.

For [byte shifts by eight](../backends/x86/FLAGS.md#single-shifts-by-cl), `carry_operand_mask` selects the original operand bit that becomes CF. This mask is 1 on SHL and SAL or 128 on SHR where a data input is needed. It is zero otherwise. Supply the original byte to `va_x86_observe_operand` or its C++17 wrapper to resolve both CF and OF. Supplying prior flags cannot resolve outgoing CF. If CL supplies both the data and the count, the query uses that byte directly. These rules also apply to [immediate shifts](../backends/x86/FLAGS.md#immediate-shifts), where the immediate supplies only the count. The additional byte follows `reserved` in the original record's trailing padding. Existing field offsets and record size are unchanged.

`va_layout` accepts a sequence of blocks with absolute bases. A reference patches an address-bearing operand to a declared label. Output bytes are packed in block order. The returned mapping records offsets, relocated IPs, source spans, widened forms and labels. Provide one entry per item, including labels. The hosted C ABI allocates temporary layout storage. Use the Rust API for a fully caller-buffered layout.

The ABI assumes properly aligned, initialized inputs and disjoint, writable output regions of the declared capacities. Status and size queries do not validate native memory ownership. C++ convenience containers can allocate and throw. Buffer operations return status codes.

## Stream diagnostics

After a failed read or partial batch, `va_diagnose` takes the same profile, the suffix at the uncommitted cursor and the final-input flag. It leaves the cursor unchanged. The result is the read status, `VA_OK` for a complete next instruction or `VA_END` at final EOF. On failure `cursor.position` and `cursor.ip` identify the start. The first `evidence_len` bytes of the suffix provide the evidence. `needed` is additional input for `VA_MORE` and zero otherwise.

C++17 `decoder::diagnose()` returns the status in `result`, a cursor copy in `at`, `needed`, `evidence_len` and an inline copy of the bytes. It preserves `last_status()`. Python `Decoder.diagnose()` returns a `Diagnostic` on failure and `None` on a successful probe or final EOF. [The Python stream example](python/README.md#stream-diagnostics) shows retry after a short read.

Only an explicit probe performs this work. It may retry ordinary reads on shorter prefixes to isolate the error, with at most 15 attempts on x86 or four on A64. A profile or address-alignment error has an empty span. Incomplete input preserves the supplied fragment. Never use `evidence_len` to decide how many bytes to skip.

## A64 scalar assembly in C++17

`arm::select(profile, name, args, out, condition, ip)` uses `va_arm_select`. It accepts canonical A64 [typed operands](../backends/arm/TYPED.md#selecting-a-mnemonic), including scalar FP registers and transfer addresses. Use `arm::immediate` for unsigned values and `arm::target` for absolute addresses. A [GPR MOV](../backends/arm/TYPED.md#scalar-integer-aliases) must fit one instruction. For example, `arm::select(p, "mov", {arm::w(1), arm::signed_immediate(-1)}, out)` requests a signed W constant. Use the default condition `-1` when no condition applies. Supply 0 through 15 for conditional selects, compares, B.cond and BC.cond. CSET, CSETM, CINC, CINV and CNEG take only 0 through 13. The IP defaults to zero. A failed selection leaves `out` unchanged.

[Advanced SIMD](../backends/arm/TYPED.md#fixed-width-simd) uses explicit views from `arm_fp_register`. Supply lane numbers after the registers. For example, with `d` set to V1.4S, `code.emit("mov", {d, arm::w(2), arm::immediate(2)})` inserts W2 into lane 2. Use `arm_simd_make` to distinguish LSL from MSL when MOVI or MVNI returns `VA_CONTEXT`. For a structure transfer set memory width to the total number of bits transferred.

For A64 memory operands use `arm::mem(arm::x(1), 64, -8)` or `arm::indexed(arm::sp(), 32, arm::w(0), 4)`. Width is the size of one memory element in bits. Offsets are signed byte displacements. In C use `VA_MEM` with base 32 through 62 or SP (64). A nonzero scale selects an index, including W0. For a literal load, supply `arm::target` or `VA_TARGET` with the absolute address.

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
        code.branch("b", done, {}, 1) ||  // B.NE
        code.emit("nop") || code.bind(done) || code.emit("ret") ||
        code.assemble(0x1000, image)) return 2;
    return image.output.size() == 24 ? 0 : 3;
}
```

`arm::w(31)` and `arm::x(31)` name the zero registers. Use `arm::wsp()` and `arm::sp()` for the stack pointers. Larger indices produce an invalid operand rejected by selection. Use `arm_integer_make` with an exact form ID if shifted and extended operand tuples overlap and the selector returns `VA_CONTEXT`.

`branch(name, label, leading, condition)` supplies the final target and keeps preceding operands in order. Failed statements leave the item list unchanged. Use `append(item::emit(i))` for checked family-specific instructions with the same profile. For multiple blocks, call `snapshot(base, block)` on each assembler and pass the snapshots to `varcha::assemble`. Layout resolves references and checks final ranges. See the [C++17 client](../consumers/examples/client.cpp) for examples.

## A64 branch veneers

For an A64-only layout, set `va_layout_options.branches` to
`VA_A64_VENEER_IP0` or `VA_A64_VENEER_IP1` to authorize X16 or X17 on
taken indirect paths. This assumes the caller has checked that the register
can be overwritten and the destination accepts indirect entry.
`VA_A64_BTI_IP0` and `VA_A64_BTI_IP1` additionally require a compatible
explicit BTI instruction in the supplied layout. C++17 accepts the same
values in `assemble` and `assemble_with_pairs`. Other policies never add an
A64 veneer. See the [complete selection and clobber rules](../backends/arm/VENEERS.md).

On success, read `va_record.expansion`. Kinds `VA_A64_PAGE_IP0` and
`VA_A64_PAGE_IP1` use ADRP and ADD. Kinds `VA_A64_WIDE_IP0` and
`VA_A64_WIDE_IP1` use four move-wide instructions. Each materializing
instruction carries a `VA_FIELD_INSTRUCTION` record with the full destination.
A local guard adds an unlabeled field per branch. No literal is emitted.
Allow up to 13 records per source branch or query `record_count`.
Kinds `VA_A64_LITERAL_PAGE`, `VA_A64_LITERAL_IP0` and `VA_A64_LITERAL_IP1`
mark an expanded literal load. Its ADRP and first low field carry the datum
address, so it has four or five records.

Call `va_a64_veneer_info(&branch, mapping.ip, record.expansion, &info)` with
a `va_a64_veneer` output. The original source instruction supplies the
condition and link semantics. The GPR write mask covers the selected
scratch register and X30 on a call. `btype` is 1 for BR and 2 for BLR.
Only BLR supplies a `return_ip`. The output is unchanged on failure.
C++17 exposes `varcha::a64_veneer_info(branch, ip, expansion, info)`.
The existing ABI 4 layouts are unchanged.

## A64 page associations

Use `va_layout_pairs` with the same arguments as `va_layout_ex`, followed by
a pointer to an array of `va_page_pair` and its count. The first member
names the flat zero-based item index of ADRP. Its immediate successor is
the LO12 consumer. Both items must use `VA_INSTRUCTION` in the same block.
Zero-initialize the records. Set `kind` to `VA_PAGE_LABEL` and supply
`label`, or supply `address` with `VA_PAGE_ABSOLUTE` or `VA_PAGE_SOURCE`.
The last follows a decoded instruction start to its new IP. Signed `addend`
applies to the full resolved address before layout splits the fields.

Supply one mapping per item. With options, allow four records for each
pair. On `VA_CAPACITY`, `result.size` and `options.record_count` give both
required capacities. Output bytes, records and mappings remain unchanged
on failure. With null options only mappings and bytes are returned.

C++17 offers `assemble_with_pairs(blocks, result, pairs, policy, symbols)`.
Create entries with `page_pair::label`, `page_pair::absolute` or
`page_pair::source`. Python accepts `pairs=` in both assembly entry points.
A pair yields two instruction fields bearing the full target. Their bases
are the page of ADRP and the target page respectively. See [the Arm guide](../backends/arm/PAGE_PAIRS.md)
for exact constraints and [the Python example](python/README.md#a64-page-associations).

## Semantic formatting

`va_render` emits UTF-8 bytes and a `va_token` array. Initialize `va_format_options` to zero and set `size`. Select syntax, radix and flags such as `VA_UPPER_MNEMONICS` or `VA_TEXT_ONLY`. An optional `va_address_name` table maps exact addresses to nonempty UTF-8 spans with signed addends. Keep the entries sorted by strictly increasing address. For example, to query storage for an existing instruction in C use

```c
va_format_options opts = {0};
opts.size = sizeof opts;
va_render_counts counts;
int32_t status = va_render(&instruction, &opts, NULL, 0, NULL, 0, &counts);
```

On `VA_CAPACITY`, retry with `counts.bytes` bytes and `counts.tokens` elements. Neither short destination receives partial output. Text has no trailing NUL. Each token gives a byte offset and length, a `VA_T_*` role and the original operand index, or -1 for no slot. Operand order in GAS output can differ from slot order.

The C++17 wrapper owns the resulting text and tokens. `spelling` borrows the corresponding substring. In the [C++ example](../consumers/examples/client.cpp) the branch destination is 0x1002.

```cpp
varcha::format_options options;
options.names.emplace(0x1002, varcha::address_name{"entry", 4});
options.flags = VA_UPPER_MNEMONICS;
varcha::formatted display;
if (branch.render(display, options) == VA_OK) {
    // display.text is "JMP entry+4"
    auto label = display.spelling(display.tokens.at(2));
}
```

## x86 listing options

`va_x86_format_options` carries every field of the Rust [`x86::FormatOptions`](../backends/x86/FORMAT.md#options). Set `size` to `sizeof(va_x86_format_options)`, fill the defaults of a syntax with `va_x86_format_defaults`, then change fields. Bit n of `flags` is the option `VA_X86_FMT_*` with value `1ull<<n`, in the order of the Rust fields. The nine affix and separator fields are borrowed UTF-8 `va_span` values. The defaults point at static library text. `number_base`, `immediates` and `memory_size` take the `va_x86_number_base`, `va_x86_immediates` and `va_x86_memory_size` values. Each `conditions` byte selects a spelling of b, ae, e, ne, be, a, p, np, l, ge, le and g in that order, where 0 is the default name. Reserved fields are zero. Unknown flag bits, out-of-range values and a different `size` return `VA_ARGUMENT`, and invalid UTF-8 returns `VA_INVALID`. The size field comes first, so a later ABI 5 library can append fields and still accept this size.

`va_format_with` formats an x86 `va_instruction` with the `(out, cap, needed)` protocol of `va_format`. With the defaults of a syntax the text equals that of `va_format`. Other targets return `VA_UNSUPPORTED`. `va_x86_inst_format_with` formats a packed `va_x86_inst` without expanding it. Pass the original bytes, or NULL with length zero for an edited record, as for `va_x86_inst_expand`. The text equals `va_format_with` on the expansion under the default profile of the record's mode. Without bytes, PC-relative operands list like a constructed instruction (`[rel 0x1017]`), and a MASM byte directive becomes `{unsupported}`. Each call rebuilds the record's mnemonic. The Rust `InstFormatter` keeps a per-form cache that the C ABI does not expose.

```c
va_x86_format_options o = {0};
o.size = sizeof o;
va_x86_format_defaults(VA_INTEL, &o);
o.flags |= VA_X86_FMT_UPPERCASE_MNEMONICS;
o.number_base = VA_X86_BASE_DECIMAL;
size_t n;
int32_t status = va_x86_inst_format_with(&rows[0], bytes, rows_len, &o, out, sizeof out, &n);
```

C++17 offers `x86::format_options(syntax)`, which returns the defaults, `x86::text(std::string_view)` for a borrowed span, `instruction::format_with(text, options)` and `x86::format(inst, text, options_or_syntax, source, len)`. A failed call leaves the text unchanged. Python offers `X86FormatOptions(syntax, **changes)` with the Rust field names, the `X86NumberBase`, `X86Immediates` and `X86MemorySize` enumerations, `Instruction.format_with(options)` and `X86Inst.format(options_or_syntax, data)`. The [C](../consumers/examples/client.c), [C++17](../consumers/examples/client.cpp) and [Python](python/tests/test_x86_format_options.py) tests check that the defaults of every syntax reproduce `va_format` and that packed records list like their general records.

`va_render_with` produces the semantic spans of `va_render` with explicit listing options, as Rust `x86::render_with`. It takes the `va_format_options` of `va_render` for the name table and `VA_TEXT_ONLY`. The listing options replace its syntax, radix and case flags, so the text equals that of `va_format_with`. Other targets return `VA_UNSUPPORTED`. C++17 offers `instruction::render_with(out, listing, names)` and Python `Instruction.render(x86=options)`.

## x86 data dependencies

Call `va_x86_usage` with a summary, a null output pointer, capacity zero and a `size_t` count. On `VA_CAPACITY` only the required count is written. Retry with that many `va_x86_use` records. A successful empty query returns a valid summary. The C++17 overload `instruction::x86_usage(info, uses)` handles sizing. The C entry point inspects original bytes or a checked constructed instruction.

For a known EVEX or MVEX mask or packed legacy/VEX sign bits, use `va_x86_masked_memory_use(&view, mask, &memory, &element_bits, &active)` or `instruction::x86_masked_memory_use(mask, memory, element_bits, active)`. On `VA_OK` the `va_x86_use` retains its conditional access. The `uint64_t` bitset identifies logical memory elements with `uint8_t` width in bits. Pass each set bit's index to the address evaluator for VSIB. For a scalar address pass zero and add the element's byte offset. See [masked data dependencies](../backends/x86/USAGE.md#known-vector-masks) for supported forms and fault limitations. All outputs stay unchanged on error.

On `VA_CONTEXT` supply [Knights Corner state](../backends/x86/KNC.md#masked-memory-data) with `va_x86_mvex_masked_memory_use(&view, mask, kind, value, &memory, &element_bits, &active)`. The kind and value are `VA_X86_MVEX_STREAM_ORIGIN` with the nominal linear stream address, `VA_X86_MVEX_PERMUTE_INDICES` with each index dword's low nibble packed at bit position `4*j`, or `VA_X86_MVEX_REMAINING_MASK` with the observed 16-bit mask after one successful invocation. In C++17 pass a `varcha::mvex_memory_context` after the mask, built with `stream_origin(address)`, `permute_indices(array_of_16_dwords)` or `remaining_mask(observed)`.

For BT, BTS, BTR and BTC with register-indexed memory, `va_x86_bit_string_use(&view, index, &word, &bit)` and `instruction::x86_bit_string_use(index, word, bit)` turn the raw unsigned register value into a [memory word and bit number](../backends/x86/BITSTRINGS.md). The word is a `va_x86_use`. Only a successful query writes the outputs.

Evaluate a memory event with `va_x86_virtual_address(&entry, element, values, count, &address)` or the C++17 `x86_virtual_address(entry, values, address, element)`. Each `va_x86_address_value` contains a register ID, element, element width in bits, a zero reserved field and a 64-bit value. Use element and width zero for scalar inputs. Supply segment **bases** including zero for flat segments. For a VSIB index, supply the requested lane and the event's `vsib_bits`. To get just the effective offset set `segment` to zero on a copy of the memory event. Missing or duplicate required inputs return `VA_CONTEXT` and the output stays untouched. See [the arithmetic rules](../backends/x86/USAGE.md#evaluating-addresses).

For independent stack-address widths, call `va_x86_usage_with_stack(view, stack_bits, &info, dst, capacity, &needed)` or `instruction::x86_usage(info, uses, stack_bits)`. In legacy modes SS.B selects 16 or 32. In 64-bit mode pass 64. A profile mismatch returns `VA_PROFILE`. See the [stack-address examples](../backends/x86/USAGE.md#independent-stack-address-size).

With a [known REP count](../backends/x86/USAGE.md#known-repeat-counts), call `va_x86_usage_with_repeat(view, stack_bits, count, &info, dst, capacity, &needed)` or C++17 `instruction::x86_usage_with_repeat(info, uses, count)`. C++ accepts a final stack width and otherwise uses the code width. Pass the original unsigned register value. At a masked zero count there are no memory events, though upper-register changes can still be conditional. A nonzero count guarantees at least one iteration on normal completion.

Each [use](../backends/x86/USAGE.md) carries a register or memory operand, a role, access kind and source slot. Slot 255 means implicit. `VA_X86_ADDRESS` identifies address calculation without reading the data. A nonzero `zero_extends_to` identifies the full destination, including for conditional writes on the taken path. Check `has_stack_delta` and `unknown` independently. Even unavailable instructions can return nominal uses. Inspect the invalid-usage bit.

[Listing comparisons](../backends/x86/FORMAT.md) cover five x86 styles. `VA_FAST` uses compact separators and hexadecimal suffixes. The output remains a listing when assembler dialects cannot preserve all encoding choices.

## x86 vector selection

Use `va_x86_select_vector` with a mnemonic, Intel-order operands and zero-initialized `va_x86_vector_options`. A prefix constraint, explicit width and EVEX decorators are optional. If several widths fit, `VA_CONTEXT` requests a width in bits. The address field accepts `VA_VECTOR_ADDRESS_OVERRIDE` and one segment such as `VA_VECTOR_FS`. This field uses instruction modifier bits, separate from scalar selector flags.

`va_x86_vector_candidates` reports the required capacity on a null, zero-capacity query. Each returned record names a prefix, a form key, its mnemonic and its encoded width. `va_x86_vector_options_query` recovers the constraints of an available instruction in that catalog. In C++17 use `x86::select_vector`, `x86::vector_candidates`, `x86::vector_options_of` and `x86::assembler::emit_vector`. The [selection guide](../backends/x86/VECTOR-SELECT.md) explains changes of direction, width ambiguity and the separate MVEX catalog.

## x86 vector and tile construction

The [AVX10](../backends/x86/AVX10.md) and [ACE](../backends/x86/ACE.md) catalog has 504 forms under 195 distinct names. Enumerate `va_x86_vector_at` until `VA_END`. Choose the length, direction, W and prefix group explicitly when the same mnemonic names multiple forms. Pass the code, Intel-order operands and `va_evex_options` to `va_x86_vector_make`. Register helpers include `va_x86_xmm`, `va_x86_ymm`, `va_x86_zmm`, `va_x86_tmm`, `va_x86_opmask` and `va_x86_bsr0`.

`va_x86_vector_query` returns the original form and decorators plus applicable BSR0 access, group selectors, scale representation, paired source IDs, MXCSR dependencies and butterfly control. `avx10_version` is the version on the versioned feature path. The field is zero on ACE and shared AMX operations. Inspect `available` on the instruction for the selected processor. C++17 exposes `x86::vector_at`, `x86::vector_query` and `x86::vector_make`. See the [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) round trips.

## A64 scalar floating point

Build H, S or D registers with `va_arm_fp_register`. Pass the mnemonic, condition and operands in printed order to `va_arm_select` or the dedicated `va_arm_fp_assemble`. A condition of −1 selects an unconditional form. FCCMP, FCCMPE and FCSEL require a condition code in 0 through 15. A nonzero Should-Be-Zero field in FCMP or FCMPE against zero sets `VA_ARM_FP_SBZ` and clears availability. Only the first operand supplies a register. The third FCCMP or FCCMPE operand supplies the NZCV value to install when the test fails. Incoming flags are supplied separately to `va_arm_fp_query`.

```c
va_profile p;
va_instruction i = {0};
va_operand args[3] = {0};
va_arm_fp_info info;
va_name name = {(const uint8_t *)"fccmp", 5};
i.size = sizeof(i);
args[2].kind = VA_IMM;
args[2].value = 10;
if (va_default(VA_ARM, &p) ||
    va_arm_fp_register(VA_ARM_FP_D, 1, &args[0]) ||
    va_arm_fp_register(VA_ARM_FP_D, 2, &args[1]) ||
    va_arm_select(p, 0x100, name, 0, args, 3, &i) ||
    va_arm_fp_query(&i, 0, &info)) return 1;
if (!info.condition_known || info.condition_passed || info.registers.vector_read ||
    info.effects.set != 10 || info.effects.cleared != 5) return 1;
```

Supply `VA_ARM_NZCV_UNKNOWN` for nominal dependencies. Flags occupy a nibble with N at bit 3 and V at bit 0. AL and NV always pass on A64. Check `condition_known` before using `condition_passed`. The query checks a byte-free template or reads the original bytes of a decoded view. Register masks name backing V and general-purpose registers. The [C++17 client](../consumers/examples/client.cpp) uses `arm::select` for FCSEL and `arm::assembler::emit` for fixed-point conversion. It also checks `arm_fp_assemble`, `arm_fp_constant` and `instruction::arm_fp_info`. All helpers leave the destination unchanged on failure.

`va_arm_fp_status_query` and C++17 `instruction::arm_fp_status` accept the same incoming NZCV. Check `available` before using nominal effects. The [status query](../backends/arm/SCALAR-FP.md#fpcr-and-cumulative-status) gives FPCR use, an upper bound on the cumulative FPSR bits that can be set, and the operand supplying upper V bits if merging is active. A failed FCCMP/E predicate uses no FPCR and cannot update FPSR.

`va_arm_fp_constant` builds a raw immediate for an exactly encodable FMOV value. For FCMP against zero supply `VA_IMM` with value zero. High FMOV uses the `VA_ARM_FP_V2D` view with a trailing lane immediate of 1 in either direction. A W register uses IDs 0 through 31 and an X register uses 32 through 63. The last ID in each range is the zero register.

## A64 scalar and fixed-width FP controls

`va_arm_fp_controls_query` and `instruction::arm_fp_controls` report [shared FP control dependencies](../backends/arm/FP-CONTROLS.md), using the same incoming NZCV convention as the scalar status query. `options` and `extensions` give required profile masks. `fpmr_read` includes control fields and the applicable scale bits. Test `fpsr_known` before inspecting `fpsr_may_set`. Zero is meaningful when the mask is known. Unavailable forms retain nominal metadata. On errors, outputs are unchanged.

## A64 SIMD BF16 and complex arithmetic

`va_arm_fp_bf16_query` and `va_arm_fp_complex_query` report [per-result dependencies](../backends/arm/FP-PRODUCTS.md) for BF16 products and complex arithmetic. The C++17 methods are `instruction::arm_fp_bf16` and `instruction::arm_fp_complex`. Use the existing `arm_simd_make` constructor. Each of the first `result_lanes` entries of `inputs` identifies source lanes in `vd`, `vn` and `vm`, with bit j naming lane j. Read `status.available` before relying on execution. Unsupported queries leave their output unchanged.

## A64 SIMD FP arithmetic

`va_arm_fp_arithmetic_query` and C++17 `instruction::arm_fp_arithmetic` inspect fixed-width Advanced SIMD FP arithmetic, estimates, reductions and comparisons. Use `va_arm_simd_make` or `arm_simd_make` for checked construction. Queries report `VA_UNSUPPORTED` for unrelated instructions and leave outputs unchanged on failure.

`status.available` indicates profile support. `status.fpsr_may_set` is a union of possible sticky exceptions. `registers` describes unconditional operands. For additional upper-lane reads under FPCR control see `status.merge_operand`. `UINT8_MAX` marks an absent merge operand or indexed lane. See the [arithmetic guide](../backends/arm/FP-ARITHMETIC.md) for lane layouts and observations.

## A64 SIMD FP conversions

`va_arm_fp_conversion_query` and C++17 `instruction::arm_fp_conversion` inspect fixed-width Advanced SIMD FP conversions, rounding and widening products. `va_arm_fp_conversion_make` and `arm_fp_conversion_make` accept a canonical form ID and typed operands, including an immediate fractional count or lane index when applicable. Queries inspect the original bytes or a checked byte-free template. Outputs stay unchanged on failure.

`va_arm_fp_conversion.status` shares the scalar FP status layout. Check `status.available` before assuming execution. `status.fpsr_may_set` describes possible sticky exceptions. `registers` holds unconditional dependencies. `status.merge_operand` separately identifies upper V bits that may be read under FPCR control. The [conversion guide](../backends/arm/FP-CONVERSION.md) explains the rounding rules, source and destination ranges, and exception masks.

## A64 integer saturation

`va_arm_saturation_query` and C++17 `instruction::arm_saturation` inspect the original bytes or a checked byte-free template. `va_arm_saturation_make` and `arm_saturation_make` accept the canonical form ID and typed operands, including an immediate lane after a register by element. The output remains unchanged on failure.

The 32-bit `fpsr_may_set` in `va_arm_saturation` reports `VA_ARM_FPSR_QC` or zero. Existing QC persists. Check `available` before assuming execution. `source_start` and `result_start` identify the first active lanes of operands 1 and 0, respectively. `indexed_lane` is `UINT8_MAX` for ordinary register operands. The [Arm saturation guide](../backends/arm/SATURATION.md) explains the masks and high-half forms.

## A64 mixed precision and packed lookups

The [mixed catalog](../backends/arm/README.md#a64-mixed-precision-and-packed-lookups) has 107 fixed forms. Enumerate `va_arm_mixed_at` until `VA_END`, use `va_arm_mixed_from_code` for a fixed ID or select an operation with its Rd and Rn views. Set `indexed` for FDOT or FMLAL by element. A LUTI segment is part of the lookup syntax, so pass zero. Each descriptor gives the required A64 option mask, destination behavior, FPCR and FPMR dependencies, and any index or table geometry. Query `va_arm_mixed_extensions(form.code, &profile.extensions)` for the separate extension mask. In C++ use `arm_mixed_extensions(form.code, profile.extensions)`.

The C example builds a table that wraps from V31 to V0. Register numbers go in `va_arm_mixed_registers`. For a lookup the last three fields before the reserved bytes are the first table register, packed-index register and segment. Zero all unused fields.

```c
va_arm_mixed_form form;
va_profile profile;
va_instruction item = {0};
item.size = sizeof(item);
va_arm_mixed_registers regs = {VA_ARM_MIXED_LOOKUP, 5, 31, 16, 3, {0}};
if (va_default(VA_ARM, &profile) != VA_OK ||
    va_arm_mixed_select(VA_ARM_MIXED_LUTI4, VA_ARM_FP_V8H, VA_ARM_FP_V8H, 0, &form) != VA_OK)
    return 1;
profile.options |= form.options;
if (va_arm_mixed_assemble(profile, 0x1000, form.code, regs, &item) != VA_OK)
    return 1;
```

In C++17 use `arm_mixed_assemble(p, form.code, arm_mixed_lookup(5,31,16,3), item, 0x1000)`. The other register helpers are `arm_mixed_pair`, `arm_mixed_three` and `arm_mixed_indexed`. For explicit operands, `va_arm_mixed_make` accepts the decoded operand sequence, including the table count or lane. `va_arm_fp_register` and `va_arm_fp_identify` map the 15 register views to and from numeric IDs.

`va_arm_mixed_query` and C++ `instruction::arm_mixed_form` inspect the original bytes or validate the current fields of a byte-free template. Use `va_arm_vector_effects` for physical register masks. To inspect edits to a decoded instruction, encode and decode it first. See the [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) round trips.

## A64 floating-point atomics

The [LSFE catalog](../backends/arm/README.md#a64-floating-point-atomics) contains 120 forms. Call `va_arm_fpatomic_at(index, &item)` with an initialized instruction size, starting at index zero and stopping at `VA_END`. Each example has the required `lsfe` bit in `profile.extensions`. To choose a form directly, use `va_arm_fpatomic_select(operation, precision, access, &code)`. Select BF16 or F16 explicitly even though both use the H register view.

```c
va_instruction item = {0};
va_arm_fpatomic_info info;
uint32_t code;
item.size = sizeof(item);
if (va_arm_fpatomic_at(0, &item) != VA_OK) return 1;
if (va_arm_fpatomic_select(VA_ARM_FPATOMIC_ADD, VA_ARM_FPATOMIC_F16,
                            VA_ARM_FPATOMIC_LOAD_ACQUIRE, &code) != VA_OK) return 1;
if (va_arm_fpatomic_registers(item.profile, 0, code, 0, 31, 2, &item) != VA_OK) return 1;
if (va_arm_fpatomic_query(&item, &info) != VA_OK) return 1;
/* ldfadda h0, h31, [x2] writes V31 and retains acquire order. */
```

In C++17 use `arm_fpatomic_select`, `arm_fpatomic_registers(p, code, 0, 31, 2, item)` and `item.arm_fpatomic_info(info)`. Pass `std::nullopt` for stores in C++ or `-1` in C. Register 31 names V31 for data and SP for the base. Both loads and stores read and update memory. Only loads return the old value. The explicit operand builder `va_arm_fpatomic_make` takes the source, optional return register and base-only memory operand with the element width in bits.

`va_arm_fpatomic_query` reports register masks, precision, access, order, FP control effects and the tag-check request. It reads original bytes for decoded instructions and validates current fields on constructed templates. To inspect edits to decoded instructions, encode and decode them first. Unavailable decoded forms retain their metadata. Runtime rounding, address checks and faults are outside the query.

## A64 integer atomics and exclusives

Enumerate the [237 forms](../backends/arm/README.md#a64-exclusive-ordered-and-atomic-transfers) with `va_arm_atomic_at` until `VA_END`. An example carries an editable operand list and a profile that enables its operation. Use `va_arm_atomic_query` to obtain the encoded order, effective order and memory shape. Select by the **encoded** order with `va_arm_atomic_select`. The checked constructor `va_arm_atomic_make` takes an A64 code and canonical operands, including all four registers for CASP and explicit ZR results for store aliases. The memory width is per element. See the [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) tests. The C++ helpers drop the `va_` prefix.

## A64 unprivileged transfers

The [LSUI catalog](../backends/arm/LSUI.md) covers 64 unprivileged atomic, exclusive and pair forms. Enumerate `va_arm_lsui_at` from zero to `VA_END`. Each instruction has a valid profile with the `lsui` extension enabled. The Q-register pairs additionally require FP. To use an existing profile, discover `lsui` through `va_extension_at` and add it to `profile.extensions`.

```c
va_instruction item = {0};
va_arm_lsui_info info;
va_operand args[3] = {0};
uint32_t code;
item.size = sizeof(item);
if (va_arm_lsui_at(0, &item) != VA_OK) return 1;
if (va_arm_lsui_select(VA_ARM_ATOMIC_ADD, VA_ARM_RELEASE, 32, 1,
                       VA_ARM_LSUI_BASE, &code) != VA_OK) return 1;
args[0].kind = args[1].kind = VA_REG;
args[0].value = 2;
args[1].value = 31;
args[2].kind = VA_MEM;
args[2].base = 64;
args[2].width = 32;
if (va_arm_lsui_make(item.profile, 0, code, args, 3, &item) != VA_OK) return 1;
if (va_arm_lsui_query(&item, &info) != VA_OK) return 1;
/* sttaddl w2, [sp] reads and writes four bytes. WZR has no register mask bit. */
```

In C++17 call `arm_lsui_select`, `arm_lsui_make(p, code, {src, dst, mem}, item)` and `item.arm_lsui_info(info)`. See the [C](../consumers/examples/client.c) and [C++](../consumers/examples/client.cpp) round trips. For CASPT supply both consecutive register pairs and memory, using two 64-bit elements and `VA_ARM_LSUI_BASE`. Ordinary pairs use relaxed order and two 64-bit or 128-bit elements. Pair offsets are bytes and memory width is per element. The query uses the original bytes of decoded instructions and validates edited fields of byte-free templates. To inspect edits to a decoded instruction, encode and decode it again.

A64 loads, including ordered and exclusive loads, retain their requested ordering with zero destinations. Discarding an atomic update result can remove acquire. Check `effective_order` for the resulting order and `constrained` for detected register overlaps and exclusive Should-Be-One violations.

## A64 scalar effects

Call `va_arm_scalar64_query(&item, VA_ARM_NZCV_UNKNOWN, &detail)` with a `va_arm_scalar64_info` output. In C++17 use `item.arm_scalar64_info(detail)`. To resolve a branch, select or conditional compare, pass the incoming NZCV nibble in place of `VA_ARM_NZCV_UNKNOWN` or as the second C++ argument. For a separate condition check use `va_arm_condition_holds(condition, nzcv, &passed)` with a `uint8_t` result or C++ `arm_condition_holds(condition, nzcv, passed)` with a `bool`. N is bit 3 and V is bit 0. An out-of-range nibble returns `VA_RANGE`. Failure leaves the output unchanged.

The [effect guide](../backends/arm/SCALAR64.md) covers W and X aliases, stack and zero registers, implicit links, flow, path-specific flags, CRC32, system transfers and integer memory operations. The latter include base and index inputs, writeback, LS64 register lists and PC-relative literals. The query checks byte-free templates and uses the original bytes of decoded instructions, including unavailable forms. To inspect edits to a decoded instruction, encode and decode it again. Other families return `VA_UNSUPPORTED`. These entry points are additive to ABI 4. Use a library exporting them when calling them.

## A64 explicit addressing

`va_arm_select_with` takes the arguments of `va_arm_select` plus a `va_arm_addressing` value. `VA_ARM_ADDRESS_PRE_INDEX` and `VA_ARM_ADDRESS_POST_INDEX` choose the base-updating form of integer and SIMD&FP single, pair and structure transfers, LRCPC3 and LSUI transfers, LDRAA, LDRAB and the memory tagging stores. `VA_ARM_ADDRESS_INDEX` with `VA_ARM_EXTEND_UXTW`, `LSL`, `SXTW` or `SXTX` and `shifted` chooses a register offset, including an explicit zero shift on a byte transfer. `VA_ARM_ADDRESS_PLAIN` behaves exactly like `va_arm_select`, which never adds writeback. A request that matches two forms returns `VA_CONTEXT`. Unscaled, unprivileged, literal and non-temporal spellings reject the other kinds with `VA_OPERAND`. See [explicit addressing](../backends/arm/TYPED.md#explicit-addressing). C++17 offers `arm::select_with` with `arm::plain()`, `arm::pre_index()`, `arm::post_index()` and `arm::index(extend, shifted)`, and `arm::assembler::emit_with`. Python accepts `addressing=ArmAddressing.pre_index()` and the other constructors in `arm_select` and `ArmAssembler.instruction`.

## A64 selection by element arrangement

A Z, P or ZA register ID carries no element size. `va_arm_select_arranged` selects an SVE or SME form by name, operands and a `va_arm_arrangement`, the [suffixes that assembly writes](../backends/arm/TYPED.md#scalable-arrangements) after each operand. `element_bits` holds one width per operand in bits, zero for none, and `uniform=1` applies `element_bits[0]` to every sized operand. Set a `VA_ARM_ARRANGE_*` bit in `require` for each further constraint: the predicate qualifier, an immediate LSL, register counts and strides, the ZA group and slices, the ZA view width, the slice orientation or the vector-address extend. Zero the fields of absent constraints. Exactly one form must match. `VA_CONTEXT` asks for another constraint, as for `cpy z0.s, p1/m, #5` without the shift. `va_arm_arrangement_query` returns the complete arrangement of a decoded or built form, which selects that form again. `va_arm_scalable_forms` lists the scalable form IDs, or those of one name, sorted by name and then ID. The library builds its index on first use.

C++17 offers `arm::select_arranged`, `arm::elements`, `arm::uniform`, the `with_predicate`, `with_shift`, `with_registers`, `with_group`, `with_za`, `with_orientation` and `with_extend` helpers, `arm::scalable_forms`, `instruction::arm_arrangement` and `arm::assembler::emit_arranged`. Python offers `arm_select_arranged`, `ArmArrangement.elements` and `ArmArrangement.uniform` with the same `with_*` methods, `arm_scalable_forms`, `Instruction.arm_arrangement()` and `ArmAssembler.arranged`.

`arm::assembler::literal(name, rt, label)` and Python `ArmAssembler.literal` load a PC-relative literal at a label: LDR to a W, X or SIMD&FP register, LDRSW to an X register, or PRFM with a hint immediate. Layout checks word alignment. Beyond 1 MiB it expands a load into a general-purpose register under `VA_DIRECT`, `VA_INDIRECT`, their relaxing forms and the A64 veneer policies, and a SIMD&FP load or PRFM under a veneer policy, to ADRP and the unsigned-offset load (`VA_A64_LITERAL_PAGE`, `VA_A64_LITERAL_IP0` and `VA_A64_LITERAL_IP1` in `va_record.expansion`). See [the literal rules](../backends/arm/VENEERS.md#literal-loads-beyond-1-mib). Both `arm::assembler` and `ArmAssembler` also accept A32, T32 and M-profile presets with `branch32`, `thumb16`, `thumb16_branch` and `adr32` (reusing `va_arm_branch32_make`, `va_arm_thumb16_make`, `va_arm_adr32` and `va_arm_thumb_imm_make`, including narrow-to-wide Thumb relaxation). In C, select with a `VA_TARGET` operand and append a `VA_REFERENCE` item for that slot.

## A64 catalog lookups and conditions

`va_arm_crypto_at` and `va_arm_crypto_from_code` list the crypto and CRC32 operations with their name and required option bit. `va_arm_integer_from_code` and `va_arm_branch64_from_code` return the catalog entry of a decoded form ID, and `va_arm_branch64_example` an editable example. `va_arm_condition` returns the condition field of B.cond, CSEL, CCMP, FCSEL and the other conditional forms. C++17 offers the same names without the `va_` prefix and `instruction::arm_condition`. Python offers `arm_crypto_forms()`, `arm_crypto_from_code`, `arm_integer_from_code`, `arm_branch64_from_code`, `ArmBranch64Form.example()` and `Instruction.arm_condition()`, `arm_crypto_form()`, `arm_integer_form()` and `arm_branch64_form()`.

`va_arm_hint_at(selector, &hint)` names one of the 128 HINT selectors, with a keyword such as CSYNC for PSB. `va_arm_hint_query` reads the selector of a decoded hint. `va_arm_amx_make(profile, ip, VA_AMX_LDX, 3, &out)` builds an Apple AMX operation on a profile with the Apple AMX option, and `va_arm_amx_query` identifies one. SET and CLR take -1 for no register. C++17 offers `arm_hint_at`, `arm_amx_make`, `instruction::arm_hint` and `instruction::arm_amx_operation`. Python offers `arm_hint`, `arm_amx_make`, `ArmAmxOp`, `Instruction.arm_hint()` and `Instruction.arm_amx_operation()`.

## A64 effects coverage

`va_arm_audit` reports, per form, which query describes each effect category or why it stays unknown. Index `coverage` and `detail` with `VA_ARM_EFFECT_REGISTERS` through `VA_ARM_EFFECT_MATRIX`. A `VA_ARM_COVERAGE_KNOWN` entry names a `va_arm_effect_source`, and `VA_ARM_COVERAGE_UNKNOWN` a `va_arm_effect_gap`. The answer depends only on the form ID, so unavailable records have one too. The [effects ledger](../backends/arm/EFFECTS.md) lists every form. `va_arm_sve_fp_controls_query` and `va_arm_sme_fp_controls_query` fill `va_arm_fp_controls` for scalable floating-point forms, which follow the element rules of the scalar and Advanced SIMD operations. `va_arm_streaming_query` classifies fixed-width SIMD&FP forms as `VA_ARM_STREAMING_LEGAL`, `VA_ARM_STREAMING_REQUIRES_FA64` or `VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT` in Streaming SVE mode and returns `VA_UNSUPPORTED` for other instruction classes.

An MSR (immediate) word whose op1, CRm and op2 select no PSTATE field decodes as an unavailable trap with form ID `VA_ARM_UNALLOCATED_PSTATE`, operands op1, CRm, op2 and XZR, and the spelling `msr s0_<op1>_c4_c<CRm>_<op2>, xzr`. Earlier builds returned `VA_UNSUPPORTED` for these 838 words. `va_encode` reports `VA_PROFILE` for the unavailable record and `VA_INVALID` once `available` is set. C++17 offers `instruction::arm_audit`, `arm_sve_fp_controls`, `arm_sme_fp_controls` and `arm_streaming`. Python offers `Instruction.arm_audit()`, which returns `ArmEffectAudit`, and `arm_sve_fp_controls()`, `arm_sme_fp_controls()`, `arm_streaming()` and `ARM_UNALLOCATED_PSTATE`.

## Arm integer and memory operations

The [159 A64 integer forms](../backends/arm/TYPED.md) include ADR and ADRP with absolute `VA_TARGET` operands. Provide explicit shift amounts and pass expanded mask values to logical immediates. The C++17 wrappers use `arm_integer_at` and `arm_integer_make` with the same form IDs.

The [Arm API](../backends/arm/README.md) exposes several catalogs. Each `_at` call enumerates from index zero to `VA_END`. Initialize the size of an instruction output before calling the C API. The C++17 functions omit the `va_` prefix and initialize instruction outputs automatically.

| Enumeration | Construction | Notes |
|---|---|---|
| `va_arm_integer_at` | `va_arm_integer_make` | A64 conditional selects and comparisons require a condition in 0–15. Use −1 on the other forms. Check the feature mask for CSSC, FlagM and checked pointer arithmetic operations. `VA_ARM_INTEGER_SBO` marks a noncanonical Ra field in SMULH or UMULH. `VA_ARM_SYSTEM_SBZ` identifies nonzero Should-Be-Zero bits in SB, CFINV, XAFLAG, AXFLAG, TENTER and TIndex immediates. These forms retain their original bytes with availability cleared. |
| `va_arm_system64_at` | `va_arm_system64_make` | A64 examples include the required option and extension masks. Use an even X register and its successor for MRRS and MSRR. SYSP also accepts XZR twice. |
| `va_arm_system_op_at` | `va_arm_system_op_make` | [Named A64 operations](../backends/arm/SYSTEM_OPS.md) use the selector with Rt cleared as a key. Pass 31 for omitted registers. `va_arm_system_op_query` recovers the operation from current operands. |
| `va_arm_load_at` | `va_arm_load_make` | A64 returns an editable transfer example with no source bytes. Supply its form code and new typed operands. `va_arm_load_query` reports GPR dependencies and the total transfer size in bytes, including authenticated loads, fixed-width FP/SIMD, ordered, exclusive, atomic and LSUI transfers. Byte counts are nominal. Check the family metadata for ordering and conditional writes. The `constrained` field marks nominal accesses for [overlapping transfers](../backends/arm/A64-PROFILES.md#constrained-transfers). Use `va_arm_load_address`, C++ `arm_load_address(out, base, index)` or Python `arm_load_address(base=None, index=None)` to [resolve the first address and optional base writeback](../backends/arm/README.md#transfer-addresses). For a SIMD structure pass a register post-increment in `index`. Authenticated loads have no address query. |
| `va_arm_ordered_at` | `va_arm_ordered_make` | A64 ordered pairs, writeback and FP transfers. `va_arm_ordered_query` returns ordering and physical register masks including partial lane writes. |
| `va_arm_lsui_at` | `va_arm_lsui_make` | A64 unprivileged atomics, exclusives and pairs. `va_arm_lsui_select` selects a form and `va_arm_lsui_query` returns order, transfer sizes, register masks and constraints. |
| `va_arm_rcw_at` | `va_arm_rcw_make` | A64 Read-Check-Write. `va_arm_rcw_registers` accepts two register numbers and the base. `va_arm_rcw_query` reports the effective order, soft checks, conditional writes and GPR masks. |
| `va_arm_mops_at` | `va_arm_mops_make` | A64 copy and set. Enumerate 132 stages or use `va_arm_mops_sequence` to build any of the 44 complete operations. |
| `va_arm_mte_at` | `va_arm_mte_make` | A64 memory tagging. Enumerate 25 editable templates. `va_arm_mte_query` reports allocation tags separately from ordinary data. |
| `va_arm_branch64_at` | `va_arm_branch64_make` | [A64 branch forms](../backends/arm/README.md#a64-branch-construction) use absolute targets. Only B.cond and BC.cond take a condition. `va_arm_compare_branch` also accepts CMPBR aliases. |
| `va_arm_pauth_at` | `va_arm_pauth_make` | [A64 pointer authentication](../backends/arm/PAUTH.md) covers 51 dedicated forms. Enumerate the 14 compatible HINT aliases separately with `va_arm_pauth_hint_at`. |

`va_arm_hint_make` builds one of the 128 A64 HINT encodings.

## A64 memory copy and set

Start with `va_arm_mops_named`, `va_arm_mops_from_code` or `va_arm_mops_select`. A form includes the stage, read and write access requests and two minimum feature masks. Set `profile.extensions |= form.extensions` and `profile.options |= form.options`. The `mops-go` extension includes `mops`. SETG and SETGO also require the `mte` or `mte2` option. Only CPY and CPYF have source memory access. Use `VA_ARM_MOPS_NO_READ` on all set forms.

Construct a stage with `va_arm_mops_build` or a complete triplet with `va_arm_mops_sequence` and a prologue code. The register fields take distinct X numbers in destination, count, source order. The count is in bytes. Use source 31 for an XZR fill with SET or SETG, and `VA_ARM_MOPS_NO_SOURCE` with SETGO. Alternatively, `va_arm_mops_make` takes explicit operands in assembly order using A64 register IDs and base-only, zero-width memory operands. See the [Arm guide](../backends/arm/README.md#a64-memory-copy-and-set) for operand order and stage semantics.

Each `va_arm_mops_decode_group` consumes the first 12 bytes. Initialize `size` on all three output views and retain their backing bytes. On `VA_MORE`, append `needed` bytes before retrying. `va_arm_mops_query` inspects original bytes or checks a byte-free template. It reports ordinary data and allocation tag accesses separately. Bit n represents Xn, excluding XZR. The `option_b_only` mask identifies possible address updates in the main and epilogue stages. The `granule` is a unit of address space, 1 or 16 bytes. Transfer lengths depend on runtime state.

Use `va_arm_mops_check_group` on edited triplets, or `va_arm_mops_scan` for streams that include ordinary instructions. Both accept feature-disabled stages and reject constrained registers or a SETGO Should-Be-One violation. For a partial stream set `last=0`. A nonzero `next_code` means the next call must include the unfinished stages again before the new views. Set `last=1` to reject a trailing prefix. Move a complete enabled triplet with `va_arm_mops_encode_group` or `va_layout`. A detached stage can only be encoded at its own address.

Direct branches and calls may target the prologue of a moved triplet. A target inside it yields `VA_CONTEXT` with `result.statement` identifying the transfer. Layout checks the final addresses even for references to external symbols. The C and C++17 examples cover both absolute and symbolic targets.

C++17 uses `arm_mops_group`, an array of three owning instruction values. `arm_mops_stream::advance` retains pending stages and preserves them on error. Use `next` to obtain the expected IP and form, or `VA_END` outside a triplet. Call `finish` at end of input. The [C client](../consumers/examples/client.c) shows CPY with distinct read and write requests. The [C++ client](../consumers/examples/client.cpp) builds SETGO and checks its tag effects.

## A64 memory tagging

Select a form with `va_arm_mte_select` or look up a decoded form key with `va_arm_mte_from_code`. Each descriptor includes its minimum option bit, `mte` or `mte2`. MTE2 enables all 25 forms. Base A64 preserves the bytes and metadata of disabled forms with `available` clear. Check the [Arm guide](../backends/arm/README.md#a64-memory-tagging) for individual register roles.

| Operation | Address selector | Construction operands |
|---|---|---|
| ADDG, SUBG | `VA_ARM_MTE_NO_OFFSET` | Two registers, byte increment from 0 to 1008 in steps of 16, tag increment from 0 to 15. Use `VA_IMM` for both numbers. |
| SUBP, SUBPS, IRG, GMI | `VA_ARM_MTE_NO_OFFSET` | Three registers. IRG defaults the last register to XZR. For CMPP, use SUBPS with XZR as destination. |
| LDG | `VA_ARM_MTE_OFFSET` | Destination and memory. |
| STG, STZG, ST2G, STZ2G, STGP | `VA_ARM_MTE_POST_INDEX`, `VA_ARM_MTE_OFFSET` or `VA_ARM_MTE_PRE_INDEX` | One source register, or two for STGP, followed by memory. |
| LDGM, STGM, STZGM | `VA_ARM_MTE_NO_OFFSET` | Register and base-only memory. |

Call `va_arm_mte_memory` with the form code, base register ID and signed displacement in bytes. X0–X30 use IDs 32–62, XZR uses 63 and SP uses 64. Use X0–X30 or SP as the base. The helper chooses the ordinary data width per element, including zero on tag-only and variable-length transfers.

For metadata, `va_arm_mte_query` reads original bytes or validates a byte-free template. Bit 31 of either GPR mask means SP. XZR is omitted. `tags` records the tag payload and direction, while `block` specifies the granule count or runtime size source. `granules` and `written_bytes` use `VA_ARM_MTE_DYNAMIC` for unknown counts. Each count can be known independently. LDGM and STGM write zero ordinary bytes, while the STZGM data size depends on DCZID_EL0.BS. `reads_exclude` refers to GCR_EL1.Exclude and `privileged` identifies the three block operations. A constrained ADDG or SUBG sets `VA_ARM_MTE_SBZ` and clears availability. Rebuilding with `va_arm_mte_make` clears the nonzero reserved field.

For a concrete footprint call `va_arm_mte_resolve(&view, base, bs, &out)` with the original Xn or SP. Pass a null `bs` pointer on fixed transfers. For block transfers supply the address of an eight-bit field from GMID_EL1.BS for LDGM/STGM or DCZID_EL0.BS for STZGM. `out.address` is the first data byte covered by a tag. `out.granules` counts allocation tags and `out.written_bytes` counts only ordinary data. A zero `out.writeback_reg` means no writeback. C++17 exposes `instruction::arm_mte_address(out, base, bs)` with an optional block field.

C++17 uses the same helpers without `va_` and exposes `instruction::arm_mte_info`. The [C client](../consumers/examples/client.c) constructs a pre-indexed STGP and checks address edits. The [C++ client](../consumers/examples/client.cpp) enumerates the catalog and checks a block operation.

### A64 pointer authentication

Select a dedicated descriptor with `va_arm_pauth_from_code` or `va_arm_pauth_named`. Only LDRAA and LDRAB permit the writeback selector. `va_arm_pauth_example` returns editable operands and the supporting profile at the example's origin. Pass the form ID, explicit operands and instruction address to `va_arm_pauth_make`. Use a 64-bit `VA_MEM` for loads. Forms with `has_label` take an absolute `VA_TARGET` modifier address within 262140 bytes behind the current instruction, including the current address. The return destination is implicit.

The `pauth-lr` profile option includes `pauth`. A decoded dedicated form with its feature disabled retains its nominal effects and has `available == 0`. Checked assembly and encoding then return `VA_PROFILE`. Pass compatible HINT selectors to `va_arm_hint_make`. These instructions remain available on a base profile, with `inactive_hint` and no register accesses when the extension is absent.

`va_arm_pauth_query` reports effects for both groups. The physical masks use bit 31 for SP and omit XZR. `gpr_read_if_pacm` and `pc_read_if_pacm` identify additional dependencies selected by runtime PACM state. C++17 exposes the same helpers without the `va_` prefix and the query as `instruction::arm_pauth_info`. The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) examples check both catalogs, field masks and relocation.

## A64 scalable vectors

`va_arm_sve_query` reports element widths, register access masks, the predication policy, memory addressing, first-fault status and required features. A vector length of zero requests only the static facts. Pass a multiple of 128 from 128 through 2048 bits for concrete sizes. The transfer count is an upper bound with all lanes active. A gather or scatter can touch disjoint addresses, so its contiguous footprint and scaled byte offset are absent.

Use `va_arm_sve_form` to select an operation and element width, `va_arm_sve_register` for Z and P operands and `va_arm_sve_make` to build a checked instruction. The C++17 equivalents include `arm_z`, `arm_p`, `arm_sve_make` and `instruction::arm_sve_info`. For a predicated merging add, pass the old destination again as the tied source. The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) clients include complete examples.

### SVE MOVPRFX pairs

`va_arm_movprfx_query` checks the current operands of two adjacent words in the same enabled A64 profile. Read `verdict` after `VA_OK`. Only `VA_ARM_MOVPRFX_COMPATIBLE` permits checked emission. `VA_ARM_MOVPRFX_REJECTED` identifies a violated constraint. For a source overlap, `operand` is the zero-based slot of the conflicting consumer input. `VA_ARM_MOVPRFX_UNVERIFIED` means the available [evidence](../backends/arm/MOVPRFX.md) leaves the pairing open.

Use `va_arm_movprfx_make` to build a standalone prefix with numeric Z indices. `va_arm_movprfx_prepend` validates a new prefix against the consumer and returns that prefix at the preceding address. The caller retains the consumer. `va_arm_movprfx_encode_pair` checks both words and writes eight bytes on success. A capacity probe uses a null buffer and size zero. Rejected and unverified pairs return `VA_CONTEXT` and `VA_UNSUPPORTED` respectively from prepend and pair encoding, leaving the output unchanged.

In C++17, `arm_movprfx_prepend({32,VA_SVE_ZERO,3},7,consumer,pair)` constructs an `arm_movprfx_pair` with a zeroing prefix from Z7.S under P3 and a copy of the consumer retaining its backing storage. Pass this pair, or two individual instructions, to `arm_movprfx_query` and `arm_movprfx_encode_pair`.

### SVE integer multiply, widening and narrowing

`va_arm_sve_intx_at` enumerates 441 templates. Set `out->size` and stop at `VA_END`. `va_arm_sve_intx_select` accepts a mnemonic, destination width, first input width and indexed flag. Pass the selected code to `va_arm_sve_make`. Use `va_arm_sve_query_ex` for alternative streaming gates, lane widths and register masks. C++17 exposes `arm_sve_intx_at`, `arm_sve_intx_select` and `arm_sve_make`.

Indexed forms take a separate immediate after the indexed Z register. Complex indexed forms add another immediate for rotation in degrees. For paired narrowing supply Zd, the even Z start, the constant count 2 and a shift if required. The [Arm guide](../backends/arm/README.md#sve-integer-multiply-widening-and-narrowing) covers profile names and operand layouts.

### Predicated unary and other scalable operations

Use `va_arm_sve_unary_at` for 301 unary and filter templates or `va_arm_sve_unary_select` with a mnemonic, destination and source widths in bits and a predication policy. Pass Zd, Pg and Zn to `va_arm_sve_make`. The 144 `va_arm_sve_extra_at` templates cover table lookup, cryptographic transforms, quad reductions, predicate counts, comparisons, pointer arithmetic and pairwise operations. Both iterators use a zero-based index and return `VA_END` at the end. C++17 exposes `arm_sve_unary_at`, `arm_sve_unary_select` and `arm_sve_extra_at`.

`va_arm_sve_query_ex` reports `minimum_vl` in bits. Supply zero to inspect an instruction without selecting the current vector length. A supplied length below the minimum returns `VA_OPERAND` and preserves the output. The [Arm notes](../backends/arm/README.md#sve-table-lookup-cryptographic-transforms-and-arithmetic) describe register groups and segment indices.

### SVE permutations, masks and vector addresses

Enumerate the 90 templates with `va_arm_sve_perm_at` until `VA_END`. Initialize `out->size` first. Use `va_arm_sve_perm_info(code, &spec)` for the element size, operand shape, minimum VL and alternate extension. Select an exact code with `va_arm_sve_perm_select`, then use `va_arm_sve_make`. C++17 exposes these helpers without the `va_` prefix.

The [operand table](../backends/arm/SVE-PERM.md) lists all tied operands, explicit list lengths and portion indices. Supply PMOV operands as destination, source and index. In the vector destination direction a nonzero index reads the old destination. Vector ADR computes register values with no memory access. Logical immediates carry an unsigned mask for one displayed element.

### Predicated SVE arithmetic

The [309 arithmetic forms](../backends/arm/SVE-PREDICATED.md) distinguish equal-width and wide shift vectors even when register numbers and mnemonic coincide. Use `va_arm_sve_arithmetic_select` to select by name, lane width in bits and shape. Pass the resulting ID to `va_arm_sve_make` with all four operands. Enumerate with `va_arm_sve_arithmetic_at` until `VA_END`. Initialize `out->size` first. The `va_arm_sve_arithmetic_info` query reports the shape, width, predicate policy and register tie. C++17 exposes these calls without the `va_` prefix.

| Shape suffix | Operand order | Interpretation |
|---|---|---|
| `TIED` | Zd, Pg, Zd, Zm | Equal-width vectors |
| `WIDE` | Zd, Pg, Zd, Zm.D | The shift count uses D lanes |
| `IMMEDIATE` | Zd, Pg, Zd, amount | Unsigned shift amount in bits |
| `MULTIPLY` | Zd, Pg, Zn, Zm | All register choices independent, destination also read |
| `INDEPENDENT` | Zd, Pg, Zn, Zm | SEL or HISTCNT with write-only destination |

In C and C++ use `VA_SVE_ARITH_` followed by the suffix. In Python the equivalent is `ArmSveArithmeticShape`. For example, `arm_sve_arithmetic_select("lsl", 32, ArmSveArithmeticShape.WIDE)` selects the form with 32-bit data and 64-bit counts. `arm_sve_arithmetic_info` returns `None` for unrelated IDs.

### Explicit SVE policies

Use `va_arm_sve_form` in C, `arm_sve_make` in C++17 or `ArmSveKind.form` in Python. Add `VA_SVE_` to each name in C and C++.

| Kind | Element bits | Operands |
|---|---|---|
| `BRKA_ZERO`, `BRKA_MERGE`, `BRKB_ZERO`, `BRKB_MERGE` | 8 | Pd, Pg, Pn |
| `CPY_IMM_ZERO`, `CPY_IMM_MERGE` | 8, 16, 32, 64 | Zd, Pg, signed byte |
| `CPY_IMM_ZERO_LSL8`, `CPY_IMM_MERGE_LSL8` | 16, 32, 64 | Zd, Pg, signed byte before the shift |

These forms accept P0 through P15 as governor. Merging reads the previous destination. Zeroing does not. For example, `arm_sve_make(p, ArmSveKind.CPY_IMM_ZERO_LSL8.form(64), arm_z(8), arm_p(9), Operand.signed(-7))` selects `cpy z8.d, p9/z, #-7, lsl #8`. The shifted value is −1792.

### FEXPA

For [FEXPA](../backends/arm/SVE-SHARING.md#streaming-fexpa), pass `VA_SVE_FEXPA` to `va_arm_sve_form` or C++17 `arm_sve_make`. Python uses `ArmSveKind.FEXPA.form(bits)`. Use 16, 32 or 64 bits, then supply the destination and source Z registers. The primary requirement is SVE. To use the alternative, combine the `a64-sme2` profile and the `ssve-fexpa` extension.

For ZIP, UZP and TRN with .Q lanes, `alternative_extensions` is the optional `sve-perm256` route with SVE or SVE2. The primary profile reports SVE with F64MM. Both paths assume maximum implemented VL of at least 256 bits. Passing an effective length below 256 to either SVE query returns `VA_OPERAND` for these forms. Zero still requests static details.

### SVE floating-point forms

Iterate `va_arm_sve_fp_at` until `VA_END` or call `va_arm_sve_fp_from_code` for one layout. `va_arm_sve_fp_query` inspects decoded instructions even if unavailable and validates byte-free templates. Its 330 layouts cover SVE arithmetic, products, comparisons, reductions and selected conversions. `reads` and `writes` are operand masks. `va_arm_sve_query_ex` resolves the actual register masks and both profile paths.

Pass one `uint64_t` per field to `va_arm_sve_fp_make`, stopping before `VA_SVE_FP_END`. Use register numbers, the even starting Z for a pair, and exact IEEE bits for `VA_SVE_FP_FLOAT_BITS`. Repeat tied registers. The indexed register and its lane are separate fields. Initialize the destination instruction size before calling. C++17 exposes `arm_sve_fp_at`, `arm_sve_fp_from_code`, `arm_sve_fp_make` and `instruction::arm_sve_fp_form`. For example, with SVE2 and FP8FMA, `arm_sve_fp_make(p, 0x6420c000, {31,30,7,15}, item)` builds `fmlallbb z31.s, z30.b, z7.b[15]`. See the [feature requirements](../backends/arm/SVE-FP.md).

### SVE memory operations

Use `va_arm_sve_transfer_at` until `VA_END` to enumerate 427 editable templates. Alternatively select a mnemonic and `va_arm_sve_shape` with `va_arm_sve_transfer_select`. For a whole predicate transfer set `predicate=1`. Set `element_bits=0` for prefetches and whole registers. Indexed addressing requires the scale in bytes. Zero all unused fields.

`va_arm_sve_memory` accepts a transfer code, base and index register IDs and displacement. X0–X30 use 32–62, XZR uses 63, SP uses 64 and Z0–Z31 use 96–127. Use index zero for an immediate. Pass the printed multiplier for `VA_SVE_SCALED` and bytes for other modes. `va_arm_sve_transfer_build` accepts the first register number or raw prefetch hint followed by a predicate number 0–7. Use `VA_SVE_NO_PREDICATE` for whole-register LDR and STR. Initialize `out->size` on templates and builds. C++17 exposes the same helpers without the `va_` prefix.

`va_arm_sve_query_ex` and C++17 `instruction::arm_sve_info_ex` keep the ABI 4 result in `info` and add a primary extension mask, two alternative streaming masks, the raw four-bit hint or `VA_SVE_NOT_PREFETCH`, and the fixed replication source size in bytes. A nonzero `streaming_options` identifies an alternate option mask to pair with `streaming_extensions`. Check the instruction's `available` flag for the selected profile. LD1RO requires at least 256 bits when a length is supplied. See the [Arm guide](../backends/arm/README.md#sve-loads-stores-and-prefetches) for the transfer families.

## A64 matrix state

The `a64-sme` and `a64-sme2` presets select base facilities. Query optional bits by name. A decoded instruction's code or a `VA_SME_*` form code selects `va_arm_sme_make`. Construct tiles with `va_arm_sme_tile` and vectors and predicates with `va_arm_sve_register`.

`va_arm_sme_query` reports register groups, predicate masks, memory units and the sixteen Q-tile aliases of ZA. Pass zero for static information or a streaming vector length of 128, 256, 512, 1024 or 2048 bits. `va_arm_sme_transition` takes a caller-supplied mask of SVCR.SM and SVCR.ZA and returns the outgoing mask, vector reset, matrix zero and invalidation events. Profile availability is separate. The C++17 methods are `arm_sme_info` and `arm_sme_transition`. See the [Arm guide](../backends/arm/README.md) for operand layouts and state limits.

### SME2 matrix slices and grouped vectors

The [grouped forms](../backends/arm/SME-GROUPS.md) use the existing
`va_arm_sme_make` and `va_arm_sme_query_ex` paths. Discover `sme2`,
`fp8` and `faminmax` in the option word. Discover `sme2p1`, `sme2p2`,
`sme2p3`, `sme-lutv2`, `sme-f8f16` and `sme-f8f32` in the extension
word. Each form still needs SME2. The revision bits include earlier
revisions. The LUTv2 capability is independent. A strided paired-index
LUTI4 needs both SME2P1 and SME_LUTV2 in addition to SME2.

`va_arm_sme_minimum_svl(&instruction, &bits)` writes the minimum streaming
vector length to a `uint16_t`. In C++17 use `item.arm_sme_minimum_svl(bits)`.
The result is 256 bits for four doubleword tile slices, including MOVAZ,
and 128 for the other modeled forms. The query accepts disabled forms.
It preserves the output on failure. As with other SME queries, a decoded
view uses its original bytes. Encode edits and decode the result to inspect
their updated effects. Compare the minimum with the actual SVL independently
of profile availability and the SVCR transition. The `svl_bits` input of
`va_arm_sme_query_ex` still scales memory transfers.

`va_arm_sme_accepts_length(&instruction, bits, &accepted)` reports whether a
form accepts a streaming vector length: a power of two from 128 to 2048
bits, or any multiple of 128 where SVE2.1 also applies.
`va_arm_sme_tile_index` returns the tile number of a ZA tile register ID.
C++17 offers `instruction::arm_sme_accepts_length` and `arm_sme_tile_index`,
and Python `Instruction.arm_sme_accepts_length()` and `arm_sme_tile_index`.

The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp)
clients construct MOVAZ from the first Z register, tile, W register and first
slice offset. The C++ client also constructs a vector MOVT. Its operand
list always includes the offset, including zero when absent in text.

### ZA tiles and whole rows

Use `va_arm_sme_tile_select` with a mnemonic, ZA element width in bits,
orientation, register count and operation shape. `MOV` and `MOVA` are
synonyms. Specify `VA_SME_TILE_TO_ZA` or `VA_SME_TILE_FROM_ZA` for
moves. MOVAZ only extracts from ZA. Use `VA_SME_NONE` for ZA.D array
moves and ADDHA/ADDVA. Whole-row LDR and STR require width 0, horizontal
orientation and count 1. See the [tile operands](../backends/arm/SME-TILES.md).

Enumerate 110 descriptors with `va_arm_sme_tile_at` up to `VA_END`.
`va_arm_sme_tile_from_code` takes a normalized code. `va_arm_sme_tile_query`
also recognizes unavailable decoded forms. The separate `va_arm_sme_tile`
helper constructs a tile register operand. `va_arm_sme_tile_example` returns
a byte-free template under an enabled profile. Use its operand order and
pass the desired profile and operands to `va_arm_sme_make`. For a full
row, the immediate and `displacement` must be the same MUL VL count.
For an LD1 or ST1 slice, give the index explicitly, using XZR (63) for
an omitted index, and set scale to the element size in bytes.

C++17 uses the corresponding `arm_sme_tile_*` functions and
`instruction::arm_sme_tile_form`. The installed C and C++ examples check
all templates, a two-vector MOVA and a tied whole-row LDR. The optional
`tools/check_aarchmrs.py --all-words --typed` check reconstructs the
selectors and operands from LLVM MC listings for 722 words across 61
AARCHMRS records.

### ZA array arithmetic

Select one of 328 [ZA arithmetic forms](../backends/arm/SME-ARRAY.md) with
`va_arm_sme_array_select`. The key consists of a case-insensitive mnemonic,
ZA and source element widths in bits, VGx (0 when absent, 2 or 4) and a
source arrangement. Enumerate with `va_arm_sme_array_at` until `VA_END`
or resolve a fixed code with `va_arm_sme_array_from_code`. For an existing
instruction, `va_arm_sme_array_query` uses the original bytes, including
disabled forms, or validates a byte-free template.

Pass the form code and canonical operands to `va_arm_sme_make`. ZA is
implicit. The first operands are a W register (8–11) and the first offset
as an unsigned immediate. Offset ranges begin on a multiple of `slices`
and end at or below 15 without VGx or 7 with VGx. For each Z source,
supply only its first register. Use `va_arm_sve_register` for Z operands.

| Shape | Remaining operands |
|---|---|
| `VA_SME_ARRAY_UNARY` | One aligned group |
| `VA_SME_ARRAY_VECTOR` | One vector or a group that may wrap past Z31, then Z0–Z15 |
| `VA_SME_ARRAY_GROUP` | Two aligned groups |
| `VA_SME_ARRAY_INDEXED` | One vector or an aligned group, then Z0–Z15 and an unsigned lane below `lanes` |

The descriptor reports `left_count` and `right_count`. When `left_aligned`
is set the first Z number must be a multiple of `left_count`. On FVDOTB
and FVDOTT, VGx4 uses two left registers. Assembly checks feature
availability. Use `va_arm_sme_transition` separately for runtime SM and ZA.

The C++17 helpers omit `va_` and expose the query as
`instruction::arm_sme_array_form`. The [C](../consumers/examples/client.c)
and [C++17](../consumers/examples/client.cpp) clients exercise the complete
selector catalog. The [installed SDK gate](../tools/check_aarchmrs.py)
derives selectors and operands from LLVM MC 21.1.0 disassembly for 3,258
corroborated words across 276 Arm records. These checks cover encoding
and arrangement. They do not execute the arithmetic.

### Grouped Z transfers

A single LD1B operand list can mean Z0 and Z1 or Z0 and Z8. Select the
[register count and stride](../backends/arm/SME-TRANSFER.md) explicitly.
`va_arm_sme_transfer_select` matches an ASCII mnemonic without case
sensitivity, a count of 2 or 4, a register stride and an address kind.
Use stride 1 for consecutive registers, 8 for a strided pair and 4 for
a strided quartet. The memory layout is contiguous for all arrangements.

Use `va_arm_sme_transfer_at` until `VA_END` for the 128 descriptors.
Resolve a fixed form ID with `va_arm_sme_transfer_from_code`. The
`va_arm_sme_transfer_query` function uses the original decoded bytes,
including unavailable forms, or validates a byte-free template. A code
has its variable fields cleared. An ordinary instruction word with
nonzero operand bits is unsuitable as an ID.

| Address kind | Index register ID | Displacement for `va_arm_sme_transfer_memory` |
|---|---|---|
| `VA_SME_TRANSFER_INDEX` | X0–X30 or XZR (32–63) | Zero. Element width sets the index scale. |
| `VA_SME_TRANSFER_SCALED` | 0 | Signed MUL VL multiplier, −8 through 7 times the group count. |

In both cases the base register ID is X0–X30 (32–62) or SP (64).
`va_arm_sme_transfer_build` checks the memory operand, first Z number,
PN number (8–15) and profile. Initialize the destination instruction's
`size` before calling. The helpers leave outputs alone on errors.
SME2 supports all forms in streaming mode. Consecutive groups also
support SVE2.1 outside streaming mode. Use `va_arm_sme_query_ex` for
the selected state, masks, and maximum footprint before predication.

C++17 has the same helpers without `va_` and uses
`instruction::arm_sme_transfer_form` for the query. The [C](../consumers/examples/client.c)
and [C++17](../consumers/examples/client.cpp) clients rebuild every descriptor.

### ZA outer products

Enumerate the 185 [outer-product forms](../backends/arm/MOP4.md) with `va_arm_sme_outer_at` until `VA_END`. Resolve a fixed ID with `va_arm_sme_outer_from_code` or inspect an instruction with `va_arm_sme_outer_query`. The catalog includes 36 predicated forms, 136 quarter-tile forms and 13 structured sparse forms. The descriptor identifies the element widths and the number of Z registers on each side.

The original ABI 4 `va_arm_sme_info` remains 80 bytes. Use `va_arm_sme_query_ex` to obtain the original fields in `info` and the extra requirement mask in `extensions`. Combine `info.options` with `profile.options` and `extensions` with `profile.extensions` when constructing a minimum profile. On an existing profile, inspect the decoded `available` flag. SME2 satisfies SME and SME_F8F16 satisfies SME_F8F32. For [ZA.H FADD and FSUB](../backends/arm/SCALABLE-PROFILES.md), SME2 plus `sme-f8f16` is an alternative to SME2 plus `sme-f16f16`. The extended queries report the alternative on profiles with only that route enabled. Discover the extension bits by the names `sme-mop4`, `sme-f8f32`, `sme-f8f16` and `sme-tmop`. A disabled decoded word remains inspectable. Checked construction and encoding require an enabled profile.

`va_arm_sme_outer_make` takes a form ID and a `va_arm_sme_outer_args` value. Supply the tile number in `za` and the first Z number of each input in `zn` and `zm`. Use the descriptor's layout and zero all unused fields. Set the output instruction's `size` first.

| Layout | Register restrictions and controls |
|---|---|
| `VA_SME_OUTER_PREDICATED` | `pn` and `pm` are P0–P7 |
| `VA_SME_OUTER_QUARTER` | Even `zn` in 0–14 and even `zm` in 16–30, including single vectors |
| `VA_SME_OUTER_SPARSE` | Even `zn`, control `zk` in 20–23 or 28–31, `index` in 0–3 |

C++17 provides `arm_sme_outer_at`, `arm_sme_outer_from_code`, `instruction::arm_sme_outer_form`, `instruction::arm_sme_info_ex` and `arm_sme_outer_make`. Use `arm_sme_outer_predicated`, `arm_sme_outer_quarter` or `arm_sme_outer_sparse` to construct the arguments. The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) examples check the entire catalog.

## x86 per-form metadata

`va_x86_op_info_from_code(profile, code, &info)` describes a form ID in the style of iced's `OpCodeInfo`, and `va_x86_op_info_for(&instruction, &info)` describes the form of a decoded or checked constructed instruction, including its 67h modifier, short-branch width and operand shape. Set `info.size = sizeof(va_x86_op_info)` first. The record holds the [encoding space, opcode map, mandatory prefix, opcode byte, ModRM extensions, W, L, operand and address size, memory and broadcast widths, valid modes and flags](../backends/x86/OPINFO.md). Absent ModRM groups are 255, absent sizes zero, and `VA_X86_W_NONE` or `VA_X86_L_NONE` mark an encoding without that field. Each of the five `va_x86_op_kind` slots has a `VA_X86_KIND_*` kind, a register class, an encoding field, a width in bits for immediates and branch displacements, and the register ID of a fixed operand. The struct is named `va_x86_op_info`, so the code lookup carries a `_from_code` suffix.

The record also keeps the query profile, its 67h and branch-width modifiers and the operand shape. `va_x86_op_code_string` and `va_x86_instruction_string` derive the record again from those fields and write `EVEX.512.66.0F38.W0 50 /r` and `VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst` with the `(out, cap, needed)` protocol of `va_format`. `va_x86_op_cpuid` reports the CPUID groups of the form with the rules of `va_x86_cpuid`. The shape matters: the register source of VBROADCASTSS needs AVX2, its memory source AVX. `va_x86_representative(profile, code, VA_X86_SHAPE_MEMORY, &out)` builds a checked example whose profile enables every CPU feature. `va_x86_form_name` returns the static mnemonic of a form ID with its modifiers, as packed records report it.

`va_x86_forms(profile, codes, capacity, &count)` lists every form ID that the profile recognizes and the checked constructor builds, once each in opcode key order. The walk takes about a second, so cache the list. A capacity of 16384 exceeds every current profile. On `VA_CAPACITY` only `count` changes. Each metadata query builds and decodes a few dozen representatives. Keep them off the decoding path.

C++17 offers `x86::forms`, `x86::op_info`, `x86::op_info_for`, `instruction::x86_op_info`, `x86::op_code_string`, `x86::instruction_string`, `x86::op_cpuid`, `x86::representative`, `x86::form_name` and `x86::mnemonic(info)`, with `x86::op_info_record` as the record type. Python offers `x86_forms(profile)` with a per-profile cache, `x86_op_info(profile, code)`, `Instruction.x86_op_info()`, `x86_representative` and `x86_form_name`. The frozen `X86OpInfo` dataclass has `op_code_string()`, `instruction_string()` and `cpuid()` methods and `mode16`, `mode32` and `mode64` properties.

## x86 branch widths, packing and modifier names

`va_x86_shorten`, `va_x86_promote` and `va_x86_set_relative_ip_width` choose the short or near form of a relative branch, or RIP or EIP for a PC-relative operand, without placing the instruction. Layout checks the final reach. `VA_UNSUPPORTED` means there is no such form. The result keeps the input's source span as layout provenance, so call `va_exact` before formatting or querying it. `va_x86_inst_pack` and `va_arm_inst_pack` pack the current fields of a general record into `va_x86_inst` or `va_arm_inst`, completing the round trip with `va_x86_inst_expand` and `va_arm_inst_expand`. C++17 offers `x86::shorten`, `x86::promote`, `x86::set_relative_ip_width`, `x86::pack` and `arm::pack`. Python offers `Instruction.x86_shorten()`, `x86_promote()`, `x86_set_relative_ip_width(bits)`, `x86_pack()` and `arm_pack()`.

The `VA_X86_MOD_*` and `VA_ARM_MOD_*` constants name the decoded modifier bits of `va_instruction.modifiers`, such as APX NF, NDD, REX2 and EVEX, LOCK, the address and branch-width overrides, the segment byte, the EVEX decorators, and A64 writeback, post-index, link and SVE or SME forms. They differ from the `va_x86_select_flags` request bits. Python names them `X86Decoded` and `ArmDecoded`.

## x86 selection by name and rebuilt records

`va_x86_select_knc(profile, name, args, count, options, &out)` selects a [Knights Corner](../backends/x86/KNC.md) form by its published name, as `va_x86_select_vector` does for the modern catalog. Every form with that name that builds with the operands and MVEX options is a candidate. The shortest encoding wins, then the lower form ID. A direct mask branch takes its short form, which layout may widen. Use `va_x86_knc_make` for the `undoc` selectors. C++17 offers `x86::select_knc` and `x86::assembler::emit_knc`, and Python `x86_select_knc` and `X86Assembler.knc`.

`va_x86_select_query(&view, &name, &flags)` returns the `va_x86_select` name and flags that rebuild a decoded or constructed scalar instruction, as Rust `Mnemonic::of` and `Modifiers::of`. Names shared by several encodings map to their [qualified selectors](../backends/x86/SCALAR-SELECT.md#opcode-qualified-selectors). The flags carry `VA_X86_EVEX` for a promoted APX form, LOCK and HLE hints, BND, repeat prefixes, stack, branch and far widths, the address size, segments and the CCMP or CTEST default flags. Selecting with them reproduces the form ID except where several encodings share the operands. SIMD and Knights Corner forms return `VA_UNSUPPORTED`. C++17 offers `x86::select_query`, and Python `x86_select_query`, which returns the name and `X86Modifiers` or `None`.

## x86 effects coverage, MXCSR and x87 state

`va_x86_audit` reports, per form, which query describes each [effect category](../backends/x86/EFFECTS.md) or why it stays unknown, like `va_arm_audit`. Each `va_x86_coverage` member of `va_x86_effect_audit` has a `VA_X86_COVERAGE_*` kind. A known category names a `va_x86_effect_source` in `detail`, and an unknown one a `va_x86_effect_gap`. Unavailable forms report their nominal effects.

`va_x86_mxcsr_query` reports whether RC selects the rounding and whether DAZ and FTZ apply, the `VA_X86_MXCSR_*` exception flags the form can set, and the access of a whole-register transfer such as LDMXCSR. `va_x87_state_query` reports the [control word, tag word and exception status](../backends/x86/EFFECTS.md#x87-state) uses that `va_x87_stack` and `va_x87_condition` leave out. Accesses are `va_x86_access` values, zero for none. A form without such uses returns `VA_UNSUPPORTED`. C++17 offers `instruction::x86_audit`, `x86_mxcsr` and `x87_state`. Python offers `Instruction.x86_audit()`, `x86_mxcsr()` and `x87_state()`.

## x86 operation classifiers and traits

`va_x86_operation(&view, family, &name)` runs one Rust operation classifier. The `va_x86_operation_family` values select [system](../backends/x86/SYSTEM.md), state, descriptor, MSR, MPX, fixed 0F 01, historical, Cyrix, Key Locker and AMX operations. The name is also the operation's scalar selector. `VA_UNSUPPORTED` means the instruction is outside the family.

`va_x86_traits_query` fills a `va_x86_traits`: a direct far pointer, the far offset width, the segment written by a far-pointer load or LKGS, both tiles of an AMX pair load, the operand width, the condition code of Jcc, SETcc and CMOVcc with the RFLAGS it tests, the effective address width and the JMPABS, XBEGIN, XOP, legacy SIMD and AMX flags. The inverse of condition `c` is `c ^ 1`. `va_x86_relative_target_bits` gives the width at which a relative target with a 1-, 2- or 4-byte field wraps. `va_x86_register_query` returns the width, `VA_X86_CLASS_*` class, index and high-byte flag of a register ID.

`va_x86_encode_fields(&view, ip, out, cap, &needed, &fields)` encodes like `va_encode` and describes the new physical fields, including a shrunk displacement, in a `va_x86_field_summary` at position zero. C++17 offers `instruction::x86_operation`, `x86_traits`, `x86_relative_target_bits` and `x86_encode_fields`, `x86::register_info` and `x86::inverse`. Python offers the same `Instruction` methods, `X86OperationFamily`, `X86Traits` and `x86_register_info`.

## Relocated offsets

After a layout, `va_map_offset(map, count, block, old_base, new_base, offset, &out)` translates a boundary of a linear source block into an offset in its output block. `va_stream_map_offset` does the same for one decoded source stream and follows 16- and 32-bit x86 IP wrap. The exclusive end is valid and interior offsets return `VA_CONTEXT`. C++17 offers `varcha::map_offset` and `varcha::stream_map_offset` on a `result`, and Python `Assembly.map_offset` and `Assembly.map_stream_offset`.

## One-call relocation

`va_relocate` takes `va_code_block` streams, each with a profile, its bytes, their original IP and a new base. It decodes every stream with `CodeBlock::decode_in` and lays out the instructions as `va_layout_pairs` does, with the same options, records, page pairs and outputs. Each mapping keeps the source span of its instruction. All streams use one profile, and a complete A64 MOPS group stays in one stream. Page-pair statements and `result.statement` count decoded instructions across all streams. The map capacity is the instruction count: a short map returns `VA_SCRATCH` with `result.mappings` set, after which `VA_CAPACITY` reports the byte and record counts as for `va_layout_ex`. C++17 `varcha::relocate(streams, result, policy, symbols, pairs)` takes `code_block` values and sizes every buffer. Python `relocate([CodeBlock(profile, data, ip, base)])` returns an `Assembly`.

## x86 absolute references

Besides direct targets and IP-relative memory, a `VA_REFERENCE` item binds a label to three absolute x86 operands: memory without base, index or `has_target` (a ModRM disp16 or disp32 address, or the moffs of an accumulator MOV), an immediate that fills an immediate field (`mov eax, offset label`, `push offset label`) and the offset of a direct far pointer, whose selector stays. The label's address replaces the operand's value, with no addend. Layout reports `VA_RANGE` when the field cannot hold it, under the [range rules](../backends/x86/BLOCKS.md#binding-an-absolute-address). Each such reference adds one `VA_FIELD_ABSOLUTE` record over the field, with `ip` and `address_bits` zero and the address in `target`.

`va_x86_address_operand(&view, operand, &out)` reports whether an operand qualifies. It fills a `va_x86_address` with a `VA_X86_ADDRESS_FIELD_*` kind and the address the operand holds, or returns `VA_OPERAND`. `va_x86_set_address(&view, operand, address, &out)` stores an address in that operand and keeps the source span, as `va_x86_set_relative_ip_width` does. `va_x86_address_span(&view, &fields, operand, &offset, &len)` locates the field within an encoding, given the `va_x86_field_summary` of the same bytes from `va_x86_scan_fields` or `va_x86_encode_fields`. All three read the record's current fields. A placeholder value selects the form, so pass `VA_X86_FULL_IMMEDIATE` where a short sign-extended immediate would be chosen.

C++17 offers `x86::address_operand`, `x86::set_address` and `x86::address_span`, with `x86::address_info` as the record, and `x86::assembler::emit_reference(mnemonic, args, operand_index, label, flags)`, which selects a scalar form by name and binds one operand, as Rust `Assembler::emit_reference`. Python offers `Instruction.x86_address_operand`, `x86_set_address` and `x86_address_span`, the `X86AddressField` kinds, the `X86Address` result and `X86Assembler.emit_reference(name, *args, operand=, label=, flags=)`. `Assembler.reference` accepts the same operands.

Moved code follows iced's rule for [data addresses](../backends/x86/BLOCKS.md#data-addresses-in-moved-code). In `va_relocate` and in layouts of decoded items, a RIP- or EIP-relative target, or an absolute address in the code segment, that names a moved instruction start follows that instruction, also when earlier instructions change size. Other addresses stay, and so do immediates and far pointers. In 32- and 64-bit code every segment but FS and GS is the code segment. In 16-bit code only an explicit CS override is. An implicitly moved address adds no record. The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) clients and the [Python tests](python/tests/test_absolute_references.py) bind each kind and relocate moved code in 16-, 32- and 64-bit mode.

## Compact x86 physical fields

Use `va_x86_scan_fields` with a caller-provided array of `va_x86_field_summary` and stride `sizeof(va_x86_field_summary)`. In C++17 call `decoder::scan_x86_fields` with a `std::vector<varcha::x86_field_summary>`. Both advance the cursor and handle partial results like `va_scan`. Choose capacity one for a single record. A valid ARM64 profile returns `VA_UNSUPPORTED` even with zero capacity.

When only instruction boundaries matter, `va_x86_scan_lengths(profile, bytes, len, final_input, &cursor, lengths, capacity, &written, &needed)` writes one length in bytes per instruction into a `uint8_t` array, with no stride. Lengths and errors are those of `va_scan`'s summaries, and the cursor, partial-result and status rules are the same. The scan measures instructions ahead of the current one, so a capacity of hundreds of lengths or more lets it work in whole blocks. C++17 offers `decoder::scan_x86_lengths` with a `std::vector<std::uint8_t>`, and Python `Decoder.scan_x86_lengths(limit)`, which returns `bytes`. A valid ARM64 profile returns `VA_UNSUPPORTED` even with zero capacity.

Each native row occupies 48 bytes on x64 and contains no pointers. It carries summary metadata, modifiers and the physical field offsets from `va_x86_details`. The Rust [compact reader](../backends/x86/src/read/compact.rs) locates the fields on the validated view. Plain and packed forms skip operand projection. Other forms can use the general reader. The C scan allocates no heap storage and requests no CPU observations. Use ordinary `va_scan` when the physical fields are unnecessary.

Add the row's `position` to a field offset to locate its first byte in the original stream. Zero length denotes an absent span. An absent ModRM or SIB uses 255. An EVEX compressed displacement can occupy one byte even when the interpreted displacement spans hundreds of bytes. For those values, use `va_step` or `va_batch`.

The installed [batch test](../tools/check_batches.py) compares spans against the full decoder. To check physical constant offsets independently, run `python -I tools/check_batches.py --iced-fields ../iced/src/UnitTests/Intel/Decoder` from the repository root with the wheel installed. Of 67,657 positive default-option inputs in the [pinned iced files](../benchmarks/comparison/OPTIONS.md), 30,061 supply explicit constant offsets. The check compares instruction lengths and both immediate and displacement spans on all 9,769 annotated inputs in each of 16- and 32-bit mode and 10,523 in 64-bit mode. It excludes rows with decoder options and negative examples.

## Incremental decoding in C++17

The default constructor argument treats the supplied bytes as complete. Pass `false` after the base IP to allow more input. Check `profile_status()` even for an empty stream. An invalid profile sets `last_status()` immediately and prevents decoding or feeding the stream.

```cpp
varcha::profile p{};
if (varcha::defaults(VA_X86, p)) return 1;
varcha::decoder stream(p, {0x90, 0xb8, 0xaa}, 0x1000, false);
std::vector<varcha::instruction> items;
if (stream.profile_status() || stream.batch(items) != VA_MORE ||
    items.size() != 1 || stream.position() != 1 || stream.needed() != 3) return 1;
if (stream.feed({0xbb, 0xcc, 0xdd}, true)) return 1;
varcha::instruction move;
if (stream.next(move) || stream.position() != 6) return 1;
```

`next`, `batch`, `scan`, `scan_x86_fields` and `seek` can return `VA_MORE`. Read `needed()` before feeding only the additional bytes. A batch or scan retains the accepted prefix. A failed seek keeps the original cursor. After a range loop, check `last_status()` and start a fresh loop to resume. Call `feed({}, true)` to finish without appending bytes. The next read reports `VA_END` at the boundary or `VA_TRUNCATED` for an incomplete instruction. After `final_input()` becomes true, `feed` returns `VA_CONTEXT`.

The decoder retains all input for seeking. Feeding a nonempty chunk may allocate. If an instruction or a copied decoder still owns the original buffer, the decoder copies the accumulated bytes before appending. Previously returned instructions remain valid across feeds and after decoder destruction. Allocation failure propagates as a C++ exception without advancing the cursor or committing new bytes. For bounded input, use `va_step` or `va_batch` with a caller-managed suffix.

## Seeking within a buffer

`va_seek` takes the full buffer, its original IP and a byte position. On success it writes the verified cursor. On a scan failure the cursor stays untouched. The separate offset output identifies the start of the first unaccepted instruction. A position past the end returns `VA_RANGE` and zero offset. On `VA_MORE`, `needed` counts additional bytes. A trailing incomplete instruction after the requested boundary is harmless. In C++17 use `decoder::seek(position, &offset)`, `decoder::position()` and `decoder::ip()`. The optional offset pointer receives the same diagnostic.

## Profiles and details

`va_check_profile(p)` in C and `varcha::check_profile(p)` in C++17 validate a complete configuration before reading any bytes. An unknown target ID returns `VA_UNSUPPORTED`. An invalid mode or incompatible combination of features returns `VA_PROFILE`. A valid profile may still decode instructions outside its capabilities. Inspect `available` on the result.

`va_x86_conditional_move` selects operand access masks for APX CMOVcc and CFCMOVcc under the supplied RFLAGS. `VA_X86_ZU` selects the zero-upper form where applicable. APX JMPABS produces an absolute eight-byte layout field.

`va_arm_system_id` packs an A64 selector from op0, op1, CRn, CRm and op2. `va_arm_system_register` returns its fields and a direction-sensitive name. Use `va_arm_system_register_named` to look up an MRS or MSR symbol in the selected profile. `va_arm_system_pair_register` reports [pair names](../backends/arm/SYSTEM_REGISTERS.md) for the subset assigned to MRRS and MSRR. A zero-length name means there is no alias for that direction or width. `va_arm_vector_effects` exposes vector and general-register masks for supported instructions. See the [Arm guide](../backends/arm/README.md) for the scope of each mask. `va_arm_atomic_query` and `instruction::arm_atomic_info` describe the operation, ordering and constraints of a covered atomic transfer.

`va_preset_at` enumerates named configurations of a target, and `va_option_at` returns names and individual option bits. Start at index zero and stop on `VA_END`. Names are static UTF-8 views with explicit byte lengths. The index is local to this library build. In C++ use `named_profile(VA_ARM, "a64", p)` and `option_bit(VA_ARM, "sve", bit)`. Combine legal options in `p.options`. The [backend guides](../backends/) give mode restrictions.

Pass a `uint64_t *` to `va_extension_at` for the individual masks in `va_profile.extensions`. In C++ use `std::uint64_t bit{}` and `extension_bit(VA_X86, "padlock-ace2", bit)`. This extension uses bit 16. Generic x86 presets also set both `rtm` and `hle`. Clearing these two bits excludes XBEGIN, XABORT, XEND and XTEST. Prefix recognition is independent of these bits.

Use `va_extension_1_at` or `extension_1_bit(VA_X86, "lkgs", bit)` for the masks in `va_profile.extensions_1`. Use `va_extension_2_at` or `extension_2_bit(VA_X86, "ace-2", bit)` for `va_profile.extensions_2`. These masks start at bit zero in their own word. For example, RTM and LKGS both have value 1 but live in different words. An empty extension list returns `VA_END` at index zero in C. C++ returns `VA_PROFILE` for an unknown name.

Select `x86-16-early` for the [early 16-bit aliases](../backends/x86/EARLY.md). These reuse primary opcodes with different lengths on later processors. To select the rules separately, query `pop-cs`, `early-segment`, `early-jcc`, `early-ret`, `early-mov-imm`, `early-lock` and `early-push` in `extensions_2`. Any of these bits in 32- or 64-bit mode returns `VA_PROFILE`. Generic structural decoding still recognizes invalid LOCK combinations and wide NOPs by default.

The high word includes the [legacy](../backends/x86/HISTORICAL.md) and [Cyrix](../backends/x86/CYRIX.md) switches. Discovery uses lowercase names with hyphens such as `loadall286`, `cyrix-smm` and `cyrix-smint-0f7e`. Choose the dialect before decoding because it can change instruction length. `va_x86_knc_at` enumerates 255 Knights Corner forms. `va_x86_knc_query` reads their operand transforms and `va_x86_knc_make` constructs one in the `x86-knc` preset. See the [Knights Corner API](../backends/x86/KNC.md).

For a decoded CCMP or CTEST, `va_x86_conditional` takes the incoming RFLAGS and returns the condition, encoded default flags and effects for that path. `va_power_fp_effects` returns potential GPR, FPR and FPSCR access masks. Both functions examine original bytes. `va_wasm_simd` takes the decoded unsigned subopcode following FD and provides a stable view of the mnemonic, input and output types, immediate shape, lane count and alignment. The input array is ordered from the bottom of the consumed stack segment, padded with `VA_NO_VALUE`. For memory shapes `max_align` is an exponent, so zero means single-byte alignment. These calls return `VA_UNSUPPORTED` for an unrelated operation or unassigned subopcode. For atomic operators pass the unsigned subopcode following FE to `va_wasm_atomic` or the C++ wrapper `wasm_atomic`.

## Reusing a decoded form

Use `va_exact(&source, &copy)` to validate the current code, profile, modifiers and operands, refresh derived metadata and remove all source spans. Initialize both `size` fields and supply disjoint records. Failure leaves `copy` unchanged. The x86 result starts at IP zero. A64 keeps the input IP for address validation. Keep the original bytes for replay. Rebuilding the selected form may canonicalize its spelling.

Inspection of a byte-backed record reads its original span. To query edited operands, use `va_exact` first. A detached x86 branch or RIP-relative load can supply register and memory uses before placement. `va_x86_details` reports physical byte offsets and requires a decoded span. Encode at the intended IP, then decode that output to query its fields.

Byte-free A64 formatting and metadata queries validate the selected form, including Apple AMX. DUP and INS may retain ignored bits in an exact copy. SIMD metadata queries require canonical unused bits on byte-free input and return `VA_OPERAND` otherwise. To inspect these bits, keep the original decode or decode the exact copy's output.

C++17 `edited.normalized(out, ip)` checks the current fields at `ip`, encodes them and decodes that entire span as one instruction. Omit `ip` to use the stored address. The result owns its encoded bytes and retains the cursor position and state. Use it for formatting or byte-based analysis such as `out.x86_details(fields)`. Allocation can throw. A failure leaves `out` unchanged, even for `edited.normalized(edited)`.

Choose the source for relocation before refreshing in place. If an edit grows a four-byte load at `0x1001` to seven bytes, `item::emit(edited)` still maps the original four bytes. After `edited.normalized(out, 0x2000)` succeeds, `item::emit(out)` maps seven bytes at `0x2000`. Keep `edited` for the original mapping and use `exact` to omit source mapping entirely. Normalization checks one placement. Branch widening and label resolution require block layout.

Point a `VA_INSTRUCTION` or `VA_REFERENCE` item at the copy to reuse a form at several locations. Point it at the original record to retain source mapping. Call `va_check_item(profile, &item)` before appending to a typed block. A reference slot must name `VA_TARGET`, `VA_MEM` with `has_target` set or, on x86, an operand that `va_x86_address_operand` accepts. A `VA_ALIGN` boundary must be a nonzero power of two. Label resolution and displacement checks still require layout.

C++17 `instruction::exact(out)` stages the result and permits `i.exact(i)`. Both typed assemblers accept `exact(i)` and `reference_exact(i, slot, label)`. Use `append(item::emit(i))` and `reference(i, slot, label)` to retain the source span. Check the returned status before continuing. A failed insertion leaves `size()` and prior items unchanged. The C and C++ examples exercise both paths with a PC-relative load.

C++17 `instruction::replay(ip, out)` copies the original span at its original IP, as Rust `Decoded::replay`. It returns `VA_CONTEXT` without source bytes or at another IP, and it replays the decoded span even after `edit()`. Python `Instruction.replay()` raises for an edited instruction.

## Layout records

A VM layout uses one profile across every block. Construct or decode all members using the same mode, options and feature bits. The first incompatible statement returns `VA_PROFILE`. Independent programs with different bytecode dialects require separate layouts.

`va_layout_ex` adds a `va_layout_options` argument. Set `size` to `sizeof(va_layout_options)` and set `branches` explicitly. `VA_WIDEN` matches `va_layout`. `VA_EXACT` disables widening. `VA_DIRECT` and `VA_ALLOW_INDIRECT` opt in to the [x86 and ARM64 expansion rules](../README.md#moving-code). Arm pairs have four records tagged `VA_CONDITIONAL_DIRECT`. Only the outgoing transfer carries a user label. Supply external label numbers and their absolute addresses in `symbols`. Duplicate definitions fail with `VA_OVERLAP`. `VA_RELAX`, `VA_RELAX_DIRECT` and `VA_RELAX_INDIRECT` add [initial x86 shortening](../backends/x86/BLOCKS.md) to the widening, direct and indirect policies respectively. C++17 accepts the same enum values.

Provide one mapping per input item for a size query. Use `NULL` and zero capacity for records and bytes. `VA_CAPACITY` reports both `result.size` and `options.record_count`. Retry with full storage. In C++17, `assemble(blocks, result, policy, symbols)` handles the query and returns both `result.map` and `result.records`. See the [C](../consumers/examples/client.c) and [C++](../consumers/examples/client.cpp) tests.

`statement` is the flattened item index. Record byte ranges use `offset` and `len` in packed output. For parts, `ip` is the address of the first byte. For relative fields, add the signed displacement to `ip` modulo the address width in `address_bits`. `target` is the resulting address. Absolute fields are little-endian. `VA_FIELD_INSTRUCTION` requires backend-specific encoding. `group_len` and `group_index` on mappings describe validated A64 MOPS sequences.
