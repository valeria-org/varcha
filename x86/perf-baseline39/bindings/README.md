# Varcha preview ABI 4

Use the [C header](c/include/varcha.h) directly or include [varcha.hpp](cpp/include/varcha.hpp) for C++17. The installed CMake package exposes `Varcha::varcha` for the DLL and `Varcha::static` for the static MSVC library. The [example clients](../consumers/examples/) consume an installed SDK and share no Cargo source. Python uses the same [C ABI](python/README.md) via the standard library.

**Rebuild native clients and reinstall the matching wheel when upgrading from ABI 1–3.** ABI 4 adds a third extension word. This changes the layout of profiles, instructions and all records that embed them. Before passing any records, check `va_version() == VA_ABI_VERSION` and `va_instruction_size() == sizeof(va_instruction)` in C or call `varcha::compatible_abi()` in C++17. The Python loader and wheel builder perform both checks. Replace an older prebuilt library and its headers together.

| `va_profile` member | Byte offset | C type | Meaning |
|---|---:|---|---|
| `target` | 0 | `uint16_t` | Target identifier |
| `reserved` | 2 | `uint16_t` | Must be zero |
| `mode` | 4 | `uint32_t` | Target-specific mode |
| `options` | 8 | `uint64_t` | Primary feature and policy mask |
| `extensions` | 16 | `uint64_t` | Independent target-specific feature mask |
| `extensions_hi` | 24 | `uint64_t` | Second target-specific extension mask |
| `extensions_2` | 32 | `uint64_t` | Third target-specific extension mask |

The profile occupies 40 bytes. Use `va_default` or a named preset to initialize all fields. A nonzero reserved word or an unknown bit in any extension word returns `VA_PROFILE`. To migrate a custom profile, preserve the existing masks and initialize new words to zero. Copy every word when retaining a named preset.

`va_step` borrows the immutable input. Supply a pointer at the current position. Initialize the cursor to zero and set its IP. Set the destination's size to `sizeof(va_instruction)`. Advance your byte pointer by the returned length after success. All byte pointers in the result are valid as long as that byte storage stays alive and unchanged. Raw C structs do not retain references. The C++ decoder owns a shared byte vector, and copying an instruction retains that buffer. External payloads added through `edit()` remain caller-owned.

A record stores its original location, opcode offset, operands and modifiers. For `VA_REG`, `value` carries a target-specific register ID. For `VA_SIGNED` it carries the two's complement bit pattern. `VA_MEM` uses base, index, width, scale and displacement. If `has_target` is set, `value` is the absolute data address. `VA_BYTES` borrows `data` and `len`. `VA_TARGET` carries an absolute address. Operand read and write masks refer to operand indices. Negative stack counts mean unknown.

`va_batch` fills an array of `va_instruction` records, and `va_scan` fills pointer-free `va_summary` index entries. Set the stride to `sizeof(*out)` and capacity to the number of records. The library initializes the used entries. On decode failure `written` counts the committed prefix, `cursor` points at the failing instruction and `VA_MORE` reports the minimum additional input in `needed`. For the next call, advance the byte pointer by the change in `cursor.position`. C++ `decoder::batch` and `decoder::scan` replace the supplied vector with the completed prefix, even on a decode error. Returned instructions retain the underlying byte buffer.

`va_x86_mnemonic_at` enumerates the scalar selector. Use `va_x86_gpr` for general registers, `va_x86_segment` for ES through GS and `va_x86_select` for a checked instruction without source bytes. Set the output size first. C++ offers `x86::select` and the label-aware `x86::assembler`. Check `profile_status()` and each method's returned status. `snapshot(base, block)` produces a block for combined layout. See the [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) clients for working examples.

Use `va_x86_st(index, &operand)` or C++17 `x86::st(index, operand)` for x87 stack positions 0 through 7 relative to TOP. The [scalar selector](../backends/x86/SCALAR-SELECT.md) accepts all 95 x87 and WAIT names. For example, `x86::select(p, "fsubp", {st3}, out)` selects ST(3) minus ST(0) followed by a pop. An explicit memory operand can take one `VA_X86_ES`, `VA_X86_CS`, `VA_X86_SS`, `VA_X86_DS`, `VA_X86_FS` or `VA_X86_GS` flag. Branch hint and NOTRACK collisions are rejected.

`va_x86_mm` and `va_x86_tmm` take indices 0 through 7 for MMX and AMX tile registers respectively. C++ offers `x86::mm` and `x86::tmm`. Tile IDs run from 261 to 268. Their width is zero because the active tile configuration determines the shape.

`va_x86_cr(index, width, &operand)` and `va_x86_dr(index, width, &operand)`
create control and debug register fields. C++ offers `x86::cr` and `x86::dr`
with an output reference. Use width 64 in long mode and 32 in both legacy
modes. Indices 0 through 31 at width 64 and 0 through 15 at width 32 include reserved fields so callers can compare
decoded operands. For example, `0F 20 C9` names CR1. The default profile
reports the instruction unavailable and the diagnostic marks the invalid
operand. Strict decoding rejects it, as does checked MOV assembly.

`va_x86_tr(index, &operand)` and `x86::tr(index, operand)` name the 32-bit test-register fields 0 through 7. The generic profile recognizes [historical transfers](../backends/x86/SYSTEM.md). To assemble TR3 through TR7, select a 16- or 32-bit profile and set the `mov-tr` bit of `extensions_hi`.

Use `va_x86_processor_at_mode(index, mode, &cpu)` or `varcha::x86_processor(name, cpu, mode)` for a [processor baseline](../backends/x86/PROCESSORS.md). The shorter forms default to 64 bits. Repeat the lookup when changing modes to obtain the corresponding feature masks.

| Width | CR IDs | DR IDs |
| ---: | --- | --- |
| 32 | 269–284 | 285–300 |
| 64 | 301–316 | 317–332 |

`va_x86_legacy38_implicit` and C++ `instruction::x86_legacy38_implicit` report implicit EAX and XMM access for covered legacy 0F 38 Key Locker, blend and SHA instructions. Bit n in each XMM mask refers to XMMn. Writes include conditional updates and clobbers. Read explicit operand access from the instruction effects. The query accepts original bytes or a checked constructed instruction and returns `VA_UNSUPPORTED` when no implicit operands are modeled for that form.

`va_x86_string_query` accepts a decoded instruction, count and RFLAGS. It returns index and count register IDs, widths, a signed step, source segment and iteration bounds where defined. C++ offers `instruction::x86_string_info`. For ENTER, `va_x86_details` exposes both `immediate` and `immediate2` spans. Use `VA_X86_BND` for the MPX prefix and `VA_X86_BRANCH16` for a 16-bit target on supported profiles.

`va_format` uses the original bytes when present and can also format a selected x86 instruction before placement. `va_x86_details` requires original bytes for field offsets. After editing a record, use `va_encode` and decode the new bytes to refresh the derived fields. For x86 details, `cl=-1` keeps the count unresolved. A nonzero guard mask makes the separate observation conditional on a nonzero masked count. `source` points at a static evidence URL or a path within the source archive. No CPU profile is selected automatically.

`va_x86_details` reports architectural flags and constant observations. `va_x86_observe` exposes the [processor-specific rules](../backends/x86/README.md#undefined-flags), including bits that retain incoming values (`from_prior`) or depend on the low half of a product (`from_product`). Supply pointers to known values to resolve those masks into `set` and `cleared`. Pass NULL to keep a dependency explicit. All masks use architectural RFLAGS bit positions. The six named samples have separate scopes. `VA_UNSUPPORTED` means there is no corresponding rule. The C++ method takes the result by reference first, followed by the processor, optional CL and optional input pointers.

`va_x86_observe_result` also exposes `from_result` in a new `va_x86_result_observation`. Its `flags` field holds the original ABI 4 observation. For [selected Ryzen BMI forms](../backends/x86/FLAGS.md#result-parity) the new mask contains PF. Pass the destination value to resolve it or NULL to retain the dependency. The C++17 call is `insn.x86_observe_result(out, cpu, &value)`.

For [measured register rotates](../backends/x86/FLAGS.md#immediate-register-rotates), use `va_x86_observe_operand` or `insn.x86_observe_operand(out, cpu, &original, &prior)`. `va_x86_operand_observation.result` holds the existing result observation. The additional fields describe OF when a value is missing. XOR the selected bits of the original operand in `overflow_operand_mask`, incoming CF if `overflow_carry` is set, and `overflow_invert`. If the mask and carry are both zero, consult the existing flag masks. Older calls report `VA_UNSUPPORTED` for a dependency they cannot express. For [CL-count rotates](../backends/x86/FLAGS.md#register-rotates-by-cl), supply the original low byte in `cl`. Use -1 for an unknown count. The expression accounts for overlap with CL, ECX and RCX.

`va_layout` accepts a sequence of blocks with absolute bases. A reference patches an address-bearing operand to a declared label. Output bytes are packed in block order. The returned mapping records offsets, relocated IPs, source spans, widened forms and labels. Provide one entry per item, including labels. The hosted C ABI allocates temporary layout storage. Use the Rust API for a fully caller-buffered layout.

The ABI assumes properly aligned, initialized inputs and disjoint, writable output regions of the declared capacities. Status and size queries do not validate native memory ownership. C++ convenience containers can allocate and throw. Buffer operations return status codes.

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

## x86 data dependencies

Call `va_x86_usage` with a summary, a null output pointer, capacity zero and a `size_t` count. On `VA_CAPACITY` only the required count is written. Retry with that many `va_x86_use` records. A successful empty query returns a valid summary. The C++17 overload `instruction::x86_usage(info, uses)` handles sizing. The C entry point inspects original bytes or a checked constructed instruction.

Each [use](../backends/x86/USAGE.md) carries a register or memory operand, a role, access kind and source slot. Slot 255 means implicit. `VA_X86_ADDRESS` identifies address calculation without reading the data. A nonzero `zero_extends_to` identifies the full destination, including for conditional writes on the taken path. Check `has_stack_delta` and `unknown` independently. Even unavailable instructions can return nominal uses. Inspect the invalid-usage bit.

[Listing comparisons](../backends/x86/FORMAT.md) cover five x86 styles. `VA_FAST` uses compact separators and hexadecimal suffixes. The output remains a listing when assembler dialects cannot preserve all encoding choices.

## x86 vector selection

Use `va_x86_select_vector` with a mnemonic, Intel-order operands and zero-initialized `va_x86_vector_options`. A prefix constraint, explicit width and EVEX decorators are optional. If several widths fit, `VA_CONTEXT` requests a width in bits. The address field accepts `VA_VECTOR_ADDRESS_OVERRIDE` and one segment such as `VA_VECTOR_FS`. This field uses instruction modifier bits, separate from scalar selector flags.

`va_x86_vector_candidates` reports the required capacity on a null, zero-capacity query. Each returned record names a prefix, a form key, its mnemonic and its encoded width. `va_x86_vector_options_query` recovers the constraints of an available instruction in that catalog. In C++17 use `x86::select_vector`, `x86::vector_candidates`, `x86::vector_options_of` and `x86::assembler::emit_vector`. The [selection guide](../backends/x86/VECTOR-SELECT.md) explains changes of direction, width ambiguity and the separate MVEX catalog.

## x86 vector and tile construction

The [AVX10](../backends/x86/AVX10.md) and [ACE](../backends/x86/ACE.md) catalog has 504 forms under 195 distinct names. Enumerate `va_x86_vector_at` until `VA_END`. Choose the length, direction, W and prefix group explicitly when the same mnemonic names multiple forms. Pass the code, Intel-order operands and `va_evex_options` to `va_x86_vector_make`. Register helpers include `va_x86_xmm`, `va_x86_ymm`, `va_x86_zmm`, `va_x86_tmm`, `va_x86_opmask` and `va_x86_bsr0`.

`va_x86_vector_query` returns the original form and decorators plus applicable BSR0 access, group selectors, scale representation, paired source IDs, MXCSR dependencies and butterfly control. `avx10_version` is the version on the versioned feature path. The field is zero on ACE and shared AMX operations. Inspect `available` on the instruction for the selected processor. C++17 exposes `x86::vector_at`, `x86::vector_query` and `x86::vector_make`. See the [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) round trips.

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
profile.options |= form.feature;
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

## Arm integer and memory operations

The [Arm API](../backends/arm/README.md) exposes several catalogs. Each `_at` call enumerates from index zero to `VA_END`. Initialize the size of an instruction output before calling the C API. The C++17 functions omit the `va_` prefix and initialize instruction outputs automatically.

| Enumeration | Construction | Notes |
|---|---|---|
| `va_arm_integer_at` | `va_arm_integer_make` | A64 conditional selects and comparisons require a condition in 0–15. Use −1 on the other forms. Check the feature mask for CSSC, FlagM and checked pointer arithmetic operations. |
| `va_arm_system64_at` | `va_arm_system64_make` | A64 examples include the required option and extension masks. Use an even X register and its successor for MRRS and MSRR. SYSP also accepts XZR twice. |
| `va_arm_system_op_at` | `va_arm_system_op_make` | [Named A64 operations](../backends/arm/SYSTEM_OPS.md) use the selector with Rt cleared as a key. Pass 31 for omitted registers. `va_arm_system_op_query` recovers the operation from current operands. |
| `va_arm_thumb16_at` | `va_arm_thumb16_make` | [Narrow Thumb](../backends/arm/THUMB16.md) examples depend on the input profile. The origin supplies IP and IT state. |
| `va_arm_thumb_shift_at` | `va_arm_thumb_shift_make` | The 28 [shifted-register forms](../backends/arm/THUMB_WIDE.md) take register operands and an optional shift kind and amount. |
| `va_arm_thumb_mem_query` | `va_arm_thumb_mem_make` | [Wide Thumb transfers](../backends/arm/THUMB_MEM.md) include ordinary, indexed, literal and paired forms. The query accepts the original source view. |
| `va_arm_load_at` | `va_arm_load_make` | A64 returns an editable transfer example with no source bytes. Supply its form code and new typed operands. `va_arm_load_query` reports GPR dependencies and the total transfer size in bytes. |
| `va_arm_ordered_at` | `va_arm_ordered_make` | A64 ordered pairs, writeback and FP transfers. `va_arm_ordered_query` returns ordering and physical register masks including partial lane writes. |
| `va_arm_lsui_at` | `va_arm_lsui_make` | A64 unprivileged atomics, exclusives and pairs. `va_arm_lsui_select` selects a form and `va_arm_lsui_query` returns order, transfer sizes, register masks and constraints. |
| `va_arm_rcw_at` | `va_arm_rcw_make` | A64 Read-Check-Write. `va_arm_rcw_registers` accepts two register numbers and the base. `va_arm_rcw_query` reports the effective order, soft checks, conditional writes and GPR masks. |
| `va_arm_mops_at` | `va_arm_mops_make` | A64 copy and set. Enumerate 132 stages or use `va_arm_mops_sequence` to build any of the 44 complete operations. |
| `va_arm_mte_at` | `va_arm_mte_make` | A64 memory tagging. Enumerate 25 editable templates. `va_arm_mte_query` reports allocation tags separately from ordinary data. |
| `va_arm_coprocessor_at` | `va_arm_coprocessor_make` | Mode 32 or 16. The 13 [CP14 and CP15 forms](../backends/arm/README.md#aarch32-system-transfers) expose selector fields, explicit operands and writeback. The caller supplies privilege and system state. |
| `va_arm_branch64_at` | `va_arm_branch64_make` | [A64 branch forms](../backends/arm/README.md#a64-branch-construction) use absolute targets. Only B.cond and BC.cond take a condition. `va_arm_compare_branch` also accepts CMPBR aliases. |
| `va_arm_pauth_at` | `va_arm_pauth_make` | [A64 pointer authentication](../backends/arm/PAUTH.md) covers 51 dedicated forms. Enumerate the 14 compatible HINT aliases separately with `va_arm_pauth_hint_at`. |
| `va_arm_vfp_at` | `va_arm_vfp_make` | Mode 32 or 16. The returned example uses FP16, BF16 and JSCVT. `va_arm_vfp_register` selects S or D registers. `va_arm_vfp_query` reports predicability, feature, numeric immediates and list writeback. |
| `va_arm_neon_at` | `va_arm_neon_make` | A-profile Advanced SIMD data processing. Mode 32 or 16 selects the A32 or T32 form key. Each state has 1,048 editable examples. `va_arm_neon_register` takes the register width in bits, 32 for S, 64 for D or 128 for Q. |
| `va_arm_structure_at` | `va_arm_structure_make` | A-profile VLD1–VLD4 and VST1–VST4. Mode 32 or 16 selects 978 editable examples per state. `va_arm_structure_query` reports the list geometry, both form keys, physical D-register mask and total byte count. |
| `va_arm_thumb_imm_at` | `va_arm_thumb_imm_make` | Wide Thumb integer immediates. The 33 entries supply the unpredicated spelling and form ID. Pass the incoming IT state in `origin.a`. |
| `va_arm_control32_at` | `va_arm_control32_make` | AArch32 control, exception and hint forms. Pass the full profile. `va_arm_control32_query` returns the form, operand count and predicate permission. |
| `va_arm_prefetch_select` | `va_arm_prefetch_make` | Checked A32 and T32 PLD, PLDW and PLI addresses. `va_arm_prefetch_query` returns the operation, address register reads and encoded sign of zero. |
| `va_arm_status_at` | `va_arm_status_make` | A32 and Thumb MRS and MSR. Use the full profile for enumeration and `va_arm_status_query` for decoded or constructed instructions. |
| `va_arm_media_at` | `va_arm_media_make` | A32 uses a condition in 0–14. Thumb uses 14 and an incoming IT state in the cursor. A zero A32 code means Thumb only. The `requires_dsp` flag distinguishes optional M-profile forms. |

`va_arm_hint_make` builds one of the 128 A64 HINT encodings. For M-profile floating point, `t32-m-fp` selects single precision and `t32-m-fp64` adds double precision. Read `VA_ARM_FPSCR_NZCV`, `VA_ARM_FPSCR_CONTROL` and `VA_ARM_FPSCR_EXCEPTIONS` separately from core status bits.

Use `t32-m` for Mainline without DSP, `t32-dsp` for DSP and `t32-mve` for MVE with DSP. The compact effects masks `VA_ARM_Q` and `VA_ARM_GE` cover the sticky saturation bit and the four GE flags.

## A64 memory copy and set

Start with `va_arm_mops_named`, `va_arm_mops_from_code` or `va_arm_mops_select`. A form includes the stage, read and write access requests and two minimum feature masks. Set `profile.extensions |= form.extension` and `profile.options |= form.option`. The `mops-go` extension includes `mops`. SETG and SETGO also require the `mte` or `mte2` option. Only CPY and CPYF have source memory access. Use `VA_ARM_MOPS_NO_READ` on all set forms.

Construct a stage with `va_arm_mops_build` or a complete triplet with `va_arm_mops_sequence` and a prologue code. The register fields take distinct X numbers in destination, count, source order. The count is in bytes. Use source 31 for an XZR fill with SET or SETG, and `VA_ARM_MOPS_NO_SOURCE` with SETGO. Alternatively, `va_arm_mops_make` takes explicit operands in assembly order using A64 register IDs and base-only, zero-width memory operands. See the [Arm guide](../backends/arm/README.md#a64-memory-copy-and-set) for operand order and stage semantics.

Each `va_arm_mops_decode_group` consumes the first 12 bytes. Initialize `size` on all three output views and retain their backing bytes. On `VA_MORE`, append `needed` bytes before retrying. `va_arm_mops_query` inspects original bytes or checks a byte-free template. It reports ordinary data and allocation tag accesses separately. Bit n represents Xn, excluding XZR. The `option_b_only` mask identifies possible address updates in the main and epilogue stages. The `granule` is a unit of address space, 1 or 16 bytes. Transfer lengths depend on runtime state.

Use `va_arm_mops_check_group` on edited triplets, or `va_arm_mops_scan` for streams that include ordinary instructions. Both accept feature-disabled stages and reject constrained registers or a SETGO Should-Be-One violation. For a partial stream set `last=0`. A nonzero `next_code` means the next call must include the unfinished stages again before the new views. Set `last=1` to reject a trailing prefix. Move a complete enabled triplet with `va_arm_mops_encode_group` or `va_layout`. A detached stage can only be encoded at its own address.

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

C++17 uses the same helpers without `va_` and exposes `instruction::arm_mte_info`. The [C client](../consumers/examples/client.c) constructs a pre-indexed STGP and checks address edits. The [C++ client](../consumers/examples/client.cpp) enumerates the catalog and checks a block operation.

## AArch32 Advanced SIMD

`va_arm_neon_query` reads original bytes or a checked construction. It returns both form keys, the suffix without its dot, required option bits beyond base Advanced SIMD, T32 IT eligibility and any numerical VMOV.F32 immediate. The example profiles enable FP16, BF16, RDM, DOTPROD, FCMA, I8MM and FHM. Use your target profile for assembly. A decoded instruction can be unavailable and still describe its requirements. Crypto, structure transfers and M-profile MVE are outside this catalog.

A32 forms are unconditional. For T32 put the incoming IT state in `origin.a` and leave `origin.b` zero. Keep the IT instruction and its members together for relocation. Use the same typed operands and order as the example. Lane indices, rotations in degrees, table lengths and expanded constants are unsigned immediates. VMOV.F32 stores the IEEE bits of its element.

`undefined_registers` is a mask over D0 through D31 for arbitrary permutation results. A Q register spans two adjacent bits. Check the regular access masks with `va_arm_vector_effects`. Saturating operations read and may set `VA_ARM_FPSCR_QC`, separate from `VA_ARM_Q`. C++17 exposes `arm_neon_at`, `arm_neon_register`, `arm_neon_make` and `instruction::arm_neon_info`. The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) clients exercise an IT member and an aliased permutation.

### Structure transfers

Select an example or fill a zero-initialized `va_arm_structure_form` and call `va_arm_structure_select`. Choose `VA_ARM_STRUCTURE_MULTIPLE`, `VA_ARM_STRUCTURE_LANE` or `VA_ARM_STRUCTURE_REPLICATE`. The mnemonic digit is `fields`. The physical D-register count is `registers`. For example, VLD2 can transfer four D registers. Consecutive list names differ by `stride` registers. Set `alignment_bits` to zero when omitted.

Pass the first D register from `va_arm_neon_register(64, ...)`, the register count as `VA_IMM`, the result of `va_arm_structure_memory`, and a zero-based `VA_IMM` index for lane transfers only. The address uses the original base. Pass a register number including zero for `VA_ARM_STRUCTURE_REGISTER`, or −1 for `VA_ARM_STRUCTURE_NONE` and `VA_ARM_STRUCTURE_IMMEDIATE`. An immediate update adds the transfer byte count after the access. The memory width covers the entire transfer in bits. Replication can therefore write more bytes to registers than it reads from memory. A lane load reads as well as writes the D-register mask.

A32 structure operations are unconditional. For T32, pass the incoming IT state in `origin.a`. C++17 exposes the same functions without the `va_` prefix and the query as `instruction::arm_structure_info`. The [C client](../consumers/examples/client.c) constructs a four-field lane load with R0 post-index. The [C++17 client](../consumers/examples/client.cpp) selects VLD2.16 with a 32-byte update.

### AArch32 control forms and addresses

Enumerate with `va_arm_control32_at` until `VA_END`. Arm A-profile has 29 A32 and 41 Thumb forms. Thumb Mainline has 35. `available` describes the form on this profile. `no_effect` marks reserved Mainline hints and dormant SG, ESB and PACBTI-family hints. DSB, DMB and ISB take a four-bit `VA_IMM`. DSB options 0 and 4 forbid IT predication. Use `va_arm_control32_from_code` or `va_arm_control32_named` for direct lookup. Names accept either case and retain the width suffix. Operand count distinguishes the interrupt-mask and interrupt-mask-plus-mode forms of CPSIE and CPSID. Pass the mask as `VA_IMM` with A, I and F at bits 2, 1 and 0. Thumb SUBS for exception return takes `VA_REG` 15, `VA_REG` 14 and a nonzero `VA_IMM`. A zero return offset selects ERET with no operands. Except for SG, if `allows_predicate` is clear, supply condition 14 and empty state. A32 conditions use 0 through 14. SG can occupy an IT slot unconditionally. Thumb uses condition 14 and takes its predicate from `origin.a`. These checks describe encodings and leave runtime privilege and exception state to the caller.

The [Armv8-R profiles](../backends/arm/R_PROFILE.md) add DFB to the control catalog. `va_arm_r_barrier_query` interprets DFB, DMB and DSB with the caller's exception level, HCR.BSU and optional support. Select `r-sp-only` in `extensions_hi` for a single-precision D16 configuration.

Zero-initialize `va_arm_prefetch_op`. Set `hint` to `VA_ARM_PLD`, `VA_ARM_PLDW` or `VA_ARM_PLI`. Select one address shape. Unused and reserved fields must stay zero.

| Address | Inputs |
|---|---|
| `VA_ARM_PREFETCH_IMMEDIATE` | R0–R14 as `base` and signed byte `displacement` from −4095 through +4095 in A32 or −255 through +4095 in Thumb. |
| `VA_ARM_PREFETCH_LITERAL` | Only `target`, an absolute 32-bit address. Valid for PLD and PLI. Selection returns the form key. Construction checks distance at the supplied origin. |
| `VA_ARM_PREFETCH_REGISTER` | Base, index, subtract flag, shift kind and amount. R0 is a valid index. Thumb permits positive LSL by 0–3. A32 ROR by zero is RRX and reads carry. A32 PLD and PLI with PC as a register base cannot be relocated. |

Hints have zero-width memory operands and no architectural load or store. The read mask uses R0–R15 at bits 0–15. A decoded negative zero survives encoding. Fresh construction uses positive zero. `va_arm_adr32` takes R0–R14, an absolute target and an A32 condition. See the [backend guide](../backends/arm/README.md#aarch32-prefetch-hints-and-pc-arithmetic) for PC arithmetic.

The C++17 wrappers omit the `va_` prefix. Build arguments with `arm_prefetch_immediate`, `arm_prefetch_literal` or `arm_prefetch_register`. Inspect the result with `instruction::arm_prefetch_info`. For control forms use `instruction::arm_control32_form`. Both [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) clients include checked construction examples.

### A64 pointer authentication

Select a dedicated descriptor with `va_arm_pauth_from_code` or `va_arm_pauth_named`. Only LDRAA and LDRAB permit the writeback selector. `va_arm_pauth_example` returns editable operands and the supporting profile at the example's origin. Pass the form ID, explicit operands and instruction address to `va_arm_pauth_make`. Use a 64-bit `VA_MEM` for loads. Forms with `has_label` take an absolute `VA_TARGET` modifier address within 262140 bytes behind the current instruction, including the current address. The return destination is implicit.

The `pauth-lr` profile option includes `pauth`. A decoded dedicated form with its feature disabled retains its nominal effects and has `available == 0`. Checked assembly and encoding then return `VA_PROFILE`. Pass compatible HINT selectors to `va_arm_hint_make`. These instructions remain available on a base profile, with `inactive_hint` and no register accesses when the extension is absent.

`va_arm_pauth_query` reports effects for both groups. The physical masks use bit 31 for SP and omit XZR. `gpr_read_if_pacm` and `pc_read_if_pacm` identify additional dependencies selected by runtime PACM state. C++17 exposes the same helpers without the `va_` prefix and the query as `instruction::arm_pauth_info`. The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) examples check both catalogs, field masks and relocation.

### AArch32 status registers

`va_arm_status_at(profile, index, &form)` returns 128 A32, 98 A-profile Thumb or 90 Mainline Thumb forms. Stop at `VA_END`. Each entry gives the fixed register name and ID, action, bank, selector, mask and DSP requirement. `requires_security` and `requires_pacbti` identify the separate `m-security` and `m-pacbti` extension bits. The selector holds R:M:M1 for banked transfers or SYSm for Mainline. Keep the execution profile with each form ID since A-profile and Mainline can assign different register semantics to the same code.

Pass both operands to `va_arm_status_make` in assembly order. The fixed operand is `VA_REG` with `form.register_id`. It comes second for `VA_ARM_STATUS_READ` and first for writes. The other operand is a GPR, or an expanded `VA_IMM` for `VA_ARM_STATUS_IMMEDIATE`. Use a condition from 0 to 14 for A32. Thumb takes condition 14 with incoming IT state in `origin.a`. C++17 exposes `arm_status_at`, `arm_status_make` and `instruction::arm_status_info`. The [register guide](../backends/arm/STATUS32.md) lists the available registers and profile constraints.

### Wide Thumb integer immediates

Use register numbers 0 through 14 for `VA_REG`. Register restrictions depend on the form and profile. Use expanded unsigned constants for `VA_IMM`. ADDW and SUBW accept plain twelve-bit values. MOVW and MOVT accept sixteen-bit values. ADR.W takes an absolute 32-bit `VA_TARGET` and recomputes its signed offset from the aligned PC when moved. Keep an IT member with its group during relocation. C++17 provides `arm_thumb_imm_at` and `arm_thumb_imm_make`.

## A64 scalable vectors

`va_arm_sve_query` reports element widths, register access masks, the predication policy, memory addressing, first-fault status and required features. A vector length of zero requests only the static facts. Pass a multiple of 128 from 128 through 2048 bits for concrete sizes. The transfer count is an upper bound with all lanes active. A gather or scatter can touch disjoint addresses, so its contiguous footprint and scaled byte offset are absent.

Use `va_arm_sve_form` to select an operation and element width, `va_arm_sve_register` for Z and P operands and `va_arm_sve_make` to build a checked instruction. The C++17 equivalents include `arm_z`, `arm_p`, `arm_sve_make` and `instruction::arm_sve_info`. For a predicated merging add, pass the old destination again as the tied source. The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) clients include complete examples.

### SVE integer multiply, widening and narrowing

`va_arm_sve_intx_at` enumerates 441 templates. Set `out->size` and stop at `VA_END`. `va_arm_sve_intx_select` accepts a mnemonic, destination width, first input width and indexed flag. Pass the selected code to `va_arm_sve_make`. Use `va_arm_sve_query_ex` for alternative streaming gates, lane widths and register masks. C++17 exposes `arm_sve_intx_at`, `arm_sve_intx_select` and `arm_sve_make`.

Indexed forms take a separate immediate after the indexed Z register. Complex indexed forms add another immediate for rotation in degrees. For paired narrowing supply Zd, the even Z start, the constant count 2 and a shift if required. The [Arm guide](../backends/arm/README.md#sve-integer-multiply-widening-and-narrowing) covers profile names and operand layouts.

### Predicated unary and other scalable operations

Use `va_arm_sve_unary_at` for 301 unary and filter templates or `va_arm_sve_unary_select` with a mnemonic, destination and source widths in bits and a predication policy. Pass Zd, Pg and Zn to `va_arm_sve_make`. The 144 `va_arm_sve_extra_at` templates cover table lookup, cryptographic transforms, quad reductions, predicate counts, comparisons, pointer arithmetic and pairwise operations. Both iterators use a zero-based index and return `VA_END` at the end. C++17 exposes `arm_sve_unary_at`, `arm_sve_unary_select` and `arm_sve_extra_at`.

`va_arm_sve_query_ex` reports `minimum_vl` in bits. Supply zero to inspect an instruction without selecting the current vector length. A supplied length below the minimum returns `VA_OPERAND` and preserves the output. The [Arm notes](../backends/arm/README.md#sve-table-lookup-cryptographic-transforms-and-arithmetic) describe register groups and segment indices.

### SVE permutations, masks and vector addresses

Enumerate the 90 templates with `va_arm_sve_perm_at` until `VA_END`. Initialize `out->size` first. Use `va_arm_sve_perm_info(code, &spec)` for the element size, operand shape, minimum VL and alternate extension. Select an exact code with `va_arm_sve_perm_select`, then use `va_arm_sve_make`. C++17 exposes these helpers without the `va_` prefix.

The [operand table](../backends/arm/SVE-PERM.md) lists all tied operands, explicit list lengths and portion indices. Supply PMOV operands as destination, source and index. In the vector destination direction a nonzero index reads the old destination. Vector ADR computes register values with no memory access. Logical immediates carry an unsigned mask for one displayed element.

For ZIP, UZP and TRN with .Q lanes, `alternative_extensions` is the optional `sve-perm256` route with SVE or SVE2. The primary profile reports SVE with F64MM. Both paths assume maximum implemented VL of at least 256 bits. Passing an effective length below 256 to either SVE query returns `VA_OPERAND` for these forms. Zero still requests static details.

### SVE floating-point forms

Iterate `va_arm_sve_fp_at` until `VA_END` or call `va_arm_sve_fp_from_code` for one layout. `va_arm_sve_fp_query` inspects decoded instructions even if unavailable and validates byte-free templates. Its 330 layouts cover SVE arithmetic, products, comparisons, reductions and selected conversions. `reads` and `writes` are operand masks. `va_arm_sve_query_ex` resolves the actual register masks and both profile paths.

Pass one `uint64_t` per field to `va_arm_sve_fp_make`, stopping before `VA_SVE_FP_END`. Use register numbers, the even starting Z for a pair, and exact IEEE bits for `VA_SVE_FP_FLOAT_BITS`. Repeat tied registers. The indexed register and its lane are separate fields. Initialize the destination instruction size before calling. C++17 exposes `arm_sve_fp_at`, `arm_sve_fp_from_code`, `arm_sve_fp_make` and `instruction::arm_sve_fp_form`. For example, with SVE2 and FP8FMA, `arm_sve_fp_make(p, 0x6420c000, {31,30,7,15}, item)` builds `fmlallbb z31.s, z30.b, z7.b[15]`. See the [feature requirements](../backends/arm/SVE-FP.md).

### SVE memory operations

Use `va_arm_sve_transfer_at` until `VA_END` to enumerate 427 editable templates. Alternatively select a mnemonic and `va_arm_sve_shape` with `va_arm_sve_transfer_select`. For a whole predicate transfer set `predicate=1`. Set `element_bits=0` for prefetches and whole registers. Indexed addressing requires the scale in bytes. Zero all unused fields.

`va_arm_sve_memory` accepts a transfer code, base and index register IDs and displacement. X0–X30 use 32–62, XZR uses 63, SP uses 64 and Z0–Z31 use 96–127. Use index zero for an immediate. Pass the printed multiplier for `VA_SVE_SCALED` and bytes for other modes. `va_arm_sve_transfer_build` accepts the first register number or raw prefetch hint followed by a predicate number 0–7. Use `VA_SVE_NO_PREDICATE` for whole-register LDR and STR. Initialize `out->size` on templates and builds. C++17 exposes the same helpers without the `va_` prefix.

`va_arm_sve_query_ex` and C++17 `instruction::arm_sve_info_ex` keep the ABI 4 result in `info` and add a primary extension mask, two alternative streaming masks, the raw four-bit hint or `VA_SVE_NOT_PREFETCH`, and the fixed replication source size in bytes. A nonzero `streaming_feature` identifies an alternate option mask to pair with `streaming_extensions`. Check the instruction's `available` flag for the selected profile. LD1RO requires at least 256 bits when a length is supplied. See the [Arm guide](../backends/arm/README.md#sve-loads-stores-and-prefetches) for the transfer families.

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

The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp)
clients construct MOVAZ from the first Z register, tile, W register and first
slice offset. The C++ client also constructs a vector MOVT. Its operand
list always includes the offset, including zero when absent in text.

### ZA outer products

Enumerate the 185 [outer-product forms](../backends/arm/MOP4.md) with `va_arm_sme_outer_at` until `VA_END`. Resolve a fixed ID with `va_arm_sme_outer_from_code` or inspect an instruction with `va_arm_sme_outer_query`. The catalog includes 36 predicated forms, 136 quarter-tile forms and 13 structured sparse forms. The descriptor identifies the element widths and the number of Z registers on each side.

The original ABI 4 `va_arm_sme_info` remains 80 bytes. Use `va_arm_sme_query_ex` to obtain the original fields in `info` and the extra requirement mask in `extensions`. Combine `info.feature` with `profile.options` and `extensions` with `profile.extensions` when constructing a minimum profile. On an existing profile, inspect the decoded `available` flag. SME2 satisfies SME and SME_F8F16 satisfies SME_F8F32. Discover the extension bits by the names `sme-mop4`, `sme-f8f32`, `sme-f8f16` and `sme-tmop`. A disabled decoded word remains inspectable. Checked construction and encoding require an enabled profile.

`va_arm_sme_outer_make` takes a form ID and a `va_arm_sme_outer_args` value. Supply the tile number in `za` and the first Z number of each input in `zn` and `zm`. Use the descriptor's layout and zero all unused fields. Set the output instruction's `size` first.

| Layout | Register restrictions and controls |
|---|---|
| `VA_SME_OUTER_PREDICATED` | `pn` and `pm` are P0–P7 |
| `VA_SME_OUTER_QUARTER` | Even `zn` in 0–14 and even `zm` in 16–30, including single vectors |
| `VA_SME_OUTER_SPARSE` | Even `zn`, control `zk` in 20–23 or 28–31, `index` in 0–3 |

C++17 provides `arm_sme_outer_at`, `arm_sme_outer_from_code`, `instruction::arm_sme_outer_form`, `instruction::arm_sme_info_ex` and `arm_sme_outer_make`. Use `arm_sme_outer_predicated`, `arm_sme_outer_quarter` or `arm_sme_outer_sparse` to construct the arguments. The [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) examples check the entire catalog.

## MIPS16e

Select `mips16` for `VA_MIPS` and add the `big-endian` option for big-endian halfwords. `va_mips16_form_at` enumerates 66 base forms until `VA_END`. A nonzero `extended_code` selects one of 31 EXTEND encodings. `va_mips16_make` takes the exact form ID and decoded operand order. The first form has ID zero. Initialize `size` on all output instructions. `va_mips16_branch`, `va_mips16_jump`, `va_mips16_register_jump` and `va_mips16_stack` select checked forms directly. C++17 offers the same names without the `va_` prefix.

`va_mips16_with_slot` builds two instructions from a delayed jump, a short follower code and its operands. Place the returned records together in layout. Their source spans are empty and the follower carries its incoming delay state. Use an untagged byte address for a jump or branch target and an absolute address for PC-relative ADDIU or LW. See the [C](../consumers/examples/client.c) and [C++17](../consumers/examples/client.cpp) examples.

`va_mips16_effects` and C++17 `instruction::mips16_effects` validate the effective fields. They report GPR masks, HI/LO, memory byte counts and PC use. Check the presence flags before reading a link value, slot origin, stack adjustment or frame. `link` includes the ISA bit. Frame masks use architectural GPR numbers. The first `transfer_count` entries describe stack transfers in access order at byte offsets from the original SP. See the [profile limits](../backends/mips/README.md#mips16e-on-mips32).

### MIPS16e2 additions

Use the `mips16e2` or `mips16e2-mt` preset for [MIPS16e2 on MIPS32](../backends/mips/README.md#mips16e2). `va_mips16e2_form_at` enumerates the 50 additions. Eight require MT. Each `VA_MIPS16E2_*` form ID includes EXTEND. Use `va_mips16e2_example` to inspect the operand shape, then pass the ID and up to four operands to `va_mips16_make`. CP0 and HWR register numbers use `VA_INDEX`. The CP0 select field uses `VA_IMM`, including zero. The same calls are available in C++17 without the `va_` prefix.

`va_mips16_effects` gives the common register masks and maximum data transfer sizes. `va_mips16e2_effects` or C++17 `instruction::mips16e2_effects` adds the minima, merge byte counts, conditional GPR writes, reservations, barriers, hints and system register selection. A nonzero `merge` enables `merge_bytes[effective_address & 3]`. A conditional store reports zero to four bytes and an unconditional GPR result. Existing ABI 4 structures retain their sizes.

## CPython code objects

Use `va_python_read` or C++17 `python_code::read` with a 3.11 or 3.12 baseline stream, exception and location tables and the first line number. These functions check logical instruction boundaries, direct jumps and table structure. Counts describe logical instructions, exception handlers and physical location runs. Offsets are relative to the beginning of the code, measured in bytes. Ends are exclusive. Missing line and column values have the sentinel `-1`. A zero-length input table declares that table empty. Supply both tables when they exist.

For the adaptive presets, `va_python_opcode_info` reports the physical opcode and baseline mapping. `va_python_deoptimize` and `va_python_deoptimize_stream` normalize one record or a complete instruction stream. Use exact replay to retain adaptive bytes. Canonical encoding and movement require conversion to baseline. For [monitored CPython 3.12](../backends/cpython/README.md#monitored-snapshots-on-cpython-31210), `va_python_monitoring_event` reports the visible trigger. Call `va_python_resolve_monitoring` with matching baseline bytes to recover the operations hidden by LINE and INSTRUCTION wrappers.

`va_python_remap` and `python_code::remap` take an already assembled replacement stream plus a sorted old-to-new byte offset map. Include both endpoints, every handler target, protected range boundary and location boundary. A location can split a cache run. Both streams and the translated tables are validated before output. This API has no access to the code object's name pools, stack contents or other object fields.

`va_python_splice` and `python_code::splice` replace a half-open range of whole baseline groups. Supply the start and end byte offsets and a self-contained replacement stream. Varcha adjusts retained jumps and prefixes, translates handlers and marks inserted words as having no source coordinates. The [edit rules](../backends/cpython/README.md#splicing-a-baseline-code-object) describe branch targets, protected endpoints and rejected cuts.

On `VA_CAPACITY` these C functions report every required size and leave the output arrays untouched. For splice the three sizes are code, exception table and location table bytes. The hosted library stages metadata in temporary storage. The Rust [metadata API](../backends/cpython/src/metadata.rs) accepts caller-owned scratch and output buffers.

## VM containers

The [C header](c/include/varcha.h) includes [WebAssembly](c/include/varcha_wasm.h) and [Lua](c/include/varcha_lua.h) declarations. For size-tagged records set `size` to the C type's `sizeof` before calling. The hosted library allocates temporary storage internally. Supply independent input and output buffers, and query output size with null storage and zero capacity before retrying. Replacement calls leave a short destination untouched. The [C++17 wrappers](cpp/include/varcha.hpp) own their input and expose operations returning a `va_status` code.

| Input | Read | Edit |
|---|---|---|
| CIL method | `va_cil_read` or `cil_method::read` checks grouped code and returns section and clause arrays | `va_cil_replace` or `cil_method::replace_code` accepts placed code or remaps every original transfer and destination. Always map all exception boundaries. Use `va_cil_method_replace_tokens` or `cil_method::replace_tokens` for metadata-only changes. |
| Wasm module | `va_wasm_read` or `wasm_module::read` reports framing only. `va_wasm_validate` and `wasm_module::validate` apply Core 1.0 or Core 2.0 typing plus the selected options. | `va_wasm_replace` with `VA_WASM_TYPED` or `wasm_module::replace_checked` checks the proposed module. `VA_WASM_MVP` also requires the MVP profile. `VA_WASM_STRUCTURE` checks expression framing. |
| PUC Lua chunk | `va_lua_read` with null tables returns counts. The second call fills all tables. `lua_chunk::read` retains a shared owner for borrowed spans and instructions. | `va_lua_splice` or `lua_chunk::splice` replaces a grouped code range. Resizing code with line or local records requires opting into `VA_LUA_DROP_LOCATIONS`. |
| [LuaJIT v2 dump](c/include/varcha_jit.h) | `va_jit_read` selects a postorder prototype or `SIZE_MAX` for the root. `jit_chunk::root` reads the root with shared storage. | `va_jit_splice` or `jit_chunk::splice` uses code-relative byte offsets, whole words and the Lua location policy. |

CIL branch and exception offsets start at the first IL byte. Method token sites from `va_cil_method_token_sites` or `cil_method::token_sites` start at the method header. Keep the returned order when replacing references, even if a catch token lies after the code. The [CIL guide](../backends/cil/README.md#exact-spellings-and-mono-variants) lists the operand types for `va_cil_operators` and `va_cil_select` or `cil::operators` and `cil::select`. Use the producer's Mono profile for private F0 spellings.

Wasm body offsets start at the module header. The function index in a diagnostic counts only defined functions. Its offset is relative to the replacement expression if `replacement` is set. PUC Lua uses preorder prototype indexes. LuaJIT uses postorder. Both use file-relative code starts and code-relative byte offsets for instructions and local ranges. A Lua C span is valid only while its original chunk storage remains unchanged. No API here loads or executes the supplied code.

## WebAssembly operators and structured control

`va_wasm_operators` and C++ `wasm::operators` enumerate 566 identities, including disabled ones. The static descriptors report availability, full ID, mnemonic, argument roles in wire order, maximum alignment exponent and lane bounds. The catalog contains 499 Core 3.0 instructions with option mask 503 and 67 additional atomic instructions with mask 511. See the [operand representations](../backends/wasm/README.md#operator-discovery-and-selection).

`va_wasm_select` accepts a profile, exact mnemonic, full ID or -1, and structured `va_operand` values. Initialize `out->size`. Query with zero storage to obtain the exact byte capacity for variable operands. On success these bytes belong to caller storage. C++ `wasm::select` owns them. Use a full ID for `ref.test` and `ref.cast` to distinguish nullability. A fresh selection has no source span.

```cpp
varcha::profile p{};
varcha::instruction branch;
varcha::operand arg{};
arg.kind = VA_DEPTH;
if (varcha::named_profile(VA_WASM, "mvp", p) == VA_OK &&
    varcha::wasm::select(p, "br", {arg}, branch) == VA_OK) {
    // Branch from the inner loop to the enclosing block, at depth 1.
    auto rc = branch.with_wasm_labels({100, 200, 300}, {200}, branch);
    if (rc == VA_OK) { /* branch.view().operands[0].value == 1 */ }
}
```

`va_wasm_with_labels` and `instruction::with_wasm_labels` take the active scope, function first, then targets in depth order. Include all frames. The innermost matching ID wins. For `try_table` supply the scope before entering its body. The argument and ownership rules for storage match `va_wasm_with_depths`. Unknown labels return `VA_UNBOUND`. Validate the rebuilt expression in its module to check label types and declaration bounds.

`va_wasm_from_encoding` and C++ `wasm::from_encoding` accept exactly one complete operator as a template. The result has no source span. C borrows any byte operands from the template, while C++ retains their storage. The C++ GC and exception builders also return fresh instructions. Use `va_step` or the decoder to retain the original bytes for replay.

Use `va_wasm_br_table` to construct a branch table and `va_wasm_depths` to read label depths. For a table, the default is last. For a `try_table`, each catch contributes one depth. `va_wasm_with_depths` can resize a branch table. `va_wasm_remap` accepts unique `(space, old_index)` keys in any order and leaves unlisted indices unchanged. It handles type and tag indices inside variable operands, preserving field ordinals and label depths. These operations apply to one instruction. Validate a changed expression against its module with `VA_WASM_TYPED`.

For the three payload writers, provide `out->size` and a separate storage buffer. On `VA_CAPACITY`, `needed` gives the required bytes. Edited records borrow the new storage and the source byte span, if present. C++ `wasm::br_table`, `instruction::wasm_depths`, `instruction::with_wasm_depths` and `instruction::wasm_remap` manage storage internally and support using the same instruction as the input and result of an edit.

## Profiles and details

The `wasm-gc` preset enables [GC and recursive types](../backends/wasm/README.md#gc-and-recursive-types). Use `va_wasm_gc` or C++ `wasm_gc` with the unsigned subopcode after FB. The static descriptor gives the full instruction ID, mnemonic, immediate shape and stack counts. A negative count is context-dependent. In particular `array.new_fixed` takes its count from the instruction.

`va_wasm_gc_make` takes a zero-initialized `va_wasm_gc_immediate` with the appropriate shape and fields. Read edited operands with `va_wasm_gc_immediate_of`. Use `va_wasm_ref_eq` for the separate D3 operator. Both constructors report the canonical byte length on `VA_CAPACITY`. C++ constructors retain their own storage.

```cpp
varcha::profile p{};
varcha::instruction result;
va_wasm_gc_immediate arg{};
arg.shape = VA_GC_BRANCH;
arg.source = varcha::wasm::heap(VA_WASM_ANYREF, true);
arg.target = varcha::wasm::type_heap(64);
if (varcha::named_profile(VA_WASM, "wasm-gc", p) == VA_OK &&
    varcha::wasm::gc(p, 24, arg, result) == VA_OK) {
    va_wasm_gc_immediate readback{};
    result.wasm_gc_immediate(readback);
}
```

This builds `br_on_cast 0 (ref null any) (ref 64)`. Construction checks the wire form. Use typed module validation to check the indexed type, branch label and stack. For reference equality use `varcha::wasm::ref_eq(p, result)`.

`va_evm_opcode` reports the activation fork and minimum stack depth. Use `va_evm_make` to create a simple instruction, DUP, SWAP or a symbolic address. For `VA_EVM_ADDRESS`, width 0 selects the shortest legal PUSH at each placement. Widths 1 through 32 require an exact fit. `va_evm_push` borrows an exact or minimal byte payload. C++ `evm::push` retains its own copy. `va_evm_value` returns 32 big-endian bytes and `va_evm_is_jumpdest` skips immediate data.

`va_mips_fp_register` identifies FPR views, FCC and control registers. `va_mips_fpr` checks the requested width and register number under the supplied profile. `va_mips_fp_effects` returns FPR, GPR, control-register and FCC masks. Register pairs occupy two bits. Implicit FP exception and rounding changes are outside the masks.

`va_x86_conditional_move` selects operand access masks for APX CMOVcc and CFCMOVcc under the supplied RFLAGS. `VA_X86_ZU` selects the zero-upper form where applicable. APX JMPABS produces an absolute eight-byte layout field.

`va_arm_system_id` packs an A64 selector from op0, op1, CRn, CRm and op2. `va_arm_system_register` returns its fields and a direction-sensitive name. Use `va_arm_system_register_named` to look up an MRS or MSR symbol in the selected profile. `va_arm_system_pair_register` reports [pair names](../backends/arm/SYSTEM_REGISTERS.md) for the subset assigned to MRRS and MSRR. A zero-length name means there is no alias for that direction or width. `va_arm_vector_effects` exposes vector and general-register masks for supported instructions. See the [Arm guide](../backends/arm/README.md) for the scope of each mask. `va_arm_atomic_query` and `instruction::arm_atomic_info` describe the operation, ordering and constraints of a covered atomic transfer.

`va_preset_at` enumerates named configurations of a target, and `va_option_at` returns names and individual option bits. Start at index zero and stop on `VA_END`. Names are static UTF-8 views with explicit byte lengths. The index is local to this library build. In C++ use `named_profile(VA_MIPS, "mips32r2", p)` and `option_bit(VA_MIPS, "big-endian", bit)`. Combine legal options in `p.options`. The [backend guides](../backends/) give mode restrictions.

Pass a `uint64_t *` to `va_extension_at` for the individual masks in `va_profile.extensions`. In C++ use `std::uint64_t bit{}` and `extension_bit(VA_X86, "padlock-ace2", bit)`. This extension uses bit 16. Generic x86 presets also set both `rtm` and `hle`. Clearing these two bits excludes XBEGIN, XABORT, XEND and XTEST. Prefix recognition is independent of these bits.

Use `va_extension_hi_at` or `extension_hi_bit(VA_X86, "lkgs", bit)` for the masks in `va_profile.extensions_hi`. Use `va_extension_2_at` or `extension_2_bit(VA_X86, "ace-2", bit)` for `va_profile.extensions_2`. These masks start at bit zero in their own word. For example, RTM and LKGS both have value 1 but live in different words. An empty extension list returns `VA_END` at index zero in C. C++ returns `VA_PROFILE` for an unknown name.

Select `x86-16-early` for the [early 16-bit aliases](../backends/x86/EARLY.md). These reuse primary opcodes with different lengths on later processors. To select the rules separately, query `pop-cs`, `early-segment`, `early-jcc`, `early-ret`, `early-mov-imm`, `early-lock` and `early-push` in `extensions_2`. Any of these bits in 32- or 64-bit mode returns `VA_PROFILE`. Generic structural decoding still recognizes invalid LOCK combinations and wide NOPs by default.

The high word includes the [legacy](../backends/x86/HISTORICAL.md) and [Cyrix](../backends/x86/CYRIX.md) switches. Discovery uses lowercase names with hyphens such as `loadall286`, `cyrix-smm` and `cyrix-smint-0f7e`. Choose the dialect before decoding because it can change instruction length. `va_x86_knc_at` enumerates 255 Knights Corner forms. `va_x86_knc_query` reads their operand transforms and `va_x86_knc_make` constructs one in the `x86-knc` preset. See the [Knights Corner API](../backends/x86/KNC.md).

For a decoded CCMP or CTEST, `va_x86_conditional` takes the incoming RFLAGS and returns the condition, encoded default flags and effects for that path. `va_power_fp_effects` returns potential GPR, FPR and FPSCR access masks. Both functions examine original bytes. `va_wasm_simd` takes the decoded unsigned subopcode following FD and provides a stable view of the mnemonic, input and output types, immediate shape, lane count and alignment. The input array is ordered from the bottom of the consumed stack segment, padded with `VA_NO_VALUE`. For memory shapes `max_align` is an exponent, so zero means single-byte alignment. These calls return `VA_UNSUPPORTED` for an unrelated operation or unassigned subopcode. For atomic operators pass the unsigned subopcode following FE to `va_wasm_atomic` or the C++ wrapper `wasm_atomic`.

For Power VMX and VSX, `va_power_vector_effects` and `instruction::power_vector_effects` return GPR, VSR, VSCR and FPSCR masks. The high 32 VSR bits represent VR0 through VR31. The low 32 overlap FPR0 through FPR31. Profile options are unsigned 64-bit values. Some x86 feature bits exceed the width of a 32-bit integer.

### Power system operations and special registers

`va_power_system_at` enumerates 42 checked examples, ending at `VA_END`. Initialize `va_instruction.size` before requesting an instruction. Select the base spelling with `va_power_system_select`, including the mandatory dots for `paste.` and `slbfee.`. Pass the ID and exact operand list to `va_power_system_make`. The two TLB invalidation instructions use five operands. Indexed addresses use one `VA_MEM` with scale 1, width 1024 for COPY and PASTE. and zero for cache block operations.

`va_power_system_query` fills a 24-byte `va_power_system_info` with privilege, selected special state, any SPR access and control flags. An available instruction may require privileged state. `spr` is `UINT16_MAX` outside MFSPR and MTSPR. No runtime permission check occurs.

Use `va_power_spr_at` to enumerate 124 paths or `va_power_spr_query` for one decimal selector. `va_power_spr_select` accepts a register stem such as `"srr0"` and the direction. Use `write=0` for MFSPR and `write=1` for MTSPR with both selection and `va_power_spr_make`. Each `va_power_spr` reports the number, width, static name, privilege and alias availability per direction. A zero privilege denotes an unassigned direction. See the [Power system guide](../backends/power/SYSTEM.md).

C++17 offers `varcha::power::system_at`, `system_select`, `system_make`, `spr_at`, `spr_query`, `spr_select`, `spr_make` and `instruction::power_system_info`. All additions preserve the existing ABI 4 layouts.

### Power decimal, binary quad and control instructions

Set `va_instruction.size` before calling `va_power_extended_at(index, &item)`. The 156 examples cover 92 decimal, 50 binary quad and 14 control selectors. Enumeration ends with `VA_END`. Pass the exact case-insensitive spelling including any record, round-to-odd, exact or link suffix to `va_power_extended_select`. Use the returned ID and the example's operand order with `va_power_extended_make`. FPRs use register IDs 64–95 and VRs use 96–127. Each decimal FPR pair takes one even register. PNOP takes one `VA_IMM` suffix word even when it prints without operands.

`va_power_extended_query` fills the 72-byte `va_power_extended_info`. The family is `VA_POWER_DECIMAL`, `VA_POWER_BINARY_QUAD` or `VA_POWER_CONTROL`. Each bit in `pair_operands` identifies an operand slot. FPR and VSR masks include the other register in a pair. The query also reports FPSCR accesses and undefined bits, selected special-register accesses, SCV undefined CTR bits, rounding, conditional traps and reserved prediction hints. Unrelated or unavailable forms return `VA_UNSUPPORTED`. See the [Power guide](../backends/power/EXTENDED.md) for precise scope.

C++17 provides `varcha::power::extended_at`, `varcha::power::extended_select`, `varcha::power::extended_make` and `instruction::power_extended_info`. These APIs extend ABI 4 without changing existing structures.

### Power classic scalar and branch controls

Enumerate the 76 [classic selectors](../backends/power/INVENTORY.md#classic-scalar-selection) with `va_power_classic_at(index, &item)` and initialized `item.size`. The catalog ends with `VA_END`. Pass the exact base spelling and an R selector to `va_power_classic_select(name, prefix_relative, &code)`, then supply the example's operand order to `va_power_classic_make`. Use R=1 only for a POWER10 prefix relative to its own address. In that case a memory operand uses base 32, zero displacement, `has_target=1` and the target address in `value`. PADDI uses register zero and a final `VA_TARGET`. Relative branches use R=0 and an absolute `VA_TARGET`.

`va_power_branch_query` fills the 16-byte `va_power_branch_info` for direct, LR, CTR and TAR branches. Tests use `VA_POWER_IGNORE`, `VA_POWER_IF_FALSE` or `VA_POWER_IF_TRUE` for the selected CR bit and the decremented CTR zero comparison. BH is 255 when absent. Check `link` before using `link_address`, which may wrap to zero. A reserved prediction hint is distinct from a malformed branch. C++17 exposes `varcha::power::classic_at`, `classic_select`, `classic_make` and `instruction::power_branch_info`. All four functions extend ABI 4.

### Power fixed-point arithmetic

Set `va_instruction.size` before calling `va_power_alu_at(index, &item)`. The 180 checked examples include the 117 PPC32 identities. Enumeration ends with `VA_END`. Use `va_power_alu_select` to look up a case-insensitive base mnemonic with its overflow and record suffixes, then pass the ID and exact operand list to `va_power_alu_make`. For ADDPCIS use a destination `VA_REG` and an absolute `VA_TARGET` relative to the next instruction address.

`va_power_alu_query` reports XER reads and writes using the `VA_POWER_XER_*` masks. `result_undefined` identifies undefined bits of the destination GPR. `may_be_undefined` flags possible data-dependent invalid results. Reserved selectors and unrelated forms return `VA_UNSUPPORTED`. See the [Power inventory](../backends/power/INVENTORY.md#effects-and-addresses) for the architecture and profile rules.

The C++17 equivalents are `varcha::power::alu_at`, `varcha::power::alu_select`, `varcha::power::alu_make` and `instruction::power_alu_info`. All four are additive ABI 4 entry points.

### Power VLE

Select the `vle` preset and initialize `out->size` to `sizeof(va_instruction)`. Use `va_power_vle_branch` with an absolute destination, `VA_POWER_VLE_SHORT` or `VA_POWER_VLE_LONG`, a semantic condition, a CR bit and a link flag. Pass BI=0 for unconditional and counter branches. The short form can link only when unconditional. The [Power guide](../backends/power/README.md#branches) lists the displacement ranges.

`va_power_vle_make` rebuilds any supported VLE form from its ID and exact operand list, including raw BO and BI for conditional branches. Both constructors return byte-free templates and derive effects. `va_power_vle_context_query` identifies the implicit group and direction of a volatile transfer. The sole memory operand holds the total width in bits. Other forms return `VA_UNSUPPORTED`. The C++17 equivalents are `varcha::power::vle_branch`, `varcha::power::vle_make` and `instruction::power_vle_context`.

### Power atomic and matrix instructions

`va_power_atomic` constructs POWER9/10 LAT and STAT operations. Pass the semantic function constant, including `VA_POWER_ATOMIC_INCREMENT_BOUNDED` for loads or `VA_POWER_ATOMIC_STORE_TWIN` for stores. Both use FC 24. `va_power_atomic_query` reports the semantic function, raw FC, implicit GPR inputs and memory spans. Reads start at EA plus the signed byte offset. Writes start at EA. Reserved functions have no defined update and return `VA_UNSUPPORTED` from this query.

Use `va_power_move_acc` and `va_power_ger` with a POWER10 profile. Pass a null mask pointer for an ordinary outer product. A `va_power_mma_masks` value selects a prefixed pair. The builder checks X, Y and product masks independently. `va_power_mma_query` reports logical masks and separates accumulator and VSR writes from invalidated aliases. Inspect `is_move` before interpreting `operation`. The [Power guide](../backends/power/README.md) describes the packed immediate representation.

Set `va_instruction.size` before construction. The output owns no bytes and supports formatting, encoding, layout and the existing integer and vector effect queries. Metadata calls on decoded instructions inspect original bytes. To inspect an edit, encode it and decode the result. In C++17 use `varcha::power::atomic`, `move_acc` and `ger` with `instruction::power_atomic_info` and `power_mma_info`. The [C](../consumers/examples/client.c) and [C++](../consumers/examples/client.cpp) clients exercise both API paths. These additions preserve ABI 4 layouts and require a library exporting the new functions.

## Layout records

A VM layout uses one profile across every block. Construct or decode all members using the same mode, options and feature bits. The first incompatible statement returns `VA_PROFILE`. Independent programs with different bytecode dialects require separate layouts.

`va_layout_ex` adds a `va_layout_options` argument. Set `size` to `sizeof(va_layout_options)` and set `branches` explicitly. `VA_WIDEN` matches `va_layout`. `VA_EXACT` disables widening. `VA_DIRECT` and `VA_ALLOW_INDIRECT` opt in to the [x86, Arm and Power expansion rules](../README.md#moving-code). Arm pairs have four records tagged `VA_CONDITIONAL_DIRECT`. Power sequences have six tagged `VA_COUNTED_DIRECT`. Only the outgoing transfer carries a user label. Supply external label numbers and their absolute addresses in `symbols`. Duplicate definitions fail with `VA_OVERLAP`. `VA_RELAX`, `VA_RELAX_DIRECT` and `VA_RELAX_INDIRECT` add [initial x86 shortening](../backends/x86/BLOCKS.md) to the widening, direct and indirect policies respectively. C++17 accepts the same enum values.

Provide one mapping per input item for a size query. Use `NULL` and zero capacity for records and bytes. `VA_CAPACITY` reports both `result.size` and `options.record_count`. Retry with full storage. In C++17, `assemble(blocks, result, policy, symbols)` handles the query and returns both `result.map` and `result.records`. See the [C](../consumers/examples/client.c) and [C++](../consumers/examples/client.cpp) tests.

`statement` is the flattened item index. Record byte ranges use `offset` and `len` in packed output. For parts, `ip` is the address of the first byte. For relative fields, add the signed displacement to `ip` modulo the address width in `address_bits`. `target` is the resulting address. Absolute fields are little-endian, and `VA_FIELD_BIG_ENDIAN` marks a labeled EVM PUSH payload. `VA_FIELD_INSTRUCTION` requires backend-specific encoding. `group_len` and `group_index` on mappings describe validated Thumb predicate groups and MIPS delay-slot pairs.

## Thumb generic coprocessors

The [Armv8-M Mainline catalog](../backends/arm/MCP.md) has 46 forms on `t32-m` and related profiles. Set `va_instruction.size` and call `va_arm_mcp_at` for editable examples. `va_arm_mcp_select` accepts a `VA_ARM_MCP_*` kind, the 2 and L suffix flags, and an address mode. Pass `VA_ARM_MCP_REGISTERS` for CDP and register transfers. Use `va_arm_mcp_make` with that code, the incoming cursor and operands beginning with `VA_INDEX` for CP0 through CP7. A configured CDE slot rejects generic construction.

CDP and MCR/MRC pack CRn and CRm into one `VA_INDEX` operand as `(CRn << 4) | CRm`. MRC to the flags uses `VA_ARM_APSR_NZCV`. For LDC and STC, supply `VA_INDEX` for CRd and `VA_MEM` with width 32 per word. An unindexed transfer also takes a `VA_IMM` option. `va_arm_mcp_query` reports register masks, addressing and constrained or reserved fields. The C++17 functions are `arm_mcp_at`, `arm_mcp_select`, `arm_mcp_make` and `instruction::arm_mcp_info`.

## Thumb custom datapath

The [CDEv1 catalog](../backends/arm/CDE.md) exposes 30 forms through `va_arm_cde_at`. Enable each custom coprocessor with the corresponding `cdecp0` through `cdecp7` bit in `profile.extensions_hi` on an M-profile Thumb target. `va_arm_cde_select` takes the bank, class 1 through 3 and an accumulator flag. Pass its code to `va_arm_cde_make` with the incoming cursor, `VA_INDEX` coprocessor, register operands and `VA_IMM` selector. `VA_ARM_CDE_PAIR` takes only the low even destination. Single core operands can use `VA_ARM_APSR_NZCV`. Set `va_instruction.size` before construction.

`va_arm_cde_query` reports both halves of a register pair, S-register masks for S/D/Q operands and VPT state. Q forms support predication through `origin.b`. Only accumulating core forms accept IT through `origin.a`. The C++17 equivalents are `arm_cde_at`, `arm_cde_select`, `arm_cde_make` and `instruction::arm_cde_info`. See the [C](../consumers/examples/client.c) and [C++](../consumers/examples/client.cpp) examples. These additive entry points preserve ABI 4 layouts.

## Thumb vector predication

`va_arm_mve_at` enumerates examples for the [MVE catalog](../backends/arm/MVE.md). Pass the incoming cursor to `va_arm_mve_make`. For VPT the comparison, Q register, register or ZR input and group mask are separate operands. `va_arm_mve_query` returns the state for the next instruction in `mask_after` and identifies P0, Q and core register dependencies. In C++ use `arm_mve_at`, `arm_mve_make` and `instruction::arm_mve_info`. Integer MVE uses `t32-mve`. Vector FP requires `fp16` and either `m-fp` or `m-fp64` in options and `mve-fp` in `extensions_hi`. Set `v8.1m` with an M-profile Thumb target to select Armv8.1-M Mainline without vector arithmetic. `gpr_read` and `gpr_written` include address writeback. Transfers take the Q operands in order followed by `VA_MEM`, with the maximum payload width in bits.

For [low-overhead loops and Branch Future](../backends/arm/LOOPS.md), use `va_arm_loop_at`, `va_arm_loop_make` and `va_arm_loop_query`. Targets are absolute 32-bit addresses. For [M-profile FP and vector context](../backends/arm/MSTATE.md), use `va_arm_mstate_at`, `va_arm_mstate_make` and `va_arm_mstate_query`. Both catalogs enumerate examples until `VA_END`. In C++ use `arm_loop_at` or `arm_mstate_at`, the corresponding `_make` function and the instruction's `arm_loop_info` or `arm_mstate_info` member.
