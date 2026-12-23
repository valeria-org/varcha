# Varcha native SDK

Development preview. The [C header](include/varcha.h) describes the ABI. Use [varcha.hpp](include/varcha.hpp) for C++17. Each platform archive includes shared and static libraries, examples and a relocatable CMake config. Use `Varcha::varcha` for the shared library and `Varcha::static` for the static archive. Windows also includes the import library. No Rust toolchain is required.

The host libraries support all 10 active targets (`1..=10`): x86 (16-, 32- and 64-bit modes), Arm (A64, A32 and T32), MIPS, Power, EVM, Lua and LuaJIT, CPython, WebAssembly, CIL, and RISC-V. The shared fixtures cover all 100 named presets. Use `va_check_profile` to validate a configuration before reading input.

On Windows x64, test the [example clients](examples/) with a Visual Studio CMake generator from the extracted SDK directory.

```powershell
cmake -S examples -B build -A x64 "-DCMAKE_PREFIX_PATH=$PWD"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

On GNU/Linux x86-64 or AArch64 with glibc, use a C and C++17 toolchain with CMake 3.20 or newer. The client project loads `lib/libvarcha.so` and links `lib/libvarcha.a` in separate tests. For deployment of the shared client, install the library in the runtime search path or set an appropriate install RPATH for your application.

```sh
cmake -S examples -B build -G Ninja "-DCMAKE_PREFIX_PATH=$PWD"
cmake --build build
ctest --test-dir build --output-on-failure
```

Keep the input buffer alive while using C instruction records. The C++ decoder retains its own input. After edits, use `edited.normalized(out, ip)` in C++17 or encode and decode in C to refresh derived fields. The new record maps the newly encoded bytes at `ip`. Keep the edited input for relocation from its original address and length. Use `va_x86_details` for architectural flags. `va_x86_observe` reports [model-specific observations](backends/x86/FLAGS.md) on selected shifts, logic, products, division, bit operations and BMI forms. `va_x86_observe_result` also tracks PF from the result on selected Ryzen BMI forms. Six explicitly selected profiles cover different subsets. An absent observation leaves the architectural result unresolved. The [local profile](coverage/x86-9600kf.md) was measured with a hypervisor present. `va_x87_stack` describes changes to TOP on successful execution.

Use `va_batch` to fill caller-owned instruction records or `va_scan` for smaller records with no borrowed fields. The cursor and written count include all instructions before an error. For C++17, `decoder::batch` and `decoder::scan` return the same prefix in the destination vector.

Use `va_x86_scan_lengths` for x86 instruction lengths alone, one byte per instruction, with the cursor and partial-result rules of `va_scan`; in C++17 `decoder::scan_x86_lengths` fills a `std::vector<std::uint8_t>`. Give it room for hundreds of lengths. Use `va_x86_scan_fields` for x86 summaries with modifiers and physical byte spans. Pass `sizeof(va_x86_field_summary)` as the stride. In C++17 pass a `std::vector<varcha::x86_field_summary>` to `decoder::scan_x86_fields`. These records retain no source pointers. Offsets count bytes from the instruction start. Zero length denotes an absent span, while absent ModRM and SIB offsets are 255. A compressed EVEX displacement occupies one byte regardless of its scale.

For C++17 incremental input, construct `varcha::decoder stream(p, data, ip, false)` and check `stream.profile_status()`. On `VA_MORE`, `stream.needed()` reports the minimum additional input. Supply only new bytes with `stream.feed(chunk)` and pass `true` as the second argument on the last chunk. Check `stream.last_status()` after iteration and start a fresh loop after feeding. The decoder retains the full buffer for seeking and may copy it when earlier instructions still own it. For bounded storage use `va_step` or `va_batch` and retain the unconsumed suffix.

`va_x86_select` builds an instruction from a scalar mnemonic, operands and modifiers. Query the names with `va_x86_mnemonic_at` and create general register operands with `va_x86_gpr` or segment registers with `va_x86_segment`. The C++17 `varcha::x86::assembler` also accepts labels. The included clients exercise both construction paths. The shared [parity fixtures](examples/parity.psv) record the expected encodings, operands, effects and default text for all named presets. A dash in the canonical column means the encoder must return `VA_PROFILE` and `context` means `VA_CONTEXT`. Both errors must leave output untouched. CTest supplies both the instruction fixture (890 parity rows across all 100 presets) and the [feature ledger](examples/profile-bits.csv) to each client. The ledger records all 2,560 target, word and bit positions across 41 CSV columns. A dash marks a reserved bit. Save a setting by target, profile word and mask. Enumeration order can change.

The SDK uses **ABI 10** (634 functions, 244 records, 1,799 fields). Rebuild clients that used ABI 1–9 and install a matching wheel. Keep both headers and all libraries from a single build. Before exchanging records, check `va_version() == VA_ABI_VERSION` followed by `va_instruction_size() == sizeof(va_instruction)` in C, or call `varcha::compatible_abi()` in C++17. For diagnostics, `varcha::runtime_abi()` reports `version` and `instruction_size`, with a size of zero if the version differs. Both C++ helpers check the version and size only. An older preview may lack functions that your program imports and can fail at link or load time.

Initialize `va_profile.reserved` to zero. `va_profile.extensions` is the second 64-bit feature word. `va_profile.extensions_1` is the third and `va_profile.extensions_2` the fourth. Discover the masks with `va_extension_at`, `va_extension_1_at` and `va_extension_2_at` or the C++ helpers `extension_bit`, `extension_1_bit` and `extension_2_bit`. The general x86 presets include `rtm` and `hle`. `XTEST` is available with either bit, while `XBEGIN`, `XEND` and `XABORT` require `rtm`.

`va_x86_processor_at` enumerates named CPU baselines with separate flag selectors. In C++ use `varcha::x86_processor(name, cpu)`. For 16- and 32-bit profiles, pass the target mode to `va_x86_processor_at_mode(index, mode, &cpu)` or `varcha::x86_processor(name, cpu, mode)`. Supply `cpu.profile` to the decoder and `cpu.flags` to the flag query. The optional archive name identifies external comparison data. The SDK contains no reference datasets. `va_x86_diagnose` reports explicit LOCK legality, HLE hints, hint-slot status and selected fault rules. Pass -1 for an unknown CPL. A forbidden LOCK still yields a complete record with `available` clear. The `strict-encoding` profile option enables rejection during decoding.

`va_arm_system64_at` and `va_arm_rcw_at` return typed A64 examples with the necessary option and extension masks. Use `va_extension_at` or the C++17 `extension_bit` helper to enable individual features. `va_arm_rcw_query` reports the effective memory ordering after accounting for a discarded result. The A64 operation catalog uses `va_arm_system_op_at` and `va_arm_system_op_make`.

For A64 memory copy and set, `va_arm_mops_at` enumerates 132 editable stages. Use the form's `options` and `extensions` fields in their respective profile words. The C client builds and moves a complete CPY triplet with `va_arm_mops_sequence` and `va_arm_mops_encode_group`. The C++17 client shows `arm_mops_group`, the incremental `arm_mops_stream` checker and SETGO tag effects. Keep all three stages together for relocation.

Use `va_arm_mte_at` to enumerate 25 editable A64 memory tagging examples. Select a form with `va_arm_mte_select` and enable its `options` bit in the profile options for construction via `va_arm_mte_make`. The clients show how to use `va_arm_mte_memory` for signed byte offsets and `va_arm_mte_query` for separate data and tag footprints. `VA_ARM_MTE_DYNAMIC` indicates that a count requires a runtime block size.

The `apple-m1-max` Arm preset enables Apple system names and AMX. Use `va_arm_system_register_for` with that profile. `va_arm_amx_effects` returns bank masks and `va_arm_amx_transfer` interprets a caller-supplied descriptor without accessing its address.

`va_render` emits text and semantic tokens. Set `va_format_options.size` and query both counts with null buffers and zero capacities. On `VA_CAPACITY`, provide byte and token storage in the reported sizes. Name entries require unique, increasing addresses. In C++ use `instruction::render` with `format_options` and `formatted`. Token offsets count UTF-8 bytes. The original operand index survives syntax changes.

The targets have partial instruction coverage. Treat unsupported input as a stopping condition. Keep a copy of the input when exact replay matters. Layout can widen selected x86 branches. The host C ABI may allocate for block assembly.

Use `va_layout_ex` for external symbols and a list of emitted parts and address fields. Set `options.size` and select `VA_WIDEN` for the default policy, `VA_EXACT` to keep a fixed branch form or `VA_DIRECT` to allow x86 counted branch expansion and selected A64 conditional expansions. `VA_ALLOW_INDIRECT` also permits x86-64 transfers through inline pointers. These require readable code, valid indirect targets and acceptance of a changed return address for expanded calls. Use `VA_RELAX`, `VA_RELAX_DIRECT` or `VA_RELAX_INDIRECT` to try shorter x86 branches and eligible scalar, APX and vector PC-relative memory forms before applying the corresponding policy. See the installed C and C++ examples for size queries and record handling.

For A64 code only, `VA_A64_VENEER_IP0` and `VA_A64_VENEER_IP1` allow an out-of-range branch or call to use X16 or X17 respectively on the taken path. The destination must be legal for indirect entry. `VA_A64_BTI_IP0` and `VA_A64_BTI_IP1` also require an explicit compatible BTI in the supplied layout. Query `va_a64_veneer_info` for the scratch register, written registers and continuation address.

For an adjacent A64 ADRP and ADD or supported scaled load/store, `va_layout_pairs` accepts an array of `va_page_pair` associations. Each names the first statement, the destination label and a signed addend. Layout checks page reach, alignment and whether a control transfer enters the second member.

The A64 integer transfer catalog has 237 forms. Use `va_arm_atomic_at` for examples, `va_arm_atomic_select` for a code and `va_arm_atomic_make` to build from canonical operands. Supply the memory element width even for pairs. The `apple-m1-llvm` preset selects standard features for the Apple M1 compiler target. The separate `apple-m1-max` preset enables AMX and Apple register names.

For the 110 ZA tile and row forms, `va_arm_sme_tile_select` accepts a mnemonic, ZA width, orientation, count and operation shape. Use `va_arm_sme_tile_example` for a byte-free operand template, then pass the code and your own operands and profile to `va_arm_sme_make`. The C++17 example builds a whole-row LDR, whose immediate and memory displacement must agree.

For ZA array arithmetic, `va_arm_sme_array_select` takes the mnemonic, ZA and source element widths, VGx and a source shape. Pass its code to `va_arm_sme_make`. The example clients enumerate all 328 forms and check operand and profile errors.

For the 128 grouped Z transfer forms, use `va_arm_sme_transfer_select` with the mnemonic, register count, stride and address kind. Pass the fixed form code to `va_arm_sme_transfer_memory` and `va_arm_sme_transfer_build`. The C and C++ examples cover both scaled and indexed addressing. SME2 supports streaming groups. SVE2.1 supports consecutive groups in ordinary mode.

Use `va_arm_system_id` and `va_arm_system_register` for A64 system selector fields and `va_arm_vector_effects` for supported vector and GPR masks. Use `va_arm_system_register_named` to resolve a symbolic MRS or MSR operand and `va_arm_system_pair_register` to get the corresponding MRRS or MSRR name, if any.

For APX CMOVcc and CFCMOVcc, `va_x86_conditional_move` reports operand accesses given the input flags. JMPABS references appear as absolute address fields.

Varcha is available under the MIT license. See `LICENSE` in this directory.
