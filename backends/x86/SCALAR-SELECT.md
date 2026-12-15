# Selecting x86 scalar and x87 instructions

Enable `asm` on `varcha-x86`. Supply Intel-order operands with exact register classes and memory widths in bits. `Mnemonic::named` matches names case-insensitively. `select` returns a checked instruction without backing bytes. Its final position is supplied to `encode`. Use `from_code` to retain a particular operand direction or form ID, and replay for original bytes with redundant prefixes.

```rust
use varcha_core::Operand;
use varcha_x86::{DEFAULT, Mnemonic, Modifiers, Register, encode, select};

let src = Operand::Mem(Register::RAX.memory(0, 80));
let load = select(DEFAULT, Mnemonic::named("fld").unwrap(), &[src], Modifiers::FS).unwrap();
let mut bytes = [0; 15];
let n = encode(&load, 0, &mut bytes).unwrap();
assert_eq!(&bytes[..n], &[0x64, 0xdb, 0x28]);
```

Use `Register::high8(index)` with indices 0 through 3 for AH, CH, DH and BH. The equivalent helpers are `va_x86_high8` in C, `x86::high8` in C++17 and `x86_high8` in Python. Low-byte GPR indices 4 through 7 still select SPL, BPL, SIL and DIL. A high byte cannot share an instruction with an operand or address requiring REX or REX2. The [byte register tests](tests/high_bytes.rs) cover the [iced examples](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest64.txt#L2926-L2937) and conflicting addresses.

The [scalar catalog](src/select.rs) has **791** canonical selector names. The [vector catalog](VECTOR-SELECT.md) has **1,344**. They share 45 names and cover 2,090 distinct spellings together. For example, `movsd` in the scalar catalog copies string data, while the vector selector accepts XMM operands. Use the vector API for MMX and SIMD prefix, length and masking choices. [Knights Corner](KNC.md) has a separate catalog. A name alone cannot establish that an operation is available in a specific profile.

## Opcode-qualified selectors

The display names `reservednop` and `undoc` cover several encodings with identical operand types. Bare names fail lookup. The [qualified selectors](tests/qualified_selection.rs) identify a physical encoding explicitly. The suffix uses hexadecimal instruction bytes in reading order. It is independent of library IDs and discovery order.

* `Mnemonic::ReservedNop(byte)` takes the byte after `0F`. Choose `reservednop_0f0d` or `reservednop_0f18` through `reservednop_0f1f` in the SDK. Supply a 16-, 32- or 64-bit register or memory operand, then a same-width register for ModRM.reg. The profile must leave the entire spelling unassigned. For example, `reservednop_0f1f eax, ebx` emits `0F 1F D8`, while EAX in both fields selects an ordinary one-operand NOP and fails this request. A strict profile can reject a reserved spelling. The `FORCE_RESERVED_NOP` dialect selects historical layouts even where a modern profile assigns another meaning. `0F 0D` always requires this dialect here. The existing `reserved_nop` helper still requires it for every opcode.
* `REP` and `REPNE` on these selectors request F3 and F2 respectively. `ADDRESS_OVERRIDE` requests 67, including on register forms. `OPERAND_OVERRIDE` requests 66 when consistent with the operand width, including under REX.W. Memory operands can have one segment override. All choices participate in the overlap checks for cache hints, MPX, CET and IBHF. No prefix implies hardware availability.
* `undoc_d9d7`, `undoc_d9e2`, `undoc_d9e7`, `undoc_ded8`, `undoc_deda`, `undoc_dedc`, `undoc_dedd` and `undoc_dede` identify distinct zero-operand `Mnemonic::Cyrix` forms in 16- and 32-bit profiles with `CYRIX_FPU`. These names specify bytes only. They add no execution semantics and make no claim about unrelated Knights Corner forms with the same display name.

## Alternate immediate and shift encodings

The [group selectors](tests/group_select.rs) request a particular opcode or ModRM.reg field. The spelling in the result stays `add`, `sal`, `test` and so on. The usual mnemonic choices are unchanged.

* In 16- or 32-bit mode `Mnemonic::Alu82(Alu::Add)` or `add_82` requests [opcode 82h](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L2133-L2445). The other names are `or_82`, `adc_82`, `sbb_82`, `and_82`, `sub_82`, `xor_82` and `cmp_82`. Supply a byte register or byte memory operand and an immediate. LOCK and HLE follow the normal rules for a memory destination. The encoding is unavailable in 64-bit mode.
* `Mnemonic::SalR6` or `sal_r6` requests [Group 2 /6](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L3035-L3050). Both `sal` and `shl` continue to select /4. `Mnemonic::TestR1` or `test_r1` forces [Group 3 /1](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L3633-L3650) for an immediate TEST, including an accumulator destination. A qword form requires an immediate representable by sign-extending a dword.
* `Modifiers::FULL_IMMEDIATE` keeps the count byte on ROL, ROR, RCL, RCR, SHL, SAL, SHR and SAR. For instance `shl eax, 1` normally uses `D1 E0`. Requesting the byte gives `C1 E0 01`. A CL count rejects this flag. The encoded count remains in 0 through 255 even when hardware masks it.
* `Modifiers::EVEX` requires the APX promoted EVEX encoding, like the `{evex}` pseudo prefix. The selector first chooses the ordinary operation, width, direction and immediate form, then rebuilds that form in the promoted map. ALU operations skip the short accumulator forms. IMUL, POPCNT, TZCNT, LZCNT, SHLD, SHRD and SETcc use their map 4 opcodes. VEX GPR operations such as ANDN and SHLX use EVEX map 2 or 3. A request already implied by NF, a separate destination, ZU or an extended register keeps its choice. Operations without a promoted form, such as MOV, TEST, PUSH and BSF, return `Error::Operand`. So do CMP and TEST, whose map 4 opcodes are CCMP and CTEST. A profile without APX returns `Error::Profile`. NF and a separate destination remain independent choices with their own constraints. For SIMD use `VectorOptions.prefix`. The [EVEX tests](tests/evex_select.rs) compare 30 requests with LLVM MC 21.1.0 `{evex}` assembly.

## x87 and WAIT

`Mnemonic::X87(operation)` and the corresponding names reuse the [typed x87 builder](src/x87.rs). `X87Op::ALL` enumerates 95 operations. `Register::st(0)` through `Register::st(7)` are logical stack positions relative to TOP. The selector checks register order, encodes the implied ST(0) when a single ST(i) is supplied to a binary stack operation and preserves the direction of subtraction and division. `x87_stack` reports TOP movement on successful completion.

* Use `fsub st(3)` for ST(0) minus ST(3), or `fsub st(3), st(0)` for the reverse destination. `fsubp st(3)` writes ST(3) and pops.
* The pop forms FADDP, FMULP, FSUBP, FSUBRP, FDIVP and FDIVRP default to ST(1), ST(0). FXCH, FCOM, FCOMP, FUCOM and FUCOMP default to ST(1). Bare non-pop arithmetic such as FADD is rejected because interpreting it as FADDP would silently change TOP.
* FNSTSW, FNSTDW and FNSTSG accept the fixed AX operand explicitly or implicitly. FNSTDW, FNSTSG and FRSTPM require the historical `OLD_FPU` dialect in a legacy mode. `NO_X87`, `NO_CMOV` and `NO_SSE3` keep their normal effects on availability.
* Memory widths distinguish real, integer and packed BCD transfers. For example, FLD takes 32, 64 or 80 bits. Use 112 or 224 bits for environment records and 752 or 864 for full x87 state. An unspecified width cannot infer one of these sizes.
* WAIT and its FWAIT alias select one byte, 9B. Waiting macros such as FINIT and FSTSW are two instructions. Emit WAIT followed by FNINIT or FNSTSW explicitly.

## Repeat prefixes on primary NOP and XCHG

On operandless `nop` or short register-accumulator `xchg`, `Modifiers::REP` requests F3 and `Modifiers::REPNE` requests F2. These flags preserve the selected prefix. They do not imply iteration. The selector accepts either order of the exchange registers and requires one accumulator and one distinct register of the same width, at least 16 bits. Memory XCHG retains its separate HLE controls.

* F3 90 is PAUSE by default. Request `pause` directly. A `NO_PAUSE` profile can select `rep nop` and `rep xchg r8d,eax` as `F3 90` and `F3 41 90`, and `rep xchg r16d,eax` as `F3 D5 10 90`. By default every F3 with REX or REX2 on 90 is PAUSE, so the same REP requests for R8, R16 and R24 are refused there. Selection never adds a redundant REX2 to PAUSE. The decoded REX2 form 0x106390 rebuilds with `from_code` as `F3 D5 00 90`. F3 on 91–97 and F2 on 90–97 have no PAUSE overlap.
* The [XED differences](XED-INVENTORY.md#outcomes-and-differences) remain excluded from positive IFORM counts. For `F3 47 90` on the no-pause profile XED reports NOP. Varcha follows [iced's REX.B handling](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/handlers/legacy.rs#L2583-L2606). Exact replay keeps `F3 47 90`. Checked assembly keeps the prefix and drops the unused REX bits. The [modern iced fixture](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest64.txt#L2359) selects PAUSE. These are decoder profile choices. They make no claim about a specific processor.
* Four more XED observations report RDPRU for `F3 0F 01 FD`, once with a redundant REX. [AMD 24594, RMPQUERY](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=482) and [iced](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest64.txt#L43027-L43028) distinguish RMPQUERY from plain `0F 01 FD` RDPRU. Both long-mode rows select RMPQUERY and emit `F3 0F 01 FD`. Both legacy rows retain their bytes, fail checked selection and fail strict decoding.

The [static matrix](tests/pause_selection.rs) checks 1,960 requests across 16-, 32- and 64-bit modes, two PAUSE policies, strict and default validation, both register orders and F2/F3. It requires 1,918 exact outputs and 42 refusals. The optional `llvm_prefixes_and_amd_selector` test checks ten spellings against LLVM MC 21.1.0. The [census](examples/check_selection/rebuild.rs) verifies all five divergent inputs separately from matching rows. [Python](../../bindings/python/tests/test_selector.py) checks the selected forms and exact replay through the C ABI.

## Scalar operations and prefixes

The selector also supports AAD, AAM, ARPL, CLI, CPUID, HLT, HRESET, INT, INT3, LDS, LES, LFENCE, MFENCE, MOVNTI, RDTSC, SFENCE and STI.

* AAD and AAM default to decimal base 10 in 16- and 32-bit modes. Their explicit immediate, INT's vector and HRESET's immediate must be unsigned bytes. HRESET requires its feature. `int 3` retains CD 03, and `int3` selects CC.
* LDS and LES require a 16-bit register and 32-bit far pointer in memory, or a 32-bit register and 48-bit pointer. ARPL accepts a pair of word registers or the decoded dword spelling. Memory is always a word. The selector chooses the native register field without a redundant 66 prefix. All three instructions require a legacy mode.
* Fence assembly uses the standard ModRM byte. MOVNTI requires a memory destination matching the 32- or 64-bit source. CPU privilege and runtime faults are separate from successful assembly.
* Register-based addresses infer the address size from their registers. In 16-bit mode, scalar selectors use a 32-bit address for a displacement-only operand with an unsigned address above `0xffff` or a retained SIB scale. A widened accumulator MOV uses the shorter moffs form when the scale is one. An explicit `mov_moffs` width, `exact` edit or `from_code` request still has to fit the chosen absolute field.
* Use `Modifiers::ADDRESS_OVERRIDE` on a displacement-only scalar memory operand to request a 32-bit address in 16-bit or 64-bit mode, or a 16-bit address in 32-bit mode, including when a small address fits both. A register-based address cannot use this flag to override the registers. Early profiles that reinterpret 67h as a conditional branch cannot emit these prefixes.
* The LOADALL alias selects `loadall286` or `loadall386` according to the active historical extension. An absent extension produces `Error::Profile`. Both enabled require an explicit generation and produce `Error::Context` for the alias.
* Select at most one segment override on an explicit memory operand with `Modifiers::ES`, `CS`, `SS`, `DS`, `FS` or `GS`. The selector preserves prefix bytes even when ignored in long mode. String sources, XLAT, MONITOR, MONITORX, UMONITOR and CLZERO also accept a segment. Fixed ES destinations, LEA and direct branches reject a segment request. To emit 3Eh on a near indirect CALL or JMP use `NOTRACK`. Address-register width still determines address size. The modifiers do not affect APX default flags.

C uses `va_x86_st`, `va_x86_select` and the `VA_X86_FS` family of flags. C++17 exposes `x86::st` and `x86::select`. Python exposes `x86_st`, `x86_select` and `X86Modifiers.FS`. [The Python tests](../../bindings/python/tests/test_x86_selection_extra.py) include label-aware assembly, error positions, operand edits and feature checks.

## Rebuilding a decoded instruction

`Mnemonic::of(&i)` names the scalar selector for a decoded or constructed instruction, and `Modifiers::of(&i, op)` recovers the options its encoding states: APX controls including an EVEX request, LOCK, HLE and BND, repeat prefixes, stack, branch and far-pointer widths, address size, segment overrides and the CCMP or CTEST default flags. Shared display names map to their qualified selectors, for example far CALL and JMP to `CallFar` and `JmpFar`, opcode 82 to `Alu82`, SAL /6 to `SalR6`, TEST /1 to `TestR1`, reserved NOPs and the Cyrix duplicates by their bytes, and LOADALL to the decoded generation. SIMD forms return `None` and use `VectorOptions::of`.

Selecting with the decoded operands and these options reproduces an equivalent instruction for every scalar form in the [assembly ledger](CODE-ASM.md#every-form-by-name), and the identical form unless several encodings share the operands, such as a redundant REX2 prefix, an undocumented duplicate or a representative immediate that fits a shorter field. [The LLVM checker](LLVM-INVENTORY.md#encoder-and-typed-assembler) rebuilds every available legacy and APX record this way. [rebuild_select.rs](tests/rebuild_select.rs) checks 25 LLVM MC encodings byte for byte.

## Branch and address controls

Choose at most one of `BRANCH16`, `BRANCH32` and `BRANCH64`. On near control transfers this selects the arithmetic width for the instruction pointer. `NEAR` on a direct JMP or Jcc separately requests the larger displacement. In long mode a rel32 field normally updates a 64-bit IP. A 16-bit IP requires `AMD_BRANCHES`. For direct far pointers choose the offset width, for RETF the return width, and for XBEGIN the displacement width. Legacy JMPE immediates accept 16 or 32 bits.

A Jcc can take `HINT_TAKEN` (3Eh) or `HINT_NOT_TAKEN` (2Eh). An indirect near CALL or JMP can take `NOTRACK` (3Eh). These flags request prefix bytes only. Whether they affect prediction, segment selection or control-flow tracking depends on the processor and execution environment.

On LOOP, LOOPE and LOOPNE, `ADDRESS_OVERRIDE` switches the counter register independently of the branch width. For address-sensitive fixed 0F 01 operations it changes the implicit register size. Long mode also accepts this flag for EIP-relative memory. A displacement-only ModRM address from `0x80000000` through `0xffffffff` needs addr32 to avoid sign extension. The selector infers this automatically. A negative signed displacement still requests a native address. Exact reconstruction retains the chosen address size.

`OPERAND_OVERRIDE` selects the alternate 16/32-bit operand size on memory descriptor operations. The two legacy sizes both use six bytes for a descriptor table pointer, but LGDT and LIDT use only 24 base bits with the 16-bit operand size. See [Intel LGDT/LIDT](https://www.scs.stanford.edu/~zyedidia/docs/x86/intel-manual.pdf#page=1189) and the [branch and descriptor tests](tests/selection_extra.rs).

## Stack operand size

`Modifiers::STACK16`, `STACK32` and `STACK64` choose the stack operand width for PUSH, POP, PUSHF, POPF, ENTER and LEAVE. Select at most one. Legacy modes support 16 or 32 bits. Long mode supports 16 or 64 bits. These flags leave the address size of the stack pointer unchanged. An explicit GPR or memory operand must match the requested width. A segment selector remains a word even when the stack slot is wider.

```rust
use varcha_core::{Operand, Profile};
use varcha_x86::{DEFAULT, Mnemonic, Modifiers, encode, select};

let p = Profile { mode: 16, ..DEFAULT };
let i = select(p, Mnemonic::Push, &[Operand::Imm(0x3412_a55a)], Modifiers::STACK32).unwrap();
let mut bytes = [0; 15];
let n = encode(&i, 0, &mut bytes).unwrap();
assert_eq!(&bytes[..n], &[0x66, 0x68, 0x5a, 0xa5, 0x12, 0x34]);
```

A PUSH immediate is checked at the requested width before the selector tries the sign-extended byte form. Combine a stack width with `FULL_IMMEDIATE` to force the wider literal. A 64-bit PUSH still uses a sign-extended 32-bit literal in that form. Without an explicit width the selector keeps its previous defaults. C and C++17 use `VA_X86_STACK16`, `VA_X86_STACK32` and `VA_X86_STACK64`. Python exposes the same choices through `X86Modifiers`.

## Independent checks

The [optional census](examples/check_selection.rs) inventories all positive [iced fixtures](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder) and optionally reads the matching rows from [XED inventory](XED-INVENTORY.md). The first two numeric columns below measure the input pool. The last three cover **only** the 112 added names and the LOADALL alias. Selection uses decoded operands. Re-decoding the output must preserve operands, segment and address modifiers, flags, access masks, flow and x87 stack movement. A relative memory operand is compared by absolute target. ARPL's width normalization is counted explicitly.

| Source | Positive rows | Distinct names | Selected rows | Exact bytes | Alternative encoding |
|---|---:|---:|---:|---:|---:|
| iced decoder and miscellaneous | 76,027 | 1,875 | 1,206 | 505 | 701 |
| XED matching observations | 129,847 | 1,988 | 1,800 | 1,076 | 724 |

All 113 added or aliased names have iced witnesses. The 109 present in XED include four ES-prefixed LDS cases. Four iced and ten XED selections normalize ARPL register widths. Alternative encodings include redundant prefixes, fence variants and duplicate x87 forms.

The census recognizes 90 iced and 332 XED SAL aliases of SHL, plus four iced LOADALL aliases. The following disjoint groups account for the complete positive input pools. The source files also contain 3,743 iced INVALID rows and fifteen [XED differences](XED-INVENTORY.md#outcomes-and-differences) outside those pools. The latter include four structural MONTMUL cases, six reviewed [`reserved-bf16-sae`](AVX-CENSUS.md#gaps-and-source-disagreements) records, four RMPQUERY differences and one no-pause REX.B difference.

| Source | KNC | Vector candidates | Unavailable scalar | Qualified selector | Other scalar selection |
| --- | ---: | ---: | ---: | ---: | ---: |
| iced | 5,906 | 54,781 | 317 | 377 | 14,646 |
| XED | 0 | 93,521 | 0 | 775 | 35,551 |

KNC and vector candidates have separate builders and comparisons. Every unavailable scalar here reports an invalid-opcode diagnostic and fails checked encoding. The remaining 51,349 selections all emit. This partitions the supplied witnesses only. It does not measure expressions absent from the source files.

**Rustbox, 15 December 2026.** Run with the XED inventory's new `witnesses.tsv` at `fa653b9`, the XED part of [check_selection](examples/check_selection.rs) failed on counts from before `7c16162`: nine differences with four structural records, 93,527 vector candidates and 129,853 matching rows. That change made the six EVEX.b witnesses of VCVTTBF162IBS and VCVTTBF162IUBS unavailable, so the matching rows are now 129,847 and the vector candidates 93,521. The checker now counts the six by their bytes as `reserved-bf16-sae`, keeps `structural` for the four MONTMUL rows and requires every other structural row to be one of these. The decoder is unchanged. Every other figure of the five census tables in this section is reproduced, for iced and XED.

The [qualified comparison](examples/check_selection/qualified.rs) builds requests from the source opcode, explicit operands and prefix choices. For iced it uses the operand fields and the expected encoding, including `enc=` when present. For XED it uses the IFORM, Intel address expression and input ModRM and REX fields, since some Intel listings omit the register field. Each canonical result must equal the bytes checked by XED in the inventory. No decoded Varcha operand or instruction ID enters these requests.

| Source | 16-bit | 32-bit | 64-bit | Forced NOP | Native NOP | Cyrix | Exact input bytes | Other canonical bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| iced | 65 | 65 | 247 | 268 | 93 | 16 | 350 | 27 |
| XED | 147 | 179 | 449 | 746 | 29 | 0 | 707 | 68 |

The NOP rows include 28 iced and 246 XED F2/F3 requests. The comparison also re-decodes each result and requires the same fields, modifiers, availability and form as the source.

The [group comparison](examples/check_selection/groups.rs) independently builds a subset of the other scalar selections from iced operand columns and XED Intel text. It uses explicit opcode choices and checks each canonical byte against the reference. These counts overlap the scalar totals.

| Source | Requests | Opcode 82 | SAL /6 | TEST /1 | Explicit byte for count 1 | APX Group 2 | Exact input bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| iced | 194 | 74 | 90 | 30 | 0 | 0 | 174 |
| XED | 1,303 | 74 | 332 | 37 | 160 | 840 | 1,115 |

XED calls both left shifts SHL. The checker uses the IFORM suffix for legacy /6 cases and inspects the input ModRM for APX. Twenty of the 160 explicit-count-one cases and 120 APX cases also belong to SAL /6. Of the 840 APX requests, 240 specify EVEX without ND or NF, including 30 SAL /6 examples. All 20 iced and 188 XED nonidentical results match the reference canonical encoding. [LLVM MC](tests/group_select.rs) separately checks 105 explicit EVEX requests covering seven operations, five registers and three count spellings.

[Scalar reconstruction](examples/check_selection/rebuild.rs) starts with externally supplied bytes, recovers typed operands and user-selectable options, selects without an instruction ID and encodes at the original IP. It compares the decoded result with the input, including flow, effects, x87 stack behavior, HLE, BND, default conditions and far-pointer widths. This is a consistency check. Independent [decoder](examples/check_decoder.rs) and [encoder](examples/check_encoder.rs) comparisons check agreement with the reference tools.

| Inputs | 16-bit | 32-bit | 64-bit | Names | Byte-identical |
| --- | ---: | ---: | ---: | ---: | ---: |
| iced | 3,355 | 3,355 | 7,936 | 616 | 9,348 |
| XED | 5,737 | 9,782 | 20,032 | 645 | 27,198 |

All 50,197 other available scalar examples rebuilt. The opcode-qualified cases above use a separate comparison. The comparison permits register aliases for ARPL, recalculated target-relative offsets, shorter sign-extended immediate fields for 176 nonnegative values, redundant size distinctions on 62 selector and NOP forms, and 1,224 modifier changes where the selected controls agree. These categories overlap. Replaying a decoded instruction preserves its exact bytes.

The [memory comparison](examples/check_memory.rs) reconstructs all 1,962 legacy ADD cases using the independent base, index, scale, displacement and register columns from [MemoryTest16](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/MemoryTest16.txt#L200) and [MemoryTest32](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/MemoryTest32.txt#L58). Mnemonic, exact and numeric construction must agree and emit the reference canonical bytes. The [legacy tests](tests/absolute_legacy.rs) also cover the [six widened accumulator transfers](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest16.txt#L1150-L1225), range boundaries, explicit sizes and register names.

The [stack comparison](examples/check_stack.rs) requests the operand size from iced's form name for every default-option PUSH, POP, PUSHF, POPF, ENTER and LEAVE in DecoderTest16, DecoderTest32 and DecoderTest64. Exact and numeric construction reproduced the expected canonical bytes in all 357 cases. Typed selection used the shorter embedded-register encoding in 22 cases, preserving width, operands, effects and control flow. [Stack tests](tests/stack_width.rs) cover conflicting options, immediate limits and profile restrictions.

[Independent operand lists](tests/selection_extra.rs) cover 91 exact LLVM MC 21.1 Intel assemblies across modes. The [x87 inventory](tests/x87_inventory.rs) also checks selection from all 708 LLVM input encodings with their decoded operands, then independently reassembles Intel and AT&T listings. These checks do not execute any input instruction.

```sh
cargo test --frozen -p varcha-x86 --all-features --test selection --test selection_extra --test group_select --test x87_inventory -- --include-ignored --nocapture
cargo run --frozen -p varcha-x86 --all-features --example check_stack -- ../iced/src/UnitTests/Intel/Decoder
cargo run --frozen -p varcha-x86 --all-features --example check_memory -- ../iced/src/UnitTests/Intel/Decoder
cargo run --frozen -p varcha-x86 --all-features --example check_selection -- ../iced/src/UnitTests/Intel/Decoder target/xed-inventory/witnesses.tsv
python -m unittest discover -s bindings/python/tests -p test_x86_selection_extra.py
```

Omit the final TSV argument for iced alone. Use a matching installed package for the Python tests.

See [typed assembly compatibility](CODE-ASM.md) for additional name aliases, explicit width choices and the independent 2,280-method comparison.
