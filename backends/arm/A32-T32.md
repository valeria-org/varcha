# AArch32 work in progress

Active AArch32 implementation notes (`A32`, `THUMB`, `A32_R`, `THUMB_R`, M-profile Mainline/Baseline, MVE and CDE are enabled unconditionally in `varcha-arm`).

A32 requires four-byte IP alignment and Thumb requires two. `BIG_ENDIAN` selects big-endian A32 words or Thumb halfwords. `M_PROFILE` restricts Thumb interworking and permits DSP or [MVE](MVE.md). [Armv8-R AArch32](R_PROFILE.md) covers the experimental `a32-r` and `t32-r` presets.

- A32 includes predicated data processing and branches, integer multiply and divide, bitfields, extensions, address generation, loads, stores, register lists, hints and traps.
- Thumb includes IT, narrow integer operations, wide shifted data processing, [modified and plain immediates](#wide-thumb-immediates), register and immediate transfers, register lists, branches, MOVW/MOVT, hints and traps. [MVE](MVE.md) covers 846 form keys, including vector arithmetic, reductions, gather and scatter, and VPT groups. [Loop control](LOOPS.md), [custom coprocessors](CDE.md), [status transfers](STATUS32.md) and [floating-point context](MSTATE.md) have separate catalogs. See also the [Mainline examples](MAINLINE.md), [Thumb-2 arithmetic](THUMB_WIDE.md) and [Mainline coprocessors](MCP.md). The [wide Thumb transfer guide](THUMB_MEM.md) covers typed addressing, stack aliases and constrained inputs. The [A32 and T32 alias comparison](ALIASES32.md) includes all 319 A-profile alias records.
- A32 and Thumb include scalar VFP arithmetic, conversion, comparison, rounding, register moves, memory transfers and status access. See the [AArch32 FP profiles](#aarch32-scalar-floating-point) for the Mainline options.
- [MRS and MSR](STATUS32.md) cover A-profile PSR fields, banked registers, A32 rotated immediates and Mainline special registers. Use `status::forms(profile)` to enumerate the selectors.
- A-profile A32 and Thumb also support [Advanced SIMD register and immediate data processing](#aarch32-advanced-simd-data-processing), including optional FP16, complex arithmetic, dot products and matrix products.
- [Advanced SIMD structure transfers](#aarch32-advanced-simd-structure-transfers) cover whole-register lists, individual lanes and load replication on A-profile A32 and Thumb.

## Wide Thumb immediates

Use `thumb_imm::FORMS` to enumerate 33 wide forms. Each entry supplies an `Op` and a mnemonic. The operation's code is also its form key. Pass a register followed by an unsigned constant for a move or comparison. Other arithmetic operations take destination, source and constant. ADR takes a destination and an absolute target. Supply the incoming IT state to `thumb_imm::assemble`. A single predicated instruction cannot move outside its group.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{THUMB, encode, thumb_imm::{self, Op}};
use varcha_core::{Operand::{Imm, Reg}, State};

let i = thumb_imm::assemble(THUMB, 0x1002, State::default(), Op::And,
    &[Reg(2), Reg(3), Imm(0x8080_8080)]).unwrap();
let mut bytes = [0; 4];
encode(&i, 0x1002, &mut bytes).unwrap();
assert_eq!(bytes, [0x03, 0xf0, 0x80, 0x32]);
# }
```

- [Modified constants](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/shared_pseudocode.html) use a byte, byte replication or a rotated eight-bit field with an implicit high bit. Logical flag-setting operations preserve C for a byte or replication and assign the expanded high bit to C for rotation. ADC and SBC read C. The A-profile decoder retains all three replicated zero encodings. Fresh construction selects an ordinary zero.
- [ADDW and SUBW](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/add_i.html) use unsigned twelve-bit constants. MOVW and MOVT use unsigned sixteen-bit constants. MOVT reads the old destination. The [Mainline M-profile rules](https://community.arm.com/cfs-file/__key/communityserver-discussions-components-files/471/DDI0553B_5F00_y_5F00_armv8m_5F00_arm.pdf#page=473) exclude the three replicated zeros and restrict R13. The SP-based forms of ADD and SUB permit an SP destination.
- [ADR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/adr.html) uses the word-aligned value of PC+4 and an offset from −4095 through +4095. Both signs of zero share one form. An unchanged negative zero survives encoding. A new zero is positive. Layout retains data targets unless the caller supplies a label. Outside IT, widening can promote a narrow ADR when its unsigned scaled field cannot reach the data or would lose low bits. Branch alignment remains mandatory.

The [tests](tests/thumb_imm.rs) exercise every modified immediate, both signs of all 4,096 ADR offsets in both byte orders and each form in IT. Run `cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test thumb_imm -- --include-ignored` with LLVM MC 21.1.0. It assembles 262,059 examples, including all 4,093 distinct modified constants on 28 operations, both plain arithmetic operations, MOVW and MOVT and all 8,191 signed ADR offsets. The checker converts ADR targets to offsets for LLVM. The other cases use the formatter directly. Register choices are fixed for the assembly comparison.

## A32 and Thumb exclusive and ordered transfers

The A32 and Thumb profiles follow Armv8-A [DDI 0597, March 2024](https://support.arm.com/documentation/ddi0597/2024-03/Base-Instructions). Each has 22 forms. LDREX, STREX, LDAEX and STLEX support byte, halfword, word and doubleword transfers. LDA and STL support byte, halfword and word. The Thumb `M_PROFILE` option selects [Armv8-M Mainline restrictions](https://community.arm.com/cfs-file/__key/communityserver-discussions-components-files/471/DDI0553B_5F00_y_5F00_armv8m_5F00_arm.pdf#page=924) for this family. It permits 18 forms, keeps doubleword encodings unavailable, and permits SP only as a base. The M-profile TT instruction space remains separate. These checks do not model Armv8-M Baseline IT support, earlier architecture revisions or the deprecated SWP and SWPB instructions.

Use the same `atomic::form`, `atomic::info` and `atomic::assemble` entry points as for A64. `Form::code_for(profile)` returns the mode-specific form ID. `recondition` applies an A32 predicate. `atomic::assemble_thumb` consumes the incoming IT state and returns the state for the next instruction. An IT slot can only move with its complete group. Scalar transfers cannot occupy a VPT slot. Thumb LDREX and STREX support offsets from 0 to 1,020 bytes in multiples of four. The other forms have no encoded displacement.

Doubleword transfers use a 64-bit memory operand and two 32-bit registers. [A32 LDREXD](https://mikhailarkhipov.github.io/ARM-doc/A32/ldrexd.html) and its related forms imply the second register. Valid pairs start at an even register through R12. Thumb encodes both registers separately. The [store status](https://support.arm.com/documentation/ddi0597/2024-03/Base-Instructions/STLEXD--Store-Release-Exclusive-Doubleword-?lang=en) cannot share a register with the base or either source. Thumb stores may use a repeated source, but loads need distinct destinations.

The [register checks](tests/atomic32.rs) cover every doubleword transfer register combination for the four A-profile operations. Of 8,704 A32 inputs, 2,758 are available, 5,402 retain constrained structure, and 544 starting at R15 have no representable successor and return an error. Of 139,264 Thumb inputs, 88,620 are available and 50,644 are constrained. These are internal checks against the register rules. The same tests cover invalid edits, truncated halfwords, M-profile restrictions and complete IT groups.

The [LLVM MC 21.1.0 comparison](tests/atomic32_inventory.rs) uses three register sets and every condition, including unconditional execution. It also checks all 256 offsets for each Thumb word-exclusive transfer. Each byte order has 990 A32, 1,502 Thumb A-profile and 1,322 Thumb M-profile transfers. The Thumb checks include an additional 924 and 756 single-slot IT prefixes respectively. Every sample is rebuilt using typed assembly and reassembled with LLVM. LLVM disassembly also matches the little-endian words. The big-endian check uses the assembler only because this LLVM MC version reads the disassembler input as little-endian under both Arm triples.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test atomic32 --test atomic32_inventory -- --include-ignored --nocapture
```

## AArch32 scalar floating point

The [VFP module](src/vfp.rs) supports scalar F16, F32 and F64 multiply, add, subtract, divide, negated products, fused and non-fused accumulation, absolute value, negate, square root, comparisons including zero, conditional selection, numeric min/max, rounding, register and immediate moves, precision changes, integer and fixed-point conversions. It includes VMOVX, VINS, VCVTB/VCVTT, VJCVT, core-register and lane moves, VDUP from a core register, VMRS/VMSR, VLDR/VSTR, VLDM/VSTM, stack aliases and F{LD,ST}M*X.

| Profile or option | Assumption for these instructions |
|---|---|
| A32 or Thumb A-profile | Armv8-A FP and a full D32 bank. `NO_FP` disables the bank. `NO_ASIMD` disables VDUP and byte/halfword lane transfers. |
| `FP16` | Enables full half-precision operations. Conversions between a halfword and a single or double already exist in the base FP instruction set. |
| `BF16`, `JSCVT` | Independent A-profile options for BF16 narrowing and JavaScript conversion. |
| Thumb `M_PROFILE` | Mainline with optional FP disabled. `M_FP` (bit 46) selects scalar single precision. `M_FP64` (bit 47) adds double precision and implies `M_FP`. Both have a D16 bank. D-register transfers are available with single precision too. Add `FP16` for full half arithmetic. |
| Thumb `M_PROFILE \| MVE` | [Integer MVE](https://documentation-service.arm.com/static/628fb812b334256d9ea8ae0c#page=122) enables register-bank transfers, including Q lane moves. Scalar arithmetic still requires an FP option. DSP alone does not grant FP access. |

Unavailable operations retain their operands and effects with `available = false` and return `Error::Profile` on checked encoding. Invalid fields and forbidden predicates fail decoding. A32 conditional instructions and T32 IT members use the normal predicate state. The [VSEL](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab#page=637) condition selects an operand using APSR, so it remains part of the mnemonic. A-profile full FP16, [VJCVT](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vjcvt.html) and the unconditional FE encodings reject predicates. The same conservative IT restriction applies on M-profile. BF16 narrowing and ordinary halfword conversions have their own rules.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A32, Condition32, encode, vfp::{self, Precision::F32, Scalar}};
use varcha_core::Operand::Reg;
let add = F32.scalar(Scalar::Add).unwrap();
let ops = [0, 4, 1].map(|n| Reg(F32.reg(n).unwrap()));
let i = vfp::assemble(A32, 0, Condition32::Al, add, &ops).unwrap();
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [0x20, 0x0a, 0x32, 0xee]);
# }
```

- `vfp::Op::of` recovers the selector, including precision, signedness and rounding. `vfp::assemble_thumb` accepts the incoming IT state. The base mnemonic is separate from the printed suffixes. Operands hold register IDs for S0–S31 (256–287), D0–D31 (288–319) and Q0–Q15 (160–175). F16 operands name S registers. The lane index is the final immediate. In-place fixed-point conversions require identical source and destination and an explicit fractional count. A VMOV immediate holds the expanded IEEE bits. `fp_immediate` recovers its value.
- `simd::effects` resolves overlapping S and Q operands into D masks, including surviving register halves and entire lists. The compact masks `vfp::FPSCR_NZCV`, `FPSCR_CONTROL` and `FPSCR_EXCEPTIONS` separate FP state from APSR. Comparison writes FP condition flags. VMRS to `vfp::APSR_NZCV` (register 704) copies them into APSR. FP control and cumulative exception masks are conservative groups. System operands are explicit selectors of type `Index`. A-profile covers FPSID, FPSCR, FPEXC and MVFR0–2 reads, and [the architecturally defined writes](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vmsr.html), including the ignored FPSID write. M-profile models only FPSCR here.
- VLDR/VSTR have a register and a memory operand. Literal loads use base 15, zero displacement and an absolute target, relative to PC+8 in A32 or aligned PC+4 in Thumb with 32-bit wrap. Exact encoding retains negative zero from input bytes. A new construction uses positive zero. [Register lists](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vldm.html) carry a memory operand, first register and count. Displacement locates the lowest-addressed transfer and width counts transferred bits. `vfp::writeback` includes the additional four-byte skip in the [legacy padded format](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/fstmx.html). PC-based A32 lists cannot move. Thumb PC stores are excluded.

The [LLVM MC 21.1.0 check](tests/vfp_inventory.rs) assembles independent source first, decodes every word, reconstructs the operands through the Rust builder, and reassembles the rendered text. The 4,336 A-profile cases cover 240 keys per execution state in both byte orders. Mainline adds 1,982 cases across five option sets in both byte orders. With scalar FP or MVE, these include [FLDMDBX and FLDMIAX](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=643) and [FSTMDBX and FSTMIAX](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=645). These deprecated transfers reserve a padding word beyond the register payload. The [offline checks](tests/vfp.rs) cover all 3,072 immediate and 6,144 literal encodings across those A-profile configurations, along with status effects, truncation, invalid edits and group movement. Run `cargo test -p varcha-arm --features asm,format,info,relocate --test vfp --test vfp_inventory -- --include-ignored --nocapture`.

The AARCHMRS 2026-03_rel build 751 inventory in `tools/check_aarchmrs.py` has 187 matching VFP-related records in each state with FP16, BF16 and JSCVT selected. These are witness counts. Several records allow multiple signedness, list or lane combinations. This scope excludes general vector arithmetic, VPT predication for these transfers, earlier VFP vector modes, M-profile context registers, exact dynamic FP exceptions and runtime privilege or trap checks.

## AArch32 Advanced SIMD data processing

The `neon` module covers the A-profile A32 and T32 data-processing encodings. It treats D0–D31, Q0–Q15 and S0–S31 as overlapping views. A Q operand starts at an even D register. The A32 U bit moves to bit 28 of the T32 encoding for the main register and immediate classes. The newer coprocessor-space forms keep the same bit positions. The decoder handles either byte order and never interprets these A-profile forms as MVE. For example, `22 ff 44 08` in little-endian Thumb selects Advanced SIMD VSUB.I32 in A-profile, or the pre-existing MVE form with `M_PROFILE | MVE`.

| Required options beyond A-profile | Operations in this group |
|---|---|
| None | Same-length, widening, narrowing and pairwise integer arithmetic, shifts, comparisons, multiply, polynomial byte products, logic, modified immediates, duplication, extraction, table lookup, permutations, F32 arithmetic, estimates, rounding and conversion, F16/F32 width conversion |
| `FP16` | F16 arithmetic, comparisons, estimates, integral rounding and integer or fixed-point conversion |
| `RDM` | Saturating rounding doubling multiply-add and subtract high, including by-element forms |
| `DOTPROD` | VSDOT and VUDOT, vector and by-element |
| `I8MM` | VSMMLA, VUMMLA, VUSMMLA, VUSDOT and VSUDOT |
| `BF16` | VCVT.BF16.F32, VFMAB, VFMAT, VDOT and VMMLA |
| `FHM` | Widening VFMAL and VFMSL. The D destination takes S inputs. The Q destination takes D inputs. |
| `FCMA` | VCADD and VCMLA with explicit rotations. F16 also needs `FP16`. |

With missing features, `NO_FP` or `NO_ASIMD`, the decoder keeps these forms with `available == false`. Checked encoding and assembly return `Error::Profile`. Combining a vector-only extension with either disable flag is a profile error. `FP16` and `BF16` also have scalar uses. The [crypto](#crypto-and-checksums) module separately owns AES, SHA and VMULL.P64. A32 vector data processing is unconditional. `neon::Op::allows_it` identifies the T32 subset permitted in an IT block. Moving a member requires moving the complete group.

Enumerate the 1,048 A-profile data processing selectors with `neon::forms()`. Each `op.example(profile)` supplies editable operands and reports profile availability. The catalog covers 131 base mnemonics. Of these selectors 172 need optional features and 853 permit Thumb IT. The [catalog tests](tests/neon_catalog.rs) check both states and byte orders. LLVM MC separately reassembles the 4,192 examples and 1,706 permitted IT members.

Use `neon::Integer::Add.op(neon::View::Q, 32)` to select VADD.I32 and `neon::View::Q.reg(n)` to construct a checked register number. `neon::Op::of` and `from_code` preserve the form across operand edits. `op.code(profile)` converts the key between A32 and T32. Pass the selector and operands to `neon::assemble`, or supply the incoming IT state to `neon::assemble_thumb`. `op.spelling()` returns the mnemonic and suffix before aliases. `op.options()` returns the additional option bits.

- Vector scalar lanes follow their source register as a separate unsigned immediate. [VCMLA by element](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vcmla_s.html) takes the rotation in degrees after the lane. The F32 pair fills its D register and has index zero. VEXT uses bytes. [VTBL and VTBX](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vtbl.html) take destination, first table register, register count and index register. Lists extending past D31 are rejected as unpredictable.
- VMOVL, shifting VSHLL and maximum-width VSHLL have distinct selectors. Shift counts and fractional bits are positive magnitudes where a right shift is encoded. `neon::Constant` selects a canonical modified immediate from its expanded element value, before VMVN or VBIC complement it. A decoded key retains its original immediate class, even for repeated encodings of zero. VMOV.F32 uses an IEEE bit pattern and `fp_immediate` recovers the numeric value. VORR with equal inputs prints the VMOV alias by default.
- `simd::effects` includes the D-register masks for tables, both sides of permutations, [narrow FHM inputs](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vfmal_s.html) and destructive accumulators. `neon::undefined_registers` identifies arbitrary results for aliased [VZIP](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vzip.html), VUZP, VTRN and VSWP. Saturating forms read and may set `neon::FPSCR_QC`, a separate status bit from integer APSR.Q. FPSCR transfers include this bit. FP control and sticky exception masks are conservative. BF16 VDOT and VMMLA do not update exception status.

Run `cargo test -p varcha-arm --features asm,format,info,relocate --test neon --test neon_inventory -- --include-ignored --nocapture`. The [LLVM MC 21.1.0 comparison](tests/neon_inventory.rs) probes 5,968 selector combinations in each state and byte order. It checks 3,512 vector examples per configuration across 1,048 distinct form keys and 131 base mnemonics. The 14,048 accepted examples pass typed reconstruction and reassembly of the printed text. This count excludes crypto. Each configuration records 20 exact LLVM disassembly results with out-of-range table lists that Varcha rejects. LLVM also accepts some F16 [VCVT fixed-point](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vcvt_xs.html) counts above 16. The probe set excludes those combinations and the [offline tests](tests/neon.rs) check rejection and all 63,488 modified-immediate combinations across the four configurations.

The AARCHMRS 2026-03_rel build 751 cross-check covers 321 vector data-processing records per execution state. Each has a matching LLVM mnemonic and exact reconstructed word. The 281 principal and 40 coprocessor-space records include FHM with LLVM `+fp16fml`, the B/T suffix on VFMA.BF16 and valid half-width fixed-point samples. Record counts overlap the separate selector sweep. This scope excludes full MVE coverage, per-lane value simulation, dynamic exception behavior and privilege or trap checks.

## AArch32 Advanced SIMD structure transfers

The [structure module](src/structure.rs) supports A32 and T32 VLD1–VLD4 and VST1–VST4 in either byte order. The base A-profile options enable them. With `NO_FP` or `NO_ASIMD`, the instructions decode with `available == false` and retain their metadata. Checked construction and encoding require the vector bank. M-profile is excluded. A32 has no condition field here. T32 accepts an incoming IT state and follows the normal group movement rules.

| Kind | Constructor | Memory traffic |
|---|---|---|
| `Multiple` | `structure::Op::multiple` | Eight bytes per listed D register. [VLD2 with four registers](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vld2_m.html) has two fields and two registers per field. |
| `Lane` | `structure::Op::lane` | One element per field. [Lane loads](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vld4_1.html) preserve the other lanes, so the register list is both read and written. |
| `Replicate` | `structure::Op::replicate` | Load one element per field and fill all lanes. [VLD1 replication](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vld1_a.html) can fill two D registers from one memory element. |

Use `structure::Op::from_code` or `Op::of` to preserve a selector. The key fixes direction, list geometry, element width, alignment and post-index mode. It clears Rn, Dd and lane. Rm is 15 for no update, 13 for immediate writeback or zero as a placeholder for any register post-index. `op.code(profile)` converts between A32 and T32 keys. Pass the selector and operands to `structure::assemble` or `assemble_thumb`.

1. The first operand is D0–D31, IDs 288–319. Operand 1 is the D register count. `structure::info` reports the list stride in D registers and the physical register mask. A list ending beyond D31 is invalid.
2. Operand 2 is memory. `op.memory(base, index)` fills in the width and update. The effective address is the original base. The width is the complete transfer size in bits. `Update::Immediate` sets `WRITEBACK | POST_INDEX` and records the byte increment in the displacement. `Update::Register` also sets `INDEXED`, uses scale one and accepts R0–R12 or LR. A base of PC is invalid. The metadata reports `alignment_bits` as printed, with zero for no annotation. The [VLD4 replicate encoding](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vld4_a.html) distinguishes 64-bit and 128-bit alignment for 32-bit elements.
3. Lane forms take the lane number in operand 3. Other forms stop after memory. `simd::effects` includes the D-register masks, address and update register reads, and base writeback. It does not evaluate dynamic alignment faults or the values transferred.

For example, little-endian A32 `e0 8b a1 f4` and Thumb `a1 f9 e0 8b` both render as `vld4.32 {d8[1], d10[1], d12[1], d14[1]}, [r1:128], r0`. The selectors are `0xf4a00b60` and `0xf9a00b60`. Both read and write D mask `0x5500`, read R1 and R0, and write R1. The transfer consumes 16 bytes.

Run `cargo test -p varcha-arm --features asm,format,info,relocate --test structure --test neon_inventory -- --include-ignored --nocapture`. The [LLVM MC 21.1.0 comparison](tests/neon_inventory.rs) checks all type, size, lane and alignment fields with both load/store directions, all three Rm roles and two choices of register bank. Per state and byte order 3,060 of 6,144 probes match an exact LLVM encoding. The 1,320 whole-register, 1,488 lane and 252 replicate examples per configuration also match the disassembly text and reassemble to the original bytes. [Offline tests](tests/structure.rs) cover all starting D registers for 978 typed selectors, every base and Rm pair, predication, edits and operand token links. The separate AARCHMRS 2026-03_rel build 751 inventory matched all 132 structure records per state.

## AArch32 hints, state and exceptions

`control32::Op::all(profile)` lists A32 or T32 encodings. For assembly select a spelling with `Op::named(profile, name, arity)`. The arity distinguishes CPSIE and CPSID with an additional mode operand. The mask is a three-bit A, I, F value with A in bit two. SETEND takes zero for little endian or one for big endian. SETPAN accepts one bit. These operations describe a request to change state. Instruction byte order, privilege and execution state remain caller inputs.

The wide hint space retains all 256 selectors. Assigned hints include ESB, TSB CSYNC, CSDB, CLRBHB and DBG. Unassigned hints retain their numeric selector. Narrow forms include SEVL and HLT. ERET and the nonzero Thumb SUBS PC, LR, #imm8 forms mark exception return and restored flags. BXJ is an indirect interworking transfer. HVC, SMC and HLT report trap flow. Profiles select forms, with no simulation of exception routing or debug state.

The [control comparison](tests/control32.rs) checks 403 A32 and 675 T32 assembler inputs in each byte order, including all wide hints. It tests condition and IT restrictions separately. The [ESB](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/esb.html), [CPS](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/cps.html), [SETEND](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/setend.html), [SETPAN](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/setpan.html), [ERET](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/eret.html) and [HVC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/hvc.html) references give the encoding and state constraints.

Mainline has 35 control forms. [Mainline tests](tests/mainline_control.rs) reassemble 43,181 inputs in each byte order using LLVM MC 21.1.0 with DSP, Security, RAS and PACBTI. The 42,880 control assignments below also include four PACBTI-family hints. Testing the other 252 hint selectors, 48 barrier options and CLREX completes the comparison. The Mainline-specific forms follow [Arm DDI0553B.v](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=531). The catalog exposes the availability of each form and flags those that act as hints without an optional feature.

- [Wide hints](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=515) have different assignments on M-profile. The slots for A-profile SEVL, TSB CSYNC and CLRBHB are numeric `hint.w` instructions with no effect. Arm [permits predication of ESB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=642). LLVM MC 21.1.0 rejects `esbeq` inside IT. Varcha follows the manual here. Without Armv8.1-M the form is dormant. Actual synchronization depends on implementation-specific error support.
- CLREX has no operands. DMB, DSB and ISB take a four-bit option. M-profile [DMB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=636) and [DSB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=637) print reserved values numerically, preserving them for reassembly. The full-system option is 15. DSB options 0 and 4 select [SSBB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=895) and [PSSBB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=802), which reject IT context.
- [SG](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=849) executes unconditionally even inside IT. It still consumes a slot. Without `m-security` it has no effect. BXNS and BLXNS require the Security Extension. Of the [target tests](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=969), TT and TTT work in the base profile and TTA and TTAT require Security.
- [CLRM](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=598) needs `v8.1m` or MVE. Pass a nonempty immediate mask using bits 0–12 for R0–R12, 14 for LR and 15 for APSR. The status mask covers NZCVQ and adds GE when DSP or MVE is enabled.
- [PAC, PACBTI and PACG](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=784), AUT, AUTG, BTI and BXAUT use the PACBTI extension. Without it, BTI, PAC, PACBTI and AUT act as hints, while PACG, AUTG and BXAUT are unavailable. Runtime key selection, privilege, security state and authentication outcomes remain outside the instruction record.

## AArch32 system transfers

`coprocessor::Op::ALL` includes 13 CP14 and CP15 forms per execution state. Each form has an editable `example`. A32 takes an explicit condition. For Thumb pass `Condition32::Al` with incoming IT state. The API preserves system selectors even when a particular processor's system-register map is unknown. Implemented-register and privilege checks remain external.

| Form | Ordered operands | Effect |
|---|---|---|
| [MCR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/mcr.html), [MRC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/mrc.html) | Index for CP number, immediate opc1, GPR, index containing `CRn << 4 \| CRm`, immediate opc2 | Operand zero identifies the system side. MRC with Rt = 15 writes `vfp::APSR_NZCV` and sets the NZCV write mask. |
| [MCRR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/mcrr.html), [MRRC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/mrrc.html) | CP index, immediate opc1, two GPRs, CRm index | Both GPRs participate. MRRC destinations must differ. |
| [LDC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/ldc_i.html), [STC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/stc.html) | Index 14, index 5, 32-bit memory, optional eight-bit immediate | Operand one is the debug register. The memory displacement uses bytes. Unindexed forms store the option separately. |

[Literal LDC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/ldc_l.html) records a target relative to the aligned architectural PC. Encoding at another address preserves the target with a signed, word-scaled displacement of up to 1,020 bytes in either direction. A32 unindexed PC-relative LDC has no displacement to adjust and cannot move. Source bytes retain the sign on zero offsets. Fresh instructions use positive zero.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A32, Condition32, coprocessor::{Op, assemble}, encode};
use varcha_core::{Operand::{Imm, Index, Reg}, State};

let i = assemble(A32, 0, Condition32::Ne, State::default(), Op::Mcr,
                 &[Index(14), Imm(2), Reg(3), Index(0x45), Imm(6)]).unwrap();
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [0xd5, 0x3e, 0x44, 0x1e]);
# }
```

The [independent comparison](tests/coprocessor.rs) reassembles 4,674 A32 and 4,418 T32 examples per byte order with LLVM MC. It covers both offset signs, every option value and opcode selector ranges on fixed registers. It also checks rejected register combinations, cross-profile selection, edits and movement. A matching encoding does not establish that the addressed system operation exists.

## AArch32 prefetch hints and PC arithmetic

The [prefetch module](src/arm32/prefetch.rs) supports PLD, PLDW and PLI on A32, Thumb A-profile and [Thumb M-profile Mainline](https://documentation-service.arm.com/static/60e6f8573d73a34b640e0cee#page=754) (C2.4.139–143). These profiles require no new option. A32 hints are unconditional. Thumb allows IT predicates and rejects VPT. Use `Op { hint, address }.assemble(profile, ip)` or `assemble_thumb(profile, ip, state)` for a Thumb IT member. The instruction's address is a zero-width memory operand without read, write or writeback effects. `prefetch::info` reports the operation, the register read mask (PC is bit 15) and any encoded negative zero. A hint makes no guarantee about cache behavior or architectural memory accesses.

| Hint operand | Encoding and editing rules |
|---|---|
| `Address::Immediate` | R0–R14 plus a signed displacement. A32 accepts −4095 through +4095. Thumb accepts −255 through +4095. Both signs share a form key. Newly assembled zero is positive. Decoded negative zero retains its sign. |
| `Address::Literal` | PLD or PLI with an absolute 32-bit target. The signed distance of up to 4095 bytes is measured from PC+8 in A32 or aligned PC+4 in Thumb, modulo 2³². A Thumb PC base selects the literal before other offset fields are interpreted. PLDW with PC fails the fixed-bit check for [PLD literal](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/pld_l.html), even where LLVM accepts a spelling. |
| `Address::Register` | `INDEXED` distinguishes R0 from an absent index. The optional shift kind and amount occupy operands 1 and 2. A32 permits `SUBTRACT_INDEX` and every immediate [shift or rotate](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/pld_r.html). ROR with count zero denotes RRX and reads carry. Thumb accepts positive LSL by 0–3. The index cannot be PC or, on M-profile, SP. A32 PLD and PLI can use PC as the base, in which case relocation requires runtime knowledge and returns `Error::Context`. |

For example, little-endian A32 `60 f0 52 f7` is `pld [r2, -r0, rrx]` (key `0xf750f000`, GPR mask 5). Thumb `1f f8 20 f0` at 0x1002 is `pld [pc, #-32]` (key `0xf81ff000`, target 0x0fe4). The A-profile inventory has 10 A32 and 11 T32 records. A32 [PLI immediate and literal](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/pli_i.html) share the A1 diagram. Each execution state has eight normalized keys.

`adr32(profile, ip, condition, rd, target)` accepts R0–R14 and an absolute address representable by one rotated immediate added to or subtracted from PC+8. Use `thumb_imm::assemble` with `Op::Adr` for the wide Thumb form. [Arm's preferred spelling](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/adr.html) uses ADR except for an all-zero subtract payload. Explicit printing (`no_aliases`) uses ADD or SUB with PC, or ADDW or SUBW for wide Thumb. This reproduces the operations LLVM disassembles for the A32 inventory words `92 24 4f 92` and `92 24 8f 92`. Exact encoding preserves redundant A32 rotations. Fresh assembly can choose a shorter rotation for the same value.

Run `cargo test -p varcha-arm --features asm,format,info,relocate --test prefetch --test prefetch_inventory -- --include-ignored --nocapture`. The [LLVM MC 21.1.0 comparison](tests/prefetch_inventory.rs) checks assembly, canonical operand text, exact encoding, typed construction and reassembly for 4,556 A32, 519 Thumb A-profile and 459 Thumb Mainline hints in each byte order. LLVM needs `+mp` to assemble PLDW on Mainline. Additional comparisons cover 504 complete single-slot IT groups across the two Thumb profiles and both byte orders, plus 20 explicit PC arithmetic examples. [Internal checks](tests/prefetch.rs) cover 199,680 immediate hint encodings and 32,768 ADR payloads including collisions at the Thumb PC base, wraparound and redundant rotations.

## A32 and Thumb integer instructions

The [A32 encoding index](https://mikhailarkhipov.github.io/ARM-doc/A32/a32_encindex.html) and [Thumb encoding index](https://mikhailarkhipov.github.io/ARM-doc/A32/t32_encindex.html) give the encoding families. The profiles accept common Armv8-A integer operations, including divide. They do not model per-core optional features, every deprecated SP or PC combination or each M-profile revision.

| Family | Coverage |
|---|---|
| A32 data processing | All 16 classic ALU opcodes, rotated literals, immediate and register-controlled shifts, ADR, MOVW and MOVT |
| A32 integer | MUL, MLA, MLS, UMAAL, signed and unsigned long multiply and accumulate, SDIV, UDIV, CLZ, RBIT, byte reversals, SBFX, UBFX, BFI, BFC, byte and halfword extensions with optional rotation and addition |
| A32 transfers | Word, byte, halfword, signed and doubleword loads and corresponding stores, literals, register offsets with optional shift, pre- and post-indexing, four LDM/STM modes including User registers and exception return, stack aliases, RFE/SRS and unprivileged loads and stores |
| Narrow Thumb | Low-register ALU and shifts, selected high-register forms, SP adjustment, ADR, register and SP-relative memory, extension and reversal, STM/LDM, PUSH/POP, CBZ/CBNZ, branches, IT, hints and traps |
| Wide Thumb | Shifted logical and arithmetic forms including register shifts, tests and aliases, MOVW/MOVT, multiply and divide, extend, reverse, CLZ, bitfields, B.W including conditional branches, BL/BLX, byte, halfword, signed and word transfers, LDM/STM, RFE/SRS, LDRD/STRD, unprivileged loads and stores, TBB/TBH |
| Both states | 36 parallel byte/halfword add, subtract and exchange forms, SEL, scalar QADD/QSUB/QDADD/QDSUB, PKHBT/PKHTB, SSAT/USAT and halfword variants, halfword and dual products, high-word multiply, USAD8/USADA8 and UDF |

All 1,099 A32 and 1,121 T32 AARCHMRS `2026-03_rel` build 751 instruction records match (`tools/check_aarchmrs.py`), covering predicated and wide Thumb immediate/shifted/media ALU, transfers, atomics and exclusives, VFP, Advanced SIMD, crypto and CRC32, Armv8-R, and Armv8.1-M Mainline/MVE/CDE. Architecturally CONSTRAINED UNPREDICTABLE encodings (such as PC writeback on halfword or signed loads, or register-shifted PC operands) and dynamic privilege or trap state remain excluded by design.

With `asm` enabled, `varcha_arm::select` and `varcha_arm::select_with` also accept A32 (`p.mode == 32`) and T32/Thumb-16 (`p.mode == 16`, including M-profile and R-profile presets) alongside A64, automatically enabling `varcha::arm::Assembler::emit` and `Assembler::literal`, C `va_arm_select`/`va_arm_select_with`, C++17 `varcha::arm::select`/`assembler::emit`, and Python `varcha.arm_select`/`ArmAssembler.instruction` with no C ABI changes. Conditional branches accept `cc: Some(0..=13)` or `"b.eq"`..`"b.le"` / `"beq"`..`"ble"` (including `hs`/`cs`, `lo`/`cc`, case-insensitive) when `cc` is `None`. Thumb supports optional `.n`/`.w` width suffixes and enforces NZCV fidelity outside `IT` blocks: non-flag-setting spellings (`add`, `sub`, `mov`, etc.) select a narrow Thumb-16 encoding only when it does not implicitly write NZCV, choosing wide T32 forms otherwise. `Addressing::PreIndex` and `Addressing::PostIndex` select base-updating transfers and writeback block/state forms; `Addressing::Index` returns `Error::Operand`.

`vfp::forms()` enumerates 240 selectors. Use `Op::example` with the requested profile to inspect operand shapes and availability, `Op::code` to obtain the execution-state-specific key and `vfp::assemble_thumb` to retain an incoming IT predicate. Named Thumb presets `t32-m-fp` and `t32-m-fp64` select the two Mainline profiles with FP. The separate `mve` and `dsp` options combine with these profiles.

### AArch32 media and DSP

The [media operations](src/media/forms.rs) have 115 A32 and 123 wide Thumb form keys. The extra eight Thumb keys identify register shifts with and without S. A32 shifts use the existing Operand2 representation. Narrow Thumb and classic A32 flag-setting products retain their original APIs.

Use `media::Op::of(&ins)` for the operation behind a form key, or `media::Op::named` with a lowercase mnemonic without condition or width suffixes. With `asm`, pass typed `media::Args` in assembly order. A non-AL predicate on Thumb builds one member requiring a preceding IT. Use `in_it` for the exact incoming state from a longer group. Move the complete group with `encode_group`.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A32, Condition32, Shift32, encode, media::{Args, Op, Q}};
let sat = Op::named("ssat").unwrap();
let args = Args::Saturate(1, 7, 2, Shift32::Asr, 32);
let i = sat.assemble(A32, 0, Condition32::Al, args).unwrap();
assert_eq!(i.effects.written, Q);
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [0x52, 0x10, 0xa6, 0xe6]);
# }
```

- Saturation operands carry the architectural width. SSAT/USAT keep the shift kind and amount in slots 3 and 4 even for the implicit LSL #0. [ASR #32](https://mikhailarkhipov.github.io/ARM-doc/A32/ssat.html) is A32-only for these operations because a zero ASR field selects the halfword form in Thumb. Packing uses only a shift amount in slot 3. PKHTB allows ASR #32 in both states. Extensions expose rotation in bits and bitfields expose low bit and width.
- `media::Q` is bit 4 of the compact status mask. Potential sticky Q updates read and write it. This conservative classification covers saturating scalar operations and selected overflow-reporting products, including [SMUAD but excluding SMUSD](https://documentation-service.arm.com/static/61efd5522b845d1c28eb3d77#page=144). `media::GE` occupies bits 5–8 in ascending byte order. Ordinary parallel operations such as [SADD16](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab#page=302) write GE, SEL reads GE, and halving or [packed saturating](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab#page=278) operations leave both masks alone. Predicate reads are additional. Long accumulates read and write both destination registers.
- A32 and Thumb A-profile assume Armv8-A including DSP. Thumb `M_PROFILE` models Mainline without optional DSP here. Its 33 base operations remain enabled and 90 DSP operations decode with `available = false` and fail checked assembly and encoding. `M_PROFILE | MVE` includes [the DSP extension](https://documentation-service.arm.com/static/606dac635e70d934bc69d71d#page=176). `M_PROFILE | DSP` selects DSP without MVE, as supported on a [Cortex-M33 with the DSP option](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Technical_Introduction_to_Cortex-M23_and_Cortex-M33.pdf#page=7). The named profiles are `t32-m`, `t32-dsp` and `t32-mve`. These forms reject PC and reject SP on M-profile. Distinct long-product destinations and matching duplicated reverse/CLZ source fields are required. UDF uses an unconditional 16-bit payload and trap flow.

The [reference check](tests/media_inventory.rs) uses LLVM MC 21.1.0, three register and immediate patterns and all 15 predicate choices where permitted. Each byte order has 5,133 A32, 5,493 Thumb A-profile, 1,443 Thumb Mainline, 5,493 Thumb Cortex-M33 with DSP and 5,493 Thumb Cortex-M55 cases plus 16,716 IT prefixes. All 46,110 emitted instructions reassemble to the same bytes. The little-endian A32, Thumb A-profile and Mainline triples also match LLVM disassembly text. The [offline checks](tests/media.rs) exercise status masks, reserved fields, both byte orders, edited operands and group movement. Run `cargo test -p varcha-arm --features asm,format,info,relocate --test media --test media_inventory -- --include-ignored --nocapture`.

The independent `tools/check_aarchmrs.py` inventory uses AARCHMRS 2026-03_rel build 751 with LLVM witnesses. All 88 A32 media records matched the saved inventory, including separate ASR and LSL records for SSAT and USAT. A witness per record does not cover every register combination, execution behavior or hardware revision.

### Construction and editing

With `asm` enabled, construct a predicated A32 operation using `A32Data`. The two optional registers follow the shape of the instruction. Tests omit `rd` and set flags. MOV and MVN omit `rn`. The example builds `andseq r1, r2, r3, ror r4` and changes its condition.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A32, A32Data, A32Op, A32Rhs, Condition32, Shift32, recondition};
let op = A32Data {
    op: A32Op::And,
    set_flags: true,
    rd: Some(1),
    rn: Some(2),
    rhs: A32Rhs::ByRegister(3, Shift32::Ror, 4),
};
let eq = op.assemble(A32, 0x1000, Condition32::Eq).unwrap();
let ge = recondition(&eq, Condition32::Ge).unwrap();
assert_ne!(eq.effects.read, ge.effects.read);
# }
```

`recondition` rebuilds the decoded effects and flow for an A32 predicate. After any manual operand edit, encode and decode again to refresh effects. The encoder checks all edited operands before writing. Absolute ADR and literal targets move relative to PC plus eight in A32 and aligned PC plus four in Thumb. A32 ADR can change between addition and subtraction when moved. CBZ and CBNZ only reach forward by an even displacement from 0 through 126 bytes from Thumb PC.

* A shifted operand appends a kind immediate (0 LSL, 1 LSR, 2 ASR, 3 ROR) and a count operand. Unshifted forms omit both. Counts are architectural, including LSR and ASR by 32. ROR with immediate zero denotes RRX and reads C. Register shifts that update C also read it since a zero count preserves carry. Narrow Thumb shifts expose their count directly. Flag-setting narrow operations suppress implicit writes inside IT, while explicit tests still write flags.
* `INDEXED` distinguishes a memory index of R0 from an absent index. `SUBTRACT_INDEX` subtracts the shifted register. Register lists use an immediate bit per architectural register. A writeback list operation marks its explicit base as written. Stack aliases use a single list operand and implicit SP. LDRD and STRD expose both registers followed by a 64-bit memory operand.
* Shifted MOV renders as a shift mnemonic. The instruction retains the base operation. A32 logical immediate carry is recorded in `set` or `cleared` for nonzero rotations, and stays unchanged at rotation zero.

### Register lists, return state and adjacent transfers

The [Armv8-A A32](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/a32_encindex.html) and [Thumb](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/t32_encindex.html) rules here use the December 2024 AArch32 ISA reference. `transfer::Op` supplies typed inputs with `asm`. Call `assemble(profile, ip, condition)` for A32 or `assemble_thumb(profile, ip, state)` for Thumb. The latter returns the instruction and next IT state.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_arm::{THUMB, transfer::{self, Address, ListOp, Op, Width}};
let push = Op::List {
    op: ListOp::Store,
    address: Address::DecrementBefore,
    base: 13,
    registers: 0x4003,
    writeback: true,
    width: Width::Auto,
};
let (i, _) = push.assemble_thumb(THUMB, 0x1000, Default::default())?;
let details = transfer::info(&i).unwrap();
assert_eq!((i.mnemonic, i.advance), ("push", 2));
assert_eq!((details.gpr_read, details.writeback), (0x6003, -12));
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

* `Width::Auto` selects a narrow list if possible. `Narrow` and `Wide` request an exact width. Wide Thumb LDM and STM require at least two registers. The single-register wide stack encodings use ordinary LDR or STR. Narrow LDM suppresses writeback when the base is loaded. On narrow STM and A32 STM with writeback, an overlapping base above the lowest register stores an architecturally UNKNOWN word. The `unknown_store` mask identifies that word. Empty lists, PC bases and constrained writeback overlaps on wide Thumb or A32 loads are rejected.
* `transfer::info` reports byte count, signed first-address offset and signed base update for register lists, RFE and SRS. Register n uses bit n. Current-mode masks include the implicit stack pointer of PUSH and POP. The [User-bank LDM](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/ldm_u.html) and [STM](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/stm_u.html) use a current-mode base and separate User-register masks. The two banks can share physical registers. These forms require S=1 and W=0, carry `USER_BANK` and print a trailing caret. STM can store the architectural PC value. Moving such a store is rejected.
* [LDM with exception return](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/ldm_e.html) loads PC and restores CPSR from SPSR. [RFE](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/rfe.html) restores both from memory. Both set `EXCEPTION_RETURN`, mark NZCV written and report return flow. [SRS](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/srs.html) stores LR and SPSR using the indicated mode's SP. It sets `BANKED_SP` and identifies that mode through `banked_sp`. RFE and SRS are unconditional in A32. Thumb RFE and other PC writes must end an IT block. A32 supports all four address orders, Thumb only IA and DB. M-profile RFE and SRS and unassigned or Hyp destination modes on SRS decode as unavailable. Current privilege, security state, illegal exception returns and system traps are outside the profile.
* `Op::Pair` uses byte offsets. Thumb supports independent registers, offset, pre-indexed and post-indexed forms, and multiples of four through ±1,020 bytes. A32 requires an even/odd pair, with register or immediate offsets through ±255 bytes. `PairLiteral` takes an absolute address. A decoded negative zero survives re-encoding with its source bytes. Fresh construction uses positive zero. LDRT, LDRBT, LDRHT, LDRSBT, LDRSHT, STRT, STRBT and STRHT carry `UNPRIVILEGED`. A32 has post-indexed immediate or register offsets, Thumb has an unsigned byte offset without writeback.
* [TBB and TBH](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/tbb.html) report indirect flow. `transfer::table_target(&i, entry)` resolves the address from an unsigned byte or halfword supplied by the caller. The target is Thumb PC plus twice the entry, wrapping to 32 bits. Repositioning the instruction alone or in an IT group is rejected because table entries can depend on the old address.
* C uses `va_arm_transfer_query` and `va_arm_table_target` on the original instruction. C++ and Python expose `arm_transfer_info` and `arm_table_target`. An absent banked SP is UINT8_MAX in C and C++, and None in Python. Python revalidates edits before querying. Changing encoding class, register bank or writeback policy requires constructing the new form.

The [transfer tests](tests/transfer.rs) sweep all 65,536 register lists at R3 for five encodings. Of 327,680 candidates, 167,905 decoded and re-encoded. This is an internal field test. The [independent comparison](tests/transfer_inventory.rs) uses LLVM MC 21.1.0 to disassemble and reassemble 1,366 A32, 5,834 Thumb A-profile and 5,714 Thumb Armv8-M Mainline samples, plus 1,232 IT prefixes. It reassembles the same inputs for the three big-endian triples. These samples cover 74, 38 and 30 distinct form codes respectively, including previously supported forms. The Thumb sweeps include every encoded immediate on the eight unprivileged operations and every nonduplicate signed doubleword offset for both directions and all three index modes. The comparison excludes negative zero, PC-relative literals and runtime execution.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test transfer --test transfer_inventory -- --include-ignored --nocapture
```

### A32 and Thumb checks

Where permitted, PC can supply the input to an A32 arithmetic operation or the base of an indexed transfer. A PC read as data or as a base with a register offset depends on the instruction address. Moving it returns `Context`, including inside an IT group. An immediate PC-relative address with a known target can be rebased within reach. These tests cover both instruction byte orders. See the [immediate shift](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/and_r.html), [register-controlled shift](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/and_rr.html) and [LDR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/ldr_r.html) operand rules.

[Fixed examples](tests/a32.rs) cover 47 A32 and 29 Thumb instructions assembled with LLVM MC 21.1.0, checked again with big-endian word or halfword order. They also check predicate state, writeback, carry, invalid combinations, edited operands and relocation. The [A-profile inventory](tests/a32_inventory.rs) accepts and exactly re-encodes 58,277 of the 59,392 short candidates at a word-aligned address, with 84 form codes and 63 base mnemonics. The [Thumb halfword atlas](THUMB16.md) covers all 65,536 prefixes, including the 6,144 wide starts, across A-profile, Armv8-M Baseline and Armv8.1-M Mainline. It documents checked construction and the independent LLVM comparison.

With `llvm-mc` on PATH the optional inventory also reassembles Varcha's text and compares bytes. LLVM MC 21.1.0 matched 10,080 A32 shifted operations across all ordinary predicates, 480 A32 transfers, 560 wide Thumb shifted operations and 38,400 narrow Thumb operations including all HLT immediates. The 49,520 checks cover selected operand combinations and do not establish complete ISA coverage or runtime behavior.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test a32_inventory -- --include-ignored --nocapture
```

## Crypto and checksums

These features are opt-in. The A64 selectors follow the [Advanced SIMD instruction index](https://www.scs.stanford.edu/~zyedidia/arm64/fpsimdindex.html), including [PMULL and PMULL2](https://www.scs.stanford.edu/~zyedidia/arm64/pmull_advsimd.html). The AArch32 encodings follow the Armv8-A A32 and T32 tables for [AESE](https://mikhailarkhipov.github.io/ARM-doc/A32/aese.html), [CRC32](https://mikhailarkhipov.github.io/ARM-doc/A32/crc32.html) and related instructions. M-profile Thumb excludes these options.

| Option | A64 | A32 and Thumb |
|---|---|---|
| `AES` | AESE, AESD, AESMC, AESIMC | Same four with Q operands |
| `PMULL` | PMULL and PMULL2 on 64-bit inputs | VMULL.P64 |
| `SHA1` | SHA1C, SHA1M, SHA1P, SHA1H, SHA1SU0, SHA1SU1 | All six |
| `SHA256` | SHA256H, SHA256H2, SHA256SU0, SHA256SU1 | All four |
| `SHA512` | SHA512H, SHA512H2, SHA512SU0, SHA512SU1 | — |
| `SHA3` | EOR3, BCAX, RAX1, XAR | — |
| `SM3` | SM3SS1, SM3TT1A/B, SM3TT2A/B, SM3PARTW1/2 | — |
| `SM4` | SM4E, SM4EKEY | — |
| `CRC32` | CRC32 and CRC32C with B, H, W and X inputs | B, H and W inputs |

`CRYPTO` combines AES, PMULL, SHA1 and SHA256. `CRYPTO_EXT` adds SHA512, SHA3, SM3 and SM4. CRC32 is a separate integer option, usable even with `NO_FP`. The polynomial byte multiply remains part of base A64 SIMD. Recognized A64 vector crypto and [CRC32 operations](A64-PROFILES.md#crc32-correction) retain their operands and effects with `available = false` if the required option is missing. Checked assembly and encoding then return `Error::Profile`. Use `crypto::operation` to identify a decoded selector and `crypto::assemble` to construct it. `crypto::q32` names AArch32 Q0–Q15 with IDs 160–175. VMULL.P64 also takes two D registers using `FpView::D`. The Thumb crypto and CRC forms reject active IT state.

## Operand and movement rules

The facade widens standalone Thumb B and conditional B to B.W when needed. `BranchPolicy::Direct` can extend A64 [B.cond](https://www.scs.stanford.edu/~zyedidia/arm64/b_cond.html), CBZ/CBNZ and [TBZ/TBNZ](https://www.scs.stanford.edu/~zyedidia/arm64/tbz.html), plus Thumb conditional B.W and CBZ/CBNZ. An inverted test skips a B or B.W. The original operands and status inputs survive. AL and NV have no inverse. Neither IT nor VPST permits expansion inside the group. The last transfer must still fit a signed 26-bit word displacement on A64 or a signed 24-bit halfword displacement from PC on Thumb.

The [layout tests](../../crates/disasm/tests/arm_layout.rs) check both range endpoints, movement across blocks, invalid alignment, predicate groups and every A64 bit number and register. With LLVM MC 21.1.0, [independent assembly](../../crates/disasm/tests/arm_layout/llvm.rs) checked all 4,238 A64 pairs and 180 Thumb examples across A and M profiles in both byte orders. To reproduce, run `cargo test --frozen -p varcha --features arm,layout --test arm_layout -- --include-ignored`.

See [A32 branches and Thumb predicate blocks](PREDICATION.md) for all six A32 branch selectors, checked wide Thumb branch construction, IT and VPST mask tables, mutable predicate state, complete group relocation and independent comparisons.

Form codes identify fixed instruction bits within a profile. IT uses 0xbf01 to distinguish it from NOP. The condition helper reads the predicate, and vector_then identifies the active Then or Else arm of a VPT or VPST group. Flags use N=8, Z=4, C=2 and V=1. Operand read and write masks describe the operation when executed. WRITEBACK marks a base update, POST_INDEX the address mode, LINK the return address update and INTERWORK an execution-state transition.

A64 register IDs 0–30 represent W registers and 32–62 represent X registers. WZR, XZR, SP and WSP have distinct constants. SVE interleaved structure operands contain the first Z register (96–127), group count, governing predicate register (128–135) and an address. A32 and Thumb use register numbers 0–15 and MVE Q registers 160–167.

A64 logical immediates expose the expanded 32-bit or 64-bit mask as operand 2. Encoding preserves ignored rotation bits for an unchanged mask. A new mask must consist of a rotated run of ones repeated at a power-of-two interval. The bitfield forms expose immr and imms as operands 2 and 3. Formatting selects aliases such as TST, MOV, LSL, UBFX, BFC, SXTW and ROR while the instruction retains its base mnemonic and original operands.

Use the returned state for the next sequential decode. Retrying after a short input retains the original state. A seek outside the group starts with default state. Preserve an IT, VPT or VPST group with encode_group, which validates the complete ordered sequence into scratch space before committing. A single predicated member cannot move independently. Literal memory operands use absolute targets. A32 logical-immediate edits retain the rotation class because it can affect carry.

With asm enabled, branch(A64, 0x1000, 0x2000, true) constructs a BL. The page_address constructor takes a profile, instruction address, X register number and full destination and returns an explicit ADRP plus ADD pair. Retarget such a pair together. The [A64 page association guide](PAGE_PAIRS.md) shows how to bind an ADRP and its ADD or unsigned-offset transfer to one label, absolute address or relocated source with a signed byte addend. The library never infers a pairing between arbitrary instructions. Unreachable targets return Range. Only the [explicit A64 branch policies](VENEERS.md) permit a long transfer through X16 or X17. These instruction-only veneers use no literal pools.

Run cargo test -p varcha-arm --features asm,format,info,relocate. Examples in tests/native.rs and tests/masks.rs use Arm instruction bytes checked with LLVM MC 21.1.0, including SVE and MVE. Deterministic word sweeps check internal decode and encode agreement separately. The mask tests enumerate every N, immr and imms combination at both register widths.
