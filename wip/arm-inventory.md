# Historical A-profile inventory with disabled modes

Archived at the split of the native release scope. Links are relative to the original location in backends/arm.

# Independent Arm A-profile inventory

The [inventory check](../../tools/check_aarchmrs.py) reads `Instructions.json` from the [Arm A-profile architecture downloads](https://developer.arm.com/Architectures/A-Profile%20Architecture#Downloads). The exact input is AARCHMRS `2026-03_rel`, build 751, schema 2.8, architecture `vFATAp1-A`. The SHA-256 after converting CRLF to LF is `d4664a2ee00f684dcedee32e30b9891bc8fd962a03ca25d2498dd307a704cbe6`. The file identifies Arm Limited or its affiliates as copyright holders and the BSD 3-clause license. It stays external. No build consumes Arm data, a reference decoder or generated instruction tables.

The [SVE and SME feature comparison](SVE-SHARING.md) uses the same source to check 1,004 records across five profiles. It tests both enabled and disabled cases independently of the broad `+all` inventory.

The [wider SVE and SME comparison](SCALABLE-PROFILES.md) checks the remaining 1,161 records after the simple cases and FEXPA. It covers 37 feature configurations.

The [remaining A64 profile comparison](A64-PROFILES.md) checks 2,183 records across 64 configurations outside SVE and SME. It separates feature restrictions from the constrained transfer and generic system-register cases.

## Reproduce the comparison

Use an installed matching Varcha wheel and LLVM MC 21.1.0 on PATH. The optional `--aarchmrs` argument to [SDK validation](../../tools/package_windows.py) runs the same check in the isolated consumer.

```sh
python tools/check_aarchmrs.py /path/to/Instructions.json --details --all-words --llvm23-bin /path/to/llvm23/bin
```

The optional `--llvm23-bin` argument works in both commands. For A64, LLVM MC 21.1.0 alone leaves 58 records without a witness. The second pass uses LLVM 23.1.5 `llc` and `llvm-objdump` on the 650 distinct words for those records. It verifies all 493 recognized words by reassembling the disassembled text, checking the mnemonic and comparing every byte. All 58 records have at least one such word. The second pass also checks the Thumb ESB record using `.inst.w` and the Thumb Armv8.9-A target. When both passes run, `--details` lists each record once using the combined evidence.

Every `Instruction.Instruction` node counts once. Children describe aliases and are counted separately. The runner tries twelve deterministic register and immediate patterns in the variable fields of each bit diagram. A thirteenth pattern for selected AArch32 records supplies an in-range VCVT fraction, even SHA registers, a CPS mask or the LR source required by SUBS PC. The A64 immediate MSR probe also tries an assigned PAN field. The checker interprets the B/T suffix on BF16 VFMA and BFMLAL and the optional IA on RFE and SRS. It supplies each word separately to LLVM and discards warnings, byte changes and unrelated mnemonics. The accepted spellings for a node include its named aliases and applicable AArch32 condition and flag suffixes. Thumb probes use instruction halfword order. LLVM receives padding after IT instructions so a preceding IT block cannot change a later sample.

A **match** requires one little-endian word for which LLVM reports the corresponding operation, Varcha consumes the complete input, the selected profile enables the instruction, the leading mnemonic matches LLVM, and Varcha encodes back to identical bytes. Profiles use `a32-crypto` and `t32-crypto` plus FP16, BF16, JSCVT, RDM, DOTPROD, I8MM, FCMA and FHM with LLVM Armv8.9-A, and the supported A64 architecture options with LLVM `+all`. Apple-specific spaces, M-profile and optional disabled register banks have separate checks.

| Execution state | Records | Aliases | Distinct probes | Matched | Decode miss | Spelling difference | No LLVM witness |
|---|---:|---:|---:|---:|---:|---:|---:|
| A32 | 1,099 | 95 | 12,830 | 1,099 | 0 | 0 | 0 |
| T32 with LLVM 21 | 1,121 | 224 | 12,928 | 1,120 | 0 | 0 | 1 |
| T32 with LLVM 21 and 23 | 1,121 | 224 | 12,928 | 1,121 | 0 | 0 | 0 |
| A64 with LLVM 21 | 4,349 | 292 | 51,085 | 4,291 | 0 | 0 | 58 |
| A64 with LLVM 21 and 23 | 4,349 | 292 | 51,085 | 4,349 | 0 | 0 | 0 |

A digest of each ordered list of names and results detects regressions even when the totals stay the same. The check also tracks unavailable instructions and encoding mismatches. Neither is currently the best result for any record. A single correct example can exclude a record from those totals even if another example fails.

## Interpreting the gaps

- A decode miss means every LLVM witness tried for the record returned a Varcha error. The detailed output includes an example and its error class. An absent witness may mean a field constraint prevented a useful probe or LLVM lacked that feature.
- For A32 ADR the runner also compares Varcha's explicit ADD or SUB with PC, using the printer with aliases disabled. A spelling difference means no tested spelling matched. Mnemonics are compared up to the first dot. The comparison does not establish operand text, element types, predicate semantics or feature equivalence.
- The check does not evaluate ASL conditions. A witness might also satisfy another record with the same spelling. A match cannot establish complete form coverage, valid and reserved bit combinations, aliases, effects or runtime behavior. The [family ledgers](../../coverage/arm.psv) track stronger tests separately.
- A32 media has a match on all 88 records in that group. Scalar floating-point and transfers add 187 matched records in each state. Advanced SIMD data processing adds 321 matched records in each state. Structure transfers supply 132 more records in each state. The Thumb immediate comparison adds 38 records. Prefetch hints contribute 21 records across both states and CP14/CP15 transfers contribute 26. Status transfers account for another nine records. LLVM 21 assembles Thumb ESB but warns during disassembly of `af f3 10 80`. LLVM 23 independently disassembles the two halfwords as `esb.w` and rebuilds the same bytes without a warning. The combined check accepts this witness.
- The combined A64 check matches 44 of 44 immediate data-processing, 151 of 151 register data-processing, 1,011 of 1,011 load/store and 133 of 133 control records. The vector groups have matches on 843 of 843 SIMD, 1,328 of 1,328 SVE and 838 of 838 SME records. The reserved group contributes UDF.
- LLVM 23 adds 33 matches across SETGO, LSCP, TIndex, hints, half-precision SIMD and SME LUTI6, plus witnesses for 25 additional SVE records. The two rows per execution state overlap. The combined check has one or more matching examples for all 6,569 records, with 611 aliases counted separately. The [A32 and T32](ALIASES32.md), [A64](A64-ALIASES.md) and [system operation](SYSTEM_OPS.md) checks examine the 319, 269 and 23 alias children respectively. A [register comparison](SYSTEM_REGISTERS.md) separately covers MRS, MSR, MRRS and MSRR.

## All corroborated words

`--all-words` requires both LLVM versions. It checks every distinct input for which an independent spelling agrees with a candidate record or one of its aliases. A word can occur under several records. It counts once per execution state. Each diagnostic in `--details` uses the first corroborating record. The test pins the classifications by word as well as the totals.

| State | Distinct inputs | Preferred | Explicit only | Unavailable | Invalid | Context | Unsupported |
|---|---:|---:|---:|---:|---:|---:|---:|
| A32 | 9,242 | 8,912 | 24 | 78 | 170 | 3 | 55 |
| T32 | 9,750 | 9,487 | 3 | 119 | 128 | 0 | 13 |
| A64 | 46,379 | 46,180 | 13 | 176 | 0 | 0 | 10 |

Of 65,371 inputs, 64,619 pass the mnemonic test with exact replay and identical checked encoding. Another 373 replay as unavailable. The remaining 379 return an error. None of the enabled results differ in both printed spellings or fail either byte check. A disassembler can print a reserved or constrained encoding, so agreement with LLVM alone cannot establish legality.

* The 176 unavailable A64 inputs include writeback overlaps, repeated destinations and invalid register pairs. The ten unsupported inputs occupy [MSR immediate](https://arm.jonpalmisc.com/latest_aarch64/msr_imm) space with unallocated op1 and op2 combinations. A generic system-register spelling in LLVM does not assign a PSTATE operation to these words. The [complete selector check](A64-PROFILES.md#pstate-selectors) lists all ten by op1, op2 and CRm. The inventory pins the exact words and requires `MSR_SI_pstate` as their source. A [separate probe](A64-PROFILES.md#should-be-fields) covers noncanonical SB, high multiply and scalar compare encodings outside the canonical bit diagrams sampled here.
* The [A-profile T32 BX PC](https://documentation-service.arm.com/static/6762baf227eda361ad4e0735#page=81) witness `78 47` is word-aligned here. [Alignment tests](tests/thumb16.rs) reject the same halfword two bytes later and disallow moving the PC-dependent instruction. Both M-profile variants reject the PC operand.
* The 68 unsupported AArch32 inputs include PC in [register-controlled shifts](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/and_rr.html) or [writeback addressing](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/str_i.html), restricted high-register [ADD](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/add_r.html) and [CMP](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/cmp_r.html) combinations, [VMRS](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vmrs.html) and [VMSR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vmsr.html) selectors 9 and 10, and [half-precision fixed-point conversions](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vcvt_xs.html) with a fraction outside the element width.
* Three conditional A32 [VJCVT](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vjcvt.html) inputs return `Context`. Three conditional [CSDB](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/csdb.html) inputs count as invalid. Both instructions require AL. Other invalid cases include equal result registers, prohibited PC operands, empty lists and out-of-range [VCVT](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vcvt_xv.html) fractions. Unavailable examples include exclusive and ordered transfers and SRS. The [T32 transfer checks](THUMB_MEM.md) retain 32 single-register writeback overlaps, eight constrained pair transfers and five LDR-to-PC literals with unaligned addresses. All 45 permit exact replay and reject checked emission.

This sweep samples the input space and records the differences. It does not adjudicate every rejected operand, verify complete effects or exhaustively test the aliases.
