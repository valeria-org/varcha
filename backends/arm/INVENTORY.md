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

The optional `--llvm23-bin` argument works in both commands. For A64, LLVM MC 21.1.0 alone leaves 58 records without a witness. The second pass uses LLVM 23.1.5 `llc` and `llvm-objdump` on the 650 distinct words for those records. It verifies all 493 recognized words by reassembling the disassembled text, checking the mnemonic and comparing every byte. All 58 records have at least one such word. When both passes run, `--details` lists each A64 record once using the combined evidence.

Every A64 `Instruction.Instruction` node counts once. Children describe aliases and are counted separately. The runner tries twelve deterministic register and immediate patterns in the variable fields of each bit diagram. The immediate MSR probe also tries an assigned PAN field. The runner supplies each word separately to LLVM and discards warnings, byte changes and unrelated mnemonics. The accepted spellings for a node include its named aliases.

A **match** requires one little-endian word for which LLVM reports the corresponding operation, Varcha consumes the complete input, the selected profile enables the instruction, the leading mnemonic matches LLVM, and Varcha encodes back to identical bytes. The comparison selects the supported A64 architecture options with LLVM `+all`. Apple-specific spaces and optional disabled register banks have separate checks.

| Execution state | Records | Aliases | Distinct probes | Matched | Decode miss | Spelling difference | No LLVM witness |
|---|---:|---:|---:|---:|---:|---:|---:|
| A64 with LLVM 21 | 4,349 | 292 | 51,085 | 4,291 | 0 | 0 | 58 |
| A64 with LLVM 21 and 23 | 4,349 | 292 | 51,085 | 4,349 | 0 | 0 | 0 |

A digest of each ordered list of names and results detects regressions even when the totals stay the same. The check also tracks unavailable instructions and encoding mismatches. Neither is currently the best result for any record. A single correct example can exclude a record from those totals even if another example fails.

## Interpreting the gaps

- A decode miss means every LLVM witness tried for the record returned a Varcha error. The detailed output includes an example and its error class. An absent witness may mean a field constraint prevented a useful probe or LLVM lacked that feature.
- A spelling difference means no tested spelling matched. Mnemonics are compared up to the first dot. The comparison does not establish operand text, element types, predicate semantics or feature equivalence.
- The check does not evaluate ASL conditions. A witness might also satisfy another record with the same spelling. A match cannot establish complete form coverage, valid and reserved bit combinations, aliases, effects or runtime behavior. The [family ledgers](../../coverage/arm.psv) track stronger tests separately.
- The combined A64 check matches 44 of 44 immediate data-processing, 151 of 151 register data-processing, 1,011 of 1,011 load/store and 133 of 133 control records. The vector groups have matches on 843 of 843 SIMD, 1,328 of 1,328 SVE and 838 of 838 SME records. The reserved group contributes UDF.
- LLVM 23 adds 33 matches across SETGO, LSCP, TIndex, hints, half-precision SIMD and SME LUTI6, plus witnesses for 25 additional SVE records. The two rows overlap. The combined check has one or more matching examples for all 4,349 records, with 292 aliases counted separately. The [A64 alias](A64-ALIASES.md) and [system operation](SYSTEM_OPS.md) checks examine the 269 and 23 alias children respectively. A [register comparison](SYSTEM_REGISTERS.md) separately covers MRS, MSR, MRRS and MSRR.

## All corroborated words

`--all-words` requires both LLVM versions. It checks every distinct input for which an independent spelling agrees with a candidate record or one of its aliases. A word can occur under several records. It counts once per execution state. Each diagnostic in `--details` uses the first corroborating record. The test pins the classifications by word as well as the totals.

| State | Distinct inputs | Preferred | Explicit only | Unavailable | Invalid | Context | Unsupported |
|---|---:|---:|---:|---:|---:|---:|---:|
| A64 | 46,379 | 46,180 | 13 | 186 | 0 | 0 | 0 |

Of 46,379 inputs, 46,193 pass the mnemonic test with exact replay and identical checked encoding. The other 186 decode, print and replay with availability clear. Each has a [reviewed justification](#reviewed-unavailable-inputs). No input returns an error. None of the enabled results differ in both printed spellings or fail either byte check. A disassembler can print a reserved or constrained encoding, so agreement with LLVM alone cannot establish legality.

Ten of the 186 occupy [MSR immediate](https://arm.jonpalmisc.com/latest_aarch64/msr_imm) space with unallocated op1 and op2 combinations. They previously returned `Unsupported`. The [complete selector check](A64-PROFILES.md#pstate-selectors) lists all ten by op1, op2 and CRm. A [separate probe](A64-PROFILES.md#should-be-fields) covers noncanonical SB, high multiply and scalar compare encodings outside the canonical bit diagrams sampled here.

### Reviewed unavailable inputs

The [unavailable ledger](UNAVAILABLE.psv) lists all 186 words with their Arm record, class, Arm constraint and LLVM listing. The [ledger test](tests/unavailable.rs) recomputes each class from the record name and raw register fields without reading Varcha's operands. It then requires the decoded instruction to agree, keep its bytes, print the LLVM text exactly and refuse checked encoding and `exact` even after a caller sets `available`. For each constrained word it finds a legal neighbor with the same form ID by changing only register fields. That neighbor decodes as available and re-encodes exactly, so the register constraint alone clears availability. No input depends on a feature outside the broad profile.

| Class | Words | Arm rule | Justification |
|---|---:|---|---|
| Writeback overlap | 68 | `Unpredictable_WBOVERLAPLD` or `Unpredictable_WBOVERLAPST` | Pre- or post-indexed transfer whose base equals a transfer register other than 31. Covers LDRSB, LDRSH, LDRSW, STR, STRB, STRH, LDAPR and STLR writeback, LDIAPP and STILP. |
| Exclusive status overlap | 60 | `Unpredictable_DATAOVERLAP` or `Unpredictable_BASEOVERLAP` | The STXR, STLXR, STTXR, STLTXR, STXP or STLXP status register equals a data register or a non-SP base. |
| 128-bit atomic pair overlap | 36 | `Unpredictable_LSE128OVERLAP` | LDCLRP, LDSETP, SWPP and the RCW pair forms with Rt equal to Rt2. |
| Repeated pair destination | 12 | `Unpredictable_LDPOVERLAP` | LDIAPP, LDAP and LDAPP load the same register twice. Takes precedence over a writeback overlap. |
| Unallocated PSTATE selector | 10 | UNDEFINED | MSR (immediate) with an op1, op2 and CRm combination absent from Arm's `<pstatefield>` grammar. The operation pseudocode ends in UNDEFINED. Varcha keeps the word as `system::UNALLOCATED_PSTATE` with `Flow::Trap` and LLVM's generic `msr s0_<op1>_c4_c<CRm>_<op2>, xzr` spelling. |

The 176 constrained words are CONSTRAINED UNPREDICTABLE. Varcha reports their nominal operation and `load::effects` marks them constrained. The pinned AARCHMRS JSON release omits the operation pseudocode; the separate Arm `2026-03` A64 ISA XML release (`ISA_A64_xml_A_profile_FAT-2026-03`) supplies the ASL operation pseudocode used to settle Gate B2 effects in [EFFECTS.md](EFFECTS.md). The constraint names come from the Arm Architecture Reference Manual. The machine check covers the register condition that triggers each constraint.

### Offline reproduction

LLVM MC 21.1.0 alone corroborates 45,886 of the 46,379 inputs. The other 493 need LLVM 23.1.5, which reassembled each listing exactly in the pinned run. [The recorded spellings](tests/a64_inventory/llvm23.psv) let [the reproduction script](tests/a64_inventory/inventory.py) rebuild the same ordered inventory with only the pinned AARCHMRS file and LLVM MC 21.1.0. The script pins the order with a digest. Pass `--llvm23-bin` to repeat the live LLVM 23 check instead. The ledger test and the constructor audit use this path when `VARCHA_LLVM_ARM23` is unset.

```sh
export VARCHA_AARCHMRS=/path/to/Instructions.json
cargo test --frozen -p varcha-arm --all-features --test unavailable -- --include-ignored
cargo test --frozen -p varcha-arm --all-features --test typed_inventory -- --ignored typed_assembly
```

### Constrained operands in the two inventories

The [independent overlap check](tests/a64_inventory/overlaps.py) intersects the corroborated inputs above with the [LLVM 23 profile witnesses](A64-PROFILES.md#constrained-transfers). It classifies LLVM's operand spellings before running Varcha and checks the corresponding register fields in the Arm diagrams.

| Primary constraint | Among 46,379 corroborated inputs | Among 22,167 profile witnesses |
|---|---:|---:|
| Writeback base overlaps a transfer register | 68 | 144 |
| Repeated integer load destinations | 12 | 81 |
| Exclusive-store status overlaps an input | 60 | 60 |
| Repeated atomic update operands | 36 | 36 |
| Repeated SIMD load destinations | 0 | 36 |
| Authenticated load writes back to its destination | 0 | 6 |
| **Assigned, constrained** | **176** | **363** |

Repeated destinations take precedence when a pair also has writeback overlap. Both apply to two of the twelve repeated integer pairs in the first column and 22 of 81 in the second. [LDIAPP](https://www.scs.stanford.edu/~zyedidia/arm64/ldiapp.html) illustrates both rules. For [STXP](https://www.scs.stanford.edu/~zyedidia/arm64/stxp.html), the status register can conflict with either source or a non-SP base. [LDCLRP](https://www.scs.stanford.edu/~zyedidia/arm64/ldclrp.html) and [RCWCLRP](https://www.scs.stanford.edu/~zyedidia/arm64/rcwclrp.html) constrain equal operands. Setting either atomic data register to 31 instead produces 72 unallocated controls across 36 forms. Both LLVM versions reject these controls and both Varcha readers return `Invalid`.

LLVM MC 21.1.0 disassembles 172 of the 363 originals without a warning. Four LDAP and LDAPP inputs need LLVM 23.1.5. The other 187 draw a warning from MC 21 and do not enter the broad inventory. LLVM 23 assembles 156 of the original spellings and diagnoses the other 207 as unpredictable. These differing diagnostics explain why a successful assembly alone cannot establish availability.

The check changes only conflicting register fields to produce 363 distinct legal controls. LLVM 23 reassembles every control exactly. MC 21 recognizes 359 and lacks the same four LDAP and LDAPP controls. The [Rust comparison](tests/typed_inventory.rs) checks full and compact reads, nominal overlap metadata, address queries, checked encoding and byte-free assembly. It verifies that toggling `available` cannot authorize a conflicting address or emission. Authenticated loads remain outside the address API. No check selects a processor-specific outcome for a constrained instruction.

Run with `VARCHA_AARCHMRS` pointing to the pinned JSON, `VARCHA_LLVM_ARM23` pointing to `llc` next to `llvm-objdump`, and `llvm-mc` 21.1.0 on PATH.

```sh
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test typed_inventory -- --ignored
```

## What still needs verification

The 4,349 record matches establish at least one independently named and re-encodable witness per record. The all-words total covers sampled fields. Neither count establishes every reserved selector, admissible operand combination or alias preference. Continue tracking new independently corroborated exceptions separately from unallocated words and constrained forms.

The [typed inventory](TYPED.md) checks register and memory metadata presence on the 46,193 enabled words. Every one of the 45,805 instructions with explicit register slots has a family query. Sixteen words have unmarked WZR or XZR slots. Three more encode [FCSEL](SCALAR-FP.md#interpreting-dependencies) with NV. They select Vn unconditionally, so the Vm slot is unused. All 15,664 with memory operands have a matching family query. These groups overlap. Presence does not establish direction, register selection or execution behavior.

The [shared scalar and fixed-width FP control query](FP-CONTROLS.md) covers 6,079 of the enabled inputs. All 6,079 have explicit cumulative exception masks, including 48 inputs across the four FP16 FDOT and FMMLA records. These 48 use Arm's operation pseudocode with guest checks of the component arithmetic only. The counts include instructions such as FMOV and LUTI for which the known mask is zero. This scope excludes scalable vectors, SME and memory operations. The independent family tests cover selected values and controls. They do not prove complete effects, trap handling or behavior on physical processors.
