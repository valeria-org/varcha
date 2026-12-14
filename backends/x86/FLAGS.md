# Evidence for undefined x86 status flags

`flags_for` and `flags_with` return the architectural answer separately from an optional observation. A missing observation leaves every architecturally undefined bit unknown. An individual bit can be covered by one of the five observation masks or by the overflow expression below. The default `Architectural` profile never infers a value for an undefined bit. The caller must select a model. No host instruction or processor detection runs as part of these queries.

These records describe successful long-mode instructions. Unavailable instructions, forbidden LOCK prefixes, APX promotions, other modes and masked zero shift counts receive no refinement. The source archive documents the broader shift, product and register logic rules in `backends/x86/README.md` under “Undefined flags”. The local [i5-9600KF hypervisor profile](../../coverage/x86-9600kf.md) remains limited to its eight recorded operand selections. It inherits none of the additional rules below.

Paths beginning with `tests/` refer to the verification programs under `backends/x86/` in the source archive. SDKs and wheels include this guide and the i5-9600KF record.

## Published model data

The [libLISA study](https://liblisa.nl/publications/liblisa-oopsla24/05-results/) reports five x86-64 targets. Its [observer](https://liblisa.nl/publications/liblisa-oopsla24/04-approach/) ran userspace instructions inside QEMU with KVM acceleration. The archive contains synthesized instruction semantics based on those observations. No stepping or microcode revision is assumed. The rules describe the particular measured models and core types. They give no guarantee for a whole CPU family, another virtual machine or a bare-metal deployment.

| Profile | Archive member | Matching synthesis rows | Canonical encodings checked |
| --- | --- | ---: | ---: |
| `Ryzen3900X` | `amd-3900x.json` | 2,428 | 761,740 |
| `Ryzen7700X` | `amd-7700x.json` | 2,430 | 771,262 |
| `Intel13900E` | `i9-13900-e.json` | 2,428 | 771,468 |
| `Intel13900P` | `i9-13900-p.json` | 2,361 | 771,468 |
| `XeonSilver4110` | `intel-xeon-silver-4110.json` | 2,359 | 759,948 |
| Total | | 12,006 | 3,835,886 |

A synthesis row can cover many register choices and immediate values. Several rows can match the same encoding. The final column counts distinct profile and encoding pairs in the comparison. It does not count individual hardware executions.

## Additional observations

In this table, the two Ryzen columns of evidence are combined only where their rows agree. The Intel results cover both listed i9 core types and the listed Xeon. The table covers register operands and explicit immediates. Register forms use the low sixteen general-purpose registers and the high bytes where indicated. Direct memory operands have a separate comparison below. No new 16-bit, segment-override or address-override rules follow from these rows.

| Form | Ryzen 3900X and 7700X | i9-13900 E, i9-13900 P and Xeon Silver 4110 |
| --- | --- | --- |
| BT, BTS, BTR, BTC r32/r64 with a same-width register or imm8 | Preserve OF, SF, AF, PF | Preserve OF, SF, AF, PF |
| BSF, BSR r32/r64 with a same-width register | 3900X only preserves CF, PF, AF, SF, OF | Unknown |
| DIV, IDIV using the divisors below | Preserve CF and OF, set AF, clear PF, ZF and SF | Preserve all six arithmetic status bits |
| SHLD, SHRD r32/r64, register, imm8 | Set AF | Clear AF |
| VEX ANDN, BLSI, BLSMSK, BLSR, BZHI r32/r64 | Clear AF, PF from low-byte parity | Clear AF and PF |
| VEX BEXTR r32/r64 | Set AF, clear SF, PF from low-byte parity | Clear AF, PF and SF |
| Immediate OR, AND, XOR and TEST forms below | Clear AF | Clear AF |

- DIV and IDIV cover all 18 byte registers independent of AX, including CH, DH and BH. AL and AH are excluded. The 32/64-bit forms exclude both halves of the dividend. The unsigned Ryzen 7700X DIV r64 row carries an error marker and is excluded. Its IDIV r64 row passed separately. The query assumes no division fault.
- Double shifts cover every imm8 whose low five bits for r32 or low six bits for r64 give a nonzero count. [Immediate double-shift OF](#immediate-double-shifts) is checked separately. [CL forms](#double-shifts-by-cl) have separate evidence for a subset of SHRD.
- BMI1 and BMI2 use the canonical VEX.L=0 register encodings. The [BEXTR comparison](#bextr) accounts for the additional terms in both Ryzen models.
- Immediate logic covers `0C`, `24`, `34`, `A8` on AL, `80 /1 /4 /6` and `F6 /0` on all 20 byte registers, and `83 /1 /4 /6` on 32/64-bit registers. AH through BH account for 20,480 profile and encoding pairs. All 256 byte patterns are included. Wide immediates are outside this comparison.
- A zero bit-scan source does not establish a destination value. Only flag outputs are compared. The 3900X omits the undefined flags from its BSF and BSR outputs. The other four profiles lack complete computations for those bits.

## Direct memory operands

The comparison includes 1,512,816 profile and encoding pairs with one explicit memory operand. These rules require canonical 64-bit addressing of the form `[base]` with the minimum REX prefix or the specified VEX prefix. The twelve possible bases are RAX, RCX, RDX, RBX, RSI, RDI, R8, R9, R10, R11, R14 and R15. RSP and R12 need a SIB byte. RBP and R13 need a displacement. The query checks the original ModRM for decoded instructions and the effective operands for checked constructions. A redundant SIB, even a zero displacement encoded explicitly, a PC-relative target, a segment or address override, LOCK and extra prefixes are outside this comparison.

| Form | Observation on successful execution | Profile and encoding pairs |
| --- | --- | ---: |
| VEX.L=0 ANDN, BLSI, BLSMSK, BLSR and BZHI with m32/m64 | Ryzen clears AF and uses result parity for PF. Intel clears AF and PF. | 67,200 |
| VEX.L=0 BEXTR with m32/m64 | Ryzen sets AF, clears SF and uses result parity for PF. Intel clears AF, SF and PF. | 30,720 |
| ROL, ROR, RCL, RCR m8/m32/m64 with imm8 | [OF from two input bits](#immediate-memory-rotates). The sampled step depends on the model. | 171,840 |
| DIV, IDIV m8/m32/m64 | Both Ryzen models preserve CF and OF, set AF and clear PF, ZF and SF. The three Intel targets preserve all six status flags. | 360 |
| BT, BTS, BTR, BTC m32/m64 with a same-width register or imm8 | Preserve OF, SF, AF and PF on all five targets. | 130,560 |
| BSF, BSR r32/r64 with m32/m64 | Ryzen 3900X preserves CF, PF, AF, SF and OF. The other four targets stay unknown. | 768 |
| SHLD, SHRD m32/m64, register, imm8 | At nonzero masked counts, Ryzen sets AF and Intel clears AF, subject to the gap below. | 936,960 |
| OR, AND, XOR between a register and memory in either direction, TEST memory with register | Clear AF at 8, 32 and 64 bits, subject to the OR gap below. | 20,808 |
| OR, AND, XOR m8/m32/m64 with imm8 and TEST m8 with imm8 | Clear AF. These cover `80 /1 /4 /6`, `83 /1 /4 /6` and `F6 /0` with every immediate byte. | 153,600 |

These are flag observations only. The comparison assumes the memory access succeeds and a division completes without fault. A dividend register can supply the address. Ryzen 7700X DIV m64 has independent evidence even though DIV r64 has an error marker. In a memory bit string the register bit offset can still affect which address the processor accesses. Bit scans make no prediction about the destination on zero input. [Immediate double-shift OF](#immediate-double-shifts) can depend on either input. [Counts from CL](#double-shifts-by-cl) are checked separately.

The archive test also verifies **23,232 exclusions** outside the positive totals. Each of the following gaps leaves the architecture's undefined bits unresolved.

- SHRD m64, register, imm8 with the low six count bits in 49 through 63 has no AF computation in the broad rows at zero-based indices 20,685 for Ryzen 3900X and 94,508 for Xeon Silver 4110. Both rows use representative bytes `48 0F AC 00 31`. Some narrower entries overlap. The query requires consistent, complete evidence throughout the matching rows and keeps all 11,520 combinations per affected target unknown. Masked counts 1 through 48 have complete evidence.
- Ryzen 7700X has no compatible clean row for `09 /r` with a 64-bit memory destination. The test verifies all 192 combinations. The opposite direction `0B /r` and the 32-bit memory destination are checked separately and retain the clear-AF rule.

## Result parity

For register and direct memory sources of VEX ANDN, BLSI, BLSMSK, BLSR, BZHI and BEXTR on the two recorded Ryzen systems, `from_result` contains PF. `observation.with_result(value)` resolves PF to one for an even number of one bits in the low byte and zero otherwise. The product and prior-flag inputs never substitute for this destination. The architectural undefined mask stays unchanged. These parity observations exclude APX-promoted forms.

For the first five operations, the archive reader (`tests/liblisa.py`) checks 40 synthesis rows, two widths and two source types per operation per model. The same rows match 62,720 profile and encoding pairs within the preceding comparison. It checks which fields supply each input and validates the expressions using libLISA’s [even parity and mask semantics](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs#L239-L294). The BLSI expression checks whether the low source byte is zero. BLSMSK tests whether the low bytes of the source and its predecessor have the same parity. Both yield the parity of the destination. ANDN, BLSR and BZHI compute parity on the masked result. The test exhausts all 1,054,720 low-byte input combinations across these 40 rows, independently of register selection. These are checks of published expressions. They do not measure additional processors.

The direct BMI comparison uses 60 archive rows. Each row has a single unscaled 64-bit base, zero displacement and an exact 4- or 8-byte access. The reader checks the base mapping including the inverted VEX.B bit, then validates memory parity inputs as little-endian byte sequences. The archive's numeric register inputs use a separate interpretation. For ANDN the complemented input comes from VEX.vvvv. BZHI takes the index from that field. The three BLS operations use it for the destination. BEXTR uses the field for its control operand.

### BEXTR

The eight Ryzen BEXTR rows cover 28,672 further profile and encoding pairs. Across all six VEX operations, this gives 91,392 pairs with PF from result parity. For BEXTR, the [architecture](https://www.felixcloutier.com/x86/bextr) extracts a zero-extended bit range selected by a start byte and a length byte. PF, AF and SF are architecturally undefined. The two measured Ryzen models set AF, clear SF and derive PF from the result. For example, `C4 E2 68 F7 C1` with ECX equal to 1 and EDX equal to `0180h` extracts one bit starting at 128. The result is zero, so the recorded PF is set. Changing EDX to `0100h` gives one and clears PF.

The synthesis expressions (`tests/liblisa.py`) include extra terms. A [128-bit wrapping right shift](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs#L507-L515) alone would shift by zero at a start of 128. The additional terms give the correct parity even when that intermediate count wraps. The Boolean evaluator (`tests/rotate_cl.py`) applies the archived shifts, masks, byte-order conversions, sign extensions and comparisons. It then fixes each of the 65,536 possible controls and compares the entire remaining function of 32 or 64 source bits with even parity over the first eight selected data bits. Missing source bits contribute zero. This gives 524,288 comparisons, including length zero, starts above the source width, and ranges crossing its high bit. Independent inputs also cover the case where two registers alias.

The zero-based register and memory row indices are 2,212 and 32,864 at 32 bits and 98,883 and 2,603 at 64 bits for the Ryzen 3900X. The Ryzen 7700X rows are 54,483 and 51,832 at 32 bits and 92,874 and 100,181 at 64 bits. All eight rows leave the VEX.X bit unconstrained. The query accepts only the canonical encoding, with no redundant index extension.

## Auxiliary carry on register logic and shifts

This separate comparison (`tests/auxiliary.py`) covers **266,080** observed AF results and **22,720** gaps. It uses its own counts outside the encoding table above because the CL tests vary the count independently of the bytes. All five profiles clear AF on the covered AND, OR, XOR and TEST forms. With a nonzero masked shift count, the two Ryzen profiles set AF and the three Intel profiles clear AF. The architectural result stays undefined.

| Profile | Logic | Shift by one | Shift by CL | Missing logic | Missing CL |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ryzen 3900X | 5,712 | 208 | 51,840 | 0 | 0 |
| Ryzen 7700X | 5,456 | 208 | 44,820 | 256 | 7,020 |
| i9-13900 E | 5,712 | 208 | 51,840 | 0 | 0 |
| i9-13900 P | 5,712 | 208 | 51,840 | 0 | 0 |
| Xeon Silver 4110 | 5,712 | 208 | 36,396 | 0 | 15,444 |
| **Total** | **28,304** | **1,040** | **236,736** | **256** | **22,464** |

Each of the seven opcode pairs covers both 32- and 64-bit registers in 256 combinations per width. The byte forms use 64 unprefixed pairs including AH through BH, and 240 pairs that require REX. The checker verifies AF against every matching clean row, including overlaps. On Ryzen 7700X, `REX.W 0B /r` OR lacks a matching clean register row. The opposite direction `09 /r` has one. The gap for a [direct memory operand](#direct-memory-operands) is in a different direction.

The `D0` through `D3` shifts use the same registers and four groups as the immediate comparison below, including `/6`. The checker walks all 256 CL bytes and proves the synthesized expressions with symbolic prior AF and unmasked RCX bits. When the masked count is zero the architectural value is preserved. The Rust comparison checks this separately in 7,040 cases, including encodings without a complete synthesis. If CL is unknown a covered form reports a nonzero guard.

The following CL combinations have missing rows or missing AF computations. Varcha leaves the bit unresolved even when a different register or instruction direction has a complete expression.

* On Ryzen 7700X these are SHR ECX, SAR R8D through R15D, all 64-bit SAR, and every group with destination RCX.
* On Xeon Silver 4110 these are SHL and its `/6` alias on AL through BL, every 32-bit register except ECX, and RCX. SHR also lacks evidence on EAX through EDI except ECX, and on every 64-bit register except RCX. The high bytes AH through BH have separate evidence.

For example `D2 F0` and `D2 F4` both identify the historical byte SAL alias. With CL equal to 3, the Xeon profile returns no observation for AL and AF clear for AH. A caller can inspect the reason through the comparison and regression cases (`tests/measured_flags.rs`). Neither the general shift rule nor an immediate-count result fills these holes.

## Shifts with a direct memory operand

With `mod=00` the twelve bases RAX through RBX, RSI, RDI, R8 through R11, R14 and R15 each have their own tests. The pinned memory input must be read/write, unaligned, the right size and have zero offset. These checks cover 8-, 32- and 64-bit operands and all four shift groups. They assume the access succeeds. They exclude SIB, PC-relative addressing, displacements and redundant prefixes.

| Profile | Immediate | One | CL | Missing CL |
| --- | ---: | ---: | ---: | ---: |
| Ryzen 3900X | 35,904 | 144 | 35,904 | 0 |
| Ryzen 7700X | 35,904 | 144 | 26,880 | 9,024 |
| i9-13900 E | 35,904 | 144 | 35,904 | 0 |
| i9-13900 P | 35,904 | 144 | 35,904 | 0 |
| Xeon Silver 4110 | 35,904 | 144 | 13,440 | 22,464 |
| **Total** | **179,520** | **720** | **148,032** | **31,488** |

The 328,272 covered cases are separate from the register counts. Another 4,800 CL tests check masked zero. AF follows the register rule wherever a synthesis exists. For C0/C1 the extra OF and CF checks in the [immediate table](#immediate-shifts) also hold for these memory operands. The checker requires every matching clean computation of the selected width to agree.

The following CL cases have incomplete AF results. Here “extended” means R8 through R15 among the twelve bases, and SHL includes the `/6` alias.

* Ryzen 7700X lacks SAR byte with an unextended base, SHR byte with an extended base and every SHL qword.
* Xeon Silver 4110 lacks SHL and SHR byte with an extended base. For dwords it lacks all SHL, SAR with an unextended base and SHR with an extended base. For qwords only SHR has complete AF evidence.

For instance `48 D3 20` shifts a qword at RAX left by CL. The Ryzen 7700X and Xeon Silver 4110 profiles now return no AF observation on that encoding. `48 D3 28` shifts the same qword right and has an AF observation on all five targets. Broader sampled shift rules still carry the separate source link under “Undefined flags” in `backends/x86/README.md`.

## Immediate double shifts

For [SHLD](https://www.felixcloutier.com/x86/shld) (`0F A4`) and [SHRD](https://www.felixcloutier.com/x86/shrd) (`0F AC`) let `w` be 32 or 64 and `n = imm8 & (w - 1)`. A masked zero count preserves the flags. At one step OF is architecturally defined. The observation applies only to counts 2 through `w - 1`. It uses no prior flag or CL value. The comparison covers all ordered register pairs, including aliases, and the twelve [direct memory bases](#direct-memory-operands) with each source register. It assumes a successful operation.

Let `D[j]` and `S[j]` denote bit `j`, numbered from zero at the low end, of the original destination and source. For a memory destination supply the little-endian data value. The computed OF equals the sign change at one of the conceptual single-bit steps below.

| Model | SHLD | SHRD | Classified pairs | Gaps |
| --- | --- | --- | ---: | ---: |
| Ryzen 3900X | `D[w-n] ^ D[w-n-1]` | `S[n-1] ^ S[n-2]` | 425,728 | 11,520 |
| Ryzen 7700X | `D[w-n] ^ D[w-n-1]` | `S[n-1] ^ S[n-2]` | 425,728 | 11,520 |
| i9-13900 E | `D[w-n] ^ D[w-n-1]` | `S[n-1] ^ S[n-2]` | 437,248 | 0 |
| i9-13900 P | `D[w-1] ^ D[w-2]` | `D[w-1] ^ S[0]` | 437,248 | 0 |
| Xeon Silver 4110 | `D[w-1] ^ D[w-2]` | `D[w-1] ^ S[0]` | 425,728 | 11,520 |
| **Total** | | | **2,151,680** | **34,560** |

These counts overlap the AF comparison above. Each pair is a processor profile and one encoding, including every imm8 that selects an undefined OF. For `SHRD m64, r64, imm8` counts 49 through 63, three broad synthesis rows have no OF computation. Their zero-based indices are 20,685 on Ryzen 3900X, 33,229 on Ryzen 7700X and 94,508 on Xeon Silver 4110. For 31,488 pairs no matching row computes OF. Another 3,072 have one narrower complete row as well. The comparison requires every matching row to compute OF, leaving both groups unresolved. Ryzen 7700X still has AF evidence in this range.

`flags_for` and `flags_with` expose `Refinement::overflow` for SHLD and same-register SHRD. Use `with_operand` to resolve these from the original destination alone. `double_shift_overflow(&i, cpu, destination, source)` also covers distinct SHRD inputs. The two values must agree at operand width for the same register. This query returns `None` for inconsistent aliases, other encodings or profiles, a defined or preserved OF, and any missing evidence. [CL forms](#double-shifts-by-cl) and [displaced memory](#double-shifts-with-displacement) have separate evidence. Other prefix choices, SIB, faults and additional processors remain uncovered.

The independent reader (`tests/double_shift.py`) checks register and memory mappings, operand byte slices, byte order, immediates and every overlapping matching row. It reduces each OF computation to a binary decision diagram, then requires equivalence to the XOR of two input bits. There are 2,445 matching synthesis rows including the three gaps. Of the classified pairs, 1,132,160 can use just the destination, 609,408 require only the source and 410,112 use both. The archive test (`tests/measured_flags.rs`) checks the selected bits individually and together. The offline test independently compares both directions against repeated single steps across all count bytes.

## Double shifts by CL

For successful [SHRD](https://www.felixcloutier.com/x86/shrd) with opcode `0F AD`, a masked count of zero preserves AF. With a nonzero count the architectural AF result is undefined. The [libLISA models](https://liblisa.nl/publications/liblisa-oopsla24/05-results/) set AF on the two Ryzen targets and clear it on the three Intel targets **only within the evidence below**. The separate overflow query below requires a concrete CL. Missing CL produces a `NonzeroCl` guard with mask 31 for dwords or 63 for qwords. An absent observation leaves the undefined bit unknown.

The comparison uses canonical long-mode encodings. Each width covers all 256 ordered register pairs and 192 combinations of the same-width source register and a [direct memory destination](#direct-memory-operands). In the table, *count register* means ECX or RCX used as an explicit operand, in addition to the CL count. A memory base of RCX does not count as a source-register match. Low registers and bases have indices 0 through 7.

| Profile | Register destination | Direct memory destination | Covered nonzero cases | Unresolved nonzero cases |
|---|---|---|---:|---:|
| Ryzen 3900X | All qwords. Dwords when both registers are low or either operand is the count register. | Source is the count register. | 90,352 | 133,648 |
| Ryzen 7700X | Qwords with either operand the count register. | All except dword with source ECX and extended base. | 102,324 | 121,676 |
| i9-13900 E | Source is the count register, or destination is the count register and either width is 64 or the source is low. | Source is the count register. | 19,516 | 204,484 |
| i9-13900 P | All pairs. | All pairs. | 224,000 | 0 |
| Xeon Silver 4110 | Qword with source RCX and destination other than RCX. | Source is the count register and either width is 64 or the base is low. | 8,292 | 215,708 |
| **Total** | | | **444,484** | **675,516** |

For example, the Xeon archive's zero-based row 91,066 computes AF for `48 0F AD C8` (`shrd rax, rcx, cl`). Changing the destination to RCX makes `48 0F AD C9` match both this row and row 91,067, which lacks an AF computation. The query requires agreement and completeness across every matching clean row. It leaves AF unresolved on the latter bytes.

The reader (`tests/auxiliary.py`) checks 75 SHRD synthesis rows across the five models. For each of the 44 complete computations, the reader checks the inputs, rules out register remapping of the AF expression and evaluates every masked count with symbolic prior AF and unconstrained upper count bits. The Rust test (`tests/measured_flags.rs`) checks each encoding with unknown CL and every possible CL byte. Each table case is a profile, encoding and nonzero count byte after masking. Another 26,880 checks cover masked zero. The same comparison for `0F A5` SHLD found no complete AF computation in 75 rows, leaving 1,120,000 nonzero cases unresolved and 26,880 masked-zero cases unchanged. See [displaced memory](#double-shifts-with-displacement) for a separate comparison. Other widths, APX, redundant prefixes, SIB, faults and additional processors remain uncovered.

### Overflow with a known CL

Use `double_shift_overflow_cl(&i, cpu, destination, source, cl)` for SHRD. Supply the original destination and source as for [immediate shifts](#immediate-double-shifts) and the original CL byte. For ECX or RCX data operands the entire low byte must equal CL. A memory base of RCX imposes no such condition on the loaded data. Self-register inputs must agree at operand width. No prior flag is needed.

Let `n = CL & (w - 1)`. At zero OF is preserved, and at one it is defined. The query returns `None` for both, for inconsistent inputs and beyond the measured scope. For `2 ≤ n < w` the following coverage uses the AF table above with the stated additional exclusions. Each case is a profile, encoding and CL byte. The architectural undefined mask and the AF-only `flags_for` observation stay unchanged.

| Profile | Measured OF | Further exclusions | Classified | Unresolved |
|---|---|---|---:|---:|
| Ryzen 3900X | `S[n-1] ^ S[n-2]` | Dword register pairs without ECX | 76,784 | 141,840 |
| Ryzen 7700X | `S[n-1] ^ S[n-2]` | None | 99,944 | 118,680 |
| i9-13900 E | `S[n-1] ^ S[n-2]` | None | 19,064 | 199,560 |
| i9-13900 P | `D[w-1] ^ S[0]` | Dword register pairs without ECX and with at least one extended register | 176,384 | 42,240 |
| Xeon Silver 4110 | `D[w-1] ^ S[0]` | None | 8,136 | 210,488 |
| **Total** | | | **380,312** | **712,808** |

The independent reader (`tests/double_shift.py`) found 42 complete OF computations among the 75 SHRD rows. It checks every matching row, including overlaps. The symbolic evaluator (`tests/rotate_cl.py`) uses the libLISA [128-bit trailing-zero operation](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs#L301-L306). It proves the sign-change formula for every masked count over symbolic data, including aliases, unconstrained upper RCX bits and prior OF. It also checks preservation at zero and the sign change at one. The Rust gate compares the result to repeated single shifts for all CL bytes. All 75 SHLD by CL rows lack an OF computation, leaving 1,093,120 cases unresolved. CL observations supply no evidence for gaps in immediate forms.

## Double shifts with displacement

The same queries handle successful SHLD and SHRD with a dword or qword memory destination at `[base + signed displacement]`. Use the original little-endian data in memory for `destination`, and the original register data for `source`. The [immediate](#immediate-double-shifts) and [CL](#overflow-with-a-known-cl) formulas and count rules apply within the separate evidence below. At nonzero masked counts a measured AF is set on Ryzen and cleared on Intel. OF requires a masked count above one. Prior flags are unnecessary.

Use one of the first sixteen 64-bit GPRs except RSP and R12, the minimum REX prefix and the shortest encoding. A signed byte displacement of zero is appropriate only with RBP or R13. Other zero offsets use [direct memory](#direct-memory-operands). A signed dword displacement must be outside the signed byte range. SIB, PC-relative addressing, overrides, APX and faulting operations remain outside the scope. For decoded instructions the original bytes must match the effective operands, including ModRM, displacement and immediate. After an edit, construct a validated instruction before querying it.

### Displaced immediate forms

All SHLD forms in this scope have AF and OF evidence where the respective bit is undefined. SHRD has the following gaps for qwords at masked counts 49 through 63. Each gap entry names a zero-based archive row with a missing computation for both flags. An incomplete broad row leaves its cases unresolved even when a narrower row is complete.

| Model | disp8 gap | disp32 gap | AF classified | OF classified | Gaps per flag |
|---|---|---|---:|---:|---:|
| Ryzen 3900X | 60,420 | 49,998 | 77,504 | 75,712 | 6,720 |
| Ryzen 7700X | 102,877 | None | 80,864 | 79,072 | 3,360 |
| i9-13900 E | None | None | 84,224 | 82,432 | 0 |
| i9-13900 P | None | 16,847 | 80,864 | 79,072 | 3,360 |
| Xeon Silver 4110 | 58,873 | 57,590 for RAX, RCX, RDX, RBX and R8 through R11 | 78,944 | 77,152 | 5,280 |
| **Total** | | | **402,400** | **393,440** | **18,720** |

Each case counts a model, displacement size, register pair, operation, width and nonzero masked immediate. The OF column excludes 8,960 cases with a masked count of one. Cases here are separate from the register and direct memory totals. In particular these results supply no evidence for the 34,560 direct-memory OF gaps.

### Displaced CL forms

The following SHRD forms have both AF and OF evidence. “Extended” means the base or data source is numbered 8 through 15. “Count source” means the data register is ECX or RCX, independent of the address base. Supply the entire CL byte to evaluate OF. If the count source is present its low byte must agree with CL. An unknown CL leaves AF conditional on a nonzero masked count.

| Model | disp8 | disp32 | AF classified | OF classified |
|---|---|---|---:|---:|
| Ryzen 3900X | Qword or count source | Qword, count source or extended | 159,768 | 156,464 |
| Ryzen 7700X | Qword or count source with extended base | Qword without count source. Dword with ECX and extended base, or without ECX when neither register is extended | 124,992 | 122,752 |
| i9-13900 E | Count source | Count source | 14,000 | 13,664 |
| i9-13900 P | All | All | 224,000 | 218,624 |
| Xeon Silver 4110 | Dword, count source and extended base | Qword with count source | 5,264 | 5,152 |
| **Total** | | | **528,024** | **516,656** |

Each case counts a model, displacement size, register pair, width and original CL byte. For SHRD, 591,976 AF and 576,464 OF cases lack evidence. All 60 displaced SHLD by CL rows lack complete AF and OF computations, leaving 1,120,000 AF and 1,093,120 OF cases unresolved. Across both operations the test also checks 53,760 masked-zero cases.

The displacement checker (`tests/double_displacement.py`) isolates 2,491 nonzero immediate and 120 CL rows from the [pinned archive](#reproducing-the-comparison). It checks that every displacement bit belongs only to a signed address addend, with no restriction on its value or contribution to the flag computations. It removes that field before comparing all matching model rows, including overlaps. The immediate rows ignore all upper count bits. Row 97,712 on i9-13900 E encodes the low four variable bits of a high count with the next two bits fixed to one. The symbolic check (`tests/double_shift.py`) evaluates that four-bit input explicitly. The Rust gate (`tests/measured_flags.rs`) checks one representative offset per size, one immediate per masked count, every original CL byte and an unknown CL. Boundary tests exercise minimum-length encodings and edited operands.

## Immediate shifts

The comparison covers 51,840 register shifts per model. The canonical `C0` encodings cover all 20 byte registers, including AH through BH. The `C1` encodings cover all 16 registers at each of 32 and 64 bits. Both include groups `/4` (SHL), `/5` (SHR), `/6` (the historical SAL alias) and `/7` (SAR). The archive covers the alias separately from the [documented shift opcodes](https://www.felixcloutier.com/x86/sal:sar:shl:shr).

Use the low five bits of the immediate, or the low six bits for a 64-bit destination. A masked count of zero preserves the flags. For every other count the Ryzen rows set AF and the Intel rows clear AF. The following observations apply in addition to that AF rule.

| Form and masked count | Both Ryzen models and i9-13900 E | i9-13900 P and Xeon Silver 4110 |
| --- | --- | --- |
| SAR, count greater than one | Clear OF | Clear OF |
| SHR, count greater than one | Clear OF | OF from the original high bit |
| SHR byte, count 8 | CF from original bit 7 | CF from original bit 7 |
| SHR byte, count 9 through 31 | Also clear CF | Also clear CF |
| SHL and SAL, count 2 through operand width | OF from the two high bits before the last step | OF from the two high bits before the first step |
| SHL and SAL byte, count 8 | CF from original bit 0 | CF from original bit 0 |
| SHL and SAL byte, count 9 through 31 | Clear CF and OF | Clear CF, OF from the two original high bits |

For SHL and SAL, XOR the indicated bits. For example, `C0 E4 02` shifts AH left twice. The E-core OF expression uses AH bits 6 and 5, while the P-core expression uses bits 7 and 6. With AH equal to `20h` the E-core profile sets OF and the P-core profile clears it. Pass the original AH value to `with_operand`. For eight left shifts of a byte the final-step expression reduces to bit zero because the other input is zero. At exactly eight, `carry_operand_mask` selects the bit of the original byte that becomes CF. The mask is `1` for SHL and SAL, `0x80` for SHR and zero when no outgoing carry depends on the operand. `with_operand(value)` resolves both CF and OF, clearing the mask. `with_carry(cf)` handles only the incoming CF used in rotates.

For `C0 E8 09` (SHR AL, 9), AF, CF and OF are architecturally undefined. The E-core observation clears all three. The P-core observation clears AF and CF and takes OF from AL bit 7. The descriptions in terms of repeated steps are equivalent formulas for the archived expressions. They make no claim about how a processor implements a shift.

The independent OF comparison (`tests/shift_overflow.py`) covers canonical register and [direct memory](#shifts-with-a-direct-memory-operand) forms at every masked count above one, including every high-bit alias of the immediate. It checks the register or address mapping, exact access size, input byte spans and byte order. The symbolic evaluator (`tests/liblisa.py`) reduces each one-bit result to an XOR polynomial over the original operand bits. It rejects a remaining constant-one or nonlinear term. [CL counts](#single-shifts-by-cl) have independent evidence. Other addressing modes, redundant prefixes and 16-bit operands remain outside this comparison.

| Models | Matching rows per model | Constant zero | One input bit | Two input bits |
| --- | ---: | ---: | ---: | ---: |
| Each Ryzen and i9-13900 E | 609 | 54,464 | 512 | 30,400 |
| i9-13900 P and Xeon Silver 4110, each | 509 | 21,344 | 21,344 | 42,688 |
| All five | 2,845 | 206,080 | 44,224 | 176,576 |

These 426,880 profile and encoding pairs overlap the register and memory shift comparisons. Of these, 220,800 have an operand-dependent OF. The Rust tests (`tests/measured_flags.rs`) additionally enumerate all 256 byte inputs against repeated single-bit shifts for AH and `[rax]`. The architectural result stays unchanged.

The CF comparison (`tests/shift_overflow.py`) covers 92,160 profile and encoding pairs within that set. It checks every matching expression at masked counts 8 through 31. The 170 synthesis rows include 20 on i9-13900 P and Xeon Silver 4110 that use a five-bit immediate input. The reader validates its bit positions, mapping and input location before substituting the count and applying the expression's signed or unsigned extension. CF is zero in 88,320 cases. In the remaining 3,840 it selects one original bit. The Rust test checks all 256 original bytes against each such mask.

## Single shifts by CL

For `D2` and `D3` SHL, SAL (`/6`), SHR and SAR, supply the original CL byte to `flags_for`. When CL is unknown the only refinement is the guarded AF observation above. A masked zero leaves the flags unchanged. At one step OF has architectural behavior. At higher masked counts, the [published model](#published-model-data) gives the following OF results on forms with complete evidence.

- SHL and SAL use the XOR of the two high bits before the last step on both Ryzen models and i9-13900 E. A shift beyond the byte width gives zero. The other two models use the two original high bits.
- SHR gives zero on both Ryzen models and i9-13900 E. The other two models take the original high bit.
- SAR gives zero on all five models.

CL, ECX and RCX share the count byte. For example, `D3 E1` (SHL ECX, CL) with CL equal to `98h` shifts by 24. The i9-13900 E observation reads ECX bits 8 and 7. Bit 7 is already known, so `overflow` has `operand_mask = 0x100` and `invert = true`. The original CH byte and the value in memory at RCX remain independent inputs. Use `with_operand` to resolve remaining OF terms. The query never reads memory itself.

For byte SHL, SAL and SHR, CF is architecturally undefined at counts of eight or higher. At counts above eight every complete CL computation clears CF. At exactly eight the outgoing bit is bit 0 for SHL and SAL or bit 7 for SHR. With a CL destination, the caller has supplied that bit. For example, `D2 E9` (SHR CL, CL) with CL equal to `88h` sets CF. At `08h` it clears CF. For other destinations, `carry_operand_mask` reports the selected bit exactly as for [immediate shifts](#immediate-shifts). Pass the original byte to `with_operand`. The Rust checker tries every possible input byte on all 3,480 of these observations.

| Profile | OF results | Missing OF | CF known from count | CF depends on separate data |
| --- | ---: | ---: | ---: | ---: |
| Ryzen 3900X | 85,376 | 0 | 17,688 | 744 |
| Ryzen 7700X | 69,672 | 15,704 | 16,584 | 696 |
| i9-13900 E | 85,376 | 0 | 17,688 | 744 |
| i9-13900 P | 85,376 | 0 | 17,688 | 744 |
| Xeon Silver 4110 | 48,472 | 36,904 | 12,888 | 552 |
| **Total** | **374,272** | **52,608** | **82,536** | **3,480** |

Each row counts combinations of a canonical encoding and a full count byte with masked count above one. The CF columns cover a subset of the OF results. The archive reader (`tests/shift_overflow.py`) matches 192 synthesis rows and verifies each OF and applicable CF computation as a Boolean decision diagram (`tests/rotate_cl.py`). It keeps the original data, prior flags and high count bits symbolic, then substitutes the complete count byte for overlapping registers. The Rust test (`tests/measured_flags.rs`) checks those terms for every count. The 20 incomplete rows and absent register forms leave the same [register](#auxiliary-carry-on-register-logic-and-shifts) and [direct memory](#shifts-with-a-direct-memory-operand) gaps as AF. This check covers 8-, 32- and 64-bit operands only, without SIB, displacement or redundant prefixes.

## Immediate register rotates

The measured OF behavior depends on the processor. The comparison covers `C0 /0` through `C0 /3` on all 20 byte registers and `C1 /0` through `C1 /3` on all 16 dword and qword registers with canonical prefixes. The count is first masked to five bits for 8- and 32-bit operands or six bits for 64-bit operands. The [architectural contract](https://www.felixcloutier.com/x86/rcl:rcr:rol:ror) keeps the masked counts zero and one outside this refinement. For byte RCL and RCR the comparison also excludes full carry rings at 9, 18 and 27. [Direct memory](#immediate-memory-rotates) and [CL counts](#register-rotates-by-cl) have separate evidence. Redundant prefixes and 16-bit registers remain outside the comparison.

| Operation | Ryzen 3900X, Ryzen 7700X and i9-13900 E | i9-13900 P and Xeon Silver 4110 |
|---|---|---|
| ROL | XOR of the high and low bits of the rotated value | Prior OF |
| ROR | XOR of the two high bits of the rotated value | Prior OF |
| RCL | XOR of the high bit of the rotated value and outgoing carry | XOR of the two high bits of the original value |
| RCR | XOR of the two high bits of the rotated value | XOR of the original high bit and incoming carry |

For example, `C0 D8 02` is `rcr al, 2`. On the E-core profile the inputs to OF are AL bit 0 and incoming CF. On the P-core profile they are AL bit 7 and incoming CF. For AL = 1 and CF = 0 the two models report OF set and clear respectively. In both cases architectural OF remains undefined.

`Refinement::overflow` holds the unresolved XOR terms. Interpret `operand_mask` relative to the original operand. For AH supply the high byte itself. XOR the selected bits with the incoming CF when `carry` is true and with `invert`. Use `with_operand(value)` and `with_carry(cf)` in either order. The `prior` field of `FlagInputs` also supplies CF. For the preserved-OF rules, `from_prior` or a supplied prior flags word describes the entire answer.

The reader (`tests/liblisa.py`) checks 91,200 byte-register profile and encoding pairs against 1,092 distinct synthesis rows in the published archive. Of these, 120 omit OF from their outputs and model its preservation. The other 972 compute OF. For each of those expressions the reader verifies the register mapping and byte lane, discovers which two input bits affect OF and tests all 512 possible byte and carry inputs using [libLISA operation semantics](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs).

For dword and qword registers, the comparison adds 156,160 pairs from 69 synthesis rows. Twelve omit OF. The reader reduces each of the 57 other computations to a Boolean polynomial for every accepted masked count, including [byte order and sign extension](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/computation.rs). It requires exactly two linear terms and no constant or nonlinear terms. It verifies register and immediate field locations and valid mappings before applying the expression.

An absent OF output is distinct from an output that lacks a computation. The model [writes only the listed outputs](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/encoding/dataflows/mod.rs) and [removes identity assignments](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/encoding/mod.rs). A missing computation on a listed OF target fails the comparison.

The Rust comparison (`tests/measured_flags.rs`) checks the recovered terms for every candidate. A separate offline test (`tests/rotate_flags.rs`) rotates the input and carry one step at a time for every masked count. These checks do not execute the decoded instructions.

## Immediate memory rotates

The [direct memory](#direct-memory-operands) forms of `C0 /0` through `C0 /3` and `C1 /0` through `C1 /3` use the same masked count exclusions as [register immediates](#immediate-register-rotates). The original operand is the little-endian value read from memory. The query accepts this value from the caller and performs no memory access.

The Ryzen 3900X, Ryzen 7700X and i9-13900 E models use the final step for all four operations, as in the register table. The i9-13900 P and Xeon Silver 4110 models use the **first** step throughout. For ROL and RCL this gives the XOR of the two highest original bits. For ROR it gives the XOR of the original high and low bits. RCR uses the original high bit and incoming CF. For example, on i9-13900 P the register operation `C0 C0 02` preserves prior OF. The memory operation `C0 00 02` instead selects bits 6 and 7 of the byte at RAX. Architectural OF remains undefined for both forms.

The reader (`tests/liblisa.py`) checks 54,720 byte, 57,600 dword and 59,520 qword profile and encoding pairs. It verifies the base mapping, address calculation and exact memory input before comparing OF. Each of 720 byte synthesis rows passes all 512 data and carry inputs. For the other 69 rows the reader checks every admitted count symbolically, including [byte order](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/computation.rs) and [bit extraction and shifts](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs). Every OF expression reduces to exactly two linear terms. [Memory rotates by CL](#memory-rotates-by-cl) have a separate comparison.

## Register rotates by CL

For D2 and D3 with a canonical register destination, supply the original
count byte in `FlagInputs::cl` or `flags_for`. When CL is unknown there is
no OF refinement. The count exclusions for zero, one and full carry rings
are the same as for the immediate forms.

For the two Ryzen targets and the i9 E-core, the measured OF expressions
use the final step of the rotation. The i9 P-core and Xeon targets use the
first step for all four operations. For example, `D2 C0` rotates AL left by
CL. With CL equal to 2 the E-core expression reads AL bits 5 and 6. The
P-core expression reads AL bits 6 and 7. The immediate form on this P-core
preserves the incoming OF instead. A processor profile applies to the
encoding form as well as the operation.

When the destination is CL, ECX or RCX, the supplied CL fixes the low eight
operand bits. The query substitutes them, including the upper bits ignored
by count masking. For `48 D3 C9` (ROR RCX, CL) with CL equal to 3, the
E-core rule selects bits 2 and 1 and reports OF set. The P-core rule still
needs bit 63 and inverts it using bit 0. CH is a separate byte.

The following counts are separate from the [immediate and other encoding
counts](#published-model-data). A case includes a profile, instruction and
full count byte. All 20 byte, 16 dword and 16 qword register destinations
participate. The two incomplete expressions are included in the row count.

| Profile | Synthesis rows | Cases with OF evidence | Gaps |
|---|---:|---:|---:|
| Ryzen 3900X | 32 | 49,472 | 0 |
| Ryzen 7700X | 29 | 45,008 | 4,464 |
| i9-13900 E | 32 | 48,608 | 864 |
| i9-13900 P | 32 | 49,472 | 0 |
| Xeon Silver 4110 | 32 | 49,472 | 0 |
| Total | 157 | 242,032 | 5,328 |

* On Ryzen 7700X no eligible rows cover ROL, ROR and RCL of RCX by CL.
  RCR r64, CL has no OF computation at zero-based index 107,289. RCR RCX, CL
  has its own complete row at index 115,128.
* On i9-13900 E, index 93,042 has no OF computation for RCR on AL, CL,
  DL and BL. High bytes and the REX byte registers have separate rows.

The optional comparison (`tests/rotate_cl.py`) evaluates the archived
[128-bit operations](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs)
as reduced ordered binary decision diagrams. For each masked count the
unconstrained input bits, including incoming OF and CF, remain symbolic.
Rebuilding the complete diagram from the extracted XOR proves the result
has no additional dependencies in that model. The checker then substitutes
the actual CL byte for overlapping registers and compares the expression
with the Rust query for all 256 counts in scope. All gaps must yield no
observation. These data say nothing about 16-bit operands, memory, APX,
noncanonical prefixes or other processors.

## Memory rotates by CL

For D2 and D3 with a [direct memory destination](#direct-memory-operands), supply the original CL byte. The definition of each OF expression and the count exclusions match [immediate memory rotates](#immediate-memory-rotates). A base of RCX shares the count register, but the memory value remains independent. For example, `D3 09` rotates the dword at RCX right by CL. For CL equal to 2, the i9 E-core expression reads memory bits 0 and 1 and the P-core expression reads bits 0 and 31. The index value alone cannot resolve OF. Supply the original little-endian memory value to `with_operand` and the incoming CF to `with_carry` if needed.

The reader (`tests/rotate_cl.py`) verifies the address calculation, base mapping and exact input width. It checks the [byte order](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/computation.rs) of memory inputs and compares the complete decision diagram with the recovered XOR at every admitted masked count. Upper bits of CL stay symbolic. Across the five profiles, 99 of 100 rows have complete OF expressions. The Rust comparison (`tests/measured_flags.rs`) checks **170,400** observations and **1,440** unresolved cases. Each unit is a profile, encoding and count byte, counted separately from the table at the top.

On Ryzen 7700X, zero-based row 52,434 has no OF computation for RCR m32, CL with bases R8, R9, R10, R11, R14 or R15. All 240 admitted CL values for each of those six forms remain unknown. The low bases and qword operands have independent complete rows. Each of the other four profiles has 34,368 observations. Unknown CL, 16-bit operands, other addressing modes, extra prefixes and other processors remain outside this comparison.

## Reproducing the comparison

Run these checks from the root of the source archive. The Rust tests in `backends/x86/tests/measured_flags.rs` require only Cargo. They include excluded forms, invalid LOCKs, disabled features, all prior-status combinations for selected divisions and every imm8 count for sampled single and double shifts.

```sh
cargo test -p varcha-x86 --all-features --test measured_flags
```

For the independent archive check, obtain `semantics.7z` from the [published libLISA download](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/README.md#using-the-semantics). The [OSF dataset](https://osf.io/2hfq9/?view_only=a9fb6f0d639b46a287b0ade9f293b249) lists the archive SHA-256 as `da83bdac3f3ba4cb9e86335896d24f7fefa27b6b0f5cb7b1d14545e079753ff9`. Set `LIBLISA_ARCHIVE` to its local path. The optional test uses Python 3.11+ and 7-Zip, found by default as `python` and `7z`. Set `PYTHON` and `LIBLISA_7Z` to override those commands.

```sh
cargo test -p varcha-x86 --all-features --release --test measured_flags liblisa_archive -- --ignored --nocapture
```

The independent reader in `backends/x86/tests/liblisa.py` checks the hash and streams the five members without writing out the 8.36 GB of JSON. It matches encoding bits and part mappings, excludes marked errors and external inputs, and reads the [six RFlags bytes](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/arch/x64/mod.rs#L154-L158) in CF, PF, AF, ZF, SF, OF order. A flag absent from the model's output set is preserved. A present output with no computation yields no constant. For memory operands the comparison requires an exact data-access width and a zero constant address offset. The [displacement comparison](#double-shifts-with-displacement) also verifies a signed variable address term. Broader matching rows must agree on the flags. Only width-matched rows contribute to the synthesis row counts.

The reader checks unmodified bits, direct constants, result parity and the input-bit terms for register and direct memory rotates. It rejects missing or conflicting evidence for each claimed bit. The Rust test decodes every candidate and compares the returned masks and overflow expression while checking that the architectural result is unchanged. For the documented gaps the reader verifies the missing evidence and the Rust test requires the affected bit to remain unresolved.
