# x86 effects ledger

Release gate A3 requires register, memory, stack, flag and x87/MXCSR effects for every x86 form, or an explicit and documented unknown. [`audit::audit`](src/effects/audit.rs) answers this per instruction and [EFFECTS.psv](EFFECTS.psv) records the answer for every form ID in every mode. The approach mirrors the [A64 ledger](../arm/EFFECTS.md).

## The query

`audit::audit(&i)` returns an `Audit` with one `Coverage` per `Category`. It runs the public queries on the instruction and names the family of anything they leave open. A form's ledger row is the union over its register and memory representatives, so a category is reported if any operand shape of the form has it.

| Category | Meaning |
|---|---|
| `registers` | Explicit and implicit registers: general, vector, mask, segment, control, debug, bounds and tile registers and XCR0-governed state |
| `memory` | Explicit and implicit data memory, excluding the stack. Address-only operands (LEA, hint NOPs) are not accesses |
| `stack` | The stack pointer, stack memory and the stack adjustment |
| `flags` | RFLAGS CF, PF, AF, ZF, SF, OF, DF, IF and AC |
| `x87` | Condition codes, TOP, control word, tag word and exception status, including MMX transitions |
| `mxcsr` | Rounding control, DAZ, FTZ, exception masks and sticky exception flags |

`Coverage::None` states that the form has no effect in the category. `Coverage::Known(source)` names the public query that reports it. The value can still be data dependent, as for the stack adjustment of LEAVE or `mov rsp, rax`. `Coverage::Unknown(gap)` names the documented reason that additional effects may exist. The ledger spells these as `-`, the source name, and `?` followed by the gap name.

| Source | Queries |
|---|---|
| `usage` | `usage`, `usage_with_stack` and `usage_with_repeat`. A `UNKNOWN_REGISTERS`, `UNKNOWN_MEMORY` or modeled-frame `UNKNOWN_STACK` bit makes the category unknown |
| `flags` | `analyze`, `flags` and the processor refinements of `flags_for` |
| `x87` | `x87_condition`, `x87_stack` and `x87_state` |
| `mxcsr` | `mxcsr` |

## Totals

The ledger lists 17,417 form IDs: 4,598, 4,597 and 8,222 in 16-, 32- and 64-bit mode, the union of the eleven dialect profiles of the [metadata round trip](OPINFO.md#every-form-encodes-and-decodes-back). Each row names the first dialect that has the form. 16,223 forms have no unknown category and 1,194 keep a documented one.

| Category | None | Known | Unknown |
|---|---:|---:|---:|
| Registers | 675 | 16,389 | 353 |
| Memory | 2,530 | 14,386 | 501 |
| Stack | 17,097 | 185 | 135 |
| Flags | 13,747 | 3,576 | 94 |
| x87 | 16,282 | 1,109 | 26 |
| MXCSR | 13,789 | 3,048 | 580 |

## Explicit unknowns

Counts are forms over all three modes. A form can have several unknown categories, all with the same reason.

| Gap | Forms | Categories | Reason |
|---|---:|---|---|
| `mxcsr-class` | 580 | MXCSR | The AVX10.3 and AVX10_V2_AUX FP8, FP6 and FP4 conversions, including the saturating BF16 and FP16 forms, VCVT[T]{PS,PH}2I[U]BS, the AVX-512ER approximations and XOP VFRCZ. The [independent references](#classification-with-independent-references) disagree on them, only one has them, or (AVX-512ER) neither gives the exception set. |
| `historical` | 118 | registers, memory, x87, stack | LOADALL, STOREALL, ALTINST, JMPE, XBTS, IBTS, the Cyrix and undocumented operations, and the 8087, 287XL and 387SL x87 controls FNENI, FNDISI, FNSETPM, FNSTDW, FNSTSG and FRSTPM. See [HISTORICAL.md](HISTORICAL.md) and [CYRIX.md](CYRIX.md). |
| `padlock` | 99 | memory | PadLock and Zhaoxin control words, key schedules and pointer tables. See [VENDOR.md](VENDOR.md). |
| `vm-transfer` | 82 | registers, memory, flags, stack | VMX, SVM and TDX entry and exit, VMCS and VMCB pointers and VMFUNC leaves. Guest and host state replace the stack pointer and segment state. The flags are known for the VM entries VMLAUNCH, VMRESUME and VMRUN (below). The other transitions keep RFLAGS under this gap. |
| `far-transfer` | 58 | registers, memory, stack | Far CALL, JMP, RET and IRET in legacy modes, and UIRET, ERETU and ERETS: call and task gates, privilege changes and the frame loaded. |
| `bit-string` | 40 | memory | BT, BTS, BTR and BTC with memory and a register bit offset address another word. `bit_string_use` resolves it with a known offset. |
| `hidden-state` | 26 | registers, memory | SWAPGS, STGI, CLGI, the user-interrupt controls and SENDUIPI, and the TSX suspend-tracking pair. |
| `enclave` | 24 | registers, memory, flags, stack | SGX ENCLS, ENCLU and ENCLV, PCONFIG, GETSEC and SKINIT leaf functions. |
| `xstate` | 24 | registers | The XSAVE family: XCR0, IA32_XSS and EDX:EAX select components. `usage` lists every possible register conditionally. |
| `shadow-stack` | 22 | registers, memory | SETSSBSY, CLRSSBSY, SAVEPREVSSP, RSTORSSP and INCSSP: the SSP and shadow-stack tokens. |
| `tile` | 26 | memory | TILELOADD, TILESTORED, the transposed loads and their APX-promoted forms: rows follow the tile configuration and stride. |
| `snp` | 16 | memory | PSMASH, PVALIDATE, RMPADJUST, RMPUPDATE and RMPQUERY: RMP entries. |
| `knc` | 16 | memory | Knights Corner VLOADUNPACK and VPACKSTORE halves crossing a 64-byte line. |
| `interrupt` | 14 | registers, memory, stack | INT n, INT3, INTO and INT1: gate type, stack switch and frame. The flags are known (below). |
| `lwp` | 12 | memory | AMD LWP control block and ring buffer. |
| `system-call` | 11 | registers, stack | SYSENTER and SYSEXIT stack pointers and the MSR-selected SYSCALL targets. |
| `cache-line` | 8 | memory | CLZERO clears a cache line of implementation-defined size. |
| `bounds-table` | 6 | memory | MPX BNDLDX and BNDSTX bounds-table entries. |
| `transaction` | 4 | registers, stack | XABORT rolls back to the outermost XBEGIN. |
| `smm` | 4 | registers, memory, flags, stack | RSM restores the SMRAM state save map. |
| `msr-list` | 4 | memory | RDMSRLIST and WRMSRLIST tables of MSR addresses and values. |

The F2-on-string (`repeat-f2`) and `unclassified` reasons are defined but no form has them. The ledger test rejects `unclassified`.

## MXCSR

`mxcsr(&i)` reports the MXCSR uses of SSE, AVX, AVX-512, AVX-512 FP16 and AVX10 floating-point forms on successful execution. Each possible exception reads its mask bit and sets its sticky flag when masked. An unmasked one raises #XM instead.

| Field | Meaning |
|---|---|
| `rounding` | RC selects the rounding. False for truncating conversions, embedded rounding and an immediate that overrides it (ROUNDPS, RNDSCALE and REDUCE without imm8 bit 2, VCVTPS2PH without imm8 bit 2) |
| `daz` | DAZ applies to floating-point inputs |
| `exceptions` | `MXCSR_IE`, `MXCSR_DE`, `MXCSR_ZE`, `MXCSR_OE`, `MXCSR_UE` and `MXCSR_PE` the operation can set. `MXCSR_UE` implies FTZ. Zero with EVEX embedded rounding or SAE |
| `image` | Whole-register transfer: Read for STMXCSR and FXSAVE, Write for LDMXCSR and FXRSTOR, conditional for the XSAVE family |

The classes follow the Intel SDM's per-instruction "SIMD Floating-Point Exceptions" sections:

| Class | Forms | Exceptions | RC |
|---|---|---|---|
| Arithmetic | ADD, SUB, MUL, ADDSUB, HADD, HSUB, DPPS, DPPD, SCALEF, FMA and FMA4, the FP16 complex products, V4FMADD | IE, DE, OE, UE, PE | Yes |
| Division | DIV | IE, DE, ZE, OE, UE, PE | Yes |
| Square root | SQRT | IE, DE, PE | Yes |
| Comparison | MIN, MAX, MINMAX, RANGE, CMP, COMI, UCOMI, COMX, UCOMX | IE, DE | No |
| Rounding | ROUND, RNDSCALE, REDUCE | IE, PE unless imm8 bit 3 | imm8 bit 2 |
| Extraction | GETEXP, GETMANT | IE, DE | No |
| Fixup | FIXUPIMM | IE, ZE | No |
| Approximation | RCP14, RSQRT14 | None, DAZ applies | No |
| Floating point to integer | CVT(T)xx2DQ, QQ, UDQ, UQQ, SI, USI, PI, W, UW | IE, PE | Unless truncating |
| Integer to floating point | CVTxx2PS, PD, SS, SD, PH, SH | PE | Yes |
| Narrowing | CVTPD2PS, CVTSD2SS, CVTPS2PH(X), CVTPD2PH, CVTSx2SH | IE, DE, OE, UE, PE | Yes |
| Widening | CVTPS2PD, CVTSS2SD, CVTPH2PS(X), CVTPH2PD, CVTSH2Sx | IE, DE | No |

Conversions of a 32-bit integer to double precision (CVTDQ2PD, CVTUDQ2PD, CVTPI2PD and the 32-bit sources of CVTSI2SD and CVTUSI2SD) are exact and report no MXCSR use. Legacy RCPPS and RSQRTPS, BF16 conversions and arithmetic, AVX-NE-CONVERT, the logical, move, shuffle and blend forms, FPCLASS and AMX tile arithmetic do not use MXCSR. Neither do the AVX10.2 FP8 and BF16-to-integer conversions and VDPPHPS ([below](#classification-with-independent-references)). ACE TOP1PS and TOP1PD use the existing `ace_mxcsr` rules.

### Classification with independent references

The `mxcsr-class` families have no SDM page in this repository. Two independent machine-readable references stand in for it: the LLVM 21.1.0 X86 instruction definitions (`mayRaiseFPException` and `Uses = [MXCSR]`), dumped with `llvm-tblgen -dump-json` from the `llvmorg-21.1.0` tag as in [the LLVM inventory](../../tools/llvm_x86_inventory.py), and the `MXCSR` attribute of the pinned XED 65b44abb (v2026.11.29) records with their exception class (AVX512-E2 and E3 report SIMD floating-point exceptions, E4 and E4NF do not). Calibrated on classified forms, both mark CVTTPS2DQ, GETEXP and CVTPS2PH as raising, RCP14 and RSQRT14 as reading MXCSR without exceptions, and VDPBF16PS and VCVTNEPS2BF16 as independent of MXCSR. The calibration forms are unchanged since XED 2025.06.08, the release first used for this table. A family is classified only where LLVM and XED agree. A family that only one reference has stays a gap.

| Families | Forms | LLVM 21 | XED 2025.06.08 | XED 65b44abb (pinned) | Result |
|---|---:|---|---|---|---|
| VCVTT{PS,PD}2{DQ,UDQ,QQ,UQQ}S, VCVTT{SS,SD}2[U]SIS | 88 | Raises, MXCSR | MXCSR, E2 or E3NF | MXCSR, E2 or E3NF | The class of the non-saturating truncations: IE and PE, DAZ, no RC |
| VCVT[T]BF162I[U]BS | 36 | No exception, no MXCSR | No MXCSR, E4 | No MXCSR, E4 | No MXCSR use |
| VDPPHPS | 9 | No exception, no MXCSR | No MXCSR, E4 | No MXCSR, E4 | No MXCSR use |
| VCVT[BIAS]PH2{BF8,HF8}[S], VCVT2PH2{BF8,HF8}[S] | 108 | No exception, no MXCSR | MXCSR, E4NF | No MXCSR, E4NF | No MXCSR use, since 65b44abb |
| VCVTHF82PH | 9 | No exception, no MXCSR | MXCSR, E2 | No MXCSR, E4 | No MXCSR use, since 65b44abb |
| VCVT[T]{PS,PH}2I[U]BS | 72 | No exception (MXCSR only with embedded rounding) | MXCSR, E2 | MXCSR, E2 | Gap: the references disagree |
| XOP VFRCZ | 18 | No exception, no MXCSR | MXCSR | MXCSR | Gap: the references disagree |
| AVX-512ER VEXP2, VRCP28, VRSQRT28 and the Knights Corner VEXP223PS | 31 | Raises, MXCSR | MXCSR, E2 or E3 | MXCSR, E2 or E3 | Gap: neither gives the exception set, and neither has VEXP223PS |
| AVX10.3 and AVX10_V2_AUX FP8, FP6 and FP4 conversions, including the saturating BF16 and FP16 forms | 459 | Absent | Absent | No MXCSR; E4NF or E4, E7NM for FP6, E2 for VCVT{BF8,HF8}2BF16 | Gap: only XED has them |

The saturating truncations differ from CVTT only in returning the saturated value instead of the integer indefinite. Their exception set is taken from the non-saturating forms. `fp_state` and the effects digest check the result.

The pinned XED drops the MXCSR attribute of the 13 AVX10.2 FP8 conversion classes and moves VCVTHF82PH from E2 to E4. No other MXCSR attribute changes except the new ACE TOP1PS and TOP1PD, which `ace_mxcsr` already reports. With LLVM 21 now in agreement, the 117 FP8 forms report no MXCSR use. The [`fp_state`](tests/fp_state.rs) test checks one XED witness of each of the 13 classes and of the families that stay in the gap. Against the parent commit, the effects digest changes 17,090 of 15,990,780 records, all in these 13 classes: 1,950 form representatives and 15,140 XED witness inputs. The packed queries still equal the record queries. The AVX10.3 and AVX10_V2_AUX conversions keep the gap: LLVM 21 lacks them, and XED's exception classes for them are not uniform.

## x87 state

`x87_state(&i)` reports the uses of the x87 control word, tag word and exception status beside the condition codes of `x87_condition` and the TOP movement of `x87_stack`. Every computational x87 form reads the control word (exception masks and, where it rounds, RC and PC) and may set exception flags (`ConditionalWrite`). FNINIT, FRSTOR and FLDENV write all three. FNSAVE reads and reinitializes them, FNSTENV stores them and then masks all exceptions, FNSTCW, FLDCW, FNSTSW and FNCLEX transfer one word, FFREE and FFREEP write a tag, and FNOP, FINCSTP, FDECSTP and FXAM raise no x87 exception. FXSAVE and FXRSTOR read or write all three and the XSAVE family does so conditionally. MMX forms with an MMX register operand set TOP to zero and mark every tag valid (`top_reset`). EMMS and FEMMS mark every tag empty.

## Interrupt and VM entry flags

`analyze` reports the flags of interrupt delivery for INT n, INT3, INTO and INT1. Each pushes the flags image, so every tracked flag is read. Delivery through an interrupt gate clears IF, a trap gate keeps it, and delivery in real-address mode also clears AC ([SDM INT n/INTO/INT3/INT1](https://www.felixcloutier.com/x86/intn:into:int3:int1)). The query reports IF, and in 16-bit code AC, as cleared and as `may_preserve`. INTO traps only with OF set. TF, NT, RF and VM are cleared too but lie outside the tracked mask. XED marks AC as modified in every mode; the SDM clears it only in real-address mode.

VM entry loads RFLAGS from the guest-state area ([SDM Vol. 3C 27.3.2.3](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=81)), and VMfail writes CF or ZF and clears the other status flags. VMLAUNCH and VMRESUME therefore write every tracked flag. VMRUN saves the host RFLAGS and loads the guest RFLAGS from the VMCB (AMD APM Vol. 2 15.5.1), so it reads and writes every tracked flag. The flags category of these 16 forms and of the 14 interrupt forms is now known. VM exits and the TDX and SEV transitions stay under the `vm-transfer` gap.

## Double shifts by zero and VEX gather destinations

SHLD and SHRD with a masked count of zero perform no operation (SDM SHLD/SHRD). With an immediate count of zero, or a known CL of zero passed to `analyze`, the destination is no longer reported as written: a register destination is only read and a memory destination is a read. NDD forms keep their write.

A VEX gather keeps the destination elements whose mask bit is clear and always clears the bits above the vector length. `usage` reports its destination as two events for operand 0: `ConditionalRead` and `Write`, the latter with the zero extension. XED records the same `crw` access. EVEX gathers keep their writemask rules.

These refinements change 58,341 of 15,957,172 digest records, all in the intended families: INT, INT1, INT3 and INTO (32,139), SHLD and SHRD (1,990), the classified MXCSR families (21,240), the VEX gathers (2,692) and VMLAUNCH, VMRESUME and VMRUN (280). The ledger rows of 30 interrupt and VM entry forms gain known flags and 133 forms leave `mxcsr-class`.

## How the ledger is checked

The [ledger test](tests/effects_ledger.rs) rebuilds the register and memory representative of each row with its dialect profile, requires the union of their audits to match the row exactly, rejects `?unclassified` and pins the form count. The ignored release-mode test walks `forms` for every dialect and mode and requires the same rows. Set `VARCHA_BLESS` to a path to write a regenerated ledger. [Independent encodings](tests/fp_state.rs) check the MXCSR and x87 state classes.

```sh
cargo test --frozen -p varcha-x86 --all-features --test effects_ledger --test fp_state
cargo test --frozen --release -p varcha-x86 --all-features --test effects_ledger -- --ignored
```

## Comparison with iced

The [per-form client](../../benchmarks/comparison/src/bin/check_effects.rs) builds a register and a memory representative of every form of the default profile in each mode, encodes it, decodes the same bytes with iced and compares RFLAGS, registers, memory and stack use with `InstructionInfoFactory`. iced has no MXCSR or x87 control and tag registers, so those categories are compared only with XED.

```powershell
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features effects-check --bin check_effects
```

| Mode | Forms | Representatives | iced cannot decode | Compared | Identical | Flags | Registers | Memory | Stack |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 4,498 | 7,981 | 878 | 7,101 | 6,911 | 7,023 | 7,037 | 7,033 | 7,081 |
| 32 | 4,498 | 7,981 | 878 | 7,101 | 6,911 | 7,023 | 7,037 | 7,033 | 7,081 |
| 64 | 7,862 | 13,917 | 6,284 | 7,633 | 7,409 | 7,534 | 7,560 | 7,565 | 7,610 |
| **Total** | **16,858** | **29,879** | **8,040** | **21,835** | **21,231** | **21,580** | **21,634** | **21,631** | **21,772** |

iced cannot decode APX REX2 and map 4, AVX10.2, BF16 and FP8, the newer AMX forms, MSR immediates, MOVRS and UDB. Another 22 representatives need an iced decoder option and 18 of them are compared. Every one of the 604 differing instructions falls into one or more of 35 reviewed classes, and the client prints each class with its count:

* **Flags (255).** Rotates, shifts and double shifts by CL keep the union of the count-dependent outcomes, SAR by one clears OF, and SHL and SHR leave CF undefined at a count of the operand width or more (SDM SAL/SAR/SHL/SHR, RCL/RCR/ROL/ROR, SHLD). iced reports one outcome. SYSCALL and SYSRET in 16- and 32-bit code use the legacy protected-mode masks documented in [INSTRUCTION-INFO.md](INSTRUCTION-INFO.md#system-call-flags). INT n, INT1, INT3 and INTO read the flags image and may clear IF, and VMLAUNCH, VMRESUME and VMRUN write the guest RFLAGS ([below](#interrupt-and-vm-entry-flags)). iced reports no flags for interrupts and only the VMfail constants for VM entry.
* **Registers (156).** Varcha writes CS on far transfers, CS and SS on SYSCALL and SYSENTER, the GPRs and selectors restored by RSM, VM entry and VMRUN state, SKINIT's CR0 read, the XSAVE and FXSAVE register images and XABORT's EAX status. It reads the destination of INSERTQ with immediates, which keeps unselected bits (AMD APM), decodes 0F 18 /4 as PREFETCHRST2 and reads the destination of a VEX gather conditionally.
* **PadLock (51).** Conditional accumulator, feedback and pointer updates from the VIA and Zhaoxin documentation. These rest on vendor text alone and stay listed as uncertain in [VENDOR.md](VENDOR.md).
* **Memory (177).** VEX gathers, VMASKMOV, VPMASKMOV and the byte masked stores access only selected elements. iced reports unconditional accesses.
* **Stack (63).** INT, LEAVE, SYSENTER, SYSEXIT and the VM and SEAM transitions have no fixed stack adjustment. iced reports zero. The 16-bit IRET in long mode writes SP and is listed as uncertain: the SDM pops SS:RSP but does not state the upper bits.

## Comparison with XED

The [XED client](examples/check_xed_effects.rs) joins each of the 129,862 observations of the [witness inventory](XED-INVENTORY.md) to the effective record of the pinned XED 65b44abb (v2026.11.29) datafiles with the same ICLASS and pattern, decodes the bytes with Varcha and compares RFLAGS, the x87 condition codes and stack movement, registers and memory. The datafiles are read as text.

```sh
cargo run --frozen --release -p varcha-x86 --all-features --example check_xed_effects -- <xed>/datafiles target/xed-inventory
```

| Mode | Witnesses | Compared | RFLAGS | x87 | Registers | Memory | All four |
|---|---:|---:|---:|---:|---:|---:|---:|
| 16 | 29,373 | 29,368 | 28,956 | 293 of 311 | 23,788 | 21,823 | 18,330 |
| 32 | 34,692 | 34,687 | 34,229 | 293 of 311 | 28,734 | 26,663 | 23,116 |
| 64 | 65,797 | 65,792 | 63,628 | 530 of 570 | 54,639 | 45,889 | 36,930 |
| **Total** | **129,862** | **129,847** | **126,813** | **1,116 of 1,192** | **107,161** | **94,375** | **78,376** |

Every witness joins a record with the same ICLASS and pattern. Nine are excluded because the inventory already records a different identity, and six VCVTTBF162I[U]BS register forms with EVEX.b no longer decode as available. The local XED 2025.06.08 datafiles, used before the pinned revision was on this host, have no record for 2,704 witnesses in 89 newer ICLASS labels and four TILEMOVROW witnesses. With them the client compares 127,139 witnesses, of which 124,105 agree on RFLAGS, 104,752 on registers, 92,108 on memory and 76,225 on all four.

The client assigns every difference to one of 120 classes with a verdict, and the MXCSR and x87 state comparisons below add 28 more. The largest are representation choices: merge masking reads the old destination (15,369 register differences) and masked, gathered and scattered memory is conditional (34,445 memory differences), 64-bit code reports only FS and GS as segment inputs, and Varcha drops the inputs of zero idioms. The reviewed XED datafile errors are SBB's undefined AF, BLSI's cleared CF, the LWP register directions, ENQCMD's missing store and BSRINIT's missing BSR0 write. Masked AVX10.3 and AVX10_V2_AUX forms that 2025.06.08 could not join fall into the masking classes. VPMLDSABFLYDQ does not read its destination with pair selection 2 or 3, which every witness uses ([AVX10-MATRIX.md](AVX10-MATRIX.md)), and TOP1PD reads the odd register of its source pair. The client aligns XED's BSR0 operand with `Register::BSR0`, so the BSR0 reads and writes of the ACE forms agree. The open classes are listed under [remaining work](#remaining-work).

The same client compares `mxcsr` with XED's MXCSR and MXCSR_RD attributes and MXCSR operands, and `x87_state` with the X87CONTROL, X87TAG and X87STATUS operands and the x87 state attributes.

| MXCSR result | Witnesses | Verdict |
|---|---:|---|
| Both report a use | 24,382 | |
| Neither reports a use | 101,088 | |
| XED only, `mxcsr-class` gap | 1,464 | VCVT[T]{PS,PH}2I[U]BS, AVX-512ER and VFRCZ |
| XED none, `mxcsr-class` gap | 2,312 | The AVX10.3 and AVX10_V2_AUX FP8, FP6 and FP4 conversions, which LLVM 21 lacks |
| XED only, no use in Varcha | 529 | CVTSI2SD from a 32-bit source and CVTPI2PD are exact. Integer-source conversions with EVEX embedded rounding consult nothing. FPCLASS lists no SIMD floating-point exception, but LLVM and XED both list MXCSR. Uncertain |
| Varcha only | 72 | FXSAVE, FXRSTOR and the XSAVE family transfer MXCSR (SDM Vol. 1 10.5 and 13.7–13.8). XED marks only the XMM state |

XED 65b44abb agrees on MXCSR for 125,470 of 129,847 witnesses. 3,776 of the others are documented `mxcsr-class` unknowns and 601 have a reviewed verdict. Every LDMXCSR, STMXCSR, VLDMXCSR and VSTMXCSR image transfer agrees. The [classification with independent references](#classification-with-independent-references) moved 1,090 witnesses of the saturating truncations from the gap into agreement, and the BF16-to-integer conversions and VDPPHPS, which have no MXCSR use in XED, out of the gap. With the pinned datafiles it also moves the 1,364 witnesses of the AVX10.2 FP8 conversions into agreement. XED 2025.06.08 agreed for 123,710 of 127,139 witnesses. It still lists MXCSR for the FP8 conversions, so they count as XED-only there.

Of 2,164 witnesses where either side declares x87 state, 74 are identical and 1,039 differ only in two expected ways: Varcha reads the control word on every computational form (exception masks, and RC and PC where it rounds, SDM Vol. 1 8.1.5) and makes the exception-status write conditional (8.1.3). The other 1,051 differences favor the SDM: MMX forms mark every tag valid and reset TOP (9.5.1), the XSAVE family depends on the state mask, FNSTENV stores and then masks, FLDENV loads the tag word, WAIT reads the status and EMMS writes only tags. In the remaining classes XED's status write stands for C0–C3 or TOP, which `x87_condition` and `x87_stack` report.

## Remaining work

* VM exits and the TDX and SEV transitions (VMCALL, VMMCALL, VMGEXIT, TDCALL, SEAMCALL, SEAMRET, SEAMOPS) keep RFLAGS under the `vm-transfer` gap: the flags after the hypervisor resumes the guest are its choice.
* GETSEC's EAX and EBX outputs and SEAMCALL's RAX status are under the `enclave` and `vm-transfer` gaps. BNDLDX and BNDSTX table entries stay unknown.
* The `mxcsr-class` families need the AVX10.2, AVX10.3 and Xeon Phi instruction pages, which are not available offline, or an agreement between LLVM and XED. LLVM 21 has none of the AVX10.3 and AVX10_V2_AUX conversions, and LLVM and XED still disagree on the IBS conversions and VFRCZ.

## Scope

The audit states which query describes a category. It does not itself prove the values: the comparisons above, the per-family tests and [INSTRUCTION-INFO.md](INSTRUCTION-INFO.md) and [USAGE.md](USAGE.md) do. Privilege checks, faults, memory ordering and processor-specific values of undefined flags, which [FLAGS.md](FLAGS.md) covers separately, remain outside the ledger.
