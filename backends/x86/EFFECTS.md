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

The ledger lists 17,417 form IDs: 4,598, 4,597 and 8,222 in 16-, 32- and 64-bit mode, the union of the eleven dialect profiles of the [metadata round trip](OPINFO.md#every-form-encodes-and-decodes-back). Each row names the first dialect that has the form. 16,295 forms have no unknown category and 1,122 keep a documented one. [Evidence limits](#evidence-limits-of-the-unknowns) says which of them a reference on this host could settle.

| Category | None | Known | Unknown |
|---|---:|---:|---:|
| Registers | 675 | 16,389 | 353 |
| Memory | 2,530 | 14,386 | 501 |
| Stack | 17,097 | 185 | 135 |
| Flags | 13,747 | 3,576 | 94 |
| x87 | 16,282 | 1,109 | 26 |
| MXCSR | 13,789 | 3,120 | 508 |

## Explicit unknowns

Counts are forms over all three modes. A form can have several unknown categories, all with the same reason.

| Gap | Forms | Categories | Reason |
|---|---:|---|---|
| `mxcsr-class` | 508 | MXCSR | The AVX10.3 and AVX10_V2_AUX FP8, FP6 and FP4 conversions, including the saturating BF16 and FP16 forms, the AVX-512ER approximations with the Knights Corner VEXP223PS, and XOP VFRCZ. Of the [independent references](#classification-with-independent-references), only XED has the conversions and gives VFRCZ an MXCSR use, and only bddisasm gives the AVX-512ER exception set, with no RC or DAZ. |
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

## Evidence limits of the unknowns

Release gate A3 accepts a documented unknown. The 1,122 fall into three groups by what could settle them: 508 MXCSR forms that a document or a processor could settle, 217 historical and vendor forms, and 397 forms whose effects depend on run-time state. The references on rustbox are the pinned XED 65b44abb datafiles, the LLVM 21.1.0 TableGen sources and the LLVM 21.1.8 tools, the bddisasm 3.1.2 and Zydis b4ebc9a tables of the D1 fuzzing workers, the libLISA data in this repository and the host's Intel Core Ultra 7 265.

| Unknowns | Forms | What the references on rustbox give | What would settle them |
|---|---:|---|---|
| AVX10.3 FP8, FP6 and FP4 conversions | 288 | Only XED has them: no MXCSR attribute, class E4NF with fixed RNE or stochastic rounding, but E2 for VCVTBF82BF16 and VCVTHF82BF16. LLVM 21, bddisasm and Zydis lack them | Intel's AVX10.3 specification, or a processor with AVX10.3 |
| AVX10_V2_AUX conversions | 171 | Only XED: no MXCSR attribute, class E4, E4NF or E7NM. Zydis has XED's classes, but it compares its tables with XED's and records MXCSR only as the operand of (V)LDMXCSR and (V)STMXCSR. LLVM 21 and bddisasm lack them | Intel's specification of the auxiliary conversions, or a processor with them |
| AVX-512ER VEXP2, VRCP28 and VRSQRT28 | 30 | LLVM 21 and XED agree that they read MXCSR and raise exceptions. Only bddisasm gives the set (IE and OE, or IE and ZE). None states whether RC and DAZ apply | Intel's Xeon Phi instruction reference, or a Knights Landing or Knights Mill processor |
| Knights Corner VEXP223PS | 1 | No MXCSR data: XED, LLVM and bddisasm lack it, and Zydis records no MXCSR use | The Knights Corner instruction reference |
| XOP VFRCZ | 18 | Only XED gives an MXCSR use, without an exception class. LLVM 21's XOP records and bddisasm's XOP table annotate no floating-point form | AMD's APM Vol. 4, or a Bulldozer-family processor |
| `historical` | 118 | No reference has the effects of LOADALL, STOREALL, ALTINST, JMPE, XBTS, IBTS, the Cyrix and undocumented operations or the 8087, 287XL and 387SL controls | The original processors. Measurement here would show only what this processor does with the bytes |
| `padlock` | 99 | XED and iced give the registers and the source and destination pointers. The control word, key schedule and pointer tables are read at run time, and their extent follows their contents | A VIA or Zhaoxin processor would show single cases, not a fixed extent |
| System, VM, enclave and far transitions, interrupts, bit strings, XSAVE, tiles, shadow stacks and the other run-time gaps | 397 | The effects follow descriptors, gates, the VMCS or VMCB, the hypervisor, XCR0 and IA32_XSS, MSRs, the tile configuration and operand values. `usage`, `analyze` and `audit` name the open part | Nothing static: these are functions of state the instruction bytes do not carry, and the privileged forms cannot run in a user process |

None of the 508 `mxcsr-class` forms runs on the Core Ultra 7 265: CPUID reports no AVX-512F (leaf 7 EBX bit 16), AVX-512ER (bit 27), AVX10 (leaf 7.1 EDX bit 19) or XOP (leaf 80000001h ECX bit 11). The documents they need are not on rustbox, and fetching one is a download that needs approval. The other 614 do not wait for a reference: 397 depend on run-time state, and the 217 historical and vendor forms rest on hidden state, vendor text and processors that no machine-readable reference covers.

## MXCSR

`mxcsr(&i)` reports the MXCSR uses of SSE, AVX, AVX-512, AVX-512 FP16 and AVX10 floating-point forms on successful execution. Each possible exception reads its mask bit and sets its sticky flag when masked. An unmasked one raises #XM instead.

| Field | Meaning |
|---|---|
| `rounding` | RC selects the rounding. False for truncating conversions, embedded rounding and an immediate that overrides it (ROUNDPS, RNDSCALE and REDUCE without imm8 bit 2, VCVTPS2PH without imm8 bit 2) |
| `daz` | DAZ applies to floating-point inputs |
| `ftz` | FTZ applies to tiny results. Set for every operation that can underflow, also with EVEX embedded rounding or SAE, which suppress the flag but not FTZ, and from `ace_mxcsr` for TOP1PS and TOP1PD. Clear for VCVTPS2PH, which can underflow but ignores FTZ ([measured](#measured-on-the-core-ultra-7-265)) |
| `exceptions` | `MXCSR_IE`, `MXCSR_DE`, `MXCSR_ZE`, `MXCSR_OE`, `MXCSR_UE` and `MXCSR_PE` the operation can set. Zero with EVEX embedded rounding or SAE |
| `image` | Whole-register transfer: Read for STMXCSR and FXSAVE, Write for LDMXCSR and FXRSTOR, conditional for the XSAVE family |

The classes follow the Intel SDM's per-instruction "SIMD Floating-Point Exceptions" sections:

| Class | Forms | Exceptions | RC |
|---|---|---|---|
| Arithmetic | ADD, SUB, MUL, ADDSUB, HADD, HSUB, DPPS, DPPD, SCALEF, FMA and FMA4, the FP16 complex products, V4FMADD | IE, DE, OE, UE, PE | Yes |
| Division | DIV | IE, DE, ZE, OE, UE, PE | Yes |
| Square root | SQRT | IE, DE, PE | Yes |
| Comparison | MIN, MAX, MINMAX, RANGE, CMP, COMI, UCOMI, COMX, UCOMX | IE, DE | No |
| Rounding | ROUND, RNDSCALE, REDUCE | IE, PE unless imm8 bit 3, UE for VRNDSCALEPH and VRNDSCALESH | imm8 bit 2 |
| Extraction | GETEXP, GETMANT | IE, DE | No |
| Fixup | FIXUPIMM | IE, ZE | No |
| Approximation | RCP14, RSQRT14 | None, DAZ applies | No |
| Floating point to integer | CVT(T)xx2DQ, QQ, UDQ, UQQ, SI, USI, PI, W, UW, IBS, IUBS | IE, PE | Unless truncating |
| Integer to floating point | CVTxx2PS, PD, SS, SD, PH, SH | PE, and OE for a half-precision result from any integer but a signed word | Yes |
| Narrowing | CVTPD2PS, CVTSD2SS, CVTPS2PH(X), CVTPD2PH, CVTSx2SH | IE, DE, OE, UE, PE | Yes |
| Widening | CVTPS2PD, CVTSS2SD, CVTPH2PSX, CVTPH2PD, CVTSH2Sx | IE, DE | No |
| F16C widening | VCVTPH2PS (VEX and EVEX) | IE, DAZ does not apply | No |

Conversions of a 32-bit integer to double precision (CVTDQ2PD, CVTUDQ2PD, CVTPI2PD and the 32-bit sources of CVTSI2SD and CVTUSI2SD) are exact and report no MXCSR use. Legacy RCPPS and RSQRTPS, BF16 conversions and arithmetic, AVX-NE-CONVERT, the logical, move, shuffle and blend forms, FPCLASS and AMX tile arithmetic do not use MXCSR. Neither do the AVX10.2 FP8 and BF16-to-integer conversions and VDPPHPS ([below](#classification-with-independent-references)). ACE TOP1PS and TOP1PD use the existing `ace_mxcsr` rules.

Three rules come from the [bddisasm comparison](#comparison-with-bddisasm) and the [measurement](#measured-on-the-core-ultra-7-265) rather than the SDM tables. A half-precision result overflows above 65504, which every integer source except a signed word can exceed, so VCVTDQ2PH, VCVTUDQ2PH, VCVTQQ2PH, VCVTUQQ2PH, VCVTUW2PH, VCVTSI2SH and VCVTUSI2SH add OE. VRNDSCALEPH and VRNDSCALESH can return 2^-15, below the smallest half-precision normal, so they add UE. VRNDSCALEPS and the REDUCE forms cannot underflow. The F16C VCVTPH2PS sets only IE and ignores DAZ on this host's processor, and bddisasm gives IE to both of its encodings. The AVX-512 FP16 form VCVTPH2PSX keeps IE and DE.

### Classification with independent references

The `mxcsr-class` families have no SDM page in this repository. Three independent machine-readable references stand in for it. The LLVM 21.1.0 X86 instruction definitions give `mayRaiseFPException` and `Uses = [MXCSR]`, dumped with `llvm-tblgen -dump-json` from the `llvmorg-21.1.0` tag as in [the LLVM inventory](../../tools/llvm_x86_inventory.py). The pinned XED 65b44abb (v2026.11.29) records give the `MXCSR` attribute and an exception class: AVX512-E2 and E3 report SIMD floating-point exceptions, E4 and E4NF do not. The bddisasm 3.1.2 (8d4420c) instruction tables, the D1 fuzzing worker's, list the exceptions of each encoding in their `x:` field, which their isagenerator README also describes as the MXCSR flags accessed. Calibrated on classified forms, all three mark CVTTPS2DQ, GETEXP and CVTPS2PH as raising, and RCP14 and RSQRT14 as raising nothing. LLVM and XED also mark RCP14 and RSQRT14 as reading MXCSR. bddisasm agrees with `mxcsr` on 405 of 426 mnemonics, and every difference has a reviewed verdict ([below](#comparison-with-bddisasm)). A family is classified where two references agree on its MXCSR use and exceptions, and a dissent from the third is contradicted by that reference's own records. A family that only one reference has stays a gap.

| Families | Forms | LLVM 21 | XED 65b44abb (pinned) | bddisasm 3.1.2 | Result |
|---|---:|---|---|---|---|
| VCVTT{PS,PD}2{DQ,UDQ,QQ,UQQ}S, VCVTT{SS,SD}2[U]SIS | 88 | Raises, MXCSR | MXCSR, E2 or E3NF | IE, PE | The class of the non-saturating truncations: IE and PE, DAZ, no RC |
| VCVT[T]BF162I[U]BS | 36 | No exception, no MXCSR | No MXCSR, E4 | None, E4 | No MXCSR use |
| VDPPHPS | 9 | No exception, no MXCSR | No MXCSR, E4 | None, E4 | No MXCSR use |
| VCVT[BIAS]PH2{BF8,HF8}[S], VCVT2PH2{BF8,HF8}[S] | 108 | No exception, no MXCSR | No MXCSR, E4NF | IE, DE, OE, UE, PE, under the names before the AVX10.2 renaming | No MXCSR use, since 65b44abb |
| VCVTHF82PH | 9 | No exception, no MXCSR | No MXCSR, E4 | DE, E2, before the renaming | No MXCSR use, since 65b44abb |
| VCVT[T]{PS,PH}2I[U]BS | 72 | Base records: no exception, no MXCSR. Embedded-rounding and SAE records: MXCSR | MXCSR, E2 | IE, PE, E2 | Classified in this round: IE and PE, DAZ, RC unless truncating |
| XOP VFRCZ | 18 | No annotation on any XOP form | MXCSR, no class | No annotation on any XOP form | Gap: only XED gives a use, and none gives exceptions |
| AVX-512ER VEXP2, VRCP28, VRSQRT28 | 30 | Raises, MXCSR | MXCSR, E2 or E3 | IE and OE (VEXP2), IE and ZE (VRCP28, VRSQRT28) | Gap: only bddisasm gives the exception set, and none gives RC or DAZ |
| Knights Corner VEXP223PS | 1 | Absent | Absent | Absent | Gap: no reference |
| AVX10.3 and AVX10_V2_AUX FP8, FP6 and FP4 conversions, including the saturating BF16 and FP16 forms | 459 | Absent | No MXCSR; E4NF or E4, E7NM for FP6, E2 for VCVT{BF8,HF8}2BF16 | Absent | Gap: only XED has them |

The saturating truncations differ from CVTT only in returning the saturated value instead of the integer indefinite. Their exception set is taken from the non-saturating forms, and bddisasm gives the same set.

The IBS conversions VCVT[T]{PS,PH}2I[U]BS saturate each element to a byte. XED and bddisasm agree that they raise IE and PE. LLVM's base records carry neither an MXCSR use nor `mayRaiseFPException`, but they come from a new multiclass, `avx10_sat_cvt_rmb`, that sets neither attribute for any form. The same records have embedded-rounding (VCVTPS2IBS) and SAE (VCVTTPS2IBS) variants with `Uses = [MXCSR]`, exactly as LLVM marks the rounding and SAE variants of CVTPS2DQ and CVTTPS2DQ. In LLVM's AVX-512 definitions an embedded-rounding variant accompanies a form that otherwise rounds by MXCSR.RC, and an SAE variant a form that can raise exceptions. LLVM's base records therefore state no contrary rule, and the family takes the class of the other floating-point-to-integer conversions.

XED 65b44abb dropped the MXCSR attribute of the 13 AVX10.2 FP8 conversion classes, which XED 2025.06.08 listed, and moved VCVTHF82PH from E2 to E4. With LLVM 21 in agreement, those 117 forms report no MXCSR use. bddisasm still lists exceptions for them under their names from before the AVX10.2 renaming, as XED 2025.06.08 listed MXCSR, and lists none for VCVTBIASPH2BF8. The AVX10.3 and AVX10_V2_AUX conversions keep the gap: only XED has them, and its exception classes are not uniform.

The [`fp_state`](tests/fp_state.rs) test checks XED witnesses of the FP8 classes, of the IBS conversions and of the families that stay in the gap, the classes taken from bddisasm and the measured forms. Against `ce4c498`, the effects digest changes 19,392 of 15,990,780 records, all in the changed families: the IBS conversions (1,200 form representatives and 11,040 XED witness inputs), the integer-to-half conversions (878 and 3,740), VRNDSCALEPH and VRNDSCALESH (200 and 910) and VCVTPH2PS (254 and 1,170). The 15,660,821 packed records still equal the record queries. The ledger rows of the 72 IBS forms change from `?mxcsr-class` to `mxcsr`.

### Comparison with bddisasm

The [bddisasm client](examples/check_bddisasm_mxcsr.rs) reads the bddisasm 3.1.2 `table_*.dat` files as text and builds every form of the default profile in the three modes and of the Knights Corner profile as a register and a memory representative, skipping those with EVEX embedded rounding or SAE. For each mnemonic that `mxcsr` gives an MXCSR use, `audit` puts in `mxcsr-class` or bddisasm gives an exception, it compares the union of `mxcsr`'s exception sets with the union of bddisasm's `x:` sets. An explicit table maps the 42 AVX10.2 names that bddisasm spells as before the renaming.

```sh
cargo run --frozen --release -p varcha-x86 --all-features --example check_bddisasm_mxcsr -- \
    <bddisasm>/isagenerator/instructions
```

426 mnemonics are compared and 405 agree. 14 `mxcsr-class` mnemonics have bddisasm rows (VFRCZ without exceptions, AVX-512ER with them), and 55 have none: the 51 AVX10.3 and AVX10_V2_AUX conversions, VEXP223PS, VFMADD233PS, TOP1PS and TOP1PD. The 21 differences fall in seven reviewed classes:

| Mnemonics | `mxcsr` | bddisasm | Verdict |
|---|---|---|---|
| 12 AVX10.2 FP8 conversions | None | IE, DE, OE, UE, PE | References of different revisions: LLVM 21 and XED 65b44abb give no MXCSR use; bddisasm uses the names from before the renaming |
| VCVTHF82PH | None | DE | As above |
| VCVTNEPS2BF16, VCVTNE2PS2BF16 | None | IE, DE, OE, UE, PE | Varcha right: bddisasm lists them only for the EVEX forms, in class E4 or E4NF, and none for the VEX form. LLVM and XED give no MXCSR use, and the VEX form uses none when measured |
| VSCATTER{D,Q}{PS,PD} | None | IE, DE, OE, UE, PE | Varcha right: a scatter computes nothing. LLVM and XED give no MXCSR use |
| CVTPI2PD | None | PE | Varcha right: exact, and measured without flags or MXCSR fields. XED's class MMX_NOFP raises no floating-point exception |
| VCVTPH2PD | IE, DE | IE, PE | Varcha right on PE: half to double precision is exact. bddisasm gives IE and DE to VCVTPH2PSX, VCVTSH2SS and VCVTSH2SD |
| VCVTUSI2SH | OE, PE | IE, PE | Varcha right: an integer has no invalid operand, and bddisasm gives OE and PE to VCVTSI2SH and the other integer-to-half conversions |

Before this round's changes the client found 30 differing mnemonics. Nine were Varcha's: the seven integer-to-half conversions lacked OE, VRNDSCALEPH and VRNDSCALESH lacked UE, and VCVTPH2PS listed DE.

### Measured on the Core Ultra 7 265

The standalone [`tools/check_mxcsr.rs`](../../tools/check_mxcsr.rs) runs 49 SSE, SSE2, SSE3, SSE4.1, FMA, F16C and AVX-NE-CONVERT forms on this host's processor, after checking CPUID for each group. With every exception masked, it runs each form on special operands (signaling and quiet NaNs, infinities, zeros, denormals, extremes, overflowing, underflowing and inexact cases) under the four RC values with DAZ and FTZ clear or set. It reports the union of the flags set and whether the result or the flags depend on RC, DAZ and FTZ. Three runs on each of three P-cores and three E-cores gave the same output ([observations](../../coverage/x86-ultra7-265.md#simd-floating-point-control-and-status)). The `measured_mxcsr` regression in `fp_state` requires `mxcsr` to report each row.

The measurement confirms every class it reaches: arithmetic, division, square root, comparison, rounding with each imm8 case, the conversions in each direction, the exact CVTDQ2PD, CVTPI2PD and CVTSI2SD from a 32-bit register, and no MXCSR use for RCPPS, RSQRTPS and the six AVX-NE-CONVERT forms. It changed one class: the F16C VCVTPH2PS sets only IE, and its result does not change with DAZ. VCVTPS2PH sets UE, but its result does not change with FTZ, so `Mxcsr` reports `ftz` clear for it. Every other measured form that sets UE reports `ftz`.

## x87 state

`x87_state(&i)` reports the uses of the x87 control word, tag word and exception status beside the condition codes of `x87_condition` and the TOP movement of `x87_stack`. Every computational x87 form reads the control word (exception masks and, where it rounds, RC and PC) and may set exception flags (`ConditionalWrite`). FNINIT, FRSTOR and FLDENV write all three. FNSAVE reads and reinitializes them, FNSTENV stores them and then masks all exceptions, FNSTCW, FLDCW, FNSTSW and FNCLEX transfer one word, FFREE and FFREEP write a tag, and FNOP, FINCSTP, FDECSTP and FXAM raise no x87 exception. FXSAVE and FXRSTOR read or write all three and the XSAVE family does so conditionally. MMX forms with an MMX register operand set TOP to zero and mark every tag valid (`top_reset`). EMMS and FEMMS mark every tag empty.

## Interrupt and VM entry flags

`analyze` reports the flags of interrupt delivery for INT n, INT3, INTO and INT1. Each pushes the flags image, so every tracked flag is read. Delivery through an interrupt gate clears IF, a trap gate keeps it, and delivery in real-address mode also clears AC ([SDM INT n/INTO/INT3/INT1](https://www.felixcloutier.com/x86/intn:into:int3:int1)). The query reports IF, and in 16-bit code AC, as cleared and as `may_preserve`. INTO traps only with OF set. TF, NT, RF and VM are cleared too but lie outside the tracked mask. XED marks AC as modified in every mode; the SDM clears it only in real-address mode.

VM entry loads RFLAGS from the guest-state area ([SDM Vol. 3C 27.3.2.3](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=81)), and VMfail writes CF or ZF and clears the other status flags. VMLAUNCH and VMRESUME therefore write every tracked flag. VMRUN saves the host RFLAGS and loads the guest RFLAGS from the VMCB (AMD APM Vol. 2 15.5.1), so it reads and writes every tracked flag. The flags category of these 16 forms and of the 14 interrupt forms is now known. VM exits and the TDX and SEV transitions stay under the `vm-transfer` gap.

## Double shifts by zero and VEX gather destinations

SHLD and SHRD with a masked count of zero leave the flags unchanged (SDM SHLD/SHRD). The destination is still written. An immediate count of zero, an immediate that the operand size masks to zero and a known CL of zero passed to `analyze` all report the flags as unchanged and the destination as read and written, as for any other count. NDD forms write their new destination as before.

**Corrected on 15 December 2026.** `31b593a` had followed the SDM's "no operation" and dropped the destination write for a zero count. iced, XED and LLVM all list a read-write destination, and a measurement on rustbox agrees with them. [`tools/check_shld_zero.rs`](../../tools/check_shld_zero.rs) is a standalone test-only program with no engine linkage. It loads RSI with `0xdeadbeef12345678` and RFLAGS with every status flag set, then with all clear. It then runs `shld esi, ecx, 0`, `shld esi, ecx, 32`, `shrd esi, ecx, 0`, `shld esi, ecx, cl` with CL = 0, `shld rsi, rcx, 0`, `shl esi, 0` and `shld esi, ecx, 1`. In child processes it also applies `shld` and `shrd` with counts 0 and 1 to a read-only static, with a plain load from it as the control. On the Core Ultra 7 265 E-cores 8, 13 and 19 (and, with an earlier C version of the probe, 8, 12, 16 and 19), every 32-bit zero-count form leaves RSI at `0x0000000012345678`, the same as `shl esi, 0`. Bits 63:32 are cleared, so the register is written. The status flags are preserved in both patterns, which confirms the unchanged flag rule. Both zero-count memory forms fault on the read-only page, as the count-1 form does, while the load completes. P-cores were not used. The fix removes the special case from the effects rule, so only the flag rule depends on a zero count.

It changes 2,054 of 15,990,780 records of the [effects digest](examples/effects_digest.rs), all SHLD and SHRD. They are the XED witnesses and form representatives that can have a zero count: those with an immediate masked to zero, and the CL forms, since the digest includes `analyze` with a known CL of 0. The packed queries still equal the record queries on all 15,660,821 packed records. The ledger is unchanged: it regenerates identically, with 16,295 complete forms and 1,122 documented unknowns. In the [XED client](#comparison-with-xed) the 56 zero-count witnesses move into the existing SHLD and SHRD classes, whose verdict now records agreement on the write. The two classes that had held them are gone. The [iced instruction-info checker](INSTRUCTION-INFO.md#differences-asserted-individually) matches its 24 zero-count rows directly again.

A VEX gather keeps the destination elements whose mask bit is clear and always clears the bits above the vector length. `usage` reports its destination as two events for operand 0: `ConditionalRead` and `Write`, the latter with the zero extension. XED records the same `crw` access. EVEX gathers keep their writemask rules.

These refinements change 58,341 of 15,957,172 digest records, all in the intended families: INT, INT1, INT3 and INTO (32,139), SHLD and SHRD (1,990), the classified MXCSR families (21,240), the VEX gathers (2,692) and VMLAUNCH, VMRESUME and VMRUN (280). The ledger rows of 30 interrupt and VM entry forms gain known flags and 133 forms leave `mxcsr-class`.

## How the ledger is checked

The [ledger test](tests/effects_ledger.rs) rebuilds the register and memory representative of each row with its dialect profile, requires the union of their audits to match the row exactly, rejects `?unclassified` and pins the form count. The ignored release-mode test walks `forms` for every dialect and mode and requires the same rows. Set `VARCHA_BLESS` to a path to write a regenerated ledger. [Independent encodings](tests/fp_state.rs) check the MXCSR and x87 state classes, including the measured MXCSR rows. The bddisasm client and the measurement program run separately.

```sh
cargo test --frozen -p varcha-x86 --all-features --test effects_ledger --test fp_state
cargo test --frozen --release -p varcha-x86 --all-features --test effects_ledger -- --ignored
cargo run --frozen --release -p varcha-x86 --all-features --example check_bddisasm_mxcsr -- \
    <bddisasm>/isagenerator/instructions
rustc --edition 2024 -O tools/check_mxcsr.rs -o target/check_mxcsr && taskset -c 2 target/check_mxcsr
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

The client assigns every difference to one of 118 classes with a verdict (120 before the zero-count fix above), and the MXCSR and x87 state comparisons below add 28 more. The largest are representation choices: merge masking reads the old destination (15,369 register differences) and masked, gathered and scattered memory is conditional (34,445 memory differences), 64-bit code reports only FS and GS as segment inputs, and Varcha drops the inputs of zero idioms. The reviewed XED datafile errors are SBB's undefined AF, BLSI's cleared CF, the LWP register directions, ENQCMD's missing store and BSRINIT's missing BSR0 write. Masked AVX10.3 and AVX10_V2_AUX forms that 2025.06.08 could not join fall into the masking classes. VPMLDSABFLYDQ does not read its destination with pair selection 2 or 3, which every witness uses ([AVX10-MATRIX.md](AVX10-MATRIX.md)), and TOP1PD reads the odd register of its source pair. The client aligns XED's BSR0 operand with `Register::BSR0`, so the BSR0 reads and writes of the ACE forms agree. The open classes are listed under [remaining work](#remaining-work).

The same client compares `mxcsr` with XED's MXCSR and MXCSR_RD attributes and MXCSR operands, and `x87_state` with the X87CONTROL, X87TAG and X87STATUS operands and the x87 state attributes.

| MXCSR result | Witnesses | Verdict |
|---|---:|---|
| Both report a use | 25,327 | |
| Neither reports a use | 101,088 | |
| XED only, `mxcsr-class` gap | 504 | AVX-512ER and VFRCZ |
| XED none, `mxcsr-class` gap | 2,312 | The AVX10.3 and AVX10_V2_AUX FP8, FP6 and FP4 conversions, which LLVM 21 and bddisasm lack |
| XED only, no use in Varcha | 544 | CVTSI2SD from a 32-bit source and CVTPI2PD are exact, and measured without flags or MXCSR fields. Integer-source conversions with EVEX embedded rounding consult nothing, and neither does the EVEX VCVTPH2PS with SAE, which ignores DAZ. FPCLASS lists no SIMD floating-point exception in the SDM or bddisasm, but LLVM and XED both list MXCSR. Uncertain |
| Varcha only | 72 | FXSAVE, FXRSTOR and the XSAVE family transfer MXCSR (SDM Vol. 1 10.5 and 13.7–13.8). XED marks only the XMM state |

XED 65b44abb agrees on MXCSR for 126,415 of 129,847 witnesses. 2,816 of the others are documented `mxcsr-class` unknowns and 616 have a reviewed verdict. Every LDMXCSR, STMXCSR, VLDMXCSR and VSTMXCSR image transfer agrees. The [classification with independent references](#classification-with-independent-references) moved 1,090 witnesses of the saturating truncations from the gap into agreement, and the BF16-to-integer conversions and VDPPHPS, which have no MXCSR use in XED, out of the gap. With the pinned datafiles it also moves the 1,364 witnesses of the AVX10.2 FP8 conversions into agreement, and with bddisasm the 960 witnesses of the IBS conversions. Of those, 945 agree; the 15 EVEX VCVTPH2PS witnesses with SAE moved from agreement to the reviewed no-use class. Before the IBS conversions were classified, XED 2025.06.08 agreed for 123,710 of 127,139 witnesses. It still lists MXCSR for the FP8 conversions, so they count as XED-only there. Those datafiles are not on rustbox, so that figure was not repeated.

Of 2,164 witnesses where either side declares x87 state, 74 are identical and 1,039 differ only in two expected ways: Varcha reads the control word on every computational form (exception masks, and RC and PC where it rounds, SDM Vol. 1 8.1.5) and makes the exception-status write conditional (8.1.3). The other 1,051 differences favor the SDM: MMX forms mark every tag valid and reset TOP (9.5.1), the XSAVE family depends on the state mask, FNSTENV stores and then masks, FLDENV loads the tag word, WAIT reads the status and EMMS writes only tags. In the remaining classes XED's status write stands for C0–C3 or TOP, which `x87_condition` and `x87_stack` report.

## Remaining work

* VM exits and the TDX and SEV transitions (VMCALL, VMMCALL, VMGEXIT, TDCALL, SEAMCALL, SEAMRET, SEAMOPS) keep RFLAGS under the `vm-transfer` gap: the flags after the hypervisor resumes the guest are its choice.
* GETSEC's EAX and EBX outputs and SEAMCALL's RAX status are under the `enclave` and `vm-transfer` gaps. BNDLDX and BNDSTX table entries stay unknown.
* The 508 `mxcsr-class` forms need a document or a processor that rustbox does not have ([evidence limits](#evidence-limits-of-the-unknowns)): Intel's AVX10.3 and auxiliary conversion specifications, the Xeon Phi and Knights Corner references, and AMD's APM Vol. 4. None of these forms runs on the Core Ultra 7 265.

## Scope

The audit states which query describes a category. It does not itself prove the values: the comparisons above, the per-family tests and [INSTRUCTION-INFO.md](INSTRUCTION-INFO.md) and [USAGE.md](USAGE.md) do. Privilege checks, faults, memory ordering and processor-specific values of undefined flags, which [FLAGS.md](FLAGS.md) covers separately, remain outside the ledger.
