# Whole-corpus x86 instruction effects

[`check_info`](examples/check_info.rs) reads the three [pinned iced InstructionInfo files](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo) as text. It checks Varcha's architectural flag summary and explicit operand accesses with no reference decoder linked. It never executes a sample. Run from the repository root with a local copy of the fixtures.

```sh
cargo run --frozen -p varcha-x86 --example check_info -- ../iced/src/UnitTests/Intel/InstructionInfo
cargo test --frozen -p varcha-x86 --all-features --test info
```

Append `--details` to the first command for every documented difference with the source line, original masks and expected result. The checker shares [input and profile parsing](examples/check_decoder/fixture.rs) with the decoder example. Its totals include the overlapping family-specific checks in the other example.

| Mode | Rows | Direct matches | Documented differences | Outside comparison |
| --- | ---: | ---: | ---: | ---: |
| 16 | 356 | 290 | 66 | 0 |
| 32 | 974 | 903 | 71 | 0 |
| 64 | 11,143 | 10,917 | 220 | 6 |
| **Total** | **12,473** | **12,110** | **357** | **6** |

For all 12,467 compared rows the checker verifies the complete input length, normalized mnemonic, availability, operand count and all `Effects` fields. It compares both the decoded result and the results of `analyze` and `flags` on those operands. Three invalid-address-size MONTMUL fixtures marked `NoInvalidCheck` are structurally decoded and must remain unavailable. Their nominal access masks are still checked. For `Popw_CS` it verifies that 0F alone is truncated in the normal profile, then checks the 16-bit CS write with the [early POP_CS dialect](EARLY.md). The six excluded rows consist of five data pseudo-operations and an invalid control that must report `Invalid`.

## Reading the masks

The same command independently checks [register and memory uses and stack adjustments](USAGE.md) on every admitted row. Those results have their own totals. They include implicit dependencies that cannot be expressed as operand-index masks.

The RFLAGS comparison uses CF, PF, AF, ZF, SF, IF, DF, OF and AC. x87 condition bits C0–C3 and the user-interrupt flag belong to other state. A read or write bit indexes the explicit operand, including a possible access on a conditional path. The checker maps iced's `cr` and `cw` to possible reads and writes and `rcw` to both. A memory address alone (`nma`) does not imply a data transfer. Implicit register lists, VM stack depths, memory aliasing, privilege checks and CPU-specific values of undefined flags are separate questions. See [the measured flag evidence](FLAGS.md).

* [LEA](https://www.felixcloutier.com/x86/lea) does not read memory. The source retains its base, index, scale, displacement or PC-relative target so clients can track address dependencies directly.
* A register [XOR](https://www.felixcloutier.com/x86/xor) or [integer subtraction](https://www.felixcloutier.com/x86/sub) with identical inputs has no data dependency on those inputs. This includes packed integer saturating subtract. A merging EVEX mask still needs the old destination. The write covers the selected register width. The rule excludes different partial registers, memory inputs and floating-point subtraction.
* [PUSHF](https://www.felixcloutier.com/x86/pushf:pushfd:pushfq) reads AC and [POPF](https://www.felixcloutier.com/x86/popf:popfd:popfq) can update it on the 32- and 64-bit forms. AC lies above the 16-bit image. POPF may retain IF according to privilege and IOPL, as reflected by `flags().may_preserve`.
* The 230 string rows also check the source and destination index registers, address width and repeat counter. A repeated comparison with zero iterations can preserve the incoming status flags. On 48 F2-prefixed non-comparison rows iced lists a counter while Varcha retains `Repeat::UnspecifiedF2` and leaves the count unspecified. This separate counter check does not alter the explicit masks for an active iteration.
* The 182 x87 TOP records check increments, conditional pushes, reset and restore. For 22 fused waiting forms the checker first consumes WAIT with no flag changes, then checks the corresponding non-waiting operation.

## Interrupt-flag preservation

`flags`, `va_x86_details` and Python `x86_details()` distinguish possible changes from definite overwrites. For example, CLI reports `cleared = 0x200`, `may_preserve = 0x200` and `definitely_overwritten = 0`. STI reports the same masks with `set` replacing `cleared`. In each case the affected bit is IF. These queries cover successful execution. Neither a code width nor a processor preset identifies the current privilege level or virtual-interrupt controls. INT n, INT3, INTO and INT1 read every tracked flag and report IF, and in 16-bit code AC, as cleared and `may_preserve`: a trap gate keeps IF and only real-address-mode delivery clears AC. See [interrupt and VM entry flags](EFFECTS.md#interrupt-and-vm-entry-flags).

At CPL 3 with CR4.PVI enabled and IOPL below 3, CLI can clear VIF while preserving IF. STI can set VIF while preserving IF when VIP is clear. Virtual-8086 mode with CR4.VME permits analogous paths. VIF is outside the tracked mask. See the Intel [CLI](https://cdrdv2-public.intel.com/825743/325462-sdm-vol-1-2abcd-3abcd-4.pdf#page=752) and [STI](https://cdrdv2-public.intel.com/835781/325462-sdm-vol-1-2abcd-3abcd-4.pdf#page=1896) decision tables and AMD APM volume 2, [table 8-12](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=355). The Intel STI paragraph above the table reverses the VIP condition. The table agrees with [AMD's STI description](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf#page=509) that a pending virtual interrupt can fault the virtual enable path. AMD also documents [PVI in long mode](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=109). POPF and IRET retain their existing [privilege-dependent IF masks](https://cdrdv2-public.intel.com/825743/325462-sdm-vol-1-2abcd-3abcd-4.pdf#page=3053).

### System-call flags

For `SYSCALL` and `SYSRET` the processor profiles assume legacy protected mode for 16- and 32-bit code. In AMD APM volume 3, revision 3.36, [`SYSCALL`](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=516) clears IF, RF and VM in that mode. IF is the only one tracked here. [Legacy `SYSRET`](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=524) sets IF. Neither operation consumes the old tracked flags or modifies the other tracked bits. The return address passes through ECX. The independent [QEMU 10.2.0 entry](https://github.com/qemu/qemu/blob/v10.2.0/target/i386/tcg/system/seg_helper.c#L60-L68) and [return](https://github.com/qemu/qemu/blob/v10.2.0/target/i386/tcg/seg_helper.c#L1058-L1064) implementations agree on these flag masks. Unavailable encodings still have nominal effects. Check `available` before assuming the operation can complete.

In 64-bit code `SYSCALL` saves the flags in R11. A set [IA32_FMASK](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1983) or [SFMASK](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=237) bit clears its flag. A zero bit retains it. With that mask unknown, `may_preserve` covers every tracked flag. [`SYSRET` executed in 64-bit code](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf#page=1431) restores the tracked flags from R11 even when the return target is in compatibility mode. [`SYSENTER`](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1987) still clears IF unconditionally.

An AMD `SYSCALL` *executing in* compatibility mode follows the long-mode rules. There is no separate execution-context switch for that case. Disabling the `SEP` feature changes instruction availability alone. It does not select long-mode RFLAGS semantics for a 16- or 32-bit decoding profile.

## x87 status-word conditions

Use `x87_condition(&i)` for C0, C1, C2 and C3. Their masks in `X87Condition` are `0x0100`, `0x0200`, `0x0400` and `0x4000`, respectively. The query describes the recognized ESC or WAIT operation even on a profile where execution is unavailable. It is independent of `x87_stack`, RFLAGS, the tag word and exception status. It does not predict whether an exception would prevent completion.

`read` marks conditions copied to an output. `written` marks possible variable results, including those that depend on a stack fault. `cleared` marks fixed zeros and `undefined` marks architecturally undefined results. These three output masks are disjoint. A bit outside all three is preserved. `if_complete` is a subset of `written` whose result requires a clear **output** C2. The `c1` field describes the source of a variable C1. `None` here directs the caller to the masks.

[Table 8-1](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=211) summarizes the conditions, with [the status-word description](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=210) distinguishing underflow (C1 clear) from overflow (C1 set). The instruction entries below identify which faults can occur.

| Forms | Dependence documented by the Intel SDM, revision 090 |
| --- | --- |
| [FPREM](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1067), [FPREM1](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1069) | A completed reduction gives quotient bits Q2, Q1 and Q0 in C0, C3 and C1. C2 set indicates a partial result. Only the completed quotient is reported as meaningful. |
| [FCOS](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1031), [FPTAN](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1071), [FSIN](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1080), [FSINCOS](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1083) | An out-of-range operand sets C2. `if_complete` selects the C1 rounding result. Table 8-1 makes C1 undefined for all four when C2 is set. |
| [FLD](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1052), [loads of constants](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1054), FILD, FBLD, [FXTRACT](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1120) | `StackOverflow` means that a stack overflow sets C1 and otherwise C1 clears. |
| [FCMOVcc](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1022), [FST and FSTP to ST(i)](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1086) | `StackFault` records that stack underflow clears C1. The summary groups these operations with rounding forms, but a register copy has no precision conversion. The query leaves the value without a fault unspecified. |
| [FUCOM, FUCOMP, FUCOMPP](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1103), [FSTP m80fp](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1086) | The summary specifies zero or a stack fault for FUCOM and the extended precision store. Their only possible stack fault is underflow, which also clears C1. |
| [FADD](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1012), [FST and FSTP to m32fp or m64fp](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1086), other rounding forms | `Rounding` indicates a potential upward rounding result, where applicable. It does not imply every operand or destination requires rounding. Stack underflow clears C1. On FPTAN and FSINCOS, stack overflow sets it. |
| [FXAM](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1105), [FLDENV](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1058), [FRSTOR](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1073) | FXAM supplies the sign in C1. The restore operations load all four conditions from the saved status. |
| [FNSAVE](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1076), [FNSTENV](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1090), [FNSTSW](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1092) | These copy all four old conditions. FNSAVE then clears them, while the two stores leave them undefined. |
| [FCOMI and FUCOMI forms](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1028) | C1 clears and the other x87 conditions stay unchanged. The comparison result is in RFLAGS. Table 8-1 lists the other conditions as undefined. The instruction-specific entry says they are preserved and agrees with iced and XED. |

WAIT has four preserved conditions. [FNOP](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1063) leaves all four undefined. The undocumented FSTPNCE has a variable C1 in both static inventories below. Its source is `Unspecified`. FNENI, FNDISI, FNSETPM, FRSTPM, FNSTDW, FNSTSG and Cyrix FTSTP, FRICHOP, FRINEAR and FRINT2 return no condition information. The decoder still recognizes them under the same profiles as before. Other state transfers such as FXSAVE and XSAVE are outside this query.

### Cross-checks

[`check_info`](examples/check_info.rs) compares the four masks on the 182 x87 records independently of the RFLAGS totals. It counts 157 direct matches, one FNOP for which iced records no changes, one FSTP m80fp for which iced lists a variable C1, eight FCMOVcc forms for which iced lists a fixed C1 clear, and 15 historical forms without a classification. It also checks each separately decoded WAIT. The [offline tests](tests/x87_condition.rs) cover `if_complete`, C1 sources, feature exclusions and separation from RFLAGS.

With the matching Varcha Python package and native library installed, run the [optional checker](tests/check_x87_condition.py) against [Intel XED at 65b44abb](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt) from the source root.

```sh
python -B backends/x86/tests/check_x87_condition.py /path/to/xed/datafiles/xed-isa.txt
```

The checker pins the normalized file digest. It checks all 169 ESC and WAIT patterns across the listed modes and state sizes, including every register selector and a representative address for each memory form. Of 1,459 cases, 1,447 agree directly on the modified and undefined masks, three FNOP cases follow the SDM, and nine historical cases have no classification. XED combines variable writes and fixed clears into one modified mask. Its condition columns omit status reads. The comparison therefore covers `written | cleared` and `undefined` for 89 distinct operation names. The checker reads each byte sequence as data.

## Differences asserted individually

| Rows | Reason |
| ---: | --- |
| 192 | [CMOVcc](https://www.felixcloutier.com/x86/cmovcc) retains the prior destination on the untaken path. Varcha includes that dependency when iced reports a conditional write alone. |
| 2 | The [32-bit fixtures](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo/InstructionInfoTest_32.txt#L1179-L1181) use the long-mode flag masks. Under the [legacy protected-mode assumption](#system-call-flags), SYSCALL clears IF and SYSRET sets it. Both leave the other tracked bits unchanged. |
| 8 | FCMOVcc retains the previous ST(0) on the untaken path. |
| 76 | With unknown CL, Varcha exposes the union of possible flag effects. For each row the checker verifies this union against all 256 known CL values, including conditional preservation at zero. |
| 16 | [SAR by one](https://www.felixcloutier.com/x86/sal:sar:shl:shr) clears OF. The fixture marks it variable-written. |
| 12 | For SHL, SAL or SHR at the 8- or 16-bit operand width, CF is undefined. The fixture marks it written. |
| 6 | [Knights Corner](KNC.md) LZCNT, TZCNT and TZCNTI clear PF, AF, SF and OF. |
| 6 | The [unmasked Knights Corner carry and borrow outputs](KNC.md) overwrite the old mask value. |
| 1 | [Immediate INSERTQ](SIMD0F.md) retains the unselected bits of the destination. |
| 10 | [VM entry](EFFECTS.md#interrupt-and-vm-entry-flags) loads the guest RFLAGS, so VMLAUNCH and VMRESUME write every tracked flag where the fixture lists the VMfail constants, and VMRUN also writes the flags it reads. |
| 4 | [INT n, INT3, INT1 and INTO](EFFECTS.md#interrupt-and-vm-entry-flags) read the pushed flags image and may clear IF, and in 16-bit code AC. The fixture lists no flag use apart from the OF test of INTO. |
| 24 | **Open product bug, not a reviewed difference.** SHLD and SHRD with an immediate count that the operand size masks to zero. Varcha reports no destination write, while the fixture lists a read-write destination. See the note below. |

The checker asserts the fixture classifications before adjusting individual masks. A new discrepancy fails the comparison. The unknown-count checks cover 19,456 CL-specific summaries. [RCL and RCR](https://www.felixcloutier.com/x86/rcl:rcr:rol:ror) reduce an 8- or 16-bit carry rotation modulo 9 or 17. An effective zero preserves the flags. For a nonzero rotation only a masked count of one defines OF, even if a larger count also rotates the data by one position. The [double-shift](https://www.felixcloutier.com/x86/shld) checks include the undefined status flags possible above the operand width.

**15 December 2026.** `check_info` had not been brought up to date when `31b593a` refined interrupt, VM entry, zero-count double shift and VEX gather effects, and it failed on rustbox at `fa653b9`. It now applies the reviewed classes of the [iced effects client](../../benchmarks/comparison/src/bin/check_effects.rs) with the same justification: `flags/vm-entry` (the 10 VM entry rows above), `flags/interrupt` (the 4 interrupt rows) and, in the [usage comparison](USAGE.md#reproducing-the-comparison), `regs/vex-gather-dest` (16 rows). The direct matches went from 12,148 to 12,110. The other 24 rows are a product bug, which this change reports and does not fix. Since `31b593a`, Varcha reports no destination write for SHLD and SHRD with a count masked to zero, citing the SDM's "no operation". On rustbox's Core Ultra 7 265 E-cores, `shld esi, ecx, 0`, the same with count 32 or CL = 0, and `shrd esi, ecx, 0` clear bits 63:32 of RSI in 64-bit mode, and `shld dword ptr [m], ecx, 0` faults on a read-only page like a count of 1 does. The destination is therefore written, as iced, XED and LLVM record. SHL with a zero count keeps its write in Varcha. The checker pins Varcha's current output for these 24 rows under the label `OPEN BUG zero-count double shift`. It fails once the product writes the destination again, and the pin must then be removed.

The pinned input has no APX rows. [Separate regression tests](tests/info.rs) compare 12 LLVM MC 21.1 APX encodings to their equivalent non-APX forms, including all CL values. They check NDD and NF, operand edits, masked merges, partial-register distinctions and floating-point controls separately. These comparisons do not contribute to the iced totals.

## Per-form coverage

The comparison above covers the instructions of the iced fixtures. [EFFECTS.md](EFFECTS.md) covers every form ID: its ledger states which query reports the registers, memory, stack, flags, x87 state and MXCSR of each of the 17,417 forms in the three modes, or the documented reason they stay unknown. It also compares every form representative with iced's `InstructionInfoFactory` and every XED witness with the XED datafile declarations, including the new `mxcsr` and `x87_state` queries.
