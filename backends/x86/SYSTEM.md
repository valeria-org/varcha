# Legacy x86 system and descriptor instructions

The decoder records the opcode, operands and encoded widths before checking the
selected CPU's features. Use `available` for the static profile check and
`diagnostics(&i, Some(cpl))` for the covered fault rules. The query accepts
`None` for an unknown privilege level. Success in either check cannot predict
runtime permission, page faults, exceptions from control bits or VM exits.

| Family | Typed interface | What the record captures |
|---|---|---|
| Selector and table operands | [DescriptorOp](src/descriptor.rs), `descriptor_op` | 15 operations in 0F 00 and 0F 01. Includes LKGS, RSTORSSP and INVLPG. |
| Control, debug and historical test registers | [mov](src/construct.rs), `Register::cr`, `dr` and `tr` | Integer transfer direction, register class, number and width. A memory-like ModRM mode does not consume SIB or displacement bytes. |
| Other system forms | [SystemOp](src/system.rs), `system_op` | 26 names including LAR, LSL, LSS, LFS, LGS, VMREAD, VMWRITE, UD0, UD1, UD2, MSR access and system entry and return. |
| Fixed ModRM selectors | [Fixed01](FIXED01.md) | 59 mnemonics including SWAPGS, CLAC, STAC, RDTSCP, XGETBV and VMGEXIT. XEND and XTEST keep their transaction IDs. |
| State and cache instructions | [StateOp](STATE.md) | The 0F AE and 0F C7 groups, including the VMX memory forms. |

The `asm` selector accepts lowercase or uppercase names and operands in Intel
order. Enabling `encode` suffices for the typed Rust builders. For example,
use `DescriptorOp::Sgdt.build(DEFAULT, Operand::Mem(Register::RBX.memory(8, 80)))`
for `sgdt [rbx+8]` in 64-bit mode.

## Operand widths

* SLDT, STR and SMSW can write a register of the selected width. The memory
  transfer is a word. LLDT, LTR, VERR, VERW, LKGS and LMSW take the low
  word as input. The structural register ID retains the encoded size while
  the listing prints the input word. VERR and VERW write ZF.
* [SGDT](https://www.felixcloutier.com/x86/sgdt), SIDT, LGDT and LIDT use
  six bytes in legacy modes and ten in 64-bit mode. The operand-size
  attribute remains a separate part of the form in legacy modes.
* [RSTORSSP](https://www.felixcloutier.com/x86/rstorssp) has a 64-bit
  read/write memory operand. It writes CF and clears the other arithmetic
  flags. INVLPG computes an address without a data load, so its memory
  width is zero and the explicit value access masks are empty.
* Far-pointer loads read the offset plus a 16-bit selector. `loaded_segment`
  identifies the implicit segment destination, including GS on LKGS.
  The decoder does not model hidden descriptor caches or shadow-stack memory.

## Historical and processor-dependent forms

The [APX specification, section 3.1.2](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=24)
keeps both R3 and R4 for CR and DR fields. For example, `D5 C0 22 13`
names CR18 and RBX. The structural decoder retains both operands,
sets `available` to false and reports #UD. Strict decoding rejects
the operation. The [field matrix](tests/system.rs) checks 131,072
combinations of the REX2 payload, four MOV directions and ModRM.
The long-mode CR16–31 and DR16–31 field IDs are 357–372 and
373–388. Earlier register IDs remain unchanged.

See [explicit MSR operations](MSR.md) for user and supervisor forms
with register and immediate addresses and for the LLVM operand-order
comparison.

The generic decoder retains forbidden LOCK, invalid control-register fields,
historical test-register transfers and [old x87 operations](X87-HISTORICAL.md)
as structural records. Unavailable instructions cannot be canonically
encoded. Retain the original bytes for exact replay. Strict decoding rejects
known illegal combinations. `#UD` and `#GP` are separate diagnostic results.

* By default `F0 0F 20 C1` carries a forbidden LOCK. On a processor exposing
  [AMD AltMovCr8](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=458),
  `ALT_MOV_CR8` changes F0 into an extension of the control-register field.
  In long mode the canonical form uses REX.R. DR4 and DR5 alias behavior
  depends on CR4.DE. An unmodeled control bit is never read from the host.
* [UD0](https://www.felixcloutier.com/x86/ud) normally consumes ModRM and any
  encoded address bytes. `SHORT_UD0` selects the two-byte interpretation.
  Both forms report the explicit trap. This choice changes stream boundaries
  independently of `ALT_MOV_CR8`.
* In `extensions_hi`, `MOV_TR` selects the legacy Intel486 register subset
  TR3–TR7 in 16- and 32-bit modes. All eight numbers are representable.
  The [80386 manual](https://pdos.csail.mit.edu/6.828/2018/readings/i386.pdf#page=347)
  defines only TR6 and TR7. The [486-era instruction reference](https://bitsavers.trailing-edge.com/pdf/borland/turbo_assembler/Turbo_Assembler_Version_5_Quick_Reference.pdf#page=117)
  lists TR3–TR7. The current mask describes the broader set.
* [MOVBE](https://www.felixcloutier.com/x86/movbe) with F3 or two legacy
  register operands is retained with a fault diagnostic. The F2 forms
  select CRC32. APX register-register MOVBE has a separate encoding.
* [Named processor presets](PROCESSORS.md) project feature evidence into
  all four profile words. Select the execution mode when obtaining the
  processor profile. The generic profile is a union of capabilities.

## Checks

From the repository root, with the pinned iced checkout alongside Varcha
and LLVM MC 21.1 on PATH, run the following comparisons.

```sh
cargo test --frozen -p varcha-x86 --all-features --test system --test descriptor -- --include-ignored
cargo run --frozen --release -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --system-effects --fixed01-effects --state-effects
```

[System tests](tests/system.rs) check 6,144 CR/DR encodings and 1,536
historical test-register combinations across the three modes. LLVM MC
reassembles 178 system and 135 [descriptor](tests/descriptor.rs) cases
in each syntax. The system comparison covers 214 instruction-info rows,
including 79 descriptor and two test-register cases. Of these, 212 match
directly. The two [legacy SYSCALL and SYSRET](INSTRUCTION-INFO.md#system-call-flags)
cases check both the original fixture and the expected IF change. These checks cover
explicit accesses, recorded flag effects and selected feature requirements.
Implicit MSR, cache and processor-state effects remain incomplete.
