# Fixed 0F 01 selectors

[Fixed01](src/fixed01.rs) implements 59 mnemonics with 60 fixed
encodings and 78 form IDs. These instructions take no explicit operands.
The final ModRM byte selects the operation. The memory forms, SMSW,
LMSW, XEND and XTEST have their own recipes and IDs.

## Decode, assemble and edit

`fixed01_op(&i)` identifies a decoded form independently of availability.
The `encode` feature provides `Fixed01::build` and `build_address`. The
`asm` feature provides `Mnemonic::Fixed` and case-insensitive name lookup.

```rust
use varcha_core::Result;
use varcha_x86::{DEFAULT, Fixed01, encode};

fn example() -> Result<()> {
    let monitor = Fixed01::Monitor.build_address(DEFAULT, 32)?;
    let mut dst = [0; 15];
    let n = encode(&monitor, 0, &mut dst)?;
    assert_eq!(dst[..n], [0x67, 0x0f, 0x01, 0xc8]);
    Ok(())
}
```

MONITOR, MONITORX, VMRUN, VMLOAD, VMSAVE, INVLPGA, INVLPGB, CLZERO
and PVALIDATE use the address size to select an implicit register.
`width(&i)` reports that size for these nine operations. A different
address size selects a different form. The other fixed forms have no
explicit operand width. The original bytes remain available for replay.
Canonical encoding removes ignored REX, 66 and address-size bits and
retains segment and accepted repeat prefixes.

Both F2 and F3 before `0F 01 D9` select VMGEXIT on an SEV-ES profile.
Name lookup chooses F3. `Fixed01::VmgexitF2` selects F2. An SVM profile
without SEV-ES decodes those bytes as VMMCALL with a redundant prefix.
The [AMD64 manual, volume 3, VMMCALL and VMGEXIT](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=533)
also distinguishes the runtime guest state. This decoder uses the profile
only. With neither feature the prefixed form remains visible as an
unavailable VMGEXIT. Checked encoding rejects unavailable forms.

## Feature selection

The following positive features are in `Profile.extensions_1` and
`SYSTEM_EXTENSIONS`. The generic `DEFAULT` profile enables them.

| Bit | Feature | Instructions |
| ---: | --- | --- |
| 1 | OSS | ENCLV |
| 2 | PCONFIG | PCONFIG |
| 3 | MONITOR | MONITOR, MWAIT |
| 4 | SMAP | CLAC, STAC |
| 5 | SGX1 | ENCLS, ENCLU |
| 6 | SVM | VMRUN, VMMCALL, VMLOAD, VMSAVE, STGI, CLGI, SKINIT, INVLPGA |
| 7 | SKINIT | STGI and SKINIT also accept this feature alone |
| 8 | PKU | RDPKRU, WRPKRU |
| 9 | RDTSCP | RDTSCP |
| 10 | MONITORX | MONITORX, MWAITX |
| 11 | CLZERO | CLZERO |
| 12 | RDPRU | RDPRU |
| 13 | INVLPGB | INVLPGB, TLBSYNC |
| 14 | SEV_ES | VMGEXIT |
| 15 | SEV_SNP | PVALIDATE, PSMASH, RMPUPDATE, RMPADJUST |
| 16 | RMPQUERY | RMPQUERY |
| 17 | MCOMMIT | MCOMMIT |
| 18 | FRED | ERETS, ERETU |
| 19 | MSRLIST | RDMSRLIST, WRMSRLIST |
| 20 | WRMSRNS | WRMSRNS |
| 21 | TSE | PBNDKB |
| 22 | TDX | TDCALL, SEAMCALL, SEAMOPS, SEAMRET |
| 23 | SERIALIZE | SERIALIZE |
| 24 | TSXLDTRK | XSUSLDTRK, XRESLDTRK |

The existing options cover VMX for VMCALL, VMLAUNCH, VMRESUME,
VMXOFF and VMFUNC, CET_SS for SETSSBSY and SAVEPREVSSP, and APX
for REX2. The first extension word supplies XSAVE for XGETBV and
XSETBV and UINTR for UIRET, TESTUI, CLUI and STUI. SWAPGS requires
64-bit mode. All 17 long-mode-only selectors retain their full span and
name in a legacy mode. The default decoder marks them unavailable, with
`invalid_mode` and an invalid-opcode diagnostic. A redundant forbidden
LOCK is reported separately. Strict decoding and checked encoding reject
the same forms. See [the boundary tests](tests/fixed01.rs) and
[the XED comparison](XED-INVENTORY.md#adding-lock).

## Effects, privilege and flow

The status masks use RFLAGS bit positions. `Fixed01::uif()` separately
reports reads, sets and clears of UIF, which is distinct from RFLAGS.IF.
The effects describe possible flag changes across leaves. Implicit
general-purpose register sets, memory contents, host controls and guest
state remain outside this summary.

`diagnostics` reports known ring-zero requirements. At nonzero CPL,
[CLAC](https://www.felixcloutier.com/x86/clac) and
[STAC](https://www.felixcloutier.com/x86/stac) raise #UD.
[SWAPGS](https://www.felixcloutier.com/x86/swapgs) raises #GP on supported
profiles. When runtime controls or transitions can affect fault priority,
it leaves the fault unspecified. For instance, [FRED event returns](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=3408)
require both CPL zero and enabled FRED transitions. An absent diagnostic
does not guarantee execution.

There are two intentional flow differences from the iced fork.
[Intel SEAMRET](https://cdrdv2-public.intel.com/868136/252046-081-sdm-change-document.pdf#page=941)
returns from SEAM root operation. Varcha records `Flow::Return` where
iced lists Call. [AMD SKINIT](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=503)
transfers control to a loader entry point. Varcha records `Flow::Indirect`
where iced lists Return.

## Verification

Run from the Varcha root with the [pinned iced fork](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33)
in a sibling directory and LLVM MC on PATH. The checks never execute
the inspected bytes.

```text
cargo test -p varcha-x86 --all-features --test fixed01 -- --include-ignored --nocapture
cargo run -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --fixed01-effects
```

| Mode | Decoder rows | Effects and privilege rows | Flow differences | Prefix samples | Accepted | Rejected |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 53 | 30 | 1 | 1,840 | 596 | 1,244 |
| 32 | 53 | 48 | 1 | 1,840 | 596 | 1,244 |
| 64 | 141 | 87 | 2 | 31,280 | 14,348 | 16,932 |

The [fixture checker](examples/check_decoder/fixed01.rs) tests independent
feature requirements, address forms, privilege markers, RFLAGS, UIF and
flow. All 247 decoder rows and 165 effects rows matched. It checks the
four flow classifications above separately.

**15 December 2026.** Since `31b593a`, VMLAUNCH and VMRESUME write every
tracked flag, because VM entry loads the guest RFLAGS and VMfail writes CF
or ZF ([SDM Vol. 3C 27.3.2.3](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=81)).
VMRUN also writes the flags it reads, because it loads the guest RFLAGS
from the VMCB (AMD APM Vol. 2 15.5.1). The fixture lists the VMfail
constants or a read. The fixture checker and `check_system` below had not
followed this and failed on rustbox. Both now apply the `flags/vm-entry`
class of the [iced effects client](../../benchmarks/comparison/src/bin/check_effects.rs),
asserting iced's original masks first. In the fixture checker the 165
effects rows still match, 10 of them (2, 4 and 4 in the three modes) after
this class. In `check_system`, 912 of the 15,540 accepted fixed selectors
(48, 48 and 816) take it. All other figures in this section are reproduced.

The [prefix test](tests/fixed01.rs) covers 46 final bytes, ten prefix
sequences, both address sizes, FS and no segment, and every long-mode
REX byte plus its absence. An independent comparison with the fork found
the same boundaries, form counts and canonical bytes for all 15,540
accepted samples. LLVM MC 21.1.0 reassembled all 60 encodings in 64-bit
mode in both Intel and AT&T syntax. Each set uses 57 direct spellings.
LLVM requires `rep vmmcall`, `repne vmmcall` and `rep monitorx` for the
two VMGEXIT encodings and MCOMMIT.

### Optional comparison across both system groups

With the [comparison workspace](../../benchmarks/comparison/Cargo.toml)
and its sibling repositories available, run from the Varcha root.

```text
cargo run --locked --manifest-path benchmarks/comparison/Cargo.toml --features xop-check --bin check_system
```

[check_system](../../benchmarks/comparison/src/bin/check_system.rs) checks
all ModRM bytes of 0F 00 and 0F 01 under strict decoding with all modern
features enabled. Of 202,720 samples, both decoders accepted 15,540
fixed selectors and 142,472 descriptor or RTM forms and rejected 44,708.
Assertions cover boundaries, form identity, field offsets, operands,
explicit access, flags, UIF, privilege, flow and exact reconstruction.
The two flow differences above are checked explicitly. The harness
compares canonical bytes for fixed selectors and re-decodes every
canonical encoding with both libraries. Descriptor encodings may drop
redundant repeat prefixes or change the order of 66 and 67.

The descriptor and RTM sweep uses the prefix combinations above with
six selected REX values and no REX in 64-bit mode. A single suffix
supplies possible SIB and displacement bytes. The sample excludes LOCK,
REX2, runtime state and implicit register access.
