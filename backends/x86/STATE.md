# State and control groups in legacy 0F AE and 0F C7

[StateOp](src/state.rs) covers 38 mnemonics and 52 ordinary form IDs.
`state_op(&i)` identifies a supported operation even if the selected
profile disables it. `is_state(&i)` tests membership. Existing
[MXCSR and fence](SIMD0F.md) recipes and CMPXCHG8B/16B retain their IDs.
Legacy C7 /0 and /2 remain unsupported.

## Profiles

The generic `DEFAULT` profile includes each feature below. Entries in
the first column use the supplementary `Profile.extensions` mask.

| Bit | Feature | Instructions |
| ---: | --- | --- |
| 41 | FXSR | FXSAVE, FXRSTOR and their 64-bit pointer layouts |
| 42 | XSAVE | XSAVE and XRSTOR, including the 64-bit layouts |
| 43 | XSAVEOPT | XSAVEOPT and XSAVEOPT64 |
| 44 | XSAVEC | XSAVEC and XSAVEC64 |
| 45 | XSAVES | XSAVES and XRSTORS, including the 64-bit layouts |
| 46 | CLFSH | CLFLUSH |
| 47 | CLFLUSHOPT | CLFLUSHOPT |
| 48 | CLWB | CLWB |
| 49 | FSGSBASE | RDFSBASE, RDGSBASE, WRFSBASE, WRGSBASE |
| 50 | RDRAND | RDRAND |
| 51 | RDSEED | RDSEED |
| 52 | RDPID | RDPID |
| 53 | WAITPKG | UMONITOR, UMWAIT, TPAUSE |
| 54 | PTWRITE | PTWRITE |
| 55 | UINTR | SENDUIPI |

`Profile.options` retains `CET_SS` for INCSSPD, INCSSPQ and CLRSSBSY,
`VMX` for VMPTRLD, VMPTRST, VMCLEAR and VMXON, and `APX` for REX2.
FSGSBASE and SENDUIPI require 64-bit mode.

The feature check follows the individual instruction's CPUID requirement.
Privilege, operating-system enables, address alignment, virtualization
state, state-component masks and fault conditions remain runtime questions.
Decoding preserves unavailable forms. Checked construction and canonical
encoding require an available form. Invalid LOCK has the usual structural
diagnostic and fails in strict mode.

## Forbidden REX2 on state areas

[Intel APX revision 9 §3.1.2.1](https://kib.kiev.ua/x86docs/Intel/APX/355828-009.pdf#page=23)
specifies #UD for XSAVE, XSAVEOPT, XSAVEC, XSAVES, XRSTOR and XRSTORS
under REX2. This applies to both W values, even with no extended address
registers. The same restriction appears in
[revision 7](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=23).
The indirect inclusion of extended registers in a saved state image is a
[separate rule](https://kib.kiev.ua/x86docs/Intel/APX/355828-009.pdf#page=40).

On these memory forms, default 64-bit decoding preserves the W-selected
layout, nominal addressing fields, displacement and original bytes.
`INVALID_ENCODING` and an invalid-opcode diagnostic mark the unavailable
record. Reported effects describe the selected form and carry
`INVALID_USAGE` in the usage summary. Strict decoding and checked encoding
reject the combination. Replay preserves the input. FXSAVE and FXRSTOR
retain their own addressing and feature rules.

The [address tests](tests/state/rex2.rs) cover 7,680 inputs across all 128
map-1 payloads, six selectors, two address sizes and five memory layouts.
They check the exact prefix, opcode, ModRM, SIB and displacement offsets,
short reads, target wrapping, compact decoding, fast text, unavailable
profiles and checked refusal. Separate controls check the 15-byte limit,
LOCK, neighboring operations and legacy AAD.

With an installed package and the [pinned XED adapter](XED-INVENTORY.md),
run the following independent comparison from the repository root.

```text
python -I -B backends/x86/tests/check_xstate_rex2.py --oracle target/xed_inventory.exe
```

The adapter matched 960 distinct REX controls across 12 XED forms and
reported no full-length 64-bit decode for the 7,680 REX2 inputs. The
SDK check verifies strict rejection, default replay and checked refusal.
XED rejection alone supplies no expected length or address for the
structural view. The Rust test checks those directly from each input.

## Operands and edits

With `encode`, pass one operand to `StateOp::build`. Use `exact` for
same-form edits. With `asm`, name lookup returns `Mnemonic::StateForm`.

```rust
use varcha_core::{Operand, Result};
use varcha_x86::{DEFAULT, Register, StateOp, encode};

fn example() -> Result<()> {
    let m = Operand::Mem(Register::RAX.memory(0, 4096));
    let i = StateOp::Fxsave64.build(DEFAULT, m)?;
    let mut out = [0; 15];
    let n = encode(&i, 0, &mut out)?;
    assert_eq!(out[..n], [0x48, 0x0f, 0xae, 0x00]);
    Ok(())
}
```

* FXSAVE and FXRSTOR use a 512-byte area, so `Memory.width` is 4096 bits.
  The XSAVE family uses zero for a runtime-sized area. The x86 form
  width distinguishes the 32-bit and 64-bit pointer layouts. The
  [Intel SDM, volume 1, chapter 13](https://cdrdv2-public.intel.com/789574/253665-sdm-vol-1.pdf#page=317)
  describes the state components and compacted layouts.
* XSAVE and XSAVEOPT read and update the previous state bitmap.
  XSAVEC, XSAVES and FXSAVE mark the memory operand written. Restore
  forms read it. Cache-line operands identify a byte address. VMX
  operands refer to a 64-bit pointer. VMPTRST writes the pointer.
* Explicit accesses and integer flag masks follow the decoded form.
  For instance, RDRAND and RDSEED write the destination and CF and
  clear the other status flags. The summary excludes implicit register
  pairs, saved register contents, trace output and cache operations.
  [The usage query](USAGE.md#xsave-register-state) adds the selection mask
  and possible named register transfers for the XSAVE family.
* UMONITOR uses the address size. RDRAND and RDSEED use the operand
  size. RDPID uses a 64-bit register in long mode and a 32-bit register
  elsewhere. UMWAIT and TPAUSE preserve W-selected register spelling,
  even though only the low control bits matter. PTWRITE accepts a 32-bit
  or 64-bit register or memory source and reserves 66.
* The borrowed record preserves input bytes for replay. Canonical encoding
  drops ignored W, extension and address-size bits and recalculates
  RIP/EIP-relative displacements when the instruction moves.

## Reproducible checks

Run from the Varcha root. The optional assembler comparison uses
`llvm-mc` with APX support on PATH. The fixture checker uses the
[iced fork at eb021de](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33)
in a sibling directory. No test executes sampled instructions.

```text
cargo test -p varcha-x86 --all-features --test state -- --include-ignored --nocapture
cargo run -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --state-effects
```

| Mode | Decoder fixtures | InstructionInfo fixtures | Prefix samples | State forms accepted | Neighboring forms | Rejected |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 29 | 4 | 10,240 | 1,520 | 624 | 8,096 |
| 32 | 29 | 10 | 10,240 | 1,520 | 624 | 8,096 |
| 64 | 137 | 58 | 174,080 | 31,280 | 10,608 | 132,192 |

The checker verifies 195 decoder rows, all 52 form IDs and 72 effect and
feature rows. The [prefix test](tests/state.rs) tries every ModRM byte,
ten mandatory-prefix sequences and both address sizes. In long mode it
also covers all 16 REX bytes and their absence. It asserts the counts
above and checks exact-form reconstruction and canonical decoding for
the 34,320 state samples. Fixed SIB and displacement bytes bound this
comparison. The counts were independently checked against the iced fork.

LLVM MC 21.1.0 reassembled 148 examples in each of Intel and AT&T syntax
across the three modes and APX. Each set matched 144 exact encodings and
four explicitly tested W=0 normalizations for UMWAIT and TPAUSE.
