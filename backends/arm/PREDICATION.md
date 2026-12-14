# A32 branches and Thumb predicate blocks

## Branch operands

`branch32::Op::A32_FORMS` has six forms. The [Arm A-profile inventory](INVENTORY.md)
uses AARCHMRS 2026-03 build 751. The following table maps its records to the
checked constructors in this backend.

| A32 record | Rust form | Operand and condition |
|---|---|---|
| B_A1 | B | Target, Eq through Al |
| BL_i_A1 | Bl | Target, Eq through Al |
| BL_i_A2 | BlxImmediate | Target, Al only, halfword precision |
| BX_A1 | Bx | Reg 0 through 15, Eq through Al |
| BLX_r_A1 | Blx | Reg 0 through 14, Eq through Al |
| BXJ_A1 | Bxj | Reg 0 through 14, Eq through Al |

`Op::assemble(profile, ip, condition, incoming, operand)` returns a checked
instruction and the next state. Use an empty incoming state in A32. A Target
is an absolute byte address. B and BL use signed 24-bit word displacements
from IP + 8. BLX immediate adds the H bit below the word displacement.
Address arithmetic wraps at 32 bits. `LINK` records a link update and
`INTERWORK` identifies state-selecting transfers. Flags read by a condition
appear separately from the operand read mask. Rebuild an A32 condition with
`recondition`. Unconditional BLX immediate has no condition field.

The [BX assembler symbols](https://mikhailarkhipov.github.io/ARM-doc/A32/bx.html)
allow PC in A1 and T1. A32 BX PC was previously rejected. Both forms now
retain the PC read and reject movement. T1 requires word alignment, and
M-profile excludes PC. BLX register and BXJ still reject PC.
See also the [Arm A32 and T32 instruction reference](https://support.arm.com/documentation/ddi0597/2024-03/Base-Instructions).

`Op::THUMB_FORMS` exposes BCondWide, BWide, BlThumb, BlxThumb and BxjThumb.
Use Eq through Le on BCondWide outside IT and Al on all other forms. A wide
branch in IT inherits its condition from the final slot. Profile restrictions
still apply. Use [thumb16::Op](src/thumb16.rs) for the narrow forms.

## State and edits

A [predication::Info](src/predication.rs) holds the states before and after the
current instruction, remaining slots, group role and effective predicate.
IT stores the architectural ITSTATE in `State.a`. A vector group stores its
four-bit remaining mask and an Else marker in bit 4 of `State.b`. An odd
vector mask always starts in Then. An incoming state with an odd mask and
the Else marker is unreachable. The states are mutually exclusive. In IT,
BKPT consumes its slot without a condition. A standalone conditional branch
does not belong to an IT block.

`predication::it` and `predication::vpst` take the raw four-bit mask. Use
`mve::Op::assemble` for a VPT compare. The first slot must receive the state
returned by its introducer. Replacing a mask or condition can change every
following slot. Use `predication::with_state` to validate and reinterpret one
existing slot in a new state. It preserves any source span, reevaluates
flag writes, register reads, flow and suffix, and returns the next state.
Rejecting a previous state or an instruction forbidden in that slot leaves
the source unchanged. The final state of a complete group is empty.

```rust
use varcha_arm::{Condition32, THUMB, decode, encode_group, predication};
use varcha_core::State;

let (head, next) = predication::it(THUMB, 0, Condition32::Ne, 8).unwrap();
let (movs, _) = decode(THUMB, &[1, 0x20], 2, State::default(), true).unwrap();
let (movne, end) = predication::with_state(&movs, next).unwrap();
assert_eq!(end, State::default());
assert_eq!(movne.effects.written, 0);
let mut out = [0; 4];
encode_group(&[head, movne], 0x200, &mut out).unwrap();
assert_eq!(out, [0x18, 0xbf, 1, 0x20]);
```

At a transition between Then and Else, VPTAdvance inverts P0. Such a slot
reports both `invert_p0` and `mve::info(...).p0_written`. Explicit predicate
writes can set the latter independently. An unavailable MVE floating-point
member still advances state and can be inspected and replayed on an
integer-only MVE profile. Checked emission requires the floating-point
option. A profile without MVE does not acquire VPST. Armv8-M Baseline
rejects IT. This state models sequential instructions only. It excludes
runtime lane predicates, interrupted beats, debug interposition inside
vector groups and dynamic branch destinations.

## Moving a group

`encode_group` checks source order, per-member widths, transitions and a
complete ending before committing any bytes. It handles wrap between
instructions in both the source and destination and rechecks PC dependencies
from the actual encoding. It preserves each explicit target. Use facade
layout when targets need to follow moved code. In generic layout, output
instruction starts must fit the 32-bit address space because mapping
addresses are linear. Wrapped source spans remain supported.

The facade rejects direct A32 and T32 branches into a predicate member
or the second halfword of a wide instruction, including final symbol
bindings. A branch may name the group head. ADR and literal data references
retain their original absolute addresses unless explicitly rebound. The
guard does not classify an address as control flow solely because its value
overlaps a predicate block. Branch expansion inside a group remains disabled.

## Independent checks

The [offline matrix](tests/predication.rs) uses separate branch field
expectations, IT conditions and the
[DDI 0553B.v B5.5 mask table, page 191](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=191).
See also the [VPST definition, page 1299](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1299),
[ITAdvance, page 2032](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=2032)
and [VPTAdvance, page 2090](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=2090).

- Each A32 and A32_R byte order checks 752 decisions. They include 15
  conditions across B and BL with one displacement, 15 conditions across
  all 16 source registers of BX, BLX and BXJ, and both BLX immediate H
  values. Of these, 722 are accepted and 30 reject PC.
- Each A, R and M Mainline Thumb byte order checks 240 nonzero IT fields.
  There are 214 accepted heads, 696 subsequent slots and 26 invalid fields.
  The four AL masks are one-hot. Baseline rejects all 240.
- Each MVE Thumb byte order checks all 15 VPST masks, 49 subsequent slots
  and all 22 reachable nonzero incoming vector states. Mask zero selects
  VPNOT. VPT comparisons share the same progression, with separate
  [MVE instruction coverage](MVE.md).

```text
cargo test -p varcha-arm --all-features --test predication -- --include-ignored
cargo test -p varcha --all-features --test arm_predication --test groups
```

The optional LLVM MC 21.1.0 test uses `LLVM_MC_BIN` or PATH. It compares all
3,392 positive encodings across both byte orders, using Armv8.9-A A32 and
Armv8.1-M Thumb with MVE. Printed absolute branch addresses are converted to
MC byte offsets. The matrix counts overlap the existing instruction
inventory. The counts measure selectors and representative operands, not
every address, extension combination or executed outcome.
See the [layout tests](../../crates/disasm/tests/arm_predication.rs) and
[Python SDK tests](../../bindings/python/tests/test_arm_predication.py).
