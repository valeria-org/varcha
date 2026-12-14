# Thumb halfword atlas

[`thumb16::Op`](src/thumb16.rs) provides checked two-byte construction for Thumb. The first halfword determines width. Values `0xe800..=0xffff` start a four-byte instruction. A two-byte buffer ending there returns `Truncated` at end of input or `NeedMore` while streaming. The byte order applies to each halfword separately.

## Choosing the M profile

The `t32-m` preset selects Mainline. Enable `v8.1m` or use `t32-mve` for Armv8.1-M. To select Armv8.0-M Baseline, combine `M_PROFILE` with `thumb16::BASELINE` in `Profile::extensions_hi`. In the clients that extension is called `m-baseline`. The optional Security Extension is `status::SECURITY` or `m-security`. Baseline rejects Mainline options including DSP, MVE, FP and PACBTI.

```rust
use varcha_arm::{Condition32, M_PROFILE, THUMB, thumb16};
use varcha_core::{Operand::Target, State};

let base = THUMB.with_options(M_PROFILE).with_extensions_hi(thumb16::BASELINE);
let (b, next) = thumb16::Op::BCond.assemble(
    base, 0x1000, Condition32::Ne, State::default(), &[Target(0x100a)]
).unwrap();
assert_eq!(next, State::default());
assert_eq!(b.advance, 2);
```

The instruction's code specifies a physical form. `forms(profile)` enumerates available codes and `Op::example(profile)` supplies one editable instruction per code. The C functions are `va_arm_thumb16_at` and `va_arm_thumb16_make`. C++17 exposes `arm_thumb16_at` and `arm_thumb16_make`. Each inventory entry has origin zero and no source bytes. Form code zero is valid.

```python
from dataclasses import replace
import varcha as v

m = v.Profile.named(v.Target.ARM, "t32-m")
base = replace(m, extensions_hi=v.profile_extensions_hi(v.Target.ARM)["m-baseline"])
forms = v.arm_thumb16_examples(base)
i = v.arm_thumb16_make(base, 0xd000, v.Operand.target(0x100a),
                       condition=1, origin=v.Cursor(0x1000))
assert i.encode().hex() == "03d1"
assert i.encode(0x1004).hex() == "01d1"
```

The condition argument is used only by the conditional branch `0xd000` and accepts values 0 through 13. Pass `Al` (14) otherwise. IT uses two immediate operands for first condition and mask. The incoming predicate state belongs in `State.a` or `Cursor.a`.

## Coverage by first halfword

Each row covers all 65,536 values from an empty IT state at IP `0x1000`. There are 59,392 short candidates per row. The columns count available instructions. LLVM MC accepts a few additional constrained spellings described below.

| LLVM 21.1.0 target | Available short | Other short | Wide starts | Available short codes |
|---|---:|---:|---:|---:|
| `thumbv8m.base` with Security | 58,008 | 1,384 | 6,144 | 81 |
| `thumbv8.1m.main` with Security | 58,226 | 1,166 | 6,144 | 82 |
| `thumbv8.1a` | 58,277 | 1,115 | 6,144 | 84 |

The [M-profile classification](tests/thumb16.rs) follows the [Arm DDI0553B.v short tables](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=483). It checks both byte orders. Mainline has 800 unassigned short values and 366 constrained values. Baseline has the same 800 holes, 344 constrained values and 240 IT candidates outside the profile. The 218-word difference in available instructions consists of 214 valid IT prefixes and four [CPS](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=610) masks. Without Security subtract 28 available BXNS and BLXNS words and two codes. The decoder still exposes their original fields with `available = false`.

The Baseline wide guard uses the [Armv8-M definition](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=53) without the Main Extension. The [36 fixtures](tests/armv8m_baseline.rs) cover the 33 common wide diagrams including the four TT selections. These are B T4, BL, CLREX, DMB, DSB, ISB, the 18 ordered and exclusive transfers, MOVW, MOVT, MRS, MSR, SDIV, UDIV, SG, TT and UDF.W. LLVM MC 21.1 accepts 35 fixtures under Baseline. It restricts UDF.W to Thumb-2. The check assembles that fixture under Mainline and accepts it on Baseline according to [C2.4.259 T2](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=976). This is a gate on instruction families and selectors. It does not enumerate every second-halfword combination, model dynamic security state or simulate faults. On Baseline the PSPLIM and MSPLIM selectors require Security, nonsecure limit banks are absent, and BASEPRI and FAULTMASK selectors are unavailable.

## Conditions, aliases and placement

- [IT](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=648) with condition AL permits exactly one set bit in the mask. Such a group suppresses the ordinary implicit flag writes on narrow arithmetic. BKPT is unconditional and consumes its IT slot. SVC and UDF can be predicated. Their trap classification does not force the last IT slot. A branch or PC write must be last. Baseline forbids IT and incoming IT state.
- Code zero with two low registers is MOVS, forbidden in IT. With an immediate from 1 through 31 it is LSL. A high-register CMP encoding with both registers low is constrained. Use `CmpLow` instead. [ADD with SP as the second register](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=538) uses the explicit operands Rdm, SP, Rdm. The first is written and the latter two are read.
- [Reserved narrow hints](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=490) use code `0xbf60` and a selector. Selectors 5 through 15 on M and 6 through 15 on A have NOP behavior. `0xbf50` selects SEVL only on A.
- [BX](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=588) and BLX reject SP and PC on M. The [A-profile BX PC](https://mikhailarkhipov.github.io/ARM-doc/A32/bx.html) form requires a word-aligned instruction. BLX PC remains invalid. A PC register read fixes the instruction's original placement. Decode a block or supply explicit labels for control edges. Literal loads and ADR keep absolute data addresses unless explicitly rebound. The [layout tests](../../crates/disasm/tests/thumb16.rs) cover changed displacements and indivisible predicate groups.

## Independent comparison

```text
cargo test -p varcha-arm --all-features --test thumb16 --test armv8m_baseline -- --include-ignored
cargo test -p varcha --features arm,asm,relocate --test thumb16
python tools/check_thumb16.py --report thumb16.tsv
```

The [Python comparison](../../tools/check_thumb16.py) needs an installed wheel and LLVM MC 21.1.0. Use `--llvm-mc PATH` and `--llvm-lib PATH` to point to a matching executable and LLVM C library. The default library is `LLVM-C.dll` beside `llvm-mc`. The report is optional. The comparison never runs decoded instructions.

The check compares each little-endian first halfword with LLVM's C disassembler. Absolute labels are normalized to byte offsets from PC. UDF #249 and #254 retain architectural spelling where LLVM prints `__brkdiv0` and `trap`. The tool reconstructs each available instruction with the typed client and compares its bytes, effects, flow and formatting. Both little-endian and big-endian LLVM assemblers must accept the normalized spelling and return precisely the original halfword. Padding used to end IT contexts does not enter the counts.

The only extra LLVM listings are shown here. Each case is excluded by a documented operand rule even when the disassembler prints the spelling.

| Constraint | Baseline | Mainline | A |
|---|---:|---:|---:|
| ADD PC, PC | 1 | 1 | 1 |
| CMP high form with both registers low or with PC | 95 | 95 | 95 |
| Exchange with invalid register | 7 | 7 | 1 |
| CPS mask | 14 | 10 | 2 |
| IT AL with an Else slot | 0 | 11 | 11 |
| Total | 117 | 124 | 110 |

The [architectural CMP constraints](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=606) and [IT rules for A-profile](https://support.arm.com/documentation/ddi0597/2026-06/Base-Instructions/IT--If-Then-?lang=en) take precedence over a permissive disassembly. Counts measure static decode and assembly. They make no claim about silicon behavior on constrained inputs.
