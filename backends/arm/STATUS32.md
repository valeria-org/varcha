# AArch32 status and banked registers

Use `status::forms(profile)` to enumerate the MRS and MSR forms in an execution state. Each form binds an action, a register view and a mask. The form ID excludes the ordinary GPR, immediate payload and condition. Keep the profile with the ID. For example, Thumb word `f3ef 8400` reads the A-profile current PSR or the Mainline APSR according to that profile.

| Execution state | MRS | MSR register | MSR immediate | Total |
|---|---:|---:|---:|---:|
| A32 | 35 | 63 | 30 | 128 |
| A-profile Thumb | 35 | 63 | 0 | 98 |
| Mainline Thumb | 41 | 49 | 0 | 90 |

## Selection and editing

`Op::new(action, register, mask)` validates the fields. `Op::named(profile, action, name)` accepts a case-insensitive register name, including the CPSR and APSR aliases. `Op::of` and `Op::from_code` recover the selector. An MRS takes the GPR followed by the special register. An MSR takes the special register followed by the GPR or expanded immediate. Use `status::assemble` for both operands, or let `op.assemble` insert the fixed register.

```rust
use varcha_arm::{A32, Condition32, status::{Action, Op}};
use varcha_core::{Operand, State};

let op = Op::named(A32, Action::Immediate, "apsr_nzcvq").unwrap();
let i = op.assemble(A32, 0, Condition32::Ne, State::default(),
                    Operand::Imm(0x8000_0000)).unwrap();
assert_eq!(i.effects.set, varcha_arm::NF);
assert_eq!(i.effects.read, varcha_arm::ZF);
```

A32 accepts the ordinary conditions through AL. Thumb takes AL with the actual condition supplied by the incoming IT state. Move an IT member with its group. A32 register transfers and both Thumb variants exclude R15. Mainline also excludes R13. Both byte orders use the normal instruction-word or Thumb halfword convention.

A32 immediate MSR accepts one expanded 32-bit value representable as an eight-bit literal rotated right by an even count. A decoded instruction retains the original rotation while the value is unchanged. For new instructions and changed values the encoder chooses the lowest matching rotation. A zero mask on the current PSR immediate encoding belongs to the separate hint space.

### Register operands

| View | Operand ID | Mask and selector |
|---|---|---|
| `Register::Current` | 736 + mask | Read with zero. Write with the nonzero four-bit fsxc mask. |
| `Register::Saved` | 752 + mask | Same fields for SPSR. |
| `Register::Banked(n)` | 768 + n | Mask zero. The six bits R:M:M1 select 33 GPR, SPSR and ELR views. Reserved selectors are rejected. |
| `Register::Mainline(n)` | 832 + n | Base SYSm values up through 20. Reads take mask zero. Writes outside the low four xPSR selectors require mask 2. |
| Mainline extension selectors | 876 through 900 | Sparse SYSm values for Security and PACBTI. Use `Op::id()` to recover the view. |
| Mainline APSR-family writes | 864 + 4 × (mask − 1) + n | SYSm 0 through 3. Mask 1 writes GE, 2 writes NZCVQ, 3 writes both groups. |

`register_name(id, aliases)` returns no name for holes. With aliases enabled, the A-profile current PSR read prints as `apsr`. Writes with masks 4, 8 and 12 use `apsr_g`, `apsr_nzcvq` and `apsr_nzcvqg`. Disabling aliases produces the corresponding CPSR names. To change the selected register or byte mask, choose a new form and its matching operand. An inconsistent edit fails before output is written.

Mainline models APSR, IAPSR, EAPSR, XPSR, IPSR, EPSR, IEPSR, MSP, PSP, MSPLIM, PSPLIM, PRIMASK, BASEPRI, BASEPRI_MAX, FAULTMASK and CONTROL. The eight explicit GE writes require DSP or MVE. Without that extension the decoder reports `available == false` and checked assembly and encoding return a profile error. The 25 additional [Mainline selectors](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=759) cover nine non-secure register views and two sets of eight PAC key words. `m-security` enables alternate-state views. `m-pacbti` requires `v8.1m` or MVE. Their non-secure PAC views require both options. `Op::available` reports static feature requirements. The result of access in a particular security state depends on the processor at execution. The implementation uses the Mainline constraints, with no separate Baseline model.

## Effects and limits

A current PSR read exposes NZCV, `media::Q` and `media::GE`. Mainline xPSR reads include GE only with DSP or MVE. Masked writes report the selected groups. For immediate writes, set and cleared flags come from the expanded value. SPSR and banked accesses leave the current flags alone. Conditional instructions also read the predicate flags. Effects describe successful operation when the condition passes.

Mainline EPSR reads return zero. MSR writes to IPSR, EPSR and IEPSR have no effect. BASEPRI_MAX reads the old priority and may write a new one. The compact masks do not simulate the remaining status fields. Availability covers structural requirements. Runtime privilege, trap controls, mode-dependent bank access, legality of changes to CPSR.M and security state require execution context.

## Independent checks

The encoding and operation references are Arm DDI 0597 ID032524, *Arm A32/T32 Instruction Set for A-profile architecture*, MRS and MSR including the banked selector tables on pages 267–279, and [Armv8-M Architecture Reference Manual](https://community.arm.com/cfs-file/__key/communityserver-discussions-components-files/471/DDI0553B_5F00_y_5F00_armv8m_5F00_arm.pdf#page=760), sections C2.4.125 and C2.4.126 in DDI 0553B.s. The [AARCHMRS checker](../../tools/check_aarchmrs.py) covers all five A32 and four T32 records from 2026-03_rel build 751. Their exact examples also appear in [the tests](tests/status.rs).

Run `cargo test -p varcha-arm --all-features --test status -- --include-ignored --nocapture` with LLVM MC 21.1.0 on PATH. The optional test assembles every form at R7 or immediate 0x80000000, with and without NE, in both byte orders. LLVM checks 512 A32, 392 A-profile Thumb and 360 Mainline Thumb words. The comparisons exclude the IT directives themselves. Each word must match exactly, then decode with its selected state, operands, form ID and predicate. Separate offline tests check all 4,096 immediate encodings under one flag mask, every six-bit bank selector, all 256 SYSm values and four write masks, DSP availability, disallowed GPRs, operand edits, aliases and semantic register spans. These are static comparisons. They do not measure processor behavior.
