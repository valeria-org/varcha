# MVE register pairs and immediate operands

The [unary module](src/mve/unary.rs) implements 220 Thumb vector form IDs. Its scope is two Q operands, two Q operands and an immediate, or a destination Q register and a modified constant. The following counts are for distinct words before byte-order expansion. Each row includes every legal Q number and immediate in its selectors.

| Forms | IDs | Permitted words |
|---|---:|---:|
| VABS, VNEG, VQABS, VQNEG, VCLZ, VCLS, VMVN, VREV16/32/64, VRINT and same-width VCVT | 65 | 4,136 |
| VMAXA, VMINA, VMAXNMA, VMINNMA, precision conversions, VMOVN, VQMOVN, VQMOVUN and full-width VSHLL | 38 | 2,432 |
| VMOVL and shorter VSHLL | 16 | 6,144 |
| VSHRN, VRSHRN, VQSHRN, VQRSHRN, VQSHRUN and VQRSHRUN | 32 | 24,576 |
| VSHL, VSHR, VRSHR, VSLI, VSRI, VQSHL and VQSHLU | 30 | 35,840 |
| Fixed-point VCVT | 8 | 12,288 |
| Immediate VMOV, VMVN, VORR and VBIC | 31 | 63,488 |
| **Total** | **220** | **148,904** |

The 24 additional [VREV64 assignments with identical operands](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1354) are constrained by Arm DDI0553B.v C2.4.453. Decode preserves the operands and reports `available = false` and `mve::info(...).constrained`. Checked assembly and encoding reject them.

## Profiles and operands

Use the [MVE profile and state model](MVE.md). Integer MVE enables 164 IDs, including [VMOV.F32 immediate](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1237). Its decode check is `ExtType_Mve` even though the literal represents a floating value. The other 56 IDs require `mve::FLOAT` and its scalar FP prerequisites. An integer-only MVE profile recognizes those 15,360 words structurally and prevents emission.

Use `mve::forms()` to discover IDs and `mve::Op::of` to preserve a decoded identity. Q0 through Q7 have register IDs 160 through 167. The element width on a width-changing operation describes the source. Shift amounts and fractional bit counts use the values shown in assembly.

```rust
use varcha_arm::{mve, M_PROFILE, MVE, THUMB};
use varcha_core::{Operand::{Imm, Reg}, State};

let profile = THUMB.with_options(M_PROFILE | MVE);
let short = mve::Op::from_code(0xeea9_0f40).unwrap();
let args = [Reg(163), Reg(167), Imm(7)];
let (i, _) = short.assemble(profile, 0, State::default(), &args).unwrap();
assert_eq!(i.mnemonic, "vshllb.s8");
assert_eq!(mve::info(&i).unwrap().q_read, 1 << 7);
```

[Widening shifts](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1397) with a count equal to the source width have a separate T2 encoding. Use ID `0xee31_0e01` for `vshllb.s8 q3, q7, #8`. A zero T1 count selects the two-operand VMOVL form. Narrowing shifts accept counts from one through half the input width. Other right shifts and fixed-point conversions accept one through the width. Left shifts accept zero through width minus one.

For a modified constant use the expanded element value as the second operand. VMVN and VBIC take that value before inversion. VMOV.I64 uses the expanded byte mask. VMOV.F32 uses the IEEE binary32 bits in `Imm` and exposes the numerical value via `fp_immediate`. The ID retains `cmode`, so editing within one ID checks the exact placement of bits. For example, `vmov.i32 q6, #0x4500` takes `[Reg(166), Imm(0x4500)]` under `0xef80_0250`. Changing to `#0x45` requires `0xef80_0050`. This also preserves duplicate representations of zero, 255 and 65535.

## State, effects and verification

All forms write Qd. Narrowing, insertion, absolute minimum and maximum, VBIC and VORR also read Qd. A VPT slot reads P0 and preserves inactive destination lanes. The returned state advances the predicate mask. Move complete predicate groups with `encode_group`. IT is rejected. `may_set_qc` marks the saturating integer operations. These are register masks and potential effects. The query leaves runtime lane values, implicit tail predication and floating-point exceptions to the caller.

The [tests](tests/mve_unary.rs) check both byte orders against manual field ranges, typed assembly, exact reconstruction, availability, effects, predicate slots and invalid edits. Run the independent comparison with LLVM MC on PATH.

```text
cargo test -p varcha-arm --all-features --test mve_unary -- --include-ignored --nocapture
```

LLVM MC 21.1.0 matched all 148,904 permitted disassemblies in little-endian order after whitespace and binary32 decimal normalization. Assembly in each byte order matched 148,744 words exactly and selected an equivalent modified constant in 160 cases. The test checks each alternative's destination, operation, element size and expanded value. Varcha reconstructs all original bytes from typed operands in both orders. These checks do not execute the samples. They exclude scalar registers, reductions, three-Q operations, memory transfers and non-MVE instruction spaces.
