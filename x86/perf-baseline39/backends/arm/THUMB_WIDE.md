# Thumb-2 scalar integer data processing

The [wide integer inventory](tests/thumb_wide.rs) covers 183 distinct T32 form keys on Armv8.1-M Mainline with DSP. Keys preserve the S bit and the compare, test and move selectors. MOV shift aliases share their operation's key. ADDW and SUBW with a PC base share the ADR key. The 183 total includes the existing immediate and media catalogs.

| Arm DDI0553B.v | Operations | Keys | Rust interface |
|---|---|---:|---|
| [C2.3.3](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=512) | Shifted-register arithmetic, logic and tests | 28 | [thumb_shift](src/arm32/thumb_shift.rs) |
| C2.3.3 | PKHBT and PKHTB | 2 | [media](src/media.rs) |
| [C2.3.5](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=517) | Modified immediates | 28 | [thumb_imm](src/arm32/thumb_imm.rs) |
| [C2.3.6](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=518) | ADDW, SUBW, MOVW, MOVT and ADR | 5 | thumb_imm |
| C2.3.6 | Saturate, saturate halves, bitfield extract, insert and clear | 8 | media |
| [C2.3.8](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=526) | Register shifts, extend, parallel add/sub, scalar Q arithmetic, SEL, CLZ, bit and byte reversals | 66 | media |
| [C2.3.9](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=528) | Multiply, multiply-accumulate, multiply-subtract and absolute differences | 31 | media |
| [C2.3.10](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=529) | Long products, accumulating long products, SDIV and UDIV | 15 | media |

The scope excludes Thumb-16, the [separate core-register selects and MVE wide shifts](MVE.md), authentication instructions, status, control and memory operations. It assumes Mainline. This inventory measures instruction structure and static effects. It does not evaluate integer divide traps or compute register values.

## Profiles and operands

The tested Rust profile is `THUMB.with_options(M_PROFILE | DSP).with_extensions_hi(mve::MAIN)`. The matching discovery names are `t32-m`, option `dsp` and high extension `v8.1m`. The 90 keys requiring DSP retain operands with `available = false` on Mainline without DSP or MVE. Checked assembly and encoding reject them. The 28 shifted-register forms use the existing profile masks.

[ADD with SP](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=539) and [SUB with SP](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=944) permit a destination SP only with a base SP and LSL by 0 to 3. CMP and CMN permit a left SP. [MOV T3](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=748) permits one SP in an unshifted, non-flag-setting copy. Other shifted-register uses of SP are invalid for M-profile. A-profile retains its existing R13 handling. The v8.1-M selectors for conditional select and wide shifts take precedence at decode.

`thumb_shift::Op::build` accepts typed `Args` with `rd`, `rn`, `rm`, `shift` and `amount`. Omit `rd` for tests and comparisons, and `rn` for moves and complements. Use LSL or ROR by 0 to 31, or LSR or ASR by 1 to 32. ROR by zero is RRX. The instruction's operand list stores registers in assembly order followed by the shift kind and count as two immediates. Kinds 0 to 3 select LSL, LSR, ASR and ROR. Both fields are absent for an unshifted value. The renderer uses MOV shift aliases by default. Register TEQ prints `teq.w` and register RSB/RSBS print without a width suffix to match LLVM. The numeric keys are unchanged.

`thumb_shift::Op::of` and `thumb_shift::assemble` support checked reconstruction from operands. Equivalent C and C++17 functions are `va_arm_thumb_shift_at`, `va_arm_thumb_shift_make`, `varcha::arm_thumb_shift_at` and `varcha::arm_thumb_shift_make`. The Python API exposes the 28 base spellings as a dictionary.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "t32-m")
reg, imm = v.Operand.reg, v.Operand.imm
add = v.arm_thumb_shift_forms()["adds.w"]
i = add.make(p, reg(13), reg(13), reg(10), imm(0), imm(3))
assert i.encode().hex() == "1debca0d"
assert i.with_operand(4, imm(1)).encode().hex() == "1deb4a0d"
```

RRX, ADC and SBC read C. Flag-setting arithmetic writes NZCV. Flag-setting logic writes NZ and updates C when the immediate shift supplies carry-out. With a register shift count the prior C may pass through. The media tests separately check sticky Q, GE producers and SEL, both outputs of long products and accumulator reads. Incoming IT state contributes predicate flags. A predicated instruction must move in its complete IT group. Unpredicated shifted-register forms are position-independent.

## Independent checks

The test starts with selector and register fields from the manual. It checks 699,800 combinations including register numbers 0, 12, 13, 14 and 15, every encoded immediate shift, saturation and bitfield bounds, and all 256 subselectors in each of the FA and FB spaces. Of those, 142,937 are permitted within the selected families. Remaining combinations either fail validation or belong to another group.

LLVM MC 21.1.0 independently disassembles 3,964 little-endian probes and reassembles each in both byte orders for 7,928 byte comparisons. The probes cover all 183 keys and all 128 shift encodings per shifted-register key. ADR uses LLVM's signed PC offset after conversion from the public absolute target. Only whitespace is normalized for instruction text. These probes are a subset of the operand space. They do not execute the samples.

```sh
cargo test -p varcha-arm --all-features --test thumb_wide -- --include-ignored
```
