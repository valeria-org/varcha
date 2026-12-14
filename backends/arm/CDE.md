# Armv8-M Custom Datapath Extension v1

The [CDE module](src/cde.rs) handles 30 Thumb forms on M-profile Mainline. Each coprocessor from 0 to 7 can independently use CDEv1. Select it with `cde::extension(cp)` in `Profile::extensions_hi` or the matching `cdecp0` through `cdecp7` option. No preset assumes the presence of custom hardware. Unselected coprocessors use the [generic coprocessor encodings](MCP.md).

The [architecture](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=161) leaves a custom function's result and assigned selectors to the implementation. Varcha reports the instruction fields and architectural register dependencies. Availability checks the configured dialect, register banks and static operand restrictions. It cannot determine whether a particular custom function exists, whether access is currently enabled, or the result returned by hardware.

## Selecting and editing a form

`cde::forms()` enumerates the five banks, three classes and two accumulator choices. `Op::new(bank, class, accumulate)` selects one. Use `Op::from_code` for a fixed identifier and `Op::of` for a decoded instruction. The public operands are the coprocessor index, destination, zero to two source registers and the unsigned immediate. Class 1 has no extra sources. Class 2 has one and class 3 has two. The form key excludes the coprocessor number and all immediate bits.

| Bank | Printed form | Register IDs | Immediate bits for classes 1, 2, 3 |
|---|---|---|---|
| Core | CX1, CX2, CX3 | R0–R12, LR or APSR_NZCV | 13, 9, 6 |
| Pair | CX1D, CX2D, CX3D | Even low destination R0–R10, then single core sources | 13, 9, 6 |
| S | VCX1, VCX2, VCX3 | 256–287 | 11, 6, 3 |
| D | VCX1, VCX2, VCX3 | 288–303 | 11, 6, 3 |
| Q | VCX1, VCX2, VCX3 | 160–167 | 12, 7, 4 |

An A suffix adds the old destination as an input. [Core CDE](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=623) permits IT only on these accumulating forms. Single core field 15 selects [APSR.NZCV](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=2062). Supply `Reg(vfp::APSR_NZCV)` for that operand. Its read and write masks in `Instruction::effects` include all four flags. IT conditions can also read flags.

[CX3DA](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=633) illustrates the implicit high register. This example formats as `cx3da p7, r10, r11, r5, apsr_nzcv, #63`. R11 occupies the high half of the pair. Both halves contribute to the physical register masks from `cde::info`.

```rust
use varcha_arm::{M_PROFILE, THUMB, cde, encode, vfp};
use varcha_core::{Operand::{Imm, Index, Reg}, State};

let p = THUMB.with_options(M_PROFILE).with_extensions_hi(cde::extension(7));
let form = cde::Op::new(cde::Bank::Pair, 3, true).unwrap();
let args = [Index(7), Reg(10), Reg(5), Reg(vfp::APSR_NZCV), Imm(63)];
let (i, _) = form.assemble(p, 0, State::default(), &args).unwrap();
let x = cde::info(&i).unwrap();
assert_eq!((x.gpr_read, x.gpr_written), (0xc20, 0xc00));
let mut bytes = [0; 4];
encode(&i, 0, &mut bytes).unwrap();
assert_eq!(bytes, [0xf5, 0xfe, 0xfa, 0xf7]);
```

[VCX](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1109) rejects IT. The [bank checks](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1944) allow S and D transfers with `M_FP`, `M_FP64` or `MVE`. A D operand does not require double-precision arithmetic. Q operands require MVE and allow VPT. A predicated Q write reads the old destination for inactive lanes. Pass the incoming state to `Op::assemble` and use the returned state for the next instruction. Move a complete predicate block with `encode_group`.

The S masks in `cde::info` track exact 32-bit register slices. A D operand uses two slices and a Q operand uses four. `simd::effects` also provides D-register masks including a read of the retained sibling on a partial S write. The model omits implicit tail predication and execution-time exception handling.

## Verification

The [LLVM comparison](tests/cde_inventory.rs) uses separate input sets. LLVM MC 21.1 assembled 87,674 legal register tuples at selector zero on CP0, then all 52,032 form and immediate combinations distributed across CP1–CP7. Each of the 139,706 distinct words matched little-endian disassembly, typed rebuilding and exact bytes from reassembling Varcha's text in both byte orders. The test invokes LLVM only for assembly and disassembly.

The [manual-based checks](tests/cde.rs) separately cover all 7,350 constrained core assignments at CP0 and selector zero. These retain SP or the invalid pair field, set `available = false` and reject emission. No high-register mask is inferred for an invalid pair. The same test checks 58,912 high D encodings and 66,480 high or odd Q encodings against the explicit undefined conditions in DDI0553B.v C2.4.338–343. It also checks disabled banks, unsupported selectors, flag access, edits and predicate groups.

```text
cargo test --frozen -p varcha-arm --no-default-features --test cde
cargo test --frozen -p varcha-arm --all-features --test cde --test cde_inventory -- --include-ignored
```
