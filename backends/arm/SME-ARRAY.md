# Selecting ZA array arithmetic

Use [`sme::array::Arithmetic::select`](src/sme/array.rs) to build a ZA arithmetic instruction from its arrangement. The selector takes a case-insensitive canonical mnemonic, ZA element width in bits, source element width in bits, VGx value and source shape. Supply zero for an absent VGx. The widths distinguish, for example, an SDOT on halfwords accumulating into ZA.S from one accumulating into ZA.D. An unsupported combination returns `None`.

The following example assembles `fmla za.s[w9, 6, vgx2], {z4.s, z5.s}, {z30.s, z31.s}`.

```rust
use varcha_arm::{A64, SME2, encode, sme::array::{Arithmetic, Shape}, sve::z};
use varcha_core::Operand::{Imm, Reg};

let f = Arithmetic::select("fmla", 32, 32, 2, Shape::Group).unwrap();
let args = [Reg(9), Imm(6), z(4)?, z(30)?];
let i = f.assemble(A64.with_options(SME2), 0, &args)?;
let mut out = [0; 4];
encode(&i, 0, &mut out)?;
assert_eq!(out, 0xc1be_3886u32.to_le_bytes());
# Ok::<(), varcha_core::Error>(())
```

ZA is implicit. Supply a W register numbered 8 through 11 and an unsigned first offset. The offset is a multiple of `slices()` and the range must fit in 0–15 without VGx or 0–7 with VGx. Then supply the first register of each Z group and, for an indexed source, an unsigned lane less than `lanes()`.

| Shape | Forms | Remaining operands |
|---|---:|---|
| `Unary` | 24 | One aligned group |
| `Vector` | 107 | One vector or a group that can wrap past Z31, then Z0–Z15 |
| `Group` | 84 | Two aligned groups of equal size |
| `Indexed` | 113 | One vector or an aligned group, then Z0–Z15 and a lane |

Use `left_count()` and `right_count()` for the register counts. FVDOTB and FVDOTT use two registers on the left with VGx4. When `left_aligned()` is true the first Z number must be a multiple of the group size. The right operand of a two-group operation always requires alignment. A missing right operand has count zero. A non-indexed operation has zero lanes in the selector.

`sme::array::forms()` enumerates 328 canonical IDs across 39 mnemonics. Use `Arithmetic::of` to identify a decoded instruction, including a disabled one. Use `from_code` with the canonical ID, whose operand fields are clear. The template from `example()` uses the primary feature path, W8, zero offsets and Z0 sources. Assembly uses the requested profile and the existing [SME encoder](src/sme.rs), including the [alternative half-precision FADD and FSUB feature paths](SCALABLE-PROFILES.md). Runtime SM and ZA must both be enabled. Check these independently using `sme::info(&i).unwrap().transition(incoming)`.

## Independent checks

The [fixture reader](tests/a64_inventory/za_arithmetic.py) filters the [Arm and LLVM inventory](TYPED.md) by array operand classes in the Arm record names, including both `za` and `za32`. It obtains the operands, widths and grouping from LLVM 23.1.5 disassembly and reassembles every reference spelling. The [Rust check](tests/sme_array.rs) selects and assembles each word from those operands before decoding it. It compares all 3,258 words from 276 records, requires all 328 catalog IDs and checks the highest sampled index for each indexed form. It also checks the source masks, ZA access and ordinary error paths. This covers array arithmetic, excluding separate tile, transfer, movement and outer-product layouts. It does not evaluate arithmetic results, FP exceptions or runtime permissions.

Use the [typed inventory prerequisites](TYPED.md), including `VARCHA_AARCHMRS` and `VARCHA_LLVM_ARM23`. From the workspace root run the ordinary tests first and then the optional comparison.

```text
cargo test --offline -p varcha-arm --features asm --test sme_array
cargo test --offline -p varcha-arm --features asm --test sme_array -- --ignored
```
