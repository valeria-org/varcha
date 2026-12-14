# Selecting ZA tile operations

[`sme::tiles::forms()`](src/sme/tiles.rs) enumerates 110 checked layouts. Select a layout with `Form::select(name, za_bits, orientation, count, shape)`. The mnemonic is case insensitive. MOV and MOVA select the same layout. MOVAZ extracts the source and zeroes the extracted part of ZA. It requires SME2.1.

| Shape | Forms | Selection |
|---|---:|---|
| `Add` | 4 | ADDHA or ADDVA, 32 or 64 bits, orientation `None`, count 1 |
| `Load` | 11 | LD1B/H/W/D/Q with a horizontal or vertical slice, or LDR of a whole row, count 1 |
| `Store` | 11 | ST1B/H/W/D/Q with a horizontal or vertical slice, or STR of a whole row, count 1 |
| `ToZa` | 28 | MOV into a tile slice or ZA.D array |
| `FromZa` | 56 | MOV or MOVAZ from a tile slice or ZA.D array |

Use the requested element width in bits. Tile moves accept B, H, S, D or Q for a single vector. Groups of two or four vectors support B through D and must start on an aligned register. For an array move use 64 bits, orientation `None` and a count of 2 or 4. For LDR or STR of a ZA row use width zero and `Horizontal`. The table register ZT0 has separate encodings.

## Building an instruction

The following code assembles `movaz {z28.d - z31.d}, za7v.d[w15, 0:3]`. Its four doubleword slices require a streaming vector length of at least 256 bits. Check the static profile, current streaming length and SM and ZA state separately.

```rust
use varcha_arm::{A64, SME2, ext, sme::{self, Orientation, tiles::{Form, Shape}}, sve::z};
use varcha_core::Operand::{Imm, Reg};

let profile = A64.with_options(SME2).with_extensions(ext::SME2P1);
let f = Form::select("movaz", 64, Orientation::Vertical, 4, Shape::FromZa).unwrap();
let args = [z(28)?, sme::tile(7)?, Reg(15), Imm(0)];
let i = f.assemble(profile, 0, &args)?;
let info = sme::info(&i).unwrap();
assert_eq!(info.minimum_svl(), 256);
info.transition(sme::SM | sme::ZA_ENABLED)?;
# Ok::<(), varcha_core::Error>(())
```

`Form::example()` supplies the operand slots and a profile suitable for the arrangement. Use `Form::of` to identify a decoded instruction, even if disabled, or `Form::from_code` with its normalized ID.

- ADDHA and ADDVA take a numbered tile, two merging predicates and the source Z register. The mnemonic selects the accumulation direction.
- A tile slice occupies three operands, a numbered tile, W12–W15 and the first offset. Use the first Z register of a group. MOV into ZA puts the slice first. MOV out of ZA puts the Z register first. Single-register MOV takes a merging predicate between these operands. MOVAZ takes no predicate. Array moves instead use W8–W11 and an offset in 0–7 for the ZA operand.
- LD1 and ST1 take a slice, a predicate P0–P7 and a memory operand with matching width. Set the index to XZR when omitted and the scale to the element size in bytes.
- LDR and STR take `Reg(sme::ZA)`, W12–W15, an offset in 0–15 and a memory operand with the same displacement. Both offsets share the same four bits. The memory displacement is measured in streaming vector lengths. This row access requires ZA, independently of SM.

## Evidence

The [tests](tests/sme_tiles.rs) check unique selection, malformed groups, the shared row offset, profile rejection and MOVAZ writes. The optional [Arm and LLVM comparison](TYPED.md) derives the requested shapes from the AARCHMRS record names and reconstructs the operands from the reference fields. The test selects each form and compares its emitted word before decoding the input. All 722 words across 61 records must agree and collectively cover the 110 IDs. These checks do not execute the instructions or evaluate the contents of ZA.

Set `VARCHA_AARCHMRS` and `VARCHA_LLVM_ARM23` as in the typed inventory and run the following command.

```text
cargo test --offline -p varcha-arm --features asm --test sme_tiles -- --include-ignored
```
