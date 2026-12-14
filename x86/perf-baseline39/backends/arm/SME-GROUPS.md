# A64 SME matrix slices, grouped vectors and lookup tables

The [AARCHMRS inventory](INVENTORY.md) identifies 90 additional records in
the SME encoding space. The Rust API distinguishes 130 form IDs after
separating the tile orientation and element view. Each ID selects an
encoding with the variable register, offset and lane fields cleared.

## Profiles

Select `SME2` in the A64 option word for every row. The additional
requirements below use `Profile::extensions` except for `FP8` and
`FAMINMAX`, which are options. The default `a64-sme2` preset retains
its original feature set. Inspect `sme::info` to obtain both requirements
even for structurally recognized but unavailable instructions.

| Additional requirement | Records | Form IDs | Operations |
|---|---:|---:|---|
| `SME2P1` (extension 34) | 27 | 43 | MOVAZ, slice ZERO and strided LUTI2/LUTI4 |
| `SME2P2` (35) | 4 | 12 | Grouped FMUL with single or grouped multiplier |
| `SME2P3` (36) | 5 | 5 | LUTI6 byte and halfword results |
| `SME_LUTV2` (37) | 2 | 2 | Vector MOVT and contiguous four-register LUTI4 with two index registers |
| `SME_LUTV2` and `SME2P1` | 1 | 1 | Strided four-register LUTI4 with two index registers |
| `SME_F8F16` (18) | 15 | 15 | FMLAL, FDOT and FVDOT targeting ZA.H |
| `SME_F8F32` (17) | 16 | 16 | FMLALL, FDOT, FVDOTB and FVDOTT targeting ZA.S |
| `FP8` (option 51) | 16 | 24 | Grouped conversions to and from FP8 and FSCALE |
| `FAMINMAX` (option 50) | 4 | 12 | Grouped FAMIN and FAMAX |

SME2P3 includes SME2P2 and SME2P1. SME2P2 includes SME2P1. SME_F8F16
also satisfies SME_F8F32. The LUTv2 feature is independent of the revision.
The option names for the new extension bits in bit order are `sme2p1`,
`sme2p2`, `sme2p3` and `sme-lutv2`. These bits describe the listed
encodings and make no claim of support for every optional extension in
each Arm architecture revision.

## Constructing and inspecting instructions

```rust
use varcha_arm::{A64, SME2, encode, ext, sme, sve};
use varcha_core::Operand::{Imm, Reg};

let p = A64.with_options(SME2).with_extensions(ext::SME2P1);
let movaz = sme::Op::from_code(0xc0c6_8600);
let i = sme::assemble(p, 0x1000, movaz, &[
    sve::z(28)?, sme::tile(7)?, Reg(15), Imm(0)
])?;
let access = sme::info(&i).unwrap();
assert_eq!(access.minimum_svl(), 256);
assert_eq!((access.za_read, access.za_written), (0x8080, 0x8080));
let mut bytes = [0; 4];
encode(&i, 0x2000, &mut bytes)?;
assert_eq!(bytes, [0xfc, 0xe6, 0xc6, 0xc0]);
# Ok::<(), varcha_core::Error>(())
```

This constructs `movaz {z28.d - z31.d}, za7v.d[w15, 0:3]`. A decoded
example supplies the same operation through `sme::Op::of`. The two
positions are interchangeable because the operands contain no PC-relative
fields. A tile MOVAZ reads the selected slices, writes the destination
vectors and zeroes those slices. Four doubleword tile slices require a
streaming vector length of at least 256 bits. Check the actual SVL against
`Info::minimum_svl()` separately from `Info::transition(svcr)`.

- The ZA array form of MOVAZ carries the first destination Z register,
  W8–W11 and first offset. Slice ZERO uses only the W register and first
  offset. The offset is measured in slices and must be aligned to the
  range size. The matrix masks are conservative for register-indexed rows.
- Z groups name their first register. A restricted strided quad can start
  at Z0–Z3 or Z16–Z19, with a stride of four. A strided pair uses stride
  eight. A LUTI6 byte quad uses a three-register index list starting at
  Z0–Z7. The halfword form uses two consecutive register pairs that may
  wrap at Z31 and a final 0 or 1 index. It needs streaming mode alone.
  ZT0 table access always needs both SM and ZA.
- Vector MOVT carries ZT0, offset 0–3 and a Z register. Zero is implicit
  in text and clears the unused part of ZT0. A nonzero offset uses the
  old table to merge partial updates at short SVLs. Metadata reports
  potential reads for all supported SVLs.
- FP8 array products carry W8–W11, first offset, the two Z sources and
  an optional lane. For FVDOTB and FVDOTT the first source is a pair even
  though the destination uses VGx4. Grouped FSCALE and FAMIN/MAX repeat
  the destructive destination as their first input. FMUL has an
  independent destination. The encoder rejects mismatched tied registers,
  out-of-bank operands, illegal group starts, offsets and lanes.
- `sme::info` validates the current operands. After manual edits, assemble
  again or encode and decode to refresh the generic instruction effects.
  The masks describe potential register accesses. They exclude individual
  lane values, FPCR, FPMR and FPSR behavior, access traps and effective
  runtime configuration.

## Evidence and reproduction

The [Arm A-profile architecture downloads](https://developer.arm.com/Architectures/Architecture%20downloads)
supply the encoding and feature conditions. The [Arm instruction descriptions](https://www.scs.stanford.edu/~zyedidia/arm64/mortlachindex.html)
and [Arm lookup guide](https://learn.arm.com/learning-paths/mobile-graphics-and-gaming/luti/08_additional_luti_features/)
explain the matrix, predicate and table state. The five LUTI6 records
use the March 2026 AARCHMRS encoding diagrams, [LLVM 23 MC examples](https://github.com/llvm/llvm-project/blob/llvmorg-23.1.0/llvm/test/MC/AArch64/SME2p3/luti6.s)
and the [streaming intrinsic definitions](https://lists.llvm.org/pipermail/all-commits/Week-of-Mon-20260413/296469.html).

The [direct tests](tests/sme_late.rs) cover metadata and changes of
profile, state requirements, edits and the assembly example. The
[independent comparisons](tests/sme_inventory/late.rs) are opt-in.

1. Put LLVM MC 21.1.0 on PATH. The selector comparison checks 806,912
   C0/C1 words with SME2.2, both SME FP8 accumulation extensions, LUTv2,
   FP8 and FAMINMAX. It matched 218,421 accepted spellings and 588,491
   rejections. Of those rejections 784 are disabled LUTI6 forms. For all
   30,845 accepted words in the additional families, Varcha checked
   construction, relocation, effects consistency and feature gates.
   LLVM reassembled their text to the original bytes across 125 IDs.
2. Set `VARCHA_LLVM_AARCH64` to the [MC/AArch64 directory at 3623fe6](https://github.com/llvm/llvm-project/tree/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64).
   Use the files `SME2p1/{movaz,zero,luti2,luti4}.s`, `SME2p2/fmul.s`,
   `FP8_SME2/{cvt,dot,faminmax,fscale,lut,mla,movt}.s`. Add
   `SME2p3/luti6.s` from llvmorg-23.1.0. All 558 positive listing and
   encoding pairs matched, covering 483 distinct words and 113 IDs.
3. Set `VARCHA_LLVM_ARM23` to the absolute path of LLVM 23 `llc` with
   AArch64 support. A second check passes 160 LUTI6 spellings through
   the integrated assembler with `+sme2p3`. It checks 120 distinct words
   across all five IDs, including unequal table and index registers.

```sh
cargo test -p varcha-arm --all-features --test sme_late
cargo test -p varcha-arm --all-features --test sme_inventory -- --ignored late:: --nocapture
```

The samples overlap. They do not execute the instructions. LLVM 21 lacks
LUTI6, so a witness audit using only that version still lists five records
without witnesses. The optional LLVM 23 comparison covers those separately.
