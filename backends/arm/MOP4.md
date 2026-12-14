# A64 SME outer products

The [outer-product catalog](src/sme/outer.rs) covers 185 distinct SME encodings. Each ID is the instruction word with the variable register, predicate, tile and index fields cleared. In MOP4 the left and right group sizes select different encodings. Choosing another legal group start leaves the ID unchanged.

| Layout | IDs | Operand order |
|---|---:|---|
| `Quarter` | 136 | ZA tile, first Z of the left input, first Z of the right input |
| `Sparse` | 13 | ZA tile, first Z of the pair, one Z, control Z, index |
| `Predicated` | 36 | ZA tile, two merging predicates, two Z inputs. Includes 34 earlier identities and two FP8 FMOPA forms |

## Profiles

Select `SME2` in `Profile::options` for the 151 new forms. The following bits reside in `Profile::extensions`. An extension alone leaves a missing base option disabled.

| Rust constant in `arm::ext` | Bit | Discovery name | Applies to |
|---|---:|---|---|
| `SME_MOP4` | 16 | `sme-mop4` | All quarter-tile forms |
| `SME_F8F32` | 17 | `sme-f8f32` | FP8 input accumulating to ZA.S |
| `SME_F8F16` | 18 | `sme-f8f16` | FP8 input accumulating to ZA.H, also satisfies `SME_F8F32` |
| `SME_TMOP` | 19 | `sme-tmop` | All structured sparse forms |

The FP8 requirements apply across the three layouts. The FP16 and BF16 forms accumulating into ZA.H additionally require `SME_F16F16` and `SME_B16B16`, respectively. Double-precision and integer quarter-tile products accumulating into ZA.D respectively require `SME_F64F64` and `SME_I16I64`. All four are existing option bits. FP8 supports addition only.

Select a form by filtering `sme::outer::forms()` or calling `Form::from_code`. The catalog is independent of the selected profile. `Form::of` accepts decoded or assembled matrix instructions. Both the descriptor and `sme::info` report the required options in `feature` and extension bits in `extensions`. A disabled instruction retains its nominal effects and can be inspected with `available == false`. Checked assembly and encoding reject it.

```rust
use varcha_arm::{A64, SME2, ext, sme::outer::{Control, Form}};

let p = A64.with_options(SME2).with_extensions(ext::SME_MOP4);
let f = Form::from_code(0x8010_0200).unwrap();
let i = f.assemble(p, 0x1000, 3, 14, 30, Control::Quarter).unwrap();
// fmop4a za3.s, {z14.s, z15.s}, {z30.s, z31.s}
assert_eq!(Form::of(&i), Some(f));
```

Construction requires the `asm` feature. The checked SME assembler also accepts `f.op` and an explicit operand slice. Use register numbers in the typed API and register operands such as `sve::z(14)?` with `sme::assemble`.

## Operands and effects

For [FMOP4A](https://www.scs.stanford.edu/~zyedidia/arm64/fmop4a_za_zz.html) and integer forms including [SUMOP4S](https://www.scs.stanford.edu/~zyedidia/arm64/sumop4s_za_zz.html), each source independently names one or two consecutive vectors. Even a single vector must start at an even register. The first input starts at Z0 through Z14 and the second at Z16 through Z30. The four combinations account for four IDs for each combination of operation and element widths.

[FTMOPA](https://www.scs.stanford.edu/~zyedidia/arm64/ftmopa_za_zzzi.html) and the other sparse forms read an even-aligned pair and one unrestricted Z register. The control operand is Z20–Z23 or Z28–Z31. Its index is 0–3. The control has no element suffix and the index is an immediate. The read mask covers operands 0–3. For [FP8 FMOPA](https://www.scs.stanford.edu/~zyedidia/arm64/fmopa_za16_pp_z8z8.html), both predicates use P0–P7 and both vector numbers are unrestricted.

All of these operations read and write the destination tile. The SME query reports the corresponding aliases in the 16-bit ZA.Q masks, all source registers, and any predicates. `Info::transition` checks both streaming mode and ZA enablement. The static masks do not evaluate lane selection, FP control or status, or traps. None of these encodings needs a PC fixup.

The instruction and feature cross-check uses Arm AARCHMRS 2026-03_rel build 751, `Instructions.json` and `Features.json`. Arm requires SME2.1 for MOP4 and TMOP. The bits above represent the prerequisites for these operations within an SME2 profile. They do not enable a whole SME2.1 or SME2.2 instruction set. FEAT_SME_F8F16 implies FEAT_SME_F8F32. This scope covers FP8 outer products only. FP8 conversion and ZA array arithmetic remain separate families.

## Independent checks

Run `cargo test -p varcha-arm --all-features --test outer` for register restrictions, profiles, checked edits, state transitions and alias masks. With LLVM MC 21.1.0 on PATH, run `cargo test -p varcha-arm --all-features --test sme_inventory llvm_sme_outer -- --ignored --nocapture`. The [field comparison](tests/sme_inventory/outer.rs) checks LLVM disassembly, exact printed operands after whitespace and case normalization, typed construction from the architectural fields, encoding at a second address and independent reassembly of the accepted words. It extracts register numbers from the LLVM spelling and applies the architectural access rules above to check each Z, P and ZA mask.

| Scope | Accepted | Rejected |
|---|---:|---:|
| MOP4, all valid encodings and selected reserved fields | 42,496 | 90,368 |
| TMOP, all controls, indices and tile values with boundary inputs | 5,888 | 10,528 |
| FP8 FMOPA, all predicates and low selectors with boundary inputs | 1,536 | 6,656 |

For independent positive examples and feature requirements, set `VARCHA_LLVM_AARCH64` to [the pinned LLVM test directory](https://github.com/llvm/llvm-project/tree/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64) containing `SME2p2` and `FP8_SME2`. Run `cargo test -p varcha-arm --all-features --test sme_inventory llvm_arm_files_outer -- --ignored --nocapture`. This comparison checks 451 distinct words from 35 source files, covering all 151 new IDs. These samples overlap the field comparison. All checks use static data.
