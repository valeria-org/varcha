# A64 SVE floating-point selectors

[`sve::fp::forms()`](src/sve/fp.rs) enumerates 330 normalized layouts across 105 assembly mnemonics. The scope is the A64 `sve` children beginning with `sve_fp` in [Arm AARCHMRS 2026-03](INVENTORY.md), excluding the two general unary groups `sve_fp_unary` and `sve_fp_zeroing_unary`. All 174 records in this scope have an accepted witness. The new selectors cover 76 of those records, expanding to 104 layouts. The remaining 98 records cover 226 layouts. Layouts distinguish arrangements, indexed operands and predicates. A single record can supply several layouts.

The six merging top conversions can also be found through the unary catalog. The six zeroing top conversions belong to this catalog. Other predicated unary operations, FP constant moves and integer operations with FP interpretations have separate selectors.

## Selecting a layout

Look up a normalized `Form::from_code`, get `Form::of` from an instruction, or filter `forms()` by `describe()`. The layout gives the mnemonic, fields, element widths, policy, lane count, explicit operand read and write masks, FPMR use and two alternative sets of minimum feature bits. The [example](README.md#sve-floating-point-selectors) builds an FP8 indexed product. For register IDs and explicit operands, use `sve::assemble` with `form.op()`. Use `form.assemble` for field numbers.

- Register numbers are relative to their banks. For a Z pair, supply just the even first register. `sve::info` counts both registers in its read mask. Checked edits reject odd starting numbers.
- `Vector128` writes a fixed SIMD view, for example `faddqv v31.4s, p7, z9.s`. Its backing register is Z31. Scalar reductions and scalable Z destinations have distinct field kinds.
- Indexed forms take the Z register and lane separately. The lane indexes elements, pairs or groups within a 128-bit segment. FP8 indexed FMLALL uses the full range 0–15. Its four index bits are split across bits 20–19 and 11–10. Rotation is in degrees. Floating-point constants use the exact IEEE element bits.
- A zeroing predicate can still read the old destination. [FCVTNT](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtnt_z_p_z.html) preserves lower elements and zeros only inactive upper elements. FCVTLT with `/z` has no destination dependency. FP8 FCVTNT also preserves the lower bytes, while FCVTNB clears the upper bytes.
- All forms here are PC-independent. Encoding checks feature gates, register banks, lane ranges, aligned pairs and tied operands. Disabled instructions retain their structural metadata and original bytes.

## Feature selection

Set the base feature in `Profile::options`. Optional operations can also require a bit in `Profile::extensions`. An instruction is available if its ordinary pair of masks is satisfied, or if its nonzero alternative streaming feature and its associated extensions are satisfied. This is a static ISA check. The decoder does not know PSTATE.SM, execution permissions, data-dependent FP status or runtime lane values. FPMR reads are reported for 30 FP8 layouts.

| New layouts | Ordinary requirements | Alternative |
|---|---|---|
| 15 fixed-width fast reductions | SVE2 and SVE2P1 | SME2 and SME2P1 |
| 9 FCLAMP, FDOT from H and BFMLSL | SVE2 and SVE2P1 | SME2 |
| 6 zeroing top conversions | SVE2 and SVE2P2 | SME2 and SME2P2 |
| 18 widening integer conversions and narrowing pairs | SVE2 and SVE2P3 | SME2 and SME2P3 |
| 16 BF16 arithmetic and 1 BFSCALE | SVE2 and SVE_B16B16 or SVE_BFSCALE respectively | SME2 and the same option |
| 6 FAMAX and FAMIN | SVE2 and FAMINMAX | SME2 and FAMINMAX |
| 12 FP8 conversions | SVE2 and FP8 | SME2 and FP8 |
| 16 indexed and vector FP8 dot and fused products | SVE2 and FP8DOT2, FP8DOT4 or FP8FMA | SME2 and the matching SSVE extension |
| 5 matrix products | SVE2 and one of F8F16MM, F8F32MM, SVE_B16MM, SVE_F16F32MM or the combination SVE2P2 and F16MM | None |

The five new `extensions` names in bit order 56–60 are `ssve-fp8dot2`, `ssve-fp8dot4`, `ssve-fp8fma`, `sve-b16mm` and `sve-f16f32mm`. The SVE widening H-to-S product uses SVE_F16F32MM. The Advanced SIMD F16F32MM and F16F32DOT bits do not authorize the SVE forms.

These profiles are instruction filters. They allow optional features to be checked separately. For a physical CPU, see [Arm feature descriptions](https://documentation-service.arm.com/static/68da532186b96e39e38c318c?token=) on pages 143–145, 152–153, 165–166, 169 and 175.

- The decoder applies SVE2 → SVE and SME2 → SME. Each revision bit includes lower revisions within that family. Supply the base option separately.
- For SVE FP selection it also applies SVE_B16MM → SVE_BFSCALE → SVE_B16B16 and SME_B16B16 → SVE_B16B16. With SME2, each ordinary FP8 dot or FMA option supplies the corresponding streaming extension. SSVE_FP8DOT2 includes SSVE_FP8DOT4, which includes SSVE_FP8FMA.
- Keep the ordinary BF16, FAMINMAX, FP8, FP8FMA, FP8DOT4, FP8DOT2 and matrix options explicit for the forms that need them. For instance SME alone does not select BF16 operations. Ordinary FP8DOT2 alone does not select FP8 conversions or ordinary FP8DOT4. Select SVE2P1 separately when modeling all the other operations required by a CPU implementing SVE_F16F32MM.

## Reproduction

[Direct tests](tests/sve_fp.rs) exercise effects and edits. The [independent selector checks](tests/sve_fp_inventory.rs) vary bits 23–10 in the 0x64 and 0x65 spaces outside the two unary groups. Six low fields cover both compare selectors, even and odd starts and register boundaries. Each version receives 184,320 synthetic words via `.inst`. The test checks acceptance and spelling, rebuilds every enabled instruction with its register effects at a different IP, then submits representative text for independent reassembly. Whitespace is ignored. No instruction is executed.

| LLVM | Enabled words | Rejected or unavailable | Layouts | Reassembled samples |
|---|---:|---:|---:|---:|
| 21.1.0 | 104,684 | 79,636 | 310 | 902 |
| 23.1.5 | 105,152 | 79,168 | 330 | 956 |

LLVM 21 lacks the SVE2.3 group and the non-widening H and BF16 matrix forms. Its separate 21-configuration feature matrix checks 6,930 decisions on normalized words, including 4,870 enabled words. The tests give each tool the matching feature set explicitly where its defaults differ. These samples overlap the earlier SVE inventory.

```sh
cargo test -p varcha-arm --all-features --test sve_fp --test sve_fp_inventory
cargo test -p varcha-arm --all-features --test sve_fp_inventory -- --ignored llvm_sve_fp
# Set VARCHA_LLVM_ARM23 to LLVM 23.1.5 llc, with llvm-objdump alongside it.
cargo test -p varcha-arm --all-features --test sve_fp_inventory -- --ignored llvm_arm23_sve_fp
```

The first external run uses LLVM 21.1.0 `llvm-mc` and `llvm-objdump` from PATH. The LLVM 23 run uses the matching Rust toolchain binaries. The [SDK checks](../../bindings/python/tests/test_sve_fp.py) reconstruct each catalog layout through its numeric and generic operands.
