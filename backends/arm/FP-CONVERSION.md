# A64 Advanced SIMD conversion and rounding

`simd::fp_conversion(&i)` describes a decoded or assembled fixed-width conversion, round-to-integral instruction or widening FP multiply-accumulate, including scalar Advanced SIMD forms. It returns `None` for unrelated operations. Separate queries cover [scalar FP encodings](SCALAR-FP.md#fpcr-and-cumulative-status) and [integer saturation](SATURATION.md). FP8 packing, scalable vectors, general FP arithmetic and the mixed-precision FEAT_FPRCVT families are outside this query.

Use `simd::Op::fp_conversion(code)` to validate a canonical form ID before `simd::assemble`. A raw word can include register, lane or scale bits outside the ID. Supply operands in printed order, with the lane index or fractional scale as a separate immediate. An unavailable instruction retains nominal metadata and can be replayed. Checked assembly and encoding require the selected profile to support the operation.

## Reading the result

- `status.available` reports profile support. `status.options` gives any additional option beyond FP and Advanced SIMD. In particular, FCVTL and FCVTN can convert binary16 values without the FP16 arithmetic option. Half-precision arithmetic conversions and FRINT require `FP16`, widening products require `FHM`, BFCVTN requires `BF16` and FRINT32/64 requires `FRINTTS`.
- `registers` contains unconditional operand dependencies. `status.merge_operand` identifies an additional input for upper V bits only if Arm's `IsMerging` holds. In these [scalar Advanced SIMD conversions](https://www.scs.stanford.edu/~zyedidia/arm64/scvtf_advsimd_int.html), effective FPCR.NEP can preserve the previous upper bits of operand zero. The result remains a single lane.
- `source_bits` and `result_bits` describe each element. The `lanes` active elements begin at `source_start` in operand 1 and `result_start` in operand 0. [FCVTL2](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtl_advsimd.html) widens the upper source half. [FCVTN2](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtn_advsimd.html) preserves the low 64 destination bits unconditionally.
- `accumulator` identifies the previous destination as an arithmetic input for [FMLAL and FMLSL](https://www.scs.stanford.edu/~zyedidia/arm64/fmlal_advsimd_vec.html). Both sources use the same lane range in the vector form. For example, `FMLAL2 V0.2S, V1.2H, V2.2H` consumes lanes 2 and 3 of V1 and V2. A [by-element product](https://www.scs.stanford.edu/~zyedidia/arm64/fmlsl_advsimd_elt.html) uses `indexed_lane` in operand 2 instead.

## Status and rounding

`status.fpcr_read` is `Always` assuming the operation executes. A fixed rounding rule can still depend on FPCR for other controls. `status.fpsr_may_set` is a conservative union of possible sticky exceptions over input values and supported controls. A set bit permits an update. No update is guaranteed. Previous exceptions and QC persist. The query predicts neither traps nor a particular CPU's effective FPCR settings. These masks use the [Arm floating-point pseudocode](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html), including `FPUnpackBase`, `FPToFixed`, `FixedToFP`, `FPConvertBF` and `FPMulAddH`.

| Group | Rounding and possible FPSR updates |
|---|---|
| FCVTL | Exact finite widening. IOC for invalid input, with IDC possible on S inputs. |
| FCVTN, [FCVTXN](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtxn_advsimd.html), [BFCVTN](https://www.scs.stanford.edu/~zyedidia/arm64/bfcvtn_advsimd.html) | Current rounding, round-to-odd, or BF16 rounding respectively. IOC, IDC, OFC, UFC and IXC are possible. Effective AH forces BF16 nearest-even and suppresses FP exceptions for that conversion. |
| [FRINTI](https://www.scs.stanford.edu/~zyedidia/arm64/frinti_advsimd.html), FRINTN/A/P/M/Z | Current or specified rounding. IOC, plus IDC on S or D. |
| [FRINTX](https://www.scs.stanford.edu/~zyedidia/arm64/frintx_advsimd.html), [FRINT32Z/X](https://www.scs.stanford.edu/~zyedidia/arm64/frint32z_advsimd.html), [FRINT64Z/X](https://www.scs.stanford.edu/~zyedidia/arm64/frint64x_advsimd.html) | Also IXC. `integer_limit` gives the checked signed range width on the 32/64 variants. Out-of-range values can raise IOC. |
| Signed and unsigned conversion to integer or [fixed point](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtzs_advsimd_fix.html) | Specified rounding, with `scale` fractional bits for fixed point. IOC and IXC, plus IDC on S or D. |
| [SCVTF](https://www.scs.stanford.edu/~zyedidia/arm64/scvtf_advsimd_int.html) and [UCVTF](https://www.scs.stanford.edu/~zyedidia/arm64/ucvtf_advsimd_int.html) | FPCR rounding. IXC, plus OFC on unscaled unsigned 16-bit input or UFC on a binary16 result with 15 or 16 fractional bits. |
| FMLAL, FMLSL | Exact binary16 product accumulated into S with FPCR rounding. IOC, IDC, OFC, UFC and IXC. Effective AH and FZ can flush a tiny result from a subnormal S accumulator and a zero product. |

## Independent checks

The [selector probe](tests/a64_inventory/fp_conversion.py) verifies the hash of [AARCHMRS 2026-03_rel build 751](INVENTORY.md). It selects 87 records within the 843 SIMD and FP data processing records, fixing distinct register numbers and varying all remaining fields. LLVM 23.1.5 names 1,316 conversion or product words and 48 overlapping MOVI or FMOV words among the 1,787 probes. Every selected record has a named witness. An additional 887 positive words come from the inventory seed patterns. LLVM MC 21.1.0 reassembles all 2,203 positive words exactly.

The [Rust tests](tests/fp_conversion.rs) check 35 mnemonic spellings and 204 canonical form IDs across `A64`, a profile with all four extensions, `NO_FP` and `NO_ASIMD`. The checks include compact and full decode, operand dependencies, availability, formatting and checked assembly and encoding. None of the 8,596 negative controls may acquire conversion metadata. These include unknown LLVM words, which alone cannot establish invalidity.

Unicorn 2.1.4 with the A64 MAX model executes the 1,314 distinct-register words it supports. It omits both BF16 forms. The 22,770 data and FPCR combinations run with initial FPSR values 0, `0x08000002` and `0x9d`. All 68,310 observations preserved previous flags. The union of observed exceptions matches the mask for every tested word except the 72 widening multiply-accumulates, where this engine did not exercise UFC.

For the LLVM and Unicorn comparisons, set `VARCHA_AARCHMRS` to the pinned `Instructions.json` and `VARCHA_LLVM_ARM23` to the LLVM 23.1.5 `llc` executable with `llvm-objdump` alongside it. Put Python with Unicorn 2.1.4 and LLVM MC 21.1.0 on PATH.

```sh
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test fp_conversion -- --include-ignored --skip qemu_simd_conversion
```

The [separate isolated guest](tests/a64_inventory/qemu_conversion.py) runs 174 probes on QEMU 11.1.0 TCG, using the `virt` machine, `max` CPU and no network device. It checks BF16 rounding and cumulative exception suppression under effective AH, scalar merges under NEP, upper-lane selection and the UFC case with AH and FZ across all 16 widening product arrangements. The test guest uses LLVM MC and `ld.lld` and runs with `qemu-system-aarch64` on PATH. It is excluded from the ordinary reference command.

```sh
cargo test --frozen -p varcha-arm --test fp_conversion qemu_simd_conversion -- --ignored
```

These are software observations on selected inputs. The offline tests and library require none of the reference tools.
