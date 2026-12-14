# A64 scalar and fixed-width floating-point controls

Use `simd::fp_controls(&i)` to inspect implicit FP control dependencies on a decoded or assembled instruction. The query combines [scalar FP](SCALAR-FP.md), fixed-width [SIMD arithmetic](FP-ARITHMETIC.md), [conversions](FP-CONVERSION.md), [BF16 and complex operations](FP-PRODUCTS.md), mixed-precision forms and vector FMOV immediates. It also covers LUTI2 and LUTI4 in the [mixed form catalog](src/simd/mixed.rs). For other instructions it returns `None`. Integer saturation, memory operations, SVE and SME retain separate interfaces.

`options` and `extensions` give the extra required masks in `Profile.options` and `Profile.extensions`. An unavailable instruction retains nominal dependencies. Check `available` before assuming execution. `simd::fp_controls_with_nzcv(&i, flags)` resolves conditional scalar comparisons. NZCV uses 0 to 15 with N in bit 3. Unknown conditions include both paths.

`fpcr_read` reports FPCR use. `merge_operand` identifies an operand that may supply upper V bits under FPCR control. `fpmr_read` gives the consulted [FPMR](https://df.lth.se/~getz/ARM/SysReg/AArch64-fpmr.html) fields or subfields. `fpsr_may_set` gives a union of possible sticky exceptions under different inputs and controls. `Some(0)` means no cumulative update. `None` means the exception mask is unresolved. A nonzero mask does not guarantee any update. The query does not predict actual control values, trap behavior or arithmetic results.

## Mixed and immediate forms

The following dependencies follow Arm's [shared pseudocode](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html), including `FPAbsMax`, `FPScale`, `FPConvertFP8`, `FP8ConvertFP` and `FP8DotAddFP`. The masks cover both defined FP8 formats. The selector fields include all three encoded bits. Hardware tests of reserved modes are outside this comparison.

| Form | FPMR fields | Possible cumulative exceptions |
| --- | --- | --- |
| [FMOV vector immediate](https://www.scs.stanford.edu/~zyedidia/arm64/fmov_advsimd.html), LUTI2 and LUTI4 | None. These forms also use no FPCR control. | None |
| [FAMAX](https://www.scs.stanford.edu/~zyedidia/arm64/famax_advsimd.html) and FAMIN | None | IOC |
| [FSCALE](https://www.scs.stanford.edu/~zyedidia/arm64/fscale_advsimd.html) | None | IOC, OFC, UFC, IXC and, for S and D only, IDC |
| FCVTN and FCVTN2 to FP8 | F8D, OSC and low 5 bits of NSCALE for H or all 8 bits for S | IOC, OFC, UFC, IXC |
| F1CVTL and F2CVTL, including high-half forms | F8S1 and low 4 bits of LSCALE, or F8S2 and low 4 bits of LSCALE2 | IOC, UFC, IXC |
| BF1CVTL and BF2CVTL, including high-half forms | F8S1 and low 6 bits of LSCALE, or F8S2 and all 6 bits of LSCALE2 | IOC |
| FP8 products including dot and matrix operations | F8S1, F8S2, OSM and low 4 bits of LSCALE for H or all 7 bits for S | None |
| FP16 FDOT and widening FMMLA to S | None | IOC, OFC, UFC, IXC and IDC |
| FP16 non-widening FMMLA to H | None | IOC, OFC, UFC and IXC |

[FP8 narrowing](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtn_advsimd_328.html) disables flushing of denormal inputs and outputs. In [widening to H](https://www.scs.stanford.edu/~zyedidia/arm64/f12cvtl_advsimd.html), a tiny E5M2 value can underflow when downscaled. Widening to BF16 can represent the full downscaled finite range exactly. [FP8 dot products](https://www.scs.stanford.edu/~zyedidia/arm64/fdot_advsimd_4wayvec.html) suppress FP exceptions even when rounding or saturating.

## Half-precision products

Arm's [feature definitions, pages 168–169](https://documentation-service.arm.com/static/68da532186b96e39e38c318c?token=#page=168) distinguish F16F32DOT, F16F32MM and F16MM. The masks below follow the Arm 2026.09 operation and shared pseudocode published in [Jon's Arm Reference](https://arm.jonpalmisc.com/), a community mirror. These rules apply to fixed-width Advanced SIMD.

* [Vector FDOT](https://arm.jonpalmisc.com/latest_aarch64/fdot_advsimd_fp16fp32) and [indexed FDOT](https://arm.jonpalmisc.com/latest_aarch64/fdot_advsimd_elt_fp16fp32) use [FPDotAdd](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#func_FPDotAdd_6). It enables exceptions for the dot product and the single-precision accumulator addition. The separate ZA helper suppresses exceptions.
* [Widening FMMLA](https://arm.jonpalmisc.com/latest_aarch64/fmmla_advsimd_fp16fp32) uses [FPMatMulAddH](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#func_FPMatMulAddH_5). Each output combines two [FPDot](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#func_FPDot_6) results and an S accumulator with [FPAdd](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#func_FPAdd_4). Both helpers enable exceptions.
* [Non-widening FMMLA](https://arm.jonpalmisc.com/latest_aarch64/fmmla_advsimd_fp16fp16) uses [FPMatMulAdd](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#func_FPMatMulAdd_6) with 16-bit multiplies and adds. Flushing a half input with FZ16 does not raise IDC. [FPUnpackBase](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#func_FPUnpackBase_5) and [FPProcessDenorms](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#shared.functions.float.fpprocessdenorms.FPProcessDenorms) distinguish H and S inputs.

The S accumulator matters even when all finite half products fit comfortably in single precision. Adding one to the largest finite S value can overflow with rounding toward positive infinity. Adding zero to the smallest positive S subnormal can raise IDC. With FEAT_AFP, AH and FZ set and FIZ clear, the addition preserves the input and [flushes the tiny result](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#func_FPRoundBase_7), allowing UFC and IXC too. For H, multiplying the smallest subnormal by one half can round to zero, and twice the largest finite value can overflow. Invalid operations such as adding opposite infinities can raise IOC at either width. None of these operations divides.

## Independent checks

The [selector probe](tests/a64_inventory/fp_controls.py) covers 38 AARCHMRS mixed records and three FMOV immediate records. It varies non-register fields across 1,440 words. LLVM 23.1.5 recognizes 1,437 of them including all five vector FMOV arrangements and 256 immediate values per arrangement. A further 442 independent operands give 1,879 accepted words in total. LLVM 23 reassembles every word. LLVM MC 21.1.0 reassembles 1,815 words and rejects the 64 FP16 FDOT and FMMLA examples. The [Rust tests](tests/fp_controls.rs) cover all 59 vector IDs in the mixed catalog and five FMOV IDs. They compare full and compact readers, rendering, typed assembly and checked encoding with the combined profile, base A64, NO_FP, NO_ASIMD and the minimally required features. The three unknown selectors are outside the positive set. The [full register and lane comparison](tests/arm23.rs) also checks the masks on decoded and assembled instructions across all 393,216 FP16 product words. LLVM corroborates encoding and spelling. The exception expectations come from the pseudocode.

For the comparison set `VARCHA_AARCHMRS` to the pinned `Instructions.json` and `VARCHA_LLVM_ARM23` to LLVM 23.1.5 `llc` with `llvm-objdump` alongside. Put Python and LLVM MC 21.1.0 on PATH.

```sh
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test fp_controls -- --include-ignored --skip qemu_simd_controls
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test arm23 llvm_arm23_half_simd -- --ignored
```

The isolated QEMU 11.1.0 TCG guest uses `virt`, CPU `max` and no network device. It runs 6,204 observations on 1,417 words. The guest skips 20 newer FP16 product selectors. Every tested word preserved initial QC and DZC. The union of newly observed exceptions matched the predicted mask. For FMOV the guest also checked exact outputs under two control configurations. For all 104 FP8 operations reading FPMR, changing source or destination format, scale or saturation controls affected the output. The tests vary only defined FP8 formats. For S products, OSM is a pseudocode dependency even though the test values could not overflow S.

Another 17 guest observations exercise the component operations FMUL.H, FADD.H and FADD.S. They test the directed overflow, underflow, denormal inputs and preserved flags described above. The observed unions match `0x1d` for H and `0x9d` for S. This component test does not execute the new FDOT or FMMLA instructions.

Run this guest separately with `ld.lld` and `qemu-system-aarch64` on PATH, in addition to the tools above.

```sh
cargo test --frozen -p varcha-arm --test fp_controls qemu_simd_controls -- --ignored
```

These are software observations on selected inputs. The library and offline tests do not require the external data or tools.
