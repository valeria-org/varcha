# Advanced SIMD BF16 products and complex arithmetic

`simd::fp_bf16(&i)` and `simd::fp_complex(&i)` report nominal dependencies for fixed-width operations. Both return `None` for unrelated forms. Each result includes register masks, profile availability, FPCR use, possible cumulative exceptions and a mapping from each output element to its input lanes. See [SIMD conversions](FP-CONVERSION.md) for BFCVTN and [ordinary arithmetic](FP-ARITHMETIC.md) for FMLA. These queries exclude scalable and matrix-extension instructions.

Use `simd::assemble` with `simd::Op::from_code` and operands in printed order. By-element instructions take a separate index before any rotation. Disabled forms retain metadata and replay their original bytes. Checked assembly and encoding require the selected profile to support the operation.

## Reading the masks

`inputs[k]` describes result k. A set bit j in `vd`, `vn` or `vm` identifies input lane j in the corresponding operand. The masks remain separate when registers alias. `registers` combines the physical register dependencies. Rust and C expose fixed arrays with zeroes after `result_lanes`. Python provides just the active entries. No upper-bit FPCR merge occurs in these families.

- [BFDOT](https://www.scs.stanford.edu/~zyedidia/arm64/bfdot_advsimd_vec.html) accumulates a dot product of adjacent BF16 pairs into one S lane. The [indexed form](https://www.scs.stanford.edu/~zyedidia/arm64/bfdot_advsimd_elt.html) broadcasts a pair of Vm elements. For index 1, every result reads lanes 2 and 3 of Vm.
- [BFMMLA](https://www.scs.stanford.edu/~zyedidia/arm64/bfmmla_advsimd.html) accumulates a 2 by 2 matrix. For result `2*i+j` the four Vn inputs begin at `4*i` and the four Vm inputs at `4*j`.
- [BFMLALB and BFMLALT](https://www.scs.stanford.edu/~zyedidia/arm64/bfmlal_advsimd_vec.html) accumulate even or odd BF16 lanes into S lanes. In the [indexed form](https://www.scs.stanford.edu/~zyedidia/arm64/bfmlal_advsimd_elt.html), the index selects one Vm element directly. The bottom or top choice applies only to Vn in that case.
- [FCADD](https://www.scs.stanford.edu/~zyedidia/arm64/fcadd_advsimd_vec.html) rotates the second complex input by 90 or 270 degrees. Each result reads the matching Vn component and the opposite Vm component. Vd supplies no input.
- [FCMLA](https://www.scs.stanford.edu/~zyedidia/arm64/fcmla_advsimd_vec.html) accumulates a partial complex product. Rotations of 0 or 180 degrees use the real Vn component for both results of each pair. Rotations of 90 or 270 degrees use the imaginary Vn component and exchange the two Vm components. The [indexed form](https://www.scs.stanford.edu/~zyedidia/arm64/fcmla_advsimd_elt.html) broadcasts a whole Vm pair. Masks show dependency, while `rotation` preserves the sign choice.

## Controls

`status.options` gives a mask of extra profile options. BF16 products require `BF16`. Complex arithmetic requires `FCMA` and its H forms also require `FP16`. Use `status.available` before assuming execution.

`status.fpsr_may_set` is a union across data and effective controls. Existing flags survive. The [Arm shared pseudocode](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html) specifies `BFDotAdd`, `BFMatMulAddH` and `BFMulAddH` separately.

- BFDOT and BFMMLA suppress cumulative exceptions in both standard and extended BF16 modes. Effective FPCR.EBF can still change their rounding behavior.
- BFMLALB and BFMLALT can set IOC, IDC, OFC, UFC and IXC. Their operands widen to S before accumulation. Effective FPCR.AH suppresses these exceptions.
- FCADD and FCMLA can set IOC, OFC, UFC and IXC. S and D forms can also set IDC.

The queries report FPCR dependence. They do not predict effective control values, exception delivery or numerical results.

## Independent observations

The [independent probe](tests/a64_inventory/fp_products.py) selects eight records in the pinned AARCHMRS database. LLVM 23.1.5 recognizes 131 distinct-register encodings across 341 field combinations, covering all eight records. A further 73 samples vary operands. LLVM MC 21.1.0 reassembles all 204 accepted words. [Rust tests](tests/fp_products.rs) cover 22 canonical IDs under seven profiles including disabled and partially enabled features, compare compact and ordinary readers, and check formatting, metadata, typed assembly and checked encoding. The 9,227 controls include 210 LLVM unknowns, which alone cannot establish invalidity. The broader [typed inventory](TYPED.md) overlaps this set and counts 60 enabled BF16 and 18 complex arithmetic inputs.

To infer dependencies independently, the probe fills all source lanes and the old destination with +1. It changes each lane separately to +2 and records the result components whose bits changed. It compares the inferred masks with the query output. The tests use software execution on selected inputs.

Unicorn 2.1.4 with CPU MAX checks all 94 distinct-register FCADD and FCMLA words in 1,906 lane observations including baselines and 4,512 cumulative status observations. For each data and control combination it checks initial FPSR values 0, `0x08000002` and `0x9d`. The union of observed flags matches each reported mask.

Set `VARCHA_AARCHMRS` to the pinned `Instructions.json` and `VARCHA_LLVM_ARM23` to LLVM 23.1.5 `llc` with `llvm-objdump` alongside. Put Python with Unicorn 2.1.4 and LLVM MC 21.1.0 on PATH.

```sh
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test fp_products -- --include-ignored --skip qemu_simd_bf16
```

The separate QEMU 11.1.0 TCG guest checks 29 BF16 arrangements with V0, V1 and V2. The eight extra V18 variants have static checks only. The 1,363 observations include 609 lane probes with baselines, cumulative exceptions, AH suppression and EBF-dependent rounding on dot and matrix products. The guest uses machine `virt`, CPU `max` and no network device. It requires Python, LLVM MC, `ld.lld` and `qemu-system-aarch64` on PATH and is excluded from the ordinary reference command.

```sh
cargo test --frozen -p varcha-arm --test fp_products qemu_simd_bf16 -- --ignored
```

The library and default offline tests require none of these external tools.
