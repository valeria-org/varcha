# Fixed-width A64 SIMD floating-point arithmetic

`simd::fp_arithmetic(&i)` describes decoded or assembled Advanced SIMD arithmetic, comparisons, estimates and reductions. It includes both scalar and vector forms from these groups. Use [scalar FP status](SCALAR-FP.md#fpcr-and-cumulative-status) for ordinary scalar FP encodings and [SIMD conversion status](FP-CONVERSION.md) for conversions, rounding and widening products. Each query returns `None` for unrelated operations. Complex operations, mixed precision, scalable vectors, matrix operations and FP atomics are outside this query.

An unavailable instruction still has nominal metadata. Test `status.available` before reasoning about execution. `status.options` gives any extra requirement beyond FP and Advanced SIMD. These H forms require `FP16`. The existing `simd::assemble` constructor checks the profile, operands and canonical form ID. It accepts a separate immediate operand for a broadcast lane.

## Dependencies

`registers` gives the unconditional physical masks. `source_lanes` counts elements in the first source Vn. `result_lanes` counts elements produced in Vd. All elements have the same `element_bits`.

| `layout` | Source of a result lane |
| --- | --- |
| `Elementwise` | Corresponding lane of Vn. A second source can be the matching Vm lane, a broadcast from `indexed_lane` or the immediate zero when `compare_zero` holds. `accumulator` marks FMLA and FMLS, which also read the previous Vd lane. |
| `Pairwise` | Adjacent pairs in Vn, followed by adjacent pairs in Vm if present. A [scalar pairwise reduction](https://www.scs.stanford.edu/~zyedidia/arm64/faddp_advsimd_pair.html) uses only Vn. |
| `Across` | A reduction of all source lanes to one scalar. |

`status.merge_operand` separately identifies the zero-based operand whose upper V bits may be copied when Arm's `IsMerging` holds. These are possible additional dependencies. In particular, reading the previous upper Vd bits does not make an operation an arithmetic accumulator.

| Scalar Advanced SIMD operation | Merge operand |
| --- | --- |
| [FMLA](https://www.scs.stanford.edu/~zyedidia/arm64/fmla_advsimd_elt.html), FMLS, [FRECPE](https://www.scs.stanford.edu/~zyedidia/arm64/frecpe_advsimd.html), FRECPX, FRSQRTE | 0, Vd |
| FABD, FMUL, [FMULX](https://www.scs.stanford.edu/~zyedidia/arm64/fmulx_advsimd_vec.html), FRECPS, FRSQRTS | 1, Vn |
| [Register comparisons](https://www.scs.stanford.edu/~zyedidia/arm64/fcmeq_advsimd_reg.html), including absolute comparisons | 2, Vm |
| [Comparisons with zero](https://www.scs.stanford.edu/~zyedidia/arm64/fcmeq_advsimd_zero.html), pairwise and across reductions | None |

Vector results have no FPCR-controlled merge. Arithmetic status is independent of NZCV. A compare produces a mask in a V register.

## Cumulative exceptions

`status.fpcr_read` is `Always`, including sign changes that can depend on FPCR.AH. `status.fpsr_may_set` gives the union of possible sticky exceptions across data and effective controls. Existing flags survive. No individual update is guaranteed. The query predicts neither trap handling nor effective control values. In this table, input flags are IOC and, only for S/D, IDC. See Arm's [shared floating-point pseudocode](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html), particularly `FPUnpackBase`, `FPRecipEstimate` and `FPRecipStepFused`.

| Operations | Possible flags |
| --- | --- |
| FABS, FNEG | None |
| Comparisons, FRECPX, ordinary minimum and maximum, including reductions | Input |
| FMINNM and FMAXNM, including reductions | Input. For S/D, effective AH with FZ can also flush a selected subnormal, adding UFC and IXC. |
| FSQRT | Input, IXC |
| FRSQRTE | Input, DZC |
| FRECPS, FRSQRTS | Input, OFC, IXC. H can also set UFC. |
| FDIV, FRECPE | Input, OFC, UFC, IXC, DZC |
| FADD, FADDP, FSUB, FABD, FMUL, FMULX, FMLA, FMLS | Input, OFC, UFC, IXC |

The fused reciprocal corrections form `2 − x*y` or `(3 − x*y)/2`. A product sufficiently close to 2 or 3 for cancellation has at most twice the input precision. For S and D the smallest nonzero residual around these constants remains normal, including after halving. In H, `(1 + 2^-10) * (2 − 2^-9)` leaves `2^-19` below 2. That tiny result can flush with FZ16.

## Independent checks

The [selector and execution probe](tests/a64_inventory/fp_arithmetic.py) reads pinned AARCHMRS records independently of the reader. Among 136 matching records, LLVM 23.1.5 recognizes 472 distinct-register words from 570 field combinations. An additional 1,404 examples vary operands, including aliases. LLVM MC 21.1.0 reassembles all 1,876 words. The [Rust tests](tests/fp_arithmetic.rs) cover 36 mnemonics and 280 canonical form IDs with A64, A64+FP16, NO_FP and NO_ASIMD. They compare compact and ordinary readers, operands, formatting, nominal metadata, register masks and checked assembly and encoding. The 7,653 controls include unknown LLVM words. Nonrecognition alone does not establish architectural invalidity.

Unicorn 2.1.4 with CPU MAX executes all 472 distinct-register words. The 15,880 data and FPCR combinations each run with initial FPSR values 0, `0x08000002` and `0x9d`. All 47,640 observations preserved prior flags. The union matches the predicted mask except for additional UFC and IXC on 18 S/D number-minimum and number-maximum words. Those require the separate AH+FZ check. A further 30,328 executions vary each lane of V0, V1, V2 and V18 individually against a baseline. Each predicted active result lane responded to at least one perturbation. No other result lanes changed and the source registers were preserved.

For LLVM and Unicorn comparisons set `VARCHA_AARCHMRS` to the pinned `Instructions.json` and `VARCHA_LLVM_ARM23` to LLVM 23.1.5 `llc` with `llvm-objdump` alongside. Put Python with Unicorn 2.1.4 and LLVM MC 21.1.0 on PATH.

```sh
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test fp_arithmetic -- --include-ignored --skip qemu_simd_arithmetic
```

The [separate isolated guest](tests/a64_inventory/qemu_arithmetic.py) uses LLVM MC, `ld.lld` and QEMU 11.1.0 `qemu-system-aarch64` on PATH. It runs on TCG with machine `virt`, CPU `max` and no network device. It checks 86 scalar merge cases with four AH and NEP combinations. The remaining 90 observations exercise 18 S/D number-minimum and number-maximum words with five combinations of AH, FZ and FIZ. All 18 produced UFC and IXC when AH and FZ were set with FIZ clear.

```sh
cargo test --frozen -p varcha-arm --test fp_arithmetic qemu_simd_arithmetic -- --ignored
```

The broader [typed inventory](TYPED.md) also checks metadata presence. Of 46,193 enabled words, 45,805 have explicit register slots and each has a matching family-level register query. All 16 with unmarked slots refer to WZR or XZR in those positions. All 15,664 with memory operands have a matching family query. This arithmetic query covers 1,540 of the enabled words. These counts overlap the targeted checks. Presence alone cannot establish operand direction, conditional use or implicit state. The execution probes are software observations on selected inputs. The offline tests and library require none of the reference tools.
