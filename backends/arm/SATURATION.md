# A64 SIMD cumulative saturation

`simd::saturation(&i)` describes a decoded or assembled fixed-width integer saturation operation, including scalar Advanced SIMD. It returns `None` for unrelated instructions, including SVE and SME. The API reports nominal effects even when a profile disables the operation. Check `available` before assuming it can execute. Advanced SIMD must be enabled. SQRDMLAH and SQRDMLSH also require `RDM`.

## Reading the result

- `registers` gives the physical register masks. A lane range starts at `source_start` in operand 1 and `result_start` in operand 0. Both ranges contain `lanes` elements. Their element widths are `source_bits` and `result_bits`.
- `indexed_lane` identifies the selected element of operand 2 when the operation uses a register by element. An ordinary three-register widening instruction uses the same range in both sources.
- `accumulator` means the previous destination participates in the arithmetic. On high-half narrowing operations the previous destination contributes the low 64 bits, with `result_start` nonzero and `accumulator` false.
- `fpsr_may_set` is zero or `simd::FPSR_QC`, bit 27 of [FPSR](https://df.lth.se/~getz/ARM/SysReg/AArch64-fpsr.html). Any saturating result may set QC. Earlier QC and the FP exception bits persist. This query does not predict input values, execution permissions or traps. The [scalar FP exception query](SCALAR-FP.md#fpcr-and-cumulative-status) and PSTATE.NZCV are separate.

[Doubling multiply-accumulate](https://www.scs.stanford.edu/~zyedidia/arm64/sqdmlal_advsimd_vec.html) can saturate an intermediate doubled product even when a subsequent addition would fit. The status describes the whole operation. [SQXTN2](https://www.scs.stanford.edu/~zyedidia/arm64/sqxtn_advsimd.html) can saturate the new high half while preserving the previous low half.

The mask rules out saturation in four cases.

| Operation | Operand constraint | Reason |
|---|---|---|
| [SQSHL](https://www.scs.stanford.edu/~zyedidia/arm64/sqshl_advsimd_imm.html), [UQSHL](https://www.scs.stanford.edu/~zyedidia/arm64/uqshl_advsimd_imm.html) | Immediate zero | Every input already fits. [SQSHLU](https://www.scs.stanford.edu/~zyedidia/arm64/sqshlu_advsimd.html) still clamps negative inputs. |
| [SQSHRN](https://www.scs.stanford.edu/~zyedidia/arm64/sqshrn_advsimd.html), [UQSHRN](https://www.scs.stanford.edu/~zyedidia/arm64/uqshrn_advsimd.html), including high halves | Shift by the result width | Without rounding, the upper half already fits. [Rounding](https://www.scs.stanford.edu/~zyedidia/arm64/sqrshrn_advsimd.html) can add a carry. |
| [SQSUB](https://www.scs.stanford.edu/~zyedidia/arm64/sqsub_advsimd.html), [UQSUB](https://www.scs.stanford.edu/~zyedidia/arm64/uqsub_advsimd.html) | Both sources select the same register | Every difference is zero. |
| [USQADD](https://www.scs.stanford.edu/~zyedidia/arm64/usqadd_advsimd.html) | Destination and source coincide | For unsigned input x of width n, the sum is 2x when the top bit is clear and 2x − 2ⁿ otherwise. Both fit unsigned n bits. The [signed-result counterpart](https://www.scs.stanford.edu/~zyedidia/arm64/suqadd_advsimd.html) can still saturate. |

Use `simd::Op::saturating(code)` to validate a canonical form ID before `simd::assemble`. A raw instruction word can contain operand fields outside the ID. A typed constructor accepts an element index as an immediate following the indexed register. Wrong views, missing registers, unsupported profiles and out-of-range indices fail construction.

## Evidence

The [independent reader](tests/a64_inventory/saturation.py) checks the hash of [AARCHMRS 2026-03_rel build 751](INVENTORY.md). It selects 76 saturation records across 29 mnemonic roots within the 843 SIMD and FP data processing records. With distinct registers, varying the remaining fields gives 4,392 words. LLVM 23.1.5 identifies 2,433 saturation operations, 96 modified-immediate ORR, BIC and MVNI operations and 1,863 unknown words. The check requires all 76 records to have a named witness.

The remaining inventory seed patterns add 564 saturation operations and 8,495 other named instructions. LLVM MC 21.1.0 reassembles all 2,997 positive words exactly. The [Rust comparison](tests/saturation.rs) checks the text, original bytes, register masks, lane ranges, status and typed assembly across `A64`, `RDM`, `NO_ASIMD` and `NO_FP`. The 330 form IDs include 156 sampled words requiring RDM. Of the 2,997 words, 2,937 can set QC under the conservative mask. None of the 10,454 negative controls may acquire saturation metadata. LLVM unknowns alone do not establish that an encoding is invalid.

The execution comparison uses Unicorn 2.1.4 with the A64 MAX model. It runs each of the 2,433 distinct-register instructions on zero and boundary data with initial FPSR values `0x95` and `0x08000095`. For 2,393 words, the boundary inputs set QC when it was clear. All 40 remaining immediate cases preserved QC. Four shared-register byte instructions add all 256 input patterns in both initial states. These 11,780 observations check sticky accumulation and preservation of preexisting FP exception bits. They cover selected data in software, without predicting particular hardware behavior.

For both comparisons set `VARCHA_AARCHMRS` to the pinned `Instructions.json` and `VARCHA_LLVM_ARM23` to the LLVM 23.1.5 `llc` executable with `llvm-objdump` alongside it. Make Python with Unicorn 2.1.4 and LLVM MC 21.1.0 available on PATH.

```sh
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test saturation -- --include-ignored
```

Omit `-- --include-ignored` for the ordinary offline tests. The library takes no dependency on these reference tools.
