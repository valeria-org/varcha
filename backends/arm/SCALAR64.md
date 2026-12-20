# A64 scalar register and flag effects

Call `varcha_arm::scalar64::info(&instruction)` on a decoded or assembled A64 instruction, including the result of `CompactInstruction::expand()`. Use `info_with_nzcv(&instruction, flags)` to select the path taken for a known incoming NZCV nibble. The high bit of the nibble represents N and the low bit represents V. `condition_holds(condition, flags)` evaluates a condition separately. Inputs outside 0 through 15 return `None`.

For example, `blr x30` reads X30 as its target before writing the link. At address 0x1000, `x_read` has bit 30 set, `x_written` is zero, `implicit_x_written()` has bit 30 set and `link` is `Some(0x1004)`. The instruction has one explicit register operand. The return address depends on the PC even though the destination is indirect. See [BLR](https://www.scs.stanford.edu/~zyedidia/arm64/blr.html) and [BL](https://www.scs.stanford.edu/~zyedidia/arm64/bl.html).

[C and C++17](../../bindings/README.md#a64-scalar-effects) and [Python](../../bindings/python/README.md#a64-scalar-effects) expose these queries. The [Python tests](../../bindings/python/tests/test_arm_scalar64.py) repeat all 2,048 condition cases and compare the 51 branch and 159 integer templates with decoded words. The installed [C](../../consumers/examples/client.c) and [C++17](../../consumers/examples/client.cpp) examples cover selected masks, link writes, condition paths and unchanged outputs on failure.

## Reading the result

- `effects.reads` and `effects.writes` identify canonical operand slots. These include the X30 operand in [RET](https://www.scs.stanford.edu/~zyedidia/arm64/ret.html) without an explicit register and zero-register slots hidden by aliases. A read-modify-write destination such as [MOVK](https://www.scs.stanford.edu/~zyedidia/arm64/movk.html) appears in both masks.
- `w_read`, `x_read`, `w_written` and `x_written` identify registers named by those slots. Bits 0 through 30 identify numbered registers. Bit 31 identifies WSP or SP. WZR and XZR have no stored state. `gpr_read()` and `gpr_written()` combine the widths and include implicit link writes. Writing Wn or WSP also clears the upper half of the corresponding 64-bit register. See [ADD immediate](https://www.scs.stanford.edu/~zyedidia/arm64/add_addsub_imm.html) and [ADD extended register](https://www.scs.stanford.edu/~zyedidia/arm64/add_addsub_ext.html).
- `effects.read` describes input flags. `written` denotes result-dependent flags, `cleared` and `set` denote constants. For example, [ADCS](https://www.scs.stanford.edu/~zyedidia/arm64/adcs.html) consumes C and writes NZCV, while [ANDS](https://www.scs.stanford.edu/~zyedidia/arm64/ands_log_shift.html) computes N and Z and clears C and V. Masks describe architectural roles, even when fixed operands would let a caller further simplify the result.
- Without known NZCV the result combines possible paths. AL and NV always pass for the covered A64 forms. Known NZCV resolves [B.cond](https://www.scs.stanford.edu/~zyedidia/arm64/b_cond.html) and [BC.cond](https://www.scs.stanford.edu/~zyedidia/arm64/bc_cond.html) to `Branch` or `Next`. A register test such as [CBZ](https://www.scs.stanford.edu/~zyedidia/arm64/cbz.html) remains conditional. `pc_relative` describes the encoding. `pc_read()` describes potential use of the PC for a target, an address or a link and excludes ordinary instruction advancement.
- With known NZCV a [conditional select](https://www.scs.stanford.edu/~zyedidia/arm64/csel.html) reads only the selected source. A false [CCMP](https://www.scs.stanford.edu/~zyedidia/arm64/ccmp_reg.html) or [CCMN](https://www.scs.stanford.edu/~zyedidia/arm64/ccmn_imm.html) reads neither comparison source and installs the immediate flags. The deciding input flags remain in `effects.read` for both outcomes.

[CRC32](https://www.scs.stanford.edu/~zyedidia/arm64/crc32.html) and CRC32C use W registers for the accumulator and result. The data source of CRC32X and CRC32CX is an X register. For `crc32cx w0, w1, x2`, `w_read` is 2, `x_read` is 4 and `w_written` is 1.

System forms with register operands include MRS, MSR, [MRRS](https://www.scs.stanford.edu/~zyedidia/arm64/mrrs.html), MSRR, SYS, SYSL, [SYSP](https://www.scs.stanford.edu/~zyedidia/arm64/sysp.html), WFET, WFIT, TCHANGEB and TCHANGEF, plus `CHKFEAT X16` (`system::Hint` selector 40, `0xd503_251f`, which reads and writes `X16`). For the other system forms their W/X masks report the general-purpose register operands only. The system-register selector stays in the canonical operand masks. For example, `mrs x7, nzcv` reads operand 1 and all four flags, writes operand 0 and X7, and reads no X register. Pairs ending in XZR have one stored register. The query preserves the existing nominal SYS argument roles without inferring access permissions, traps or hidden state changes from a selector.

The query also covers common A64 integer and address layouts, direct and indirect branches, and forms in `integer`, `branch64` and `load::Op`. It returns `None` for other families including authenticated branches and vector operations. Use the original metadata of a freshly decoded or assembled instruction. The query does not validate edits or model faults, enabled system state, guarded control stacks or implementation-specific internal reads. Unavailable encodings retain nominal effects. Check `instruction.available` separately. No additional work is required in the ordinary decoder or scanner.

## Integer transfers

The [integer transfer catalog](src/load.rs) exposes address and data dependencies in the same query. The operand masks describe the operation on the memory slot. Base registers contribute to `x_read` even on stores, with pre-index or post-index writeback also contributing to `x_written`. Bit 31 identifies SP in either mask. In a [register-offset load](https://www.scs.stanford.edu/~zyedidia/arm64/ldr_reg_gen.html), UXTW and SXTW read Wm, while LSL and SXTX read Xm. For `ldr x0, [x1, w0, sxtw #3]`, `w_read` is 1, `x_read` is 2 and `x_written` is 1. Literal loads and [literal prefetch](https://www.scs.stanford.edu/~zyedidia/arm64/prfm_lit.html) set both `pc_relative` and `pc_read()`. [RPRFM](https://www.scs.stanford.edu/~zyedidia/arm64/rprfm_reg.html) contributes no registers on its no-op fallback.

The data masks give the register width. [LDPSW](https://www.scs.stanford.edu/~zyedidia/arm64/ldpsw.html) writes two X registers from two 32-bit words. [LD64B](https://www.scs.stanford.edu/~zyedidia/arm64/ld64b.html) and the corresponding stores expand all eight X registers. [ST64BV](https://www.scs.stanford.edu/~zyedidia/arm64/st64bv.html) and [ST64BV0](https://www.scs.stanford.edu/~zyedidia/arm64/st64bv0.html) include their status destination unless it is XZR. For ST64BV0, only the upper half of the first data register supplies the transfer. The masks express register dependencies, omitting the implicit ACCDATA_EL1 input. [GCSSTR](https://www.scs.stanford.edu/~zyedidia/arm64/gcsstr.html) and [GCSSTTR](https://www.scs.stanford.edu/~zyedidia/arm64/gcssttr.html) report data and base registers only.

Use `load::effects` for byte spans and overlap constraints. An unavailable or constrained encoding keeps its nominal register roles. No result or writeback is guaranteed in that case. These transfer masks are limited to `load::Op`. Floating-point, SIMD and atomic transfers use separate metadata.

## Reproducing the checks

Run these commands from the workspace root.

```text
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test scalar64
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test scalar64 observed_scalar_dependencies -- --ignored --exact
```

The [typed inventory check](tests/typed_inventory.rs) uses AARCHMRS record IDs and fields extracted from LLVM-checked words to derive the expected W and X masks for 96 CRC32 and 143 system examples. It checks both the decoded and newly assembled instructions. See the [typed assembly audit](TYPED.md) to reproduce it.

The [transfer checks](tests/scalar64/transfers.rs) include 23 explicit controls checked with LLVM MC 21.1.0, plus an internal consistency check for all 209 catalog entries. With the [typed assembly audit](TYPED.md) prerequisites and environment, run the independent transfer check separately.

```text
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test scalar64 -- transfers::llvm_arm23_integer_transfer_masks --ignored --exact
```

The check derives W/X roles, SP, writeback and PC use from Arm AARCHMRS 2026-03 build 751 names and fields in the LLVM-checked words, before decoding. It checks 1,144 words across 115 source records and 159 catalog entries. All 1,102 available words also pass through typed assembly. The other 42 words are constrained and retain nominal masks. Both groups compare full decoding with compact expansion.

The [ordinary tests](tests/scalar64.rs) check an explicit condition truth table against all 16 incoming flag values and 16 conditions for each of B.cond, BC.cond, CSEL, CSINC, CSINV, CSNEG, CCMP register and CCMN immediate. The 2,048 checks use the Arm 2026-03 instruction descriptions linked above and [Arm's condition code definitions](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/condition-codes-1-condition-flags-and-codes). Input flag dependencies are derived by flipping one input bit at a time in the truth table. Further examples cover register widths, stack and zero registers, carry, link wraparound, flag operations and all 16 RMIF masks. The catalog smoke test only checks internal acceptance of zero-field instances.

The optional [software execution check](tests/scalar64/oracle.py) uses `llvm-mc` 21.1.0 and Python with Unicorn 2.1.4 available under `python -I`. LLVM assembles 49 fixed examples and seven more for each condition. All 161 distinct words must assemble, decode and execute without skips. Unicorn runs one instruction for every NZCV nibble and 53 register contexts per word, or 136,528 trials. Those contexts include high-half changes and signed and unsigned boundaries. The test compares the following quantities.

- Changed X0 through X4, X30 and SP, and the inputs that influence these outputs, changed flags or the next PC. Unchanged pass-through values are excluded. Observed high-half dependencies must be represented by X reads, and reported W writes must leave a zero high half.
- Changed NZCV bits, constant zeros and ones, and input flag dependencies. Each incoming nibble also checks source dependencies, fall-through versus transfer, and immediate flags for failed comparisons. Link writes must equal the instruction address plus four.

These are finite examples of architectural effects. A constant or identity on the sampled inputs can hide a dependency. The checks do not prove all arithmetic results, distinguish every branch category, validate every operand combination or establish behavior on physical CPUs. The two rows in the [coverage ledger](../../coverage/arm.psv) overlap.
