# A64 scalar floating point

[simd::scalar](src/simd/scalar.rs) selects by mnemonic, register view and immediate operands. The Rust API requires `asm` for assembly. Immediate conversion and dependency queries also work in the allocator-free core without default features.

```rust
use varcha_arm::{A64, FpView::D, simd::{reg, scalar}};
let args = [reg(D, 0)?, reg(D, 1)?, reg(D, 2)?];
let i = scalar::assemble(A64, 0, "fcsel", &args, Some(0))?; // EQ
let yes = scalar::info_with_nzcv(&i, 4).unwrap(); // Z is set
assert_eq!(yes.registers.vector_read, 1 << 1);
assert_eq!(yes.registers.vector_written, 1);
let constant = scalar::constant(D, 1.5)?;
let value = scalar::assemble(A64, 4, "fmov", &[args[0], constant], None)?;
assert_eq!(varcha_arm::fp_immediate(&value), Some(1.5));
# Ok::<(), varcha_core::Error>(())
```

Use operands in assembly order. Accepted names are ASCII case insensitive. The selector shares mnemonic arrays with the [existing decoder](src/a64/float.rs), uses the [mixed-precision forms](src/simd/mixed.rs) for FEAT_FPRCVT, and returns a checked instruction through `simd::assemble`. No assembler reads the external reference files.

| Form | Operand choices |
|---|---|
| Arithmetic, rounding and conversion | Use H, S or D register views. The two conversion operands determine source and destination precision. Integer conversions use W or X register IDs. Fixed-point forms add an immediate count of fractional bits. |
| [FMOV immediate](https://www.scs.stanford.edu/~zyedidia/arm64/fmov_float_imm.html) | `constant(view, value)` returns the exact IEEE-754 bit pattern at that precision. Out-of-range values, zero, inexact values and non-finite inputs return `Error::Range`. |
| FMOV upper doubleword | Use the V2D view, an X register, and a final `Imm(1)` for lane 1. Writing the high lane preserves the low one. |
| FCMP and FCMPE | Use two same-precision registers or a register and `Imm(0)`. |
| [FCSEL](https://www.scs.stanford.edu/~zyedidia/arm64/fcsel_float.html) | Supply three registers and a separate four-bit condition. |
| [FCCMP](https://www.scs.stanford.edu/~zyedidia/arm64/fccmp_float.html) and FCCMPE | Supply two registers and the fallback `Imm(nzcv)`. The separate condition selects comparison or the fallback flags. |

The default profile includes conversions between H and S or D. Half-precision arithmetic requires `FP16`. The additional FRINT, JavaScript conversion, BF16 and register conversion forms respectively require `FRINTTS`, `JSCVT`, `BF16` and `FPRCVT`. Disabled scalar forms survive decode with their operands, feature-independent identity, encoded bytes and nominal effects. They have `available == false`. Checked assembly and encoding return `Error::Profile`, including when a caller changes only the availability field. An invalid profile, reserved encoding or invalid operand still produces an error.

## Interpreting dependencies

The query returns physical V and general-purpose register masks alongside the canonical operand and NZCV masks. For [FCSEL](https://www.scs.stanford.edu/~zyedidia/arm64/fcsel_float.html), nominal dependencies include both possible sources when the condition is unresolved. Arm [ConditionHolds](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#func_ConditionHolds_1) always selects Vn for AL and NV. The operand and vector masks omit Vm in those cases even without supplied flags. `info_with_nzcv` takes the four input flags as an integer in 0 through 15. It reports the selected FCSEL source or whether a conditional compare determines the next flags. An operation without a condition field has no condition result.

For a false FCCMP/E predicate, the next NZCV is the fallback immediate. The query clears the two input dependency bits, splits the constant flag writes between `set` and `cleared`, and retains the predicate's flag reads. Arm's pseudocode can fetch both source operands before the predicate test. This query describes which data can influence the result. It cannot determine physical register fetches. Masks use whole backing registers. For possible upper-lane dependencies and cumulative state, consult the separate status query below.

## FPCR and cumulative status

Use `simd::scalar::status(&i)` or `status_with_nzcv(&i, flags)` for implicit [FPCR](https://df.lth.se/~getz/ARM/SysReg/AArch64-fpcr.html) and [FPSR](https://df.lth.se/~getz/ARM/SysReg/AArch64-fpsr.html) state. Both queries work without assembly support. `options` gives the extra profile option required beyond scalar FP. An unavailable form retains nominal metadata and reports `available == false`. Check availability before treating those effects as executable.

`fpcr_read` describes use of the control register by the Arm operation after the execution permission check. `Conditional` means only a passing FCCMP or FCCMPE can reach [FPCompare](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fpcompare.FPCompare). Providing the incoming flags resolves this to `Always` or `Never`. A failed comparison sets PSTATE.NZCV from its immediate with no floating-point comparison or cumulative update. [FCSEL](https://www.scs.stanford.edu/~zyedidia/arm64/fcsel_float.html) and [FMOV](https://www.scs.stanford.edu/~zyedidia/arm64/fmov_float.html) copy bits independently of FPCR. [FABS](https://www.scs.stanford.edu/~zyedidia/arm64/fabs_float.html) and [FNEG](https://www.scs.stanford.edu/~zyedidia/arm64/fneg_float.html) can use FPCR while suppressing exceptions.

`fpsr_may_set` is a conservative union over operands and supported control settings. The `fpsr` constants follow Arm's [FPProcessException](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fpprocessexception.FPProcessException) bit assignments. Existing ones persist. Scalar FP operations here neither clear status nor update FPSR.QC. An empty mask rules out a cumulative update. A nonempty mask makes no prediction of actual exceptions, trap delivery or which bits change. In particular, [FPRoundBase](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fpround.FPRoundBase) can set UFC directly on a flushed output. Applying a blanket exception-enable filter would miss this path.

| Decision | Basis in Arm 2026-03 pseudocode |
|---|---|
| Input denormal | [FPUnpackBase](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fpunpack.FPUnpackBase) and [FPProcessDenorm](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fpprocessdenorms.FPProcessDenorm) exclude binary16 from IDC. BFCVT consumes binary32. |
| Arithmetic | Only [FDIV](https://www.scs.stanford.edu/~zyedidia/arm64/fdiv_float.html) includes DZC. [FPMaxNum](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fpmaxnum.FPMaxNum) and FPMinNum allow a selected S or D subnormal to be flushed under alternate handling, so the bound includes UFC and IXC. |
| Rounding | [FPRoundInt](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fproundint.FPRoundInt) uses the exact argument to decide whether to signal Inexact. FRINTX sets it and FRINTI clears it. FEAT_FRINTTS forms use FPRoundIntN. |
| Conversion | [FixedToFP](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fixedtofp.FixedToFP) divides by a power of two. All W inputs fit exactly in D. For H, a fractional count above 14 permits a subnormal result. Overflow requires at least 16 magnitude bits beyond the scale. In the [reverse direction](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fptofixed.FPToFixed), a count of at least 24 makes every finite H input integral before range checking. |

`merge_operand` is the zero-based source of the upper V bits **if** [IsMerging](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html#shared.functions.float.fpmerge.IsMerging) holds. Merge sources include the old destination at index 0 for [conversions](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtns_sisd.html) and unary arithmetic, Rn at index 1 for [binary operations](https://www.scs.stanford.edu/~zyedidia/arm64/fadd_float.html), and Ra at index 3 for [fused operations](https://www.scs.stanford.edu/~zyedidia/arm64/fmadd_float.html). If merging is active, include this operand when computing full V dependencies. The base `info` query keeps its original scalar masks. The query leaves FEAT_AFP, FPCR.NEP and streaming execution state to the caller. An upper-lane [FMOV](https://www.scs.stanford.edu/~zyedidia/arm64/fmov_float_gen.html) retains its low lane independently of this mechanism.

## Checks

* The [scalar inventory](tests/fp_inventory.rs) selects and rebuilds 36,109 words covering 218 form IDs. Those exact words are part of the 309,852-word LLVM MC 21.1 comparison. The [mixed tests](tests/mixed.rs) cover another 48 scalar register conversion forms.
* [Immediate tests](tests/scalar_fp.rs) exercise every combination of three precisions, 256 imm8 codes and 32 destination registers. Other cases check bad operand classes, feature exclusions and compact reads.
* [Software observations](tests/scalar64/float.py) use LLVM MC and Unicorn 2.1.4. The test varies each source separately for FCSEL, FCCMP and FCCMPE at three precisions, all 16 conditions and every NZCV value. The 6,912 observations use finite inputs. This is a dependency check and carries no hardware exception claim.
* The [status test](tests/fp_status.rs) checks scalar classes, fixed-point boundaries and conditional paths. Its optional [Unicorn probe](tests/scalar64/fpstatus.py) uses 363 LLVM MC words, 6,204 input combinations and two initial FPSR states per case. It checks mask containment, sticky accumulation and FPCR preservation, including 4,608 conditional comparisons with signaling NaNs, quiet NaNs and denormals. These software observations cover selected controls with traps disabled. They do not verify FEAT_AFP behavior on hardware.
* The [wheel comparison](../../tools/check_arm_fp.py) checks status parity across the enabled, base and NO_FP profiles for 3,090 corroborated words in 266 records. The additional 96 invalid scale samples are rejected.

```sh
cargo test --frozen -p varcha-arm --all-features --test fp --test fp_inventory --test scalar_fp --test fp_status --test mixed -- --include-ignored
```
