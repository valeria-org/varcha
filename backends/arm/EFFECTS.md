# A64 effects ledger

Release gate B2 requires integer, SIMD, FP status, system, SVE and SME effects for every A64 form, or an explicit and documented unknown. [`audit::audit`](src/audit.rs) answers this per instruction and [EFFECTS.psv](EFFECTS.psv) records the answer for every form ID the decoder can produce.

## The query

`audit::audit(&i)` returns an `Audit` with one `Coverage` per `Category`. It depends only on the form ID. Operand values and availability never change the answer.

| Category | Meaning |
|---|---|
| `registers` | General-purpose, SIMD&FP, SVE vector and system register operands, including implicit registers such as the link register |
| `memory` | Data and allocation-tag memory accesses, their direction and size |
| `flags` | PSTATE.NZCV reads and writes |
| `fp_status` | FPCR and FPMR controls, FPSR cumulative exceptions and FPSR.QC |
| `predicates` | SVE predicate registers, predicate-as-counter registers and FFR |
| `matrix` | SME ZA and ZT0, PSTATE.SM and PSTATE.ZA, and the streaming-mode requirements of SVE and SME forms |

`Coverage::None` states that the form has no effect in the category. `Coverage::Known(source)` names the public query that reports it. The value can still be empty for a particular instruction, such as MSR to a register other than NZCV. `Coverage::Unknown(gap)` gives the reason for the unknown. The ledger spells these as `-`, the source name, and `?` followed by the gap name.

| Source | Query |
|---|---|
| `operands` | Operand roles and NZCV fields of `Instruction::effects`, plus fixed system register and PSTATE field operands (FPCR, FPSR, FPMR, NZCV, SVCR) |
| `scalar64` | `scalar64::info` |
| `simd` | `simd::effects` |
| `fp_controls` | `simd::fp_controls` |
| `saturation` | `simd::saturation`, which reports FPSR.QC |
| `streaming` | `simd::streaming`: Advanced SIMD that needs FEAT_SME_FA64 in Streaming SVE mode (including FJCVTZS and FEAT_LRCPC3 SIMD&FP ordered transfers), and SMOV and UMOV, which are legal from lane 0 only |
| `sve_fp_controls`, `sme_fp_controls` | `sve::fp_controls` and `sme::fp_controls` |
| `load` | `load::effects`, which also covers atomic, ordered, LSUI and RCW transfers and floating-point atomics |
| `fpatomic` | `fpatomic::info` |
| `mops`, `mte`, `pauth` | `mops::info`, `mte::info`, `pauth::info` |
| `sve` | `sve::info` |
| `sme` | `sme::info`, including `Info::transition` for SMSTART and SMSTOP |
| `apple` | `apple::operation` and `AmxOp::effects` |

## Totals

The ledger lists 7,648 form IDs. That is every distinct form ID produced by decoding all 2<sup>32</sup> words on the broad profile with both Apple options. 7,584 forms have no unknown category. Each row also gives a representative: the smallest available word of the form, or the smallest word for the one form that is never available.

| Category | None | Known | Unknown |
|---|---:|---:|---:|
| Registers | 12 | 7,619 | 17 |
| Memory | 5,695 | 1,950 | 3 |
| Flags | 7,112 | 536 | 0 |
| FP status | 5,480 | 2,160 | 8 |
| Predicates | 5,645 | 2,003 | 0 |
| Matrix | 1,631 | 5,981 | 36 |

On 20 December 2026 Arm's published `2026-03` A64 ISA XML (`ISA_A64_xml_A_profile_FAT-2026-03`) settled 197 forms from official ASL pseudocode: 120 LSFE floating-point atomics, 48 FEAT_FPRCVT cross-width conversions, 8 LSUI SIMD&FP pairs, 12 LRCPC3 SIMD&FP ordered transfers, FJCVTZS, 5 SME FP status forms (4 BFSCALE and FP8 BFCVT) and 3 SVE FP status forms (BFSCALE, FP8 BFCVTN and non-widening BFMMLA). The same ASL also showed that all 36 single-width scalar Advanced SIMD integer/FP conversions (SCVTF, UCVTF, FCVTZS, FCVTZU and FCVTAS..FCVTPU) are gated on `FEAT_SME_FA64` or `FEAT_FPRCVT` (not `FEAT_SME2p2`), so the 12 SCVTF/UCVTF/FCVTZS/FCVTZU forms moved from draft `RequiresFa64OrSme2p2` to `?streaming` until 0.2 adds that variant. Earlier, on 15 December 2026, the [QEMU user-mode probes](#qemu-user-mode-on-rustbox) and LLVM 21.1.0's selection patterns settled 136 forms (from 7,264 complete / 384 unknown to 7,399 complete / 249 unknown).

## Explicit unknowns

No form has more than one unknown category.

| Gap | Forms | Category | Reason |
|---|---:|---|---|
| `streaming` | 36 | Matrix | All 36 single-width scalar Advanced SIMD integer/FP conversions (`0x5e`/`0x7e`): SCVTF, UCVTF, FCVTZS, FCVTZU, FCVTAS, FCVTAU, FCVTMS, FCVTMU, FCVTNS, FCVTNU, FCVTPS and FCVTPU. In both Arm `2025-12` and `2026-03` ISA XML (`*_advsimd_int.xml` and `fcvt*_advsimd.xml`), `elements == 1 && IsFeatureImplemented(FEAT_FPRCVT)` calls `AArch64_CheckFPEnabled()` instead of `AArch64_CheckFPAdvSIMDEnabled()`. `Features.json` (`2026-03_rel` build 751) confirms `FEAT_SME2p2` and `FEAT_FPRCVT` are independent. The frozen 0.1 `simd::Streaming` enum and C ABI v6 cannot add a `FEAT_FPRCVT`-gated variant, so `simd::streaming` returns `None` until 0.2. See [Streaming SVE mode](#streaming-sve-mode). |
| `exception` | 16 | Registers | Exception generation and return: SVC, HVC, SMC, BRK, HLT, UDF, DCPS1–3, ERET, ERETAA, ERETAB, DRPS, TENTER, TEXIT and the unallocated PSTATE selectors. The flow is Trap or Return. ELR, SPSR and ESR of the target Exception level are not modeled. NZCV restored by an exception return is reported. The target level depends on run-time state such as HCR_EL2.TGE and the current level. LLVM's records list no implicit ELR, SPSR or ESR for any of these, and QEMU user mode turns them into system calls and signals at EL0, where those registers are invisible. |
| `vendor` | 8 | FP status | Floating-point controls and exceptions of the Apple AMX FMA, FMS, VECFP and MATFP operations. No reference on this host describes AMX: LLVM and QEMU do not implement it. |
| `system-operation` | 3 | Memory | Cache maintenance, TLB, address translation, branch record, trace and Guarded Control Stack side effects of SYS, SYSL and SYSP. The generic forms also cover IMPLEMENTATION DEFINED selectors. LLVM's records mark only `hasSideEffects` and QEMU user mode cannot execute EL1 operations. |
| `hint` | 1 | Registers | The generic HINT form includes CHKFEAT on X16, ESB on DISR_EL1 and trace hints. `pauth::info` resolves only its pointer authentication selectors. LLVM's records give CHKFEAT's X16 but no ESB, PSB or CLRBHB record with implicit state, and ESB's write depends on a pending SError at EL1 or above. |

The `sme-fp` and `sve-fp` gaps are now empty (0 forms); their `Gap` enum variants stay in the frozen 0.1 API and C ABI v6.

## Streaming SVE mode

`simd::streaming` classifies fixed-width SIMD&FP forms from Arm's `2026-03` A64 ISA XML (`shared_pseudocode.xml`). `AArch64_CheckFPEnabled()` checks only FP enablement and permits Streaming SVE mode; `AArch64_CheckFPAdvSIMDEnabled()` traps in Streaming SVE mode unless `FEAT_SME_FA64` is implemented and enabled. Scalar floating point (including the 48 FEAT_FPRCVT cross-width conversions), single or pair SIMD&FP loads and stores (including the 8 FEAT_LSUI unprivileged pairs), the 120 FEAT_LSFE floating-point atomics, scalar FMULX, FRECPS, FRSQRTS, FRECPE, FRSQRTE and FRECPX, and SMOV/UMOV from lane 0 call `AArch64_CheckFPEnabled()` and return `Streaming::Legal` (the ledger reports `-` except for SMOV and UMOV, which depend on the lane operand). FJCVTZS (`fjcvtzs.xml`), the 12 FEAT_LRCPC3 SIMD&FP ordered transfers (`ldapur_fpsimd.xml`, `stlur_fpsimd.xml`, `ldap1_advsimd_sngl.xml`, `stl1_advsimd_sngl.xml`), SMOV/UMOV from nonzero lanes, and other Advanced SIMD (including crypto, dot product, matrix, FP8, FRINT32/64 vector, scalar FMULX by element and fixed-point scalar conversions) call `AArch64_CheckFPAdvSIMDEnabled()` and return `Streaming::RequiresFa64`. The 36 single-width scalar Advanced SIMD integer/FP conversions return `None` until 0.2 adds a `FEAT_FPRCVT`-gated variant; `Streaming::RequiresFa64OrSme2p2` stays defined for 0.1 API and C ABI v6 stability. SVE forms report their SME route through `sve::info`, and SME forms their required SVCR bits through `sme::info`.

LLVM 21.1.0 marks Advanced SIMD with the `HasNEON` predicate and legal exceptions with `HasNEONandIsStreamingSafe`, and its draft selection patterns for SCVTF, UCVTF, FCVTZS and FCVTZU of one width carry `HasNEONandIsSME2p2StreamingSafe` (which does not match Arm's published `2025-12`/`2026-03` ASL rule gating them on `FEAT_FPRCVT`). `effects_ledger.rs` requires agreement with LLVM 21.1.0 predicates except for the four exact Arm-ASL-verified deviations: FJCVTZS (`("fa64", "fp")`, 12 words), SIMD&FP LDAPUR/STLUR (`("fa64", "safe")`), FEAT_FPRCVT/LSUI/LSFE (`("legal", "neon")`, 664 words), and the 12 SCVTF/UCVTF/FCVTZS/FCVTZU forms (`("unresolved", "sme2p2")`, 100 words). Across 50,567 words, the counts are: `("fa64", "-")` 845, `("fa64", "fp")` 12, `("fa64", "neon")` 7,681, `("legal", "-")` 2,322, `("legal", "fp")` 2,548, `("legal", "neon")` 664, `("legal", "safe")` 180, `("unresolved", "safe")` 200, and `("unresolved", "sme2p2")` 100.

[A second check](tests/effects_ledger.rs) runs every SIMD&FP representative and inventory word on QEMU 10.2.1 user mode with `-cpu max,sme_fa64=off`, which implements SME2.1 (not SME2.2, LSFE, FPRCVT, LRCPC3 or LSUI). Each word runs outside streaming mode, after SMSTART SM, and after SMSTART SM with FEAT_SME_FA64 enabled. All 3,610 implemented legal words (391 forms) run in streaming mode; 2,104 legal words (176 forms: 120 LSFE, 48 FPRCVT and 8 LSUI) are unimplemented on QEMU. All 8,011 implemented FA64 words (1,974 forms, including FJCVTZS) trap in streaming mode and run with FA64; 577 FA64 words (71 forms, including the 12 LRCPC3 SIMD&FP transfers) are unimplemented on QEMU. All 300 unresolved words (36 forms: 25 words each across all 12 scalar AdvSIMD conversion mnemonics) trap in streaming mode and run with FA64.

## Scalable floating-point status

`sve::fp_controls` and `sme::fp_controls` return the same `simd::FpControls` as the fixed-width query. Each element of an SVE or SME floating-point operation follows the Arm operation of the scalar or Advanced SIMD instruction with that name, so the [explicit table](src/sve/fpstatus.rs) reuses those rules. Examples: addition and fused products may set IOC, OFC, UFC, IXC and, outside half precision, IDC. Division and FRECPE add DZC. FMAXNM, FMINNM and FCLAMP can flush a selected S or D subnormal. Widening FP16 products accumulate at single precision. FP8 products report no exception and consult the FPMR scale and format fields. Widening BF16 dot products consult FPCR.EBF and report no exception. Predication changes which elements run, not which exceptions are possible.

BF16 arithmetic without widening (BFADD, BFSUB, BFMUL, BFMLA, BFMLS, BFSCALE, non-widening BFMMLA, BFMAX, BFMIN, BFMAXNM, BFMINNM and BFCLAMP) uses the FP32 exponent range, so FPCR.FZ flushes a subnormal input with IDC, as for single precision. Arm's `2026-03` ASL confirms `BFScale` and non-widening `BFMatMulAdd` both call `FPRoundBF{32}` / `FPProcessDenorm(..., 32, fpcr)` with `fpexc = TRUE` (`IOC | IDC | OFC | UFC | IXC`, `fpmr_read = 0`). `BFConvertFP8` (SME `BFCVT` and SVE `BFCVTN` from BF16 to FP8) delegates to `FPConvertFP8{8, 32}(op :: Zeros{16}, fpcr, fpmr)`, disabling input and output denormal flushing (`IOC | OFC | UFC | IXC`, no `IDC`) and reading the full 8-bit `FPMR.NSCALE` alongside `OSC`, `OSM` and `F8D`. FLOGB raises Invalid Operation for a NaN, infinity or zero and flushes like the other operations of its width. SME instructions that write ZA, including the outer products and the ZA additions, dot products and multiply-adds, report no FPSR exception: Arm's ZA helpers such as FPMulAdd_ZA process no floating-point exception and use the default NaN. LLVM's records agree, and QEMU sets no flag for any of them. SME2 multi-vector instructions that write Z registers, such as FMAX, FCLAMP and the FRINT and FCVT groups, follow the SVE rules.

On QEMU 11.1.0 TCG with `-cpu max`, [the system-mode probe](tests/a64_inventory/qemu_scalable.py) ran every ledger representative and inventory word whose FP status comes from `sve::fp_controls`, before the BF16 and FLOGB forms were classified. Each of 3,137 words ran at VL 128 with all predicates true, under six FPCR settings and eight sets of register values covering NaN, infinity, zero, subnormal, overflow and inexact inputs. QEMU executed 2,289 words in 365 form IDs. The other 848 use features QEMU 11.1.0 does not implement. All 109,872 observations set only flags within the predicted mask. 1,208 words set every predicted flag at least once.

### QEMU user mode on rustbox

rustbox has `qemu-aarch64` 10.2.1, not `qemu-system-aarch64`. [The user-mode probe](tests/a64_inventory/qemu_fpsr.py) runs SVE words outside streaming mode and SME words after SMSTART with SM and ZA, with every ZA row filled. It uses the same six FPCR settings and eight register sets, whose 16-byte chunks cycle through IEEE half, BFloat16, single and double patterns. Of 6,878 words with FP status from `sve::fp_controls` or `sme::fp_controls` (including the 92 words from the 8 newly settled BFSCALE, BFCVT, BFCVTN and BFMMLA forms, all unimplemented on QEMU 10.2.1), QEMU executed 4,105 words in 566 forms, 216 of them SME, 197,040 times (2,773 undefined). 3,557 words set every predicted flag at least once. Every observed flag lies within the prediction except three reviewed QEMU deviations from Arm's pseudocode, which the test pins:

* **FCVTLT from half precision** sets IDC for a subnormal input when FPCR.AH is 1 (184 runs). Arm's FPProcessDenorm reports Input Denormal for single and double precision values only.
* **SVE2 FMAXP and FMINP** set UFC and IXC when FPCR.AH and FPCR.FZ are 1 (47 and 62 runs). With FPCR.AH set, FPMax and FPMin never flush a denormal result. QEMU's FMAX and FMIN do not do this.

## How the ledger is checked

The [ledger test](tests/effects_ledger.rs) decodes each representative and requires its row to match `audit::audit` exactly. Every cell must be `-`, a documented source or a documented gap. An ignored release-mode test decodes all 2<sup>32</sup> words. The set of form IDs must equal the ledger and each representative must be the smallest available word. It also audits the first 64 words of every form and a hashed sample of 1 in 256 of the rest. Each must have the ledger coverage of its form. This found two forms whose coverage depended on operands, RMIF with an empty mask and the generic HINT form with a pointer authentication selector, both now fixed. Set `VARCHA_BLESS` to a path to write a regenerated ledger.

```sh
cargo test --frozen -p varcha-arm --all-features --test effects_ledger
cargo test --frozen --release -p varcha-arm --all-features --test effects_ledger -- --ignored ledger_covers
```

## Independent comparison with LLVM

[The comparison script](tests/a64_inventory/effects.py) names the LLVM MC 21.1.0 opcode of each word with `--show-inst`. The TableGen records of the same release give its implicit NZCV, FPCR, FPMR and FFR definitions and uses, `mayLoad`, `mayStore` and `mayRaiseFPException`. No Varcha code runs in the script. The Rust test derives the same facts from the queries named in the ledger and compares the 7,648 representatives and all 46,379 [inventory inputs](INVENTORY.md#offline-reproduction). Of 50,567 distinct words, LLVM names 50,000. Facts in an unknown category are skipped, as are TableGen bits left unset.

| Fact | Agree | Varcha only | LLVM only |
|---|---:|---:|---:|
| NZCV read | 49,913 | 26 | 61 |
| NZCV written | 49,968 | 4 | 28 |
| FPCR read | 43,083 | 6,871 | 20 |
| FP exceptions possible | 48,418 | 1,333 | 223 |
| FPMR read | 49,974 | 0 | 0 |
| FFR read | 50,000 | 0 | 0 |
| FFR written | 50,000 | 0 | 0 |
| Memory read | 20,735 | 0 | 962 |
| Memory written | 19,432 | 0 | 201 |

The test pins these totals and the mnemonics in each class of difference. Notably, all 80 newly classified FP8 `BFCVT`/`BFCVTN` words agree with LLVM 21.1.0 on `FPMR` (`49,974 / 0 / 0`), and non-widening SVE `BFMMLA` agrees on `FPCR`, `mayRaiseFPException` and `FPMR`. Each class of difference follows an Arm rule that LLVM's TableGen does not express:

* **NZCV read, LLVM only.** B.cond, BC.cond, CCMP, CCMN, CSEL, CSINC, CSINV, CSNEG, FCCMP, FCCMPE and FCSEL with the AL or NV condition. `ConditionHolds` returns true for `111x` without reading the flags. RMIF, SETF8 and SETF16 write some flags and leave the others unchanged without reading them.
* **NZCV read, Varcha only.** CTERMEQ and CTERMNE set V to NOT C when the comparison does not terminate.
* **NZCV written, LLVM only.** LLVM marks every MRS as defining NZCV. Only the RNDR and RNDRRS selectors do, and Varcha reports those. MSR immediate PSTATE fields and SMSTART or SMSTOP leave NZCV unchanged. RMIF with an empty mask writes nothing.
* **NZCV written, Varcha only.** ERET, ERETAA, ERETAB and DRPS restore PSTATE.NZCV from SPSR.
* **FPCR read, Varcha only.** FABS and FNEG consult FPCR.AH under FEAT_AFP. FCCMP and FCCMPE compare through FPCompare. The fixed-point and FPRCVT conversions round and flush. BFDOT and BFMMLA consult FPCR.EBF. The LSFE floating-point atomics read FPCR. LLVM lists FPCR on few SVE and SME floating-point instructions, so most of this class is scalable arithmetic, comparison, conversion and rounding, including the BF16 arithmetic, BFSCALE and FLOGB.
* **FPCR read, LLVM only.** LLVM lists FPCR for the vector SQDMULH and SQRDMULH forms, which are integer operations.
* **FP exceptions, Varcha only.** LLVM marks the fixed-point conversions, SME BFSCALE (4 forms; SVE BFSCALE agrees) and the FP8 conversions FCVTN, F1CVTL, F2CVTL, BF1CVTL and BF2CVTL as raising no FP exception. Their Arm operations can set the cumulative flags reported by `simd::fp_controls`, `sve::fp_controls` and `sme::fp_controls`. The same holds for the SVE FP8 conversions, SVE BFCLAMP and the SME2 and SVE2.1 multi-vector forms that write Z registers, such as FMAX, BFMAX, FCLAMP and the FRINT and FCVT groups, whose TableGen records omit `mayRaiseFPException`. QEMU sets flags for those it implements. The ZA-targeting forms are no longer in this class: until 15 December 2026 `sme::fp_controls` also reported the exceptions of the element operation for 130 of them, such as FMOPA, FMLA, FDOT and BFMLAL into ZA.
* **FP exceptions, LLVM only.** SCVTF and UCVTF from a 32-bit integer to double precision, including fixed-point scaling and the SVE forms, are exact. FP8 FDOT does not report floating-point exceptions. BFDOT and BFMMLA suppress cumulative exceptions in both BF16 modes, as the [QEMU checks](FP-PRODUCTS.md) of the fixed-width forms observed. LLVM agrees for those but not for SVE. SQDMULH and SQRDMULH set FPSR.QC, which `simd::saturation` reports separately.
* **Memory, LLVM only.** LLVM treats hints, barriers, CLREX and the exclusive monitor as side effects on memory. It also sets `mayLoad` on SME MOVA, MOVAZ and the FP8 forms that read FPMR. Load-exclusive does not write memory and store-exclusive does not read it.

Generate the TableGen records from the LLVM 21.1.0 sources. Then run the comparison with `llvm-mc` 21.1 on PATH.

```sh
git -C llvm-project archive llvmorg-21.1.0 llvm/include llvm/lib/Target/AArch64 | tar -x -C src
llvm-tblgen --dump-json -I src/llvm/include -I src/llvm/lib/Target/AArch64 src/llvm/lib/Target/AArch64/AArch64.td -o aarch64-llvm21.json
VARCHA_LLVM_RECORDS=aarch64-llvm21.json VARCHA_AARCHMRS=/path/to/Instructions.json \
  cargo test --frozen --release -p varcha-arm --all-features --test effects_ledger -- --ignored llvm_implicit
VARCHA_AARCHMRS=/path/to/Instructions.json \
  cargo test --frozen --release -p varcha-arm --all-features --test effects_ledger -- --ignored qemu_sve
```

On rustbox (Linux 7.0.0 x86-64, 15 December 2026) the `llvm-21` packages provide `llvm-mc` and `llvm-tblgen` 21.1.8, and the pinned AARCHMRS file is absent. The LLVM checkout at `refs/llvm-21.1.0/llvm-project` is a blobless clone whose sparse checkout holds X86 only, but its object store has the AArch64 blobs, so `git archive` works without a fetch. The dump took 3 s. `VARCHA_A64_INVENTORY` replaces `VARCHA_AARCHMRS` with a saved inventory list: [inventory.py](tests/a64_inventory/inventory.py) `--saved` reads the word and Arm record of each line and requires the inventory's order digest. The equality oracle's `target/a64-oracle/a64/inventory.txt` reproduces it. With LLVM MC 21.1.8, the unchanged facts reproduce the 21.1.0 counts exactly: 50,567 words, 567 without an opcode, and the NZCV, FFR and memory rows above. The QEMU tests need `qemu-aarch64` 10.2 and `aarch64-linux-gnu-gcc`, which builds a static probe for each run.

```sh
cd /path/to/llvm-project && GIT_NO_LAZY_FETCH=1 git archive llvmorg-21.1.0 llvm/include llvm/lib/Target/AArch64 | tar -x -C "$SRC"
llvm-tblgen-21 --dump-json -I "$SRC/llvm/include" -I "$SRC/llvm/lib/Target/AArch64" "$SRC/llvm/lib/Target/AArch64/AArch64.td" -o aarch64-llvm21.json
export VARCHA_LLVM_RECORDS=$PWD/aarch64-llvm21.json VARCHA_A64_INVENTORY=/path/to/target/a64-oracle/a64/inventory.txt
CARGO_INCREMENTAL=0 cargo test --frozen --release -p varcha-arm --all-features --test effects_ledger -- \
  --ignored llvm_implicit qemu_streaming qemu_scalable
```

## Scope

The audit states which query describes a category. It does not itself prove the values. Per-family tests and the comparisons above check the values, including the [QEMU and Unicorn observations](FP-CONTROLS.md) behind `simd::fp_controls`. LLVM's TableGen records describe compiler scheduling and register allocation. They are an independent reference for implicit state, not an architectural specification. Privilege, traps, memory ordering and physical processor behavior remain outside the ledger.
