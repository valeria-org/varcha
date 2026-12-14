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
| `streaming` | `simd::streaming`: Advanced SIMD that needs FEAT_SME_FA64 in Streaming SVE mode |
| `sve_fp_controls`, `sme_fp_controls` | `sve::fp_controls` and `sme::fp_controls` |
| `load` | `load::effects`, which also covers atomic, ordered, LSUI and RCW transfers and floating-point atomics |
| `fpatomic` | `fpatomic::info` |
| `mops`, `mte`, `pauth` | `mops::info`, `mte::info`, `pauth::info` |
| `sve` | `sve::info` |
| `sme` | `sme::info`, including `Info::transition` for SMSTART and SMSTOP |
| `apple` | `apple::operation` and `AmxOp::effects` |

## Totals

The ledger lists 7,648 form IDs. That is every distinct form ID produced by decoding all 2<sup>32</sup> words on the broad profile with both Apple options. 7,264 forms have no unknown category. Each row also gives a representative: the smallest available word of the form, or the smallest word for the one form that is never available.

| Category | None | Known | Unknown |
|---|---:|---:|---:|
| Registers | 12 | 7,619 | 17 |
| Memory | 5,695 | 1,950 | 3 |
| Flags | 7,112 | 536 | 0 |
| FP status | 5,480 | 2,070 | 98 |
| Predicates | 5,645 | 2,003 | 0 |
| Matrix | 1,438 | 5,944 | 266 |

## Explicit unknowns

No form has more than one unknown category.

| Gap | Forms | Category | Reason |
|---|---:|---|---|
| `streaming` | 266 | Matrix | Streaming SVE legality of SMOV, UMOV, the scalar Advanced SIMD conversions, FMULX and reciprocal operations, the FEAT_FPRCVT conversions, and the SIMD&FP forms of LSFE, LRCPC3 and LSUI transfers. Some SME versions permit the scalar group and the references disagree. |
| `sme-fp` | 65 | FP status | BF16 outer products, BF16 arithmetic without widening (BFADD, BFSUB, BFMUL, BFMLA, BFMLS, BFMAX, BFMIN, BFMAXNM, BFMINNM, BFCLAMP, BFSCALE) and BF16 to FP8 narrowing |
| `sve-fp` | 25 | FP status | BF16 arithmetic without widening, non-widening BFMMLA, BF16 to FP8 narrowing and FLOGB |
| `exception` | 16 | Registers | Exception generation and return: SVC, HVC, SMC, BRK, HLT, UDF, DCPS1–3, ERET, ERETAA, ERETAB, DRPS, TENTER, TEXIT and the unallocated PSTATE selectors. The flow is Trap or Return. ELR, SPSR and ESR of the target Exception level are not modeled. NZCV restored by an exception return is reported. |
| `vendor` | 8 | FP status | Floating-point controls and exceptions of the Apple AMX FMA, FMS, VECFP and MATFP operations |
| `system-operation` | 3 | Memory | Cache maintenance, TLB, address translation, branch record, trace and Guarded Control Stack side effects of SYS, SYSL and SYSP |
| `hint` | 1 | Registers | The generic HINT form includes CHKFEAT on X16, ESB on DISR_EL1 and trace hints. `pauth::info` resolves only its pointer authentication selectors. |

## Streaming SVE mode

`simd::streaming` classifies fixed-width SIMD&FP forms. Scalar floating point and single or pair SIMD&FP loads and stores check only that FP is enabled, so they are legal and the ledger reports `-`. Other Advanced SIMD, including the crypto, dot product, matrix, FP8 and FRINT32/64 vector forms, is illegal in Streaming SVE mode unless FEAT_SME_FA64 is implemented and enabled. The query returns None for the group listed under `streaming` above. SVE forms report their SME route through `sve::info`, and SME forms their required SVCR bits through `sme::info`.

LLVM 21.1.0 marks Advanced SIMD with the `HasNEON` predicate, which code generation treats as unavailable in streaming mode, and the legal exceptions with `HasNEONandIsStreamingSafe`. Across the compared words, 7,429 `RequiresFa64` results carry `HasNEON` and 2,572 `Legal` results carry a scalar FP or streaming-safe predicate. None contradicts. Another 845 and 882 words carry only feature predicates. Of the unresolved words, 468 are streaming-safe in LLVM and 916 are not.

## Scalable floating-point status

`sve::fp_controls` and `sme::fp_controls` return the same `simd::FpControls` as the fixed-width query. Each element of an SVE or SME floating-point operation follows the Arm operation of the scalar or Advanced SIMD instruction with that name, so the [handwritten table](src/sve/fpstatus.rs) reuses those rules. Examples: addition and fused products may set IOC, OFC, UFC, IXC and, outside half precision, IDC. Division and FRECPE add DZC. FMAXNM, FMINNM and FCLAMP can flush a selected S or D subnormal. Widening FP16 products accumulate at single precision. FP8 products report no exception and consult the FPMR scale and format fields. Widening BF16 dot products consult FPCR.EBF and report no exception. Predication changes which elements run, not which exceptions are possible.

On QEMU 11.1.0 TCG with `-cpu max`, [the scalable probe](tests/a64_inventory/qemu_scalable.py) runs every ledger representative and inventory word whose FP status comes from `sve::fp_controls`. Each of 3,137 words runs at VL 128 with all predicates true, under six FPCR settings and eight sets of register values covering NaN, infinity, zero, subnormal, overflow and inexact inputs. QEMU executed 2,289 words in 365 form IDs. The other 848 use features QEMU 11.1.0 does not implement. All 109,872 observations set only flags within the predicted mask. 1,208 words set every predicted flag at least once. QEMU cannot run the SME forms here. They share the table with SVE and LLVM's FPMR facts.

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
| FPCR read | 42,845 | 6,110 | 20 |
| FP exceptions possible | 46,341 | 2,411 | 223 |
| FPMR read | 48,975 | 0 | 0 |
| FFR read | 50,000 | 0 | 0 |
| FFR written | 50,000 | 0 | 0 |
| Memory read | 20,735 | 0 | 962 |
| Memory written | 19,432 | 0 | 201 |

The test pins these totals and the mnemonics in each class of difference. Each class follows an Arm rule that LLVM's TableGen does not express:

* **NZCV read, LLVM only.** B.cond, BC.cond, CCMP, CCMN, CSEL, CSINC, CSINV, CSNEG, FCCMP, FCCMPE and FCSEL with the AL or NV condition. `ConditionHolds` returns true for `111x` without reading the flags. RMIF, SETF8 and SETF16 write some flags and leave the others unchanged without reading them.
* **NZCV read, Varcha only.** CTERMEQ and CTERMNE set V to NOT C when the comparison does not terminate.
* **NZCV written, LLVM only.** LLVM marks every MRS as defining NZCV. Only the RNDR and RNDRRS selectors do, and Varcha reports those. MSR immediate PSTATE fields and SMSTART or SMSTOP leave NZCV unchanged. RMIF with an empty mask writes nothing.
* **NZCV written, Varcha only.** ERET, ERETAA, ERETAB and DRPS restore PSTATE.NZCV from SPSR.
* **FPCR read, Varcha only.** FABS and FNEG consult FPCR.AH under FEAT_AFP. FCCMP and FCCMPE compare through FPCompare. The fixed-point and FPRCVT conversions round and flush. BFDOT and BFMMLA consult FPCR.EBF. The LSFE floating-point atomics read FPCR. LLVM lists FPCR on few SVE and SME floating-point instructions, so most of this class is scalable arithmetic, comparison, conversion and rounding.
* **FPCR read, LLVM only.** LLVM lists FPCR for the vector SQDMULH and SQRDMULH forms, which are integer operations.
* **FP exceptions, Varcha only.** LLVM marks the fixed-point conversions and the FP8 conversions FCVTN, F1CVTL, F2CVTL, BF1CVTL and BF2CVTL as raising no FP exception. Their Arm operations can set the cumulative flags reported by `simd::fp_controls`. The same holds for the SVE FP8 conversions and many SME2 and SVE2.1 multi-vector forms, such as the outer products, ZA accumulation, FCLAMP, FRINT and FCVT groups, whose TableGen records omit `mayRaiseFPException`.
* **FP exceptions, LLVM only.** SCVTF and UCVTF from a 32-bit integer to double precision, including fixed-point scaling and the SVE forms, are exact. FP8 FDOT does not report floating-point exceptions. BFDOT and BFMMLA suppress cumulative exceptions in both BF16 modes, as the [QEMU checks](FP-PRODUCTS.md) of the fixed-width forms observed. LLVM agrees for those but not for SVE. SQDMULH and SQRDMULH set FPSR.QC, which `simd::saturation` reports separately.
* **Memory, LLVM only.** LLVM treats hints, barriers, CLREX and the exclusive monitor as side effects on memory. It also sets `mayLoad` on SME MOVA, MOVAZ and the FP8 forms that read FPMR. Load-exclusive does not write memory and store-exclusive does not read it.

Generate the TableGen records from the LLVM 21.1.0 sources. Then run the comparison with `llvm-mc` 21.1.0 on PATH.

```sh
git -C llvm-project archive llvmorg-21.1.0 llvm/include llvm/lib/Target/AArch64 | tar -x -C src
llvm-tblgen --dump-json -I src/llvm/include -I src/llvm/lib/Target/AArch64 src/llvm/lib/Target/AArch64/AArch64.td -o aarch64-llvm21.json
VARCHA_LLVM_RECORDS=aarch64-llvm21.json VARCHA_AARCHMRS=/path/to/Instructions.json \
  cargo test --frozen --release -p varcha-arm --all-features --test effects_ledger -- --ignored llvm_implicit
VARCHA_AARCHMRS=/path/to/Instructions.json \
  cargo test --frozen --release -p varcha-arm --all-features --test effects_ledger -- --ignored qemu_sve
```

## Scope

The audit states which query describes a category. It does not itself prove the values. Per-family tests and the comparisons above check the values, including the [QEMU and Unicorn observations](FP-CONTROLS.md) behind `simd::fp_controls`. LLVM's TableGen records describe compiler scheduling and register allocation. They are an independent reference for implicit state, not an architectural specification. Privilege, traps, memory ordering and physical processor behavior remain outside the ledger.
