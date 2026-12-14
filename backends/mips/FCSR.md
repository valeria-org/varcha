# MIPS floating-point profile checks and FCSR fields

The standard and microMIPS decoders use the same COP1 and COP1X interpretation. Check `instruction.available` before using a record for checked assembly. A disabled feature can still leave an unambiguous operation, operands, delay state and original bytes.

| Selection | Decoder result |
|---|---|
| `NO_FPU` | Recognized FP forms, including FCC-dependent integer moves and PREFX, are unavailable. |
| Pre-R6 FR=0 | D values normally use even-odd pairs. Long-integer conversions, LUXC1 and SUXC1 require FR=1 and retain the individual 64-bit FPR view when disabled. |
| Pre-R6 without paired single | PS forms retain wide FPRs, including explicit FCC pairs. |
| R6 with `FP32` | Wide D and L operations are unavailable. S and W forms remain usable. |
| UFR/UNFR or FRE/NFRE aliases | Valid directions and GPR choices retain their selector when the feature is absent from the applicable release. |
| Reserved control selectors, forms removed by the release, invalid PS conditions and odd FR=0 D pairs | The original unsupported or invalid result remains. |

The wide views above describe the bank an operation requires. The instruction retains the supplied profile. For disabled forms, exact replay and inspection work, while checked emission and reconstruction return a profile error. A caller can use the recovered operands with the appropriate enabled profile. The typed `fpr` helper still requires a usable register in the requested profile. Invalid profile combinations, truncated input and delay-slot constraints remain errors.

## Physical fields

Use `varcha_mips::fcsr::effects(&instruction)`, C `va_mips_fcsr_effects`, C++ `instruction::mips_fcsr_effects` or Python `Instruction.mips_fcsr_effects()`. An FP load, store or register move with no FCSR dependencies returns zero masks. Unrelated instructions return `None` or `VA_UNSUPPORTED`. The existing `fp_effects` query reports explicit control register and register-file accesses separately.

`read` is a conservative mask of observable FCSR inputs. `written` names fields assigned on normal completion, even when assigned zero. `conditional` identifies additional potential writes, such as sticky exception flags. Simple preservation of an old field does not add a read. These masks use the physical positions in FCSR even when a transfer uses an alias.

| Field | FCSR bits | Notes |
|---|---|---|
| RM | 1–0 | Current rounding direction |
| Flags | 6–2 | Sticky IEEE flags |
| Enables | 11–7 | IEEE trap enables |
| Cause | 17–12 | Five IEEE classes plus unimplemented operation |
| NAN2008, ABS2008 | 18, 19 | Optional on older implementations, fixed in R6 |
| Implementation | 22–21 | Possible implementation-defined state |
| FCC0 | 23 | Pre-R6 |
| FS | 24 | Flush subnormals |
| FCC1–7 | 25–31 | Pre-R6 |

FCCR exposes the eight condition codes, FEXR exposes Cause and Flags, and FENR exposes Enables, FS and RM. In particular FENR bit 2 maps to FCSR bit 24. A CTC1 write through FEXR can depend on the existing Enables. A write through FENR can depend on the existing Cause. Direct FCSR transfers exclude the reserved bit 20 and R6 excludes all FCC bits. Writes exclude the read-only 2008 configuration and mark optional implementation fields conditional. A control transfer to a register outside these aliases does not change the FCSR masks.

`exceptions` is an upper bound on the arithmetic operation's IEEE classes, in the order Inexact, Underflow, Overflow, Division by zero and Invalid operation from bit 0 upward. Shift left by 2, 7 or 12 to obtain corresponding Flags, Enables or Cause positions. This field excludes Unimplemented Operation and exceptions raised by changing control state. Arithmetic assigns the whole Cause field and may set the relevant sticky flags. An enabled floating-point exception can prevent normal completion. ABS and NEG before R6 can use the older arithmetic interpretation depending on ABS2008. CLASS, PS lane reshuffles and plain moves have no arithmetic flag effects.

`rounding` distinguishes the current rounding mode, four specified directions, implementation-dependent use in RECIP or RSQRT, and operations without a rounding dependency. Exact widening conversions need no rounding input. The field masks conservatively include possible FS and NaN-mode dependencies for arithmetic on floating inputs. A mask can therefore include a field that is fixed by the implementation or irrelevant for particular inputs. The API does not calculate FP values, resolve CPU-specific modes, predict which exceptions occur or model live changes to FR and FRE.

```python
import varcha as v

p = v.Profile.named(v.Target.MIPS, "micromips32")
i = v.decode(p, bytes.fromhex("c4543012"))  # ADD.PS
assert not i.available
assert i.replay() == bytes.fromhex("c4543012")
assert i.mips_fcsr_effects().rounding == v.MipsFpRounding.CURRENT
wide = v.Profile.named(v.Target.MIPS, "micromips32-ps")
assert v.mips_micro_make(i.code, *i.operands, profile=wide).encode() == i.replay()
```

## Evidence

* [MIPS64 Volume I-A revision 6.01, pp. 94–101](https://docs.alexrp.com/mips/mips64_intro_v6_01.pdf#page=94) defines the FCSR fields, aliases, rounding and exception model. [Revision 5.04](https://docs.alexrp.com/mips/mips64_intro_v5_04.pdf#page=81) covers the earlier condition codes. [Volume II-A revision 6.06](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=158) describes CTC1 alias checks and the per-operation exception classes. The [microMIPS64 reference](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=192) supplies the alternate encoding.
* [Field tests](tests/fcsr.rs) exercise 128 control transfers including reserved R6 FCCR, all FCC numbers, paired selectors and 20 corresponding standard and microMIPS arithmetic encodings in both orders. Additional tests cover conditional ABS/NEG, non-arithmetic forms and unavailable branch groups.
* The [standard](README.md#standard-width-inventory) and [microMIPS](MICRO.md) GNU comparisons recover 624 and 704 previously unsupported preset witnesses. They compare independent operand views, replay and rejection of checked encoding and assembly. Existing exclusions still apply.
* The standard FP census covers 147,792 candidates for each of five configurations and finds 53,994 enabled and 5,261 unavailable words in total. The microMIPS FP census covers 131,560 candidates for each of eight configurations and finds 84,240 enabled and 38,066 unavailable words. Every recovered entry has a field query. These are sample counts, with duplicate instructions across profiles. LLVM 23.1.5 checks the enabled subsets documented in the [backend guide](README.md#micromips-floating-point-checks). The assembler checks encodings and operands. The manual supplies the field semantics.

```text
cargo test -p varcha-mips --all-features --test fcsr
cargo test -p varcha-mips --all-features --test fp_inventory --test micro_inventory
cargo test -p varcha-mips --all-features --test fp_inventory --test micro_inventory llvm_integrated_assembler -- --ignored --nocapture
```
