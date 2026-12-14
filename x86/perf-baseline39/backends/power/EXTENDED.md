# Power decimal, binary quad and control instructions

The `power::extended` catalog uses 156 exact selectors for 106 Book I rows in [Power ISA v3.1C-rc3](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf), revision `99a1cac`. Page references below use the printed numbers. The [inventory](INVENTORY.md#reproducing-the-census) gives the reference digest and the complete row comparison.

| Family | Table E.1 rows | Exact selectors | Register convention |
|---|---:|---:|---|
| Decimal | 54 | 92 | Single FPRs, even/odd FPR pairs and two conversions using a VR |
| BinaryQuad | 39 | 50 | VRs in the upper half of the VSR file |
| Control | 13 | 14 | GPRs, special registers, memory and immediate fields |

The classic profiles use broad ISA groups. They assume the corresponding optional facilities and do not test installed hardware, runtime enable bits, privilege or operating-system support. Later levels include the earlier groups. The catalog excludes VLE.

| Minimum preset | Additions |
|---|---|
| `ppc32` | 88 decimal selectors, SC, TW and TWI |
| `ppc64` | TD and TDI |
| `power8` | BCTAR, BCTARL, CLRBHRB, MFBHRBE and RFEBB |
| `power9` | DTSTSFI, DTSTSFIQ, SCV and 30 binary quad rows |
| `power10` | DCFFIXQQ, DCTFIXQQ, nine further binary quad rows, HASHST, HASHCHK and PNOP |

## Selecting and editing a form

`extended::forms()` enumerates the catalog. `Op::select` accepts exact case-insensitive spellings including Rc, RO, EX and LK suffixes. `Op::from_code` and `Op::of` recover an identity. Each `Op` exposes its code, family, mnemonic, example at the minimum preset and the fixed and per-operand masks in `encoding()`. With the `asm` feature, `assemble` validates the profile, address, operand count, classes and ranges. Checked encoding revalidates edits to decoded instructions.

```rust
use varcha_core::Operand::Reg;
use varcha_power::{extended, FPR, PPC64, POWER10};

let op = extended::Op::select("daddq.").unwrap();
let i = op.assemble(PPC64.with_options(POWER10), 0,
    &[Reg(FPR + 30), Reg(FPR + 4), Reg(FPR + 6)]).unwrap();
let m = extended::info(&i).unwrap();
assert_eq!(m.pair_operands, 7);
assert_eq!((m.fpr_read, m.fpr_written), (0xf0, 3 << 30));
```

`Instruction::effects` carries operand access and CR masks. For available forms, `extended::info` adds potential FPR, VSR, FPSCR and selected special-register accesses. FPR register IDs are 64–95, VR IDs are 96–127. Their aliases occupy VSR mask bits 0–31 and 32–63 respectively. `pair_operands` uses one bit per operand slot. The existing `fp::effects`, `vector::effects` and `integer::effects` expose the corresponding register subsets. Accesses are static. Data-dependent FP exceptions and handler effects require runtime state.

## Floating point details

* Book I p. 187 requires an even register for each decimal pair. An odd pair selector is invalid. The operand widths vary by position. DRRNDQ takes a single FRA, DCTFIXQ writes a single FPR and DCTQPQ reads a single FPR. DCFFIXQQ reads a VR into an FPR pair and DCTFIXQQ does the reverse.
* DQUAI and DQUAIQ take a signed five-bit exponent as their first operand. DTSTSFI and DTSTSFIQ take BF, UIM and FRB. The [diagram on p. 213](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=249) uses all six UIM bits, including bit 10 marked reserved in Table E.1. LLVM independently assembles all 64 values in either byte order.
* Recording decimal operations write CR1. Comparison and test forms select a CR field. Class and group tests clear the GT and SO slots. FPSCR masks include sticky exception inputs, summary dependencies and the applicable DRN or RN rounding mode. The DCTFIX listing on p. 228 omits FR and FI, but Figure 5.37 on p. 229 explicitly sets them. The query tracks both writes. DCTDP and DCFFIXQ leave FR and FI undefined. Conversions to fixed point identify undefined FPRF bits.
* Binary quad fused operations read the old destination. The RO suffix `o` selects round-to-odd independently of RN. On XSRQPI and XSRQPIX the last bit selects EX. On those instructions and XSRQPXP, R=0 with RMC=1 or 2 is reserved under Book I pp. 785 and 806. Such words decode structurally with `available=false`, no assigned effects and no checked encoding.

## Control and placement

* BCTAR and BCTARL read TAR. BO selects any CR bit dependency and the optional CTR decrement. LK writes LR. Book I pp. 36–37 and 42 identify reserved prediction hints. `reserved_hint` reports BH=1 or 2 and the reserved `at` combination on forms that use it. The transfer and its register effects are retained.
* TW, TWI, TD and TDI with TO=0 fall through. Other masks have trap flow. `conditional_trap` distinguishes a possible trap from one covering every signed or every unsigned comparison outcome. It does not evaluate operand values. See Book I pp. 94–95.
* Book I p. 45 and Book III pp. 1084–1087 specify SC and SCV. SC levels above 2 decode as unavailable. SCV takes the full seven-bit level. The SCV count-register save leaves architectural bits 33–36 and 42–47 undefined, reported as `ctr_undefined=0x783f0000`. The masks in `extended::special` cover TAR, LR, CTR, MSR, SRR0, SRR1, EBBRR, BESCR, BHRB and HASHKEYR. A bit represents potential access to at least one field. Book II pp. 1037 and 1041 describe event-based branch and history state.
* HASHST and HASHCHK take a GPR and a 64-bit memory operand with base register 1–31 and an eight-byte aligned displacement from −512 to −8. The split displacement and the invalid zero base follow Book I p. 120.
* PNOP is an eight-byte instruction. Its code is the fixed prefix `0x07000000`. Its masks describe the suffix. Supply a single unsigned 32-bit immediate even for a zero suffix. The formatter prints `pnop`, so retain the operand for lossless edits. Book I p. 132 and Book III pp. 1053 and 1288 exclude branch, system linkage, RFEBB, MTMSR or MTMSRD with L=0, and service processor attention suffixes. These cases are structurally unavailable. Moving the prefix to offset 60 of a 64-byte block fails the prefix placement check.

## Independent checks

Run the catalog, boundary and layout tests from the workspace. The optional assembler pass uses PowerPC-enabled `llc` and `llvm-objcopy` from `LLVM_BIN`. No test executes decoded instructions.

```sh
cargo test --frozen -p varcha-power --all-features --test extended --test extended_inventory
cargo test --frozen -p varcha-power --all-features --test extended_inventory -- --include-ignored --nocapture
```

The test strips register prefixes for LLVM and parenthesizes negative first operands to distinguish them from branch hints. LLVM 23.1.5 reassembled 10,462 samples byte for byte, covering 1,896 PPC32 and 3,335 POWER10 spellings per byte order. This includes all 91 selectors available on PPC32 and 153 of the 156 on POWER10. LLVM lacked BCTAR, BCTARL and PNOP. Their 168 extra samples are internal round trips with separate checks against the ISA diagrams. Dedicated tests cover all 8,192 combinations of BO, BI, BH and LK. The four-profile sweep also checks 936 invalid samples and 54 unavailable ones. Sample counts include repetitions across byte orders.

The [appendix checker](examples/check_power.rs) independently compares the row names, fixed fields and revision gates. The [layout tests](../../crates/disasm/tests/power_layout.rs) cover prefix relocation. The coverage ledger keeps these checks distinct from execution evidence.
