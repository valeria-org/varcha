# Classic Power ISA inventory

The [independent checker](examples/check_power.rs) reads all 1,184 rows of Table E.1 in the [OpenPOWER ISA v3.1C-rc3 PDF](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=1364), revision `99a1cac`, dated 2023-06-22. This includes all 64 prefixed rows. Book I contributes 1,118 rows, Books II and III contribute 27 and 37, and two SPR transfers carry both Book I and III markings.

## Reading the numbers

Each cell counts distinct table rows with at least one matching available instruction. The denominator for **every** cell is the same entire 1,184-row edition. Older profiles intentionally omit newer and optional facilities. The numbers measure reach across this edition, including privileged instructions, rather than conformance to a processor's mandatory subset. The profiles are grouped by ISA level and address width. VLE, embedded Book E extensions, SPE, vendor spaces, aliases and older forms absent from E.1 have no weight in this table.

| Classic preset | Big-endian | Little-endian | Prefixed rows in either order |
|---|---:|---:|---:|
| ppc32 | 298 | 292 | 0 |
| ppc32-vmx | 454 | 448 | 0 |
| ppc64 | 357 | 351 | 0 |
| ppc64-vsx | 649 | 643 | 0 |
| power8 | 754 | 748 | 0 |
| power9 | 943 | 937 | 0 |
| power10 | 1,184 | 1,178 | 64 |

For each row, the checker reads both the binary diagram and the mnemonic. It tries up to 14 fixed register and immediate samples on the variable positions, keeps reserved positions clear and uses zero variable prefix fields. The text normalization handles bracketed alternatives and width names for CMPI and CMPLI. A witness must decode at IP zero with the right length, byte span, available status and base mnemonic. With encoding enabled it must reproduce the input exactly. Multiple variants within one row count once. For example, support for an SPR selector does not establish support for all SPRs. A missing witness can mean an unavailable facility, an unimplemented encoding or an unsampled operand constraint. This test makes no execution or privilege claim.

POWER10 BE has a witness for each row in Books I, II and III, including the two shared rows and all 64 prefixed rows. The [extended catalog](EXTENDED.md) checks fixed masks and revision gates separately for 106 decimal, binary quad and control rows. The [system catalog](SYSTEM.md) checks 11 Book II rows, 29 Book III rows and both shared SPR transfers. Its optional Table 5.1 comparison covers 124 numeric selectors and all 227 assigned directions.

All seven LE presets omit precisely six otherwise matched rows. Book I explicitly excludes little-endian operation for [LMW and STMW on p. 68](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=104), [LSWI and LSWX on p. 70](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=106) and [STSWI and STSWX on p. 71](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=107). For the two indexed string forms the alignment-handler rule depends on a nonzero XER count. This runtime qualification does not make the forms supported in LE mode. [The LE tests](tests/system.rs) check all 42 profile/form combinations for decode and checked encoding. The optional TSV retains the six rows in the denominator.

## Reproducing the census

The PDF has SHA-256 `56372d23ece7e9e2c1b381a639443982a3e16e38109df1c141d655b779b61fdb`. Keep it outside the checkout. The following extraction uses pypdf 6.20.0 in a separate reference environment. Its zero-based slice includes the Table F.1 heading as an end marker. The Rust checker reads plain UTF-8 and has no PDF dependency.

```python
from pathlib import Path
from pypdf import PdfReader

pdf = PdfReader("OPF_PowerISA_v3.1C.pdf")
text = "\n".join(p.extract_text() for p in pdf.pages[1363:1396])
Path("appendix.txt").write_text(text, encoding="utf-8")
spr = "\n".join(p.extract_text() for p in pdf.pages[1136:1140])
Path("spr.txt").write_text(spr, encoding="utf-8")
```

From the workspace root, supply the location of that text.

```sh
cargo run --frozen -p varcha-power --all-features --example check_power -- appendix.txt --spr spr.txt --details > power.tsv
cargo test --frozen -p varcha-power --all-features --test alu --test alu_inventory
cargo test --frozen -p varcha --features power,layout --test power_layout
```

The TSV witness column uses architectural word order for both byte orders. Summary counts go to stderr. Omitting `--spr spr.txt` skips the separate Table 5.1 check. With `LLVM_BIN` pointing to PowerPC-capable `llc` and `llvm-objcopy`, run the additional independent comparison.

```sh
cargo test --frozen -p varcha-power --all-features --test alu_inventory -- --include-ignored --nocapture
```

## Disjoint accounting

The [checker](examples/check_power.rs) assigns each matched table row to exactly one column. The counts below are big-endian results. Little-endian removes six rows from the integer column only. Columns use the following order in the checker output.

| Preset | Integer incl. ALU | Classic | Scalar prefixes | Scalar FP | Vector | MMA | Extended | System |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ppc32 | 123 | 24 | 0 | 86 | 0 | 0 | 53 | 12 |
| ppc32-vmx | 123 | 24 | 0 | 86 | 156 | 0 | 53 | 12 |
| ppc64 | 164 | 29 | 0 | 86 | 0 | 0 | 55 | 23 |
| ppc64-vsx | 164 | 29 | 0 | 86 | 292 | 0 | 55 | 23 |
| power8 | 166 | 29 | 0 | 86 | 386 | 0 | 59 | 28 |
| power9 | 187 | 29 | 0 | 86 | 509 | 0 | 92 | 40 |
| power10 | 199 | 29 | 17 | 86 | 644 | 61 | 106 | 42 |

The unprefixed integer and classic columns together have an edition denominator of 228. PPC32 matches 147 BE and 141 LE, PPC64 matches 193 and 187, POWER8 matches 195 and 189, POWER9 matches 216 and 210, and POWER10 matches 228 and 222. These two columns include instruction synchronization. BCTAR[L] belongs to the extended column and SPR transfers belong to system. The first column combines the earlier 111-row integer and 110-row ALU scopes, removes their 20 common rows and assigns PLQ and PSTQ to scalar prefixes. The scalar FP column excludes PLFS, PLFD, PSTFS and PSTFD. Decimal and binary quad forms stay in extended even where FP queries expose aliased registers.

The complete prefixed denominator is 64 diagrams. The 17 scalar rows give 34 choices of R, and the 17 vector rows give 25 selectors with eight R-bit alternatives. The other rows are the 29 masked MMA operations and PNOP. `check_power` verifies these **89 distinct IDs** in both byte orders. For each it checks the prefix and suffix together, truncation after four through seven bytes, rejection on POWER9 and the 64-byte crossing rule. With all features it also rebuilds the decoded operands using the typed catalog, checks emitted bytes and moves the instruction from IP 0 to 64, retaining the target and effects. Nonpreferred operand combinations, arbitrary PNOP payloads and platform runtime facilities require their own checks.

## Classic scalar selection

[The classic catalog](src/classic.rs) covers 29 unprefixed rows selected from E.1 by primary opcode and the BCLR, BCCTR and ISYNC subgroups, plus the 17 scalar prefixes. The unprefixed part includes CMPI and CMPLI, all four AA/LK combinations of B and BC, both link choices through LR and CTR, ISYNC, the three word rotates with and without recording, 14 D-form and five DS-form integer transfers. PPC32 has 24 rows and 35 IDs. Selecting 64-bit comparisons and the five DS-form transfers gives 42 IDs. POWER10 adds 34 more. The optional checker compares all 76 fixed values and masks against the original diagrams. The selector ID is the original instruction code and has no separate alias ID.

```rust
use varcha_core::Operand::{Imm, Target};
use varcha_power::{PPC32, classic};

let bcl = classic::Op::select("bcl", false).unwrap();
let i = bcl.assemble(PPC32, 0xffff_fffc, &[Imm(11), Imm(31), Target(8)]).unwrap();
let branch = classic::branch_info(&i).unwrap();
assert_eq!(branch.link_address, Some(0));
assert_eq!((branch.cr_set, branch.ctr_zero), (Some(true), Some(true)));
```

With the `asm` feature, `Op::assemble` checks the profile, placement, operand kinds and ranges before returning an instruction. Select the base spelling with the exact Rc, AA and LK suffixes. The second argument to `Op::select` is true only for the R=1 prefix. Relative branches still use false. PADDI takes a GPR destination, an RA register and either a signed 34-bit value or an absolute target. With R=1 use RA zero. A PC-relative transfer takes `Memory { base: PC, target: Some(address), width, ..Default::default() }`. The target is relative to the prefix address. PLQ and PSTQ require an even register with the second register implicit. PLQ rejects RTp=RA even when both are zero. When an edit changes derived flags such as zero base or CTR access, use the builder again to recompute them.

`classic::branch_info` covers the five branch address sources, including BCTAR[L] built by the extended catalog. It distinguishes a missing CR/CTR test from testing for false, retains the direction hint separately from BH, and reports the LR address even when a conditional branch falls through. The returned address wraps in the selected address width. [Book I Figures 2.5–2.7](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=72) specify that nonzero z bits are ignored. The reserved direction and target hints remain visible without suppressing a transfer. BCCTR with decrement and test is invalid. Under [Book III §11.5.1](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=1307), the return classification requires BCLR with BH=0 and LK=0. Other unconditional nonlinking transfers through LR are indirect. The separate return hint also covers a conditional return. No register values or prediction outcomes are inferred.

The [independent assembly comparison](tests/classic_inventory.rs) uses LLVM 23.1.5 through `llc` and `llvm-objcopy`. It reassembles **91,982** examples, 22,737 PPC32 and 23,254 POWER10 per byte order. It feeds base spellings with numeric register indices and converts displayed absolute targets to signed fields at IP zero. Coverage includes all BO/BI combinations, register-branch hints, mask endpoints, Rc, compare widths, update forms and signed displacement boundaries. The test also rejects 18,970 invalid combinations, 4,140 PPC32 and 5,345 POWER10 per order. LLVM does not recognize PLQ/PSTQ. The remaining 2,124 valid comparisons check their split displacement, register fields and constraints against [Book I pp. 63–64](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=99). [Layout tests](../../crates/disasm/tests/power_layout.rs) bind external labels for all 17 relative scalar prefix forms and eight direct branches in both byte orders. [Python tests](../../bindings/python/tests/test_power_classic.py) round-trip the 76 selectors and check edited prediction, relocation and register masks.

```sh
cargo test --frozen -p varcha-power --all-features --test classic --test classic_inventory -- --include-ignored --nocapture
cargo test --frozen -p varcha --features power,layout --test power_layout -- --include-ignored
```

## Fixed-point arithmetic and bit operations

The [Rust catalog](src/integer/alu.rs) covers 110 of those E.1 rows. Splitting the 70 optional Rc choices produces 180 identities. The earlier [integer comparison](examples/check_integer.rs) overlaps this set on 20 count, shift, extension and bit-operation rows. Count the joint inventory by distinct table row. The wider arithmetic coverage adds 29 rows on PPC32, 40 on PPC64 and POWER8, 50 on POWER9 and 53 on POWER10.

The checker compares all 180 fixed values and masks with E.1 and tests their revision gates on PPC64 and POWER8 through POWER10. PPC32 recognizes 117 identities. A profile containing a POWER generation is always 64-bit. The base presets cover selected encodings through v2.06, including extended division, parity and packed decimal operations. POWER9 adds ADDPCIS, ADDEX, DARN, fused integer multiply-add, modulo and related v3.0/3.0B additions. POWER10 adds CFUGED, PDEPD and PEXTD, alongside the existing v3.1 bit operations.

Use `integer::alu::forms()` to enumerate the selectors, `Op::example()` for an editable example on the first supporting preset, and `Op::select` for the base name, including any OE suffix and Rc dot. `Op::from_code` accepts exact fixed-bit IDs. With the asm feature, `assemble` checks the mode, fields and argument classes using the same codec as decoding and edits.

```rust
use varcha_core::Operand::Reg;
use varcha_power::{PPC64, POWER9, integer::alu};

let p = PPC64.with_options(POWER9);
let op = alu::Op::select("subfzeo.").unwrap();
let i = op.assemble(p, 0, &[Reg(9), Reg(20)]).unwrap();
let state = alu::info(&i).unwrap();
assert_eq!(state.xer_read, alu::SO | alu::CA);
assert!(state.record && state.overflow_enabled);
```

The [field sweep](tests/alu_inventory.rs) exercises 13,460 valid samples across PPC32 and POWER10 in both byte orders. LLVM 23.1.5 independently reassembles 13,352 base spellings after converting register names to numeric operands. The 108 parity cases are internal round trips with fixed fields checked against E.1. This LLVM build lacks PRTYW and PRTYD. Their RA,RS order also agrees with GNU binutils `3e4ea664e87c`, `opcodes/ppc-opc.c`, entries X(31,154) and X(31,186). Fourteen further samples exercise reserved selectors. ADDEX with CY 1–3 and DARN with L=3 remain structurally visible and unavailable, with no assigned ALU effects. A permissive assembler can encode those fields. Book I pp. 78 and 84 reserve them, so the checked encoder refuses them.

### Effects and addresses

* `integer::effects` supplies GPR masks. `alu::info` adds low-word XER read and write masks, whether OE is set and whether CR0 is recorded. Bit 31 is SO, 30 is OV and 29 is CA. POWER9 and POWER10 also expose OV32 at bit 19 and CA32 at bit 18. The revision distinction follows the [POWER9 Processor User’s Manual v2.1, p. 54](https://wiki.raptorcs.com/w/images/c/ce/POWER9_um_OpenPOWER_v21_10OCT2019_pub.pdf#page=54). See ISA Book I §§3.3.8–9 for status semantics.
* An overflow-enabled operation reads the previous sticky SO and writes SO and OV. Carry chains read CA. ADDEX uses OV as an alternate carry and leaves SO alone. The masks represent possible dependencies and writes, including the SO input to CR0.
* In 64-bit mode the architectural upper word of a word divide, modulo or high multiply result is undefined. `result_undefined` reports that mask. Where Rc is supported, CR0 LT, GT and EQ are then undefined. `may_be_undefined` separately marks data-dependent results such as division by zero or a non-decimal digit in CBCDTD. It does not evaluate the operands or predict CPU-specific values. See Book I pp. 79–90 and 117.
* ADDPCIS operand 1 is the absolute address produced by adding the signed 16-bit DX field shifted left 16 to the next instruction address. The base spelling prints that field, and a zero field can print as LNIA. Moving the instruction keeps the computed address fixed unless an explicit layout reference rebinds it. The encoder checks low-bit congruence and signed range before writing. The [layout tests](../../crates/disasm/tests/power_layout.rs) include a destination that coincides with the next source instruction.

The [C and C++17 guide](../../bindings/README.md#power-fixed-point-arithmetic) and [Python guide](../../bindings/python/README.md#power-fixed-point-arithmetic) cover the corresponding APIs.
