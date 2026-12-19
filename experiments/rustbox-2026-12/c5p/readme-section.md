## Printing round, 14 December 2026

This round compares the two printing jobs like for like, then makes Varcha's A64 printing faster. Every commit reproduces the [oracle](#equality-oracle) digest `3630bebc…` over 5,910,594 cases with 0 differences, so no printed text changed, and from `f2a682b` on the oracle also checks that `format_inst` matches `format` in every decoded case.

### Like-for-like check

[compare](src/bin/compare.rs) prints every word of every stream with Varcha's `format` (the text of `print` and `record+print`) and with fARM64's default formatter (the text of `farm+print`), and counts the texts that are equal as printed, after collapsing runs of spaces, after also writing every `0x` number in decimal, and after also removing the spaces inside braces. The words that still differ are grouped by mnemonic; `--diff` adds LLVM 21.1.8's text as a third opinion.

```sh
target/bench-ni/release/compare target/a64-oracle/a64 --diff diff.tsv --top 70
```

| Stream | Words | Equal as printed | + spaces | + radix | + braces | Differ |
|---|---:|---:|---:|---:|---:|---:|
| backend | 147,934 | 2,725 | 65,036 | 147,929 | 147,929 | 5 |
| isolated | 90,536 | 1,939 | 38,737 | 90,530 | 90,530 | 6 |
| mixed | 454 | 23 | 222 | 454 | 454 | 0 |
| simd | 290 | 6 | 184 | 290 | 290 | 0 |
| sve | 888 | 29 | 654 | 887 | 887 | 1 |
| sme | 260 | 16 | 151 | 218 | 240 | 20 |
| inv-base | 13,098 | 3,495 | 8,997 | 13,081 | 13,081 | 17 |
| inv-simd | 8,647 | 861 | 7,739 | 8,647 | 8,647 | 0 |
| inv-sve | 14,485 | 1,683 | 10,041 | 13,604 | 13,837 | 648 |
| inv-sme | 9,611 | 36 | 545 | 545 | 7,175 | 2,436 |
| All | 286,203 | 10,813 | 132,306 | 276,185 | 283,070 | 3,133 |

The conventions are the same apart from three spellings. fARM64 pads the mnemonic to eight columns (`ldp     x29, x30, [sp], #0x10`). It writes every immediate, offset, shift amount, lane offset and SVE multiplier in hexadecimal with `0x`, including `#0x0`; Varcha writes them in decimal and keeps hexadecimal for logical masks, MOVI masks and addresses, as LLVM does. It writes SME2 vector groups as `{ z0.s, z1.s }`. Branch and literal targets are absolute in both (`b 0x147e90`), register names, arrangements, element indices, predicate qualifiers, extends and shifts are spelled alike, and both choose the same preferred aliases: MOV for ORR and ADD to or from SP, MOV for MOVZ and MOVN, CMP, CMN, TST, NEG and MVN for the zero-register forms, LSL, LSR, ASR, the SXT and UXT extends and the BFI/UBFX family for bitfield moves, ROR for EXTR, CSET, CSETM, CINC, CINV and CNEG, MUL and MNEG, and MOV for SVE DUP. After the three normalizations 283,070 of 286,203 texts (98.9%) are equal, every word of the mixed, simd and inv-simd streams and all but 5 to 20 words of the compiler streams.

The 3,133 words that still differ fall into the groups below. LLVM 21.1.8 agrees with Varcha (ignoring case) on 3,106 of them and with fARM64 on 27.

| Group | Words | Example: Varcha · fARM64 · LLVM |
|---|---:|---|
| SME tile written as a Z register | 2,118 | `fmopa za0.s, p0/m, p1/m, z0.s, z1.s` · `fmopa z0.s, …` · as Varcha |
| SVE structure list of three or four registers | 420 | `st3w {z26.s - z28.s}, …` · `st3w {z26.s, z27.s, z28.s}, …` · as Varcha |
| SME tile slice: tile number dropped, index with `#`, no braces, `xzr` index printed | 185 | `st1w {za0h.s[w14, 0]}, p1, [x15]` · `st1w z0h.s[w14, #0x0], p1, [x15, xzr, lsl #0x2]` · as Varcha |
| The same with MOVA for the MOV alias | 124 | `mov z0.s, p0/m, za3v.s[w12, 0]` · `mova z0.s, p0/m, z3v.s[w12, #0x0]` · as Varcha |
| SVE zero index register printed | 70 | `ldff1sb {z23.h}, p7/z, [x23]` · `…, [x23, xzr]` · as Varcha |
| Predicate arrangement omitted in INCP, DECP and the saturating forms | 54 | `sqdecp z4.s, p9.s` · `sqdecp z4.s, p9` · as Varcha |
| LD1RO offset not scaled | 44 | `ld1row {z21.s}, p1/z, [x10, #-192]` · `…, [x10, #-0x6]` · as Varcha |
| ZA array vector offset with `#` | 24 | `ldr za[w15, 6], [x13, #6, mul vl]` · `ldr za[w15, #0x6], …` · as Varcha |
| SVE FMOV immediate digits | 21 | `fmov z0.s, #1.00000000` · `fmov z0.s, #1.0` · as Varcha |
| LSUI store alias | 12 | `sttset xzr, [sp]` · `ldtset xzr, xzr, [sp]` · as fARM64 |
| COMPACT arrangement | 12 | `compact z17.h, p4, z21.h` · `compact z17.d, p4, z21.d` · as Varcha |
| EXT with an extra operand | 12 | `ext z12.b, {z13.b, z14.b}, #42` · `ext z12.b, {z13.b, z14.b}, z0.b, #0x2a` · as Varcha |
| MOV of a logical immediate | 11 | `mov x9, #0x8000000180000001` · `mov x9, #-0x7ffffffe7fffffff` · `mov x9, #-9223372030412324863` |
| PSEL index with `#` | 9 | `psel p5, p9, p10.h[w14, 4]` · `…[w14, #0x4]` · as Varcha |
| FDOT index | 5 | `fdot z31.h, z31.b, z7.b[7]` · `…z7.b[3]` · as Varcha |
| ADR extend omitted | 4 | `adr z17.d, [z21.d, z22.d, uxtw]` · `adr z17.d, [z21.d, z22.d]` · as Varcha |
| System register or PSTATE field as an encoding | 3 | `mrs x8, tpidr2_el0` · `mrs x8, s3_3_c13_c0_5` · `mrs x8, TPIDR2_EL0` |
| DCPS without `#0` | 3 | `dcps3 #0` · `dcps3` · as fARM64 |
| SVE DUPM without the MOV alias | 1 | `mov z0.s, #0xff` · `dupm z0.s, #0xff` · `mov z0.s, #255` |
| CMPP alias | 1 | `cmpp sp, sp` · `subps xzr, sp, sp` · as fARM64 |

fARM64 therefore prints less in a few places: it names neither system registers nor PSTATE fields (the encoding instead), drops the ZA tile number from tile names and tile slices, omits the predicate arrangement of INCP and DECP, the extend of a vector ADR and the `#0` of DCPS, and leaves the LD1RO offset unscaled. It prints more in others: all registers of a three- or four-register SVE list and the zero index register of first-fault and non-temporal loads. Some of its texts are wrong (the tile names and slices, COMPACT, FDOT, EXT, LD1RO and ADR); those words are in the SVE and SME inventories and in the SME stream. The six compiler streams and the base and SIMD inventories print the same information. Varcha's texts are not changed by this round, and fARM64 counts as a reference as the user ruled.

### Method

The round adds `record+print` to the [jobs](#jobs): `CompactDecoder::decode_inst`, then the new `format_inst` of the 32-byte owned record into a reused `String`. It is the counterpart of `farm+print`, which decodes into fARM64's 104-byte record and formats it. `print` stays as it was: view, 304-byte expansion with effects, `format`.

Windows cannot be measured from rustbox, so each change was checked by the user-mode instructions it executes and its branch misses, counted on a P-core with the `cpu_core` PMU, as in the [C4 rounds](../../c4/README.md). `perf stat -e cpu_core/instructions/u,cpu_core/branch-misses/u` runs one job on one stream pinned to performance core 7, once with one round and once with four; the difference, divided by the words of three rounds, is the count per word. Store-forwarding failures (`cpu_core/ld_blocks.store_forward/u`) were counted the same way and located with `perf record -e cpu_core/ld_blocks.store_forward/upp`; instructions were located with `cpu_core/instructions/upp`. Timings are paired: two builds alternate as A B, B A, A B on performance core 5 at nice −20 through a pinning script that waits for a one-minute load below 80, with five rounds of at least 200,000 words. Ratios are B/A of the medians and the three per-pair ratios. The external CI runner kept the load at 50–76 during the pairs of steps 1 to 5 and at 5–7 later; ratios agreed across those conditions within a few percent. The [profile](src/bin/profile.rs) tool gained an `inst` job, `format_inst` of each word's owned record.

### Changes

Instructions are per word for `record+print`, or for `print` before `format_inst` existed. All builds use `CARGO_INCREMENTAL=0`.

1. **Generic output, plain lines buffered** (`dadd2c6`). Every A64 token went through `Printer::write_str`, its counting sink and the caller's `dyn Write`, which for a `String` checked the capacity and called libc `memmove` for a few bytes; digits went through `str::from_utf8`. The printing functions are now generic over an `Out` trait. `Printer` implements it with the spans, case conversion and resolution it had: a group's text is collected and written as one printer group. `format` renders into `Text`, a 128-byte aligned line with the default options that copies short pieces with two fixed-size moves, writes digits from a two-digit table and calls the destination once; text written before an error is still written. `print` instructions: backend 2,026 → 1,465 (line) → 1,320 (digits), mixed 2,176 → 1,378, SME stream 2,686 → 1,868, base inventory 2,918 → 1,725, SIMD inventory 2,951 → 1,731, SVE inventory 4,435 → 2,840, SME inventory 4,908 → 2,619. Paired `print`, line then digits: backend 0.81 then 0.89, mixed 0.74 then 0.90, simd 0.73 then 0.86, sve 0.78 then 0.92, sme 0.79 then 0.95, base inventory 0.80 then 0.89, SIMD inventory 0.84 then 0.86, SVE inventory 0.83 then 0.91, SME inventory 0.75 then 0.89. Skylake: 30–47% fewer instructions, and the per-token indirect calls and library copies are gone on any x86.
2. **`format_inst`** (`f2a682b`). The new entry point lists an owned record under a profile, which names system registers as for `Inst::to_instruction`. Common layouts fill a record in the caller's frame without returning it; SVE and SME words take the recipe once and render from the form, where the expansion and the text each took it again and the expansion also computed effects. The same commit passes the line to its flush by reference (it moved 150 bytes) and checks short lines in a 32-byte window. `record+print` against `print` of the same build: backend 1,222 against 1,279, Clang SVE2 1,538 against 1,696, Clang SME2 1,600 against 1,836, SVE inventory 2,320 against 2,827, SME inventory 2,012 against 2,582. Paired `print`: 0.94–0.96 on the compiler streams, 0.97–0.98 on the base and SIMD inventories, 1.00 on the SVE and SME inventories.
3. **Common layouts printed from the word** (`42fc558`). [layout.rs](../../../backends/arm/src/print/layout.rs) prints the integer, branch and transfer layouts that the compact reader selects directly (branches, compares and tests, ADR, add and subtract, logical, bitfield, extract, move wide, two- and three-source, conditional select and compare, multiply-add, and the integer and FP loads, stores, pairs and literals) from the word, its address and modifiers, with the same aliases and omitted operands; the logical, bitfield and register-offset printers are shared with the general printer. The general printer reached their text after dozens of mnemonic comparisons for other forms. Backend 1,222 → 708, mixed 1,281 → 753, simd 1,404 → 914, sve 1,538 → 1,124, sme 1,600 → 1,264, base inventory 1,680 → 1,550. Paired: backend and isolated 0.65, mixed 0.57, simd 0.67, sve 0.76, sme 0.82, base inventory 0.93, the other inventories 0.99–1.00. Skylake: 21–42% fewer instructions on the six compiler streams.
4. **SVE and SME text without store-forwarding stalls** (`84928ed`). The fused listings moved the 112-byte recipe form out of its option and collected the operands through `Arg::get` into an array that the text then copied. Each copy read 16-byte pieces of fields that had just been stored in smaller pieces, so the loads waited for the stores to retire. The listings now read the form in place, write each operand through `Arg::write` into its slot and read the operands by reference; the SVE text takes the form ID and operands instead of a record, and its FP immediate comes from the form. Sve 1,124 → 1,061, sme 1,264 → 1,187, SVE inventory 2,328 → 2,050, SME inventory 2,020 → 1,950. Paired: sve 0.86, sme 0.79, SVE inventory 0.84, SME inventory 0.83, the others within 1.5%. Skylake forwards no store to a wider load either, with a similar penalty.
5. **Mnemonic rules gated by encoding group** (`c2006b0`). Each mnemonic-dependent rule of the general printer (hints, barriers, system operations, moves, conditional selects, multiply-adds, table lookups, lane copies, conditional tails, shift and NOT aliases, zero-register and store aliases, prefetch and FP immediates, and the MOPS test of every load and store) applies to one or two top-level encoding groups, which the printer now tests first. `print`: backend 1,278 → 1,245, simd 1,460 → 1,405, SIMD inventory 1,690 → 1,633; `record+print`: SIMD inventory 1,650 → 1,593, base inventory 1,551 → 1,532. Paired: `print` 0.97 on backend, simd, base and SIMD inventories; `record+print` 0.99 backend, 0.98 simd and base inventory, 0.94 SIMD inventory.
6. **FP and SIMD register names as bytes** (`7b64159`). A plain line writes the bank letter, number and arrangement of an FP or SIMD register from a table by view, where five pieces were written after computing the element letter and lane count; a unit test checks the table against the computed spelling. SIMD inventory 1,593 → 1,554, simd 896 → 877, base inventory 1,532 → 1,516; branch misses on the SIMD inventory 4.54 → 3.50. Paired: SIMD inventory 0.86, simd 0.96, base inventory 0.98, SVE and SME inventories 1.01.
7. **Fewer SVE and SME operand calls** (`4689ed9`). Absent arguments no longer call `Arg::write`, SVE vector, predicate and general registers are computed inline, and the SVE text dispatches once on the argument for the operands that print no separator. Sve 1,043 → 969, sme 1,179 → 1,100, SVE inventory 2,044 → 1,729, SME inventory 1,946 → 1,906; branch misses on the SVE inventory 6.69 → 5.62. Paired: sve 0.94, sme 0.95, SVE inventory 0.85; backend +1%, SIMD inventory +2.5%, with unchanged instructions.
8. **Extension records built in place, no dotted split** (`77d65f8`). `format_inst` decoded an extension form through the view's expansion, which returned the 304-byte record through two functions; it now decodes into a record in its own frame. The general printer split every mnemonic at a dot, which only A32 and T32 mnemonics carry. Base inventory 1,517 → 1,395, SIMD inventory 1,555 → 1,465; `print` backend 1,237 → 1,187. Paired: base inventory 0.91 (`print` 0.95), SIMD inventory 0.95, backend 0.98 (`print` 0.97).
9. **Operands read by reference** (`863fdec`). The general printer copied the five operands into locals right after the decoder stored them. Base inventory 1,395 → 1,380, SIMD inventory 1,465 → 1,451; store-forwarding failures on the SIMD inventory 5.35 → 4.89 per word. Paired: base and SIMD inventories 0.98, the others within 0.7%.
10. **Plain Advanced SIMD and scalar FP forms** (`daba17d`). Forms whose text is the mnemonic with register and immediate operands print from the record; the classes and mnemonics the general printer spells otherwise (SXTL and vector MOV aliases, by-element forms, modified immediates, the 64-bit MOVI mask, table lookups, lane copies and FMOV, NOT, conditional selects and compares, compares with zero, trailing shifts) still go to it. SIMD inventory 1,451 → 1,246, simd 850 → 810, sve 947 → 931; base inventory 1,380 → 1,394. Paired: simd 0.95, SIMD inventory 0.94; base and SME inventories 1.02, the base inventory because its Advanced SIMD structure transfers were tested and refused (step 13).
11. **Register names from a table** (`ba69449`). A plain line copies a register name from a table of the 672 A64 register IDs, built in a `const` block from the printer's spellings: general registers, SP, WSP, Z, P and every FP and SIMD view. A unit test compares the table with the printer for every ID below 800. Backend 686 → 670, base inventory 1,394 → 1,352, SIMD inventory 1,246 → 1,149, simd 810 → 754, sve 931 → 893, SVE inventory 1,715 → 1,687; branch misses backend 1.69 → 1.26, base inventory 4.88 → 3.77. Paired: backend 0.89 (`print` 0.91), base inventory 0.87 (`print` 0.88), simd and SIMD inventory 0.93–0.94, sve 0.95, SVE inventory 0.96, sme and SME inventory 0.97.
12. **SVE and SME predicate registers from the table** (`6263001`). SVE Z and P registers with an element size and SME P registers with a suffix are the table name and the suffix. SVE inventory 1,687 → 1,668, SME inventory 1,887 → 1,877; branch misses on the SVE inventory 5.44 → 4.65. Paired: SVE inventory 0.94 (`print` 0.96), the others within 1% except simd `print` and the SIMD inventory, 1.02.
13. **Structure transfers skip the plain vector test** (`26f5754`) and 14. **layout kind tested before the operand array** (`10b5a9c`). Base inventory 1,352 → 1,333, backend 670 → 662, sme 1,056 → 1,048, SVE inventory 1,668 → 1,661. Paired together: 0.96–0.98 on the compiler streams, base and SVE inventories 0.98–0.99, SIMD and SME inventories 1.00.

Equality: `compare` (`6f68fa5`) and the C bindings (`ed2836c`) change no timed code. The deep self-consistency [sweep](src/bin/sweep.rs) of the whole SVE space (bits 28:25 `0010`, 1,073,741,824 cases on the four profiles) and of the SME space (`w & 0x9e000000 == 0x80000000`, 536,870,912 cases) found no difference between the compact and general readers after the `Arg` changes of steps 4 and 7.

### Rejected attempts

* Buffering `format`'s text in a stack line under the shared `Printer`. `print` took 5–14% longer (backend 81.1 → 92.6 ns): the per-token calls stayed and each piece became a copy into the line. The first round rejected the same idea; step 1 bypasses the printer for plain lines instead.
* A `(char, &str)` table for FP register names inside the printer's register function. SIMD inventory 1,593 → 1,606 instructions, simd 896 → 906, base inventory 1,532 → 1,543. Step 6 writes bytes instead.
* The register table for the Z registers of SME vector lists. SME inventory 1,877 → 1,901 instructions. Step 12 keeps it for the predicate registers only.
* SVE and SME operands collected through `Arg::get` with the form read in place and the operands read by reference. About the same instructions as step 4 (sve 1,049 against 1,061, SVE inventory 1,995 against 2,050) but slower: the kept version measured 0.95 on sve, 0.91 on sme, 0.98 on the SVE inventory and 0.89 on the SME inventory against it. Each result came back through a temporary that was read in wide pieces.

### Bindings

`format_inst` is additive and documented. The C ABI mirrors it as `va_x86_inst_format_with` mirrors the x86 packed formatter: `va_arm_inst_format(profile, inst, out, cap, needed)` with the output protocol of `va_format`, C++17 `arm::format` and Python `ArmInst.format(profile)`. Its text equals `va_format` on the record that `va_arm_inst_expand` gives under the same profile. The ABI stays 5 for a pure addition; `check_rust_abi.py` and `check_native_abi.py` (with Clang 21 layouts) agree on 302 functions, 119 records and 919 fields. The C client compares the text with `va_format` of the expansion and checks the capacity, profile and argument errors, the C++17 client lists a record, and a Python test covers a system register, an SVE word and the profile check; both clients pass the 507 parity rows and 512 profile bits, and all 434 Python tests pass. [PARITY.md](../../../bindings/PARITY.md) gains the row.

### Static costs

`varcha-arm` with `format`, release, one codegen unit, Linux ELF object measured with `llvm-size`: code 346,403 → 430,252 bytes, read-only data 87,549 → 95,496. The general printer is now instantiated for the plain line (24,730 bytes) and for `Printer` (31,259; it was 27,575 as `render`). The SVE and SME texts for the line take 9,842 and 6,445 bytes, `format_inst` with the inlined layouts 10,899. Most of the new read-only data is the 672-entry register table.

### rustbox standing

A final paired run of `6d43f0f` (A) against `10b5a9c` (B), pinned to performance core 5 at nice −20, seven rounds of at least 300,000 words, three pairs alternated A B, B A, A B at a load of 5–8. Cells are the median of the three runs' medians in ns per word; ratios are the per-run ranges against the same run's fARM64 or LLVM. [Raw output](results/printing/).

| Stream | `print` `6d43f0f` | `print` | `record+print` | `farm+print` | `llvm` | `print` / `farm+print`, `6d43f0f` | `print` / `farm+print` | `record+print` / `farm+print` | `record+print` / `llvm` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| backend | 80.95 | 47.27 | 28.90 | 51.62 | 186.83 | 1.56–1.58 | 0.91–0.92 | 0.56–0.56 | 0.15–0.16 |
| isolated | 80.64 | 46.97 | 28.77 | 51.18 | 186.38 | 1.57–1.59 | 0.92–0.92 | 0.56–0.56 | 0.15–0.15 |
| mixed | 88.23 | 44.41 | 24.04 | 50.64 | 190.72 | 1.60–1.62 | 0.87–0.88 | 0.47–0.48 | 0.12–0.13 |
| simd | 96.64 | 45.29 | 26.54 | 47.40 | 192.76 | 1.84–1.89 | 0.95–0.99 | 0.56–0.57 | 0.14–0.14 |
| sve | 112.08 | 62.02 | 32.80 | 56.00 | 199.28 | 1.87–1.89 | 1.11–1.12 | 0.59–0.59 | 0.16–0.17 |
| sme | 122.65 | 77.42 | 40.59 | 48.44 | 209.64 | 2.45–2.51 | 1.60–1.62 | 0.84–0.84 | 0.19–0.19 |
| inv-base | 163.17 | 86.97 | 78.19 | 98.47 | 279.48 | 1.59–1.61 | 0.88–0.89 | 0.79–0.80 | 0.28–0.28 |
| inv-simd | 137.63 | 73.47 | 62.51 | 87.04 | 261.09 | 1.57–1.58 | 0.84–0.85 | 0.72–0.72 | 0.24–0.24 |
| inv-sve | 234.01 | 154.83 | 85.33 | 129.72 | 339.22 | 1.78–1.82 | 1.19–1.20 | 0.66–0.66 | 0.25–0.25 |
| inv-sme | 261.31 | 170.11 | 102.61 | 157.72 | 428.89 | 1.64–1.70 | 1.06–1.08 | 0.65–0.65 | 0.24–0.24 |

The fARM64 medians of the two builds differed by up to 9% on the mixed, simd and Clang SVE2 streams (the reference code moves between builds), and by at most 3% elsewhere; each ratio uses its own run. Decoding did not change: the compact view is 0.47–0.95 of `farm` and the owned record 0.47–0.92, as before this round.

| Instructions per word (branch misses) | backend | isolated | mixed | simd | sve | sme | inv-base | inv-simd | inv-sve | inv-sme |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `print`, `6d43f0f` | 2,026 (2.0) | 2,032 (2.0) | 2,176 (1.0) | 2,470 (0.9) | 2,567 (1.3) | 2,686 (0.9) | 2,918 (6.5) | 2,951 (5.0) | 4,435 (8.6) | 4,908 (6.7) |
| `print`, `10b5a9c` | 1,153 (1.3) | 1,154 (1.3) | 1,193 (0.5) | 1,258 (0.4) | 1,487 (0.7) | 1,663 (0.4) | 1,517 (4.0) | 1,421 (3.3) | 2,475 (7.1) | 2,545 (5.7) |
| `record+print`, `10b5a9c` | 662 (1.3) | 664 (1.2) | 681 (0.2) | 747 (0.3) | 881 (0.4) | 1,048 (0.2) | 1,333 (3.8) | 1,147 (3.3) | 1,661 (4.6) | 1,871 (4.9) |
| `farm+print` | 992 (2.7) | 995 (2.6) | 1,009 (2.2) | 1,050 (1.4) | 1,005 (2.6) | 1,106 (1.1) | 1,210 (7.5) | 1,093 (7.2) | 1,536 (10.4) | 2,571 (10.1) |

### Gate C5

The gate row for formatting is now `record+print`, as C4 times the x86 packed-record formatter: like `farm+print` it decodes each word into an owned record and lists that record. `print` stays reported; it also builds the 304-byte record with effects, which fARM64 does not compute.

* **rustbox**: decoding is below fARM64 on all ten streams (0.47–0.95) and `record+print` is below fARM64's decoding and printing on all ten, 0.47–0.84, with the Clang SME2 stream closest; it is 0.12–0.28 of LLVM. Capstone, not rerun, printed at 700–1,004 ns in the first round. C5 passes on this host. `print` is below fARM64 on six streams (0.84–0.99) and above it on the Clang SVE2 and SME2 streams and the SVE and SME inventories (1.06–1.62).
* **Windows** (i5-9600KF): not measured; it needs a run with `record+print`. Varcha executes fewer instructions than fARM64 on seven streams (0.67–0.95 of its count), and 5–10% more on the base, SIMD and SVE inventories, where it mispredicts about half as many branches (3.3–4.6 against 7.2–10.4 per word). Skylake retires fewer instructions per cycle than Lion Cove, so those three streams carry the smallest margin there.

C5 stays Partial in [STATUS.md](../../../STATUS.md) until Windows is measured; this round does not edit it.
