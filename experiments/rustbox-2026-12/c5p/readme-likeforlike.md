### Like-for-like check

[compare](src/bin/compare.rs) prints every word of every stream with Varcha's `format` (the text of `print` and `record+print`) and with fARM64's default formatter (the text of `farm+print`), and counts the texts that are equal as printed, after collapsing runs of spaces, after also writing every `0x` number in decimal, and after also removing the spaces inside braces. The words that still differ are grouped by mnemonic; `--diff` adds LLVM 21.1.8's text as a third opinion.

```sh
target/bench-ni/release/compare /home/claude/projects/varcha-ws/varcha/target/a64-oracle/a64 --diff diff.tsv --top 70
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

The conventions are the same apart from three spellings. fARM64 pads the mnemonic to eight columns (`ldp     x29, x30, [sp], #0x10`). It writes every immediate, offset, shift amount, lane offset and SVE multiplier in hexadecimal with `0x`, including `#0x0`; Varcha writes them in decimal and keeps hexadecimal for logical masks, MOVI masks and addresses, as LLVM does. It writes SME2 vector groups as `{ z0.s, z1.s }`. Branch and literal targets are absolute in both (`b 0x147e90`), register names, arrangements, element indices, predicate qualifiers, extends and shifts are spelled alike, and both choose the same preferred aliases: MOV for ORR and ADD to or from SP, MOV for MOVZ and MOVN, CMP, CMN, TST, NEG and MVN for the zero-register forms, LSL, LSR, ASR, the SXT and UXT extends and the BFI/UBFX family for bitfield moves, ROR for EXTR, CSET, CSETM, CINC, CINV and CNEG, MUL and MNEG, and MOV for SVE DUP, SEL and ORR. After the three normalizations 283,070 of 286,203 texts (98.9%) are equal, every word of the mixed, simd and inv-simd streams and all but 5 to 20 words of the compiler streams.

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
