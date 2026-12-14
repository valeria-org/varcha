# Fuzzing results

Recorded campaign of 14 December 2026, run with `fuzz/campaign.sh 10 8 20261214`. x86-64 ran for 10 minutes per generator, and x86-32, x86-16 and A64 for 8 minutes per generator. Each run used two worker threads on a shared six-core Intel Core i5-9600KF under Windows 11. The toolchain was rustc 1.100.1 with iced-x86 1.22.0, yaxpeax-x86 2.2.1 and LLVM 21.1.0 (`LLVM-C.dll` and `llvm-mc.exe`). The harness source is commit d86dbbc, with the campaign flags `--asm-batch 30000 --stream-every 8` added in the next commit. Per-run summaries with every counter are in [campaign/](campaign/). See [README.md](README.md) for the checks and categories.

CPU time is measured, not wall time multiplied by threads. It is the sum of worker-thread time (`GetThreadTimes`) and the llvm-mc child processes (`GetProcessTimes`). Time spent waiting for llvm-mc to start is not counted.

## XED campaign (x86)

Run on 14 December 2026 with `fuzz/campaign-xed.sh 10 8 20261216` and the harness of commit `c0a3a18`. XED was enabled in every x86 mode, with 10 minutes per x86-64 generator and 8 minutes per x86-32 and x86-16 generator and two worker threads each. The oracle is Intel XED v2026.11.29, the kit built from source for the [XED inventory](../backends/x86/XED-INVENTORY.md) (`target/wip-x86scope27/xed/obj/wkit/bin/xed.dll`), configured as described in [README.md](README.md#checks). All checks of the earlier campaigns also ran, including the llvm-mc listing round trips (`--asm-batch 30000 --stream-every 8`). The runs were pinned with `start /affinity 0x05` to cores 0 and 2 at normal priority. Other jobs held cores 1, 3 and 4, and one below-normal job with affinity 0x31 also used core 0. The toolchain was rustc 1.100.1 with iced-x86 1.22.0, yaxpeax-x86 2.2.1 and LLVM 21.1.0. Summaries are in [campaign/xed/](campaign/xed/).

"XED agreements" counts inputs where XED's verdict equals Varcha's, including both rejecting. "Instruction level" counts inputs that both accept with the same length, whose availability, identity and operands were compared. "Operands reviewed" counts the instruction-level inputs whose operands differ only by reviewed conventions.

| Mode | Generator | Inputs | XED agreements | XED classified differences | Instruction level | Operands equal | Operands reviewed | CPU-hours | Unexplained: product finding | Unexplained: other |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | random | 4,001,024 | 3,638,584 | 362,439 | 3,394,231 | 3,118,552 | 275,679 | 0.179 | 1 | 0 |
| 64 | structured | 6,508,992 | 6,041,530 | 467,365 | 2,082,356 | 1,940,963 | 141,393 | 0.180 | 97 | 0 |
| 64 | corpus | 2,733,248 | 2,579,964 | 153,284 | 2,541,251 | 2,486,702 | 54,549 | 0.166 | 0 | 0 |
| 32 | random | 5,095,424 | 5,027,910 | 67,514 | 4,796,511 | 4,448,512 | 347,999 | 0.202 | 0 | 0 |
| 32 | structured | 2,739,008 | 2,542,410 | 196,598 | 1,075,732 | 1,022,125 | 53,607 | 0.090 | 0 | 0 |
| 32 | corpus | 2,837,056 | 2,749,205 | 87,851 | 2,730,579 | 2,689,730 | 40,849 | 0.117 | 0 | 0 |
| 16 | random | 3,097,280 | 3,055,486 | 41,794 | 2,941,912 | 2,742,876 | 199,036 | 0.132 | 0 | 0 |
| 16 | structured | 909,184 | 843,575 | 65,609 | 357,121 | 339,093 | 18,028 | 0.077 | 0 | 0 |
| 16 | corpus | 878,656 | 851,395 | 27,261 | 845,682 | 833,652 | 12,030 | 0.088 | 0 | 0 |
| **Total** | | **28,799,872** | **27,330,059** | **1,469,715** | **20,765,375** | **19,622,205** | **1,143,170** | **1.23** | **98** | **0** |

Every XED difference other than the product finding below fell into a reviewed category. Every instruction-level comparison passed. Availability and normalized identity matched, and the operands were equal or explained by a ledger row of [DIFFERENCES.psv](../backends/x86/DIFFERENCES.psv) or a fuzzer category in [README.md](README.md#xed). No panic, API inconsistency, encoding failure or stream failure occurred. All 40,932,150 Intel and AT&T listing round trips held, 32,456,830 of them byte-identical. The campaign checked 3,600,220 stream sequences at 65,325,230 split points.

### Product finding: PAUSE with REX2 (x86-64)

`F3 D5 00 90` returns `Unsupported`. XED v2026.11.29 decodes PAUSE for every REX2 payload: its pattern (`xed-isa.txt`) has the comment "Ignores REX completely". LLVM 21 decodes PAUSE when REX2.B3 and B4 are clear and XCHG otherwise. Varcha reads `F3 REX 90` as PAUSE, including REX.B, and the comment in backends/x86/src/read.rs says PAUSE ignores REX. With REX2 the reader returns `Unsupported`, and OPINFO.md and SCALAR-SELECT.md record this choice without an architectural reference. All 98 unexplained cases are this encoding with other redundant prefixes. Expected: decode PAUSE with an ignored REX2 payload, as for REX, or document the APX rule that makes the combination invalid and classify it here. The minimal reproducer is [x86-64-diff_xed-…-f3d50090](regressions/x86-64-diff_xed-Some_Unsupported__reject_len4-f3d50090.repro). The nine other `x86-64-diff_xed-Some_Unsupported_*` files are the same finding with redundant prefixes. The finding is [fixed](#pause-with-rex2-fixed), and the files were removed.

### XED votes on the other oracles' majority categories

For the majority categories of iced, LLVM and yaxpeax (two decoders against one), XED's verdict on the same input sided with Varcha 260,439 times. It sided with the dissenting oracle 10,233 times and with neither 71 times. Each of those 10,304 inputs is also a `diff.xed` difference in a reviewed XED category. Most are the Cyrix dialect decodings (9,290, `xed-rejects.iced-dialect-option-agrees`). The rest are mainly PadLock and Zhaoxin selectors that iced decodes and XED's patterns do not cover. One new LLVM difference from the triage runs, `llvm-only-accepts.xed-agrees`, depends on XED's vote. The XED campaign did not reach it.

### Category counts

Counters summed over the three generators. Category names are explained in [README.md](README.md#xed).

| Counter | x86-64 | x86-32 | x86-16 |
|---|---:|---:|---:|
| `FAIL.diff.xed` | 98 |  |  |
| `agree.xed` | 12,260,078 | 10,319,525 | 4,750,456 |
| `diff.xed.structural.i64-opcode` | 440,457 |  |  |
| `diff.xed.structural.iced-nic-length` | 309,947 | 233,621 | 82,089 |
| `diff.xed.structural.invalid-lock` | 55,568 | 5,480 | 1,895 |
| `diff.xed.structural.reserved-encoding` | 54,528 | 46,133 | 25,235 |
| `diff.xed.structural.unavailable` | 120,033 | 59,564 | 23,010 |
| `diff.xed.xed-accepts-rex2-vendor-opcode` | 1,091 |  |  |
| `diff.xed.xed-ignores-prefix-on-rdpru` | 5 | 2 | 1 |
| `diff.xed.xed-lacks-invlpgb-a16` |  | 1 | 1 |
| `diff.xed.xed-lacks-withdrawn-amx` | 5 |  |  |
| `diff.xed.xed-lacks-zhaoxin-selector` | 96 | 54 | 26 |
| `diff.xed.xed-padlock-exact-selector` | 229 | 168 | 57 |
| `diff.xed.xed-rejects.iced-dialect-option-agrees` |  | 6,940 | 2,350 |
| `diff.xed.xed-rex2-udb` | 1,129 |  |  |
| `xed-vote.llvm.llvm-length.iced-agrees.neither` |  | 69 | 2 |
| `xed-vote.llvm.llvm-length.iced-agrees.varcha` |  | 463 | 58 |
| `xed-vote.llvm.llvm-only-accepts.varcha` | 3,306 | 6,345 | 2,239 |
| `xed-vote.llvm.llvm-rejects.iced-agrees.llvm` | 318 | 221 | 83 |
| `xed-vote.llvm.llvm-rejects.iced-agrees.varcha` | 56,225 | 55,198 | 28,556 |
| `xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm` |  | 6,940 | 2,350 |
| `xed-vote.yaxpeax.yaxpeax-only-accepts.varcha` | 554 |  |  |
| `xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha` | 107,495 |  |  |
| `xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax` | 321 |  |  |
| `xed.available.comx-reserved-ll` | 1 |  |  |
| `xed.available.rmpquery-legacy-mode` |  | 1 | 1 |
| `xed.available.same` | 8,017,837 | 8,602,821 | 4,144,714 |
| `xed.identity.rmpquery-amd-assignment` | 2 | 1 | 1 |
| `xed.identity.same` | 8,017,836 | 8,602,821 | 4,144,714 |
| `xed.operands.address-only-memory` | 214 | 116 | 45 |
| `xed.operands.agen-segment` | 12,829 | 5,877 | 2,032 |
| `xed.operands.equal` | 7,546,217 | 8,160,367 | 3,915,621 |
| `xed.operands.gpr32-ignored-w` | 1,598 |  |  |
| `xed.operands.is4-immediate` | 90 | 34 | 7 |
| `xed.operands.lsl-source-width` | 479 |  |  |
| `xed.operands.masked-store-destination` | 1,536 | 762 | 239 |
| `xed.operands.reserved-nop-fields` | 9,227 | 5,031 | 1,721 |
| `xed.operands.segment-source-width` | 4,234 | 3,742 | 26 |
| `xed.operands.selector-register-width` | 1,051 | 23,685 | 112 |
| `xed.operands.string-accumulator` | 195,470 | 164,615 | 88,616 |
| `xed.operands.string-io-port` | 101,968 | 100,263 | 55,991 |
| `xed.operands.system-implicit-registers` | 144 | 48 | 13 |
| `xed.operands.ud-operand-width` | 2,369 | 347 | 1,133 |
| `xed.operands.x87-implicit-st0` | 114,585 | 113,408 | 65,413 |
| `xed.operands.xed-padlock-segment-operand` |  | 2 | 1 |
| `xed.operands.xed-register-block` | 43 | 6 | 3 |
| `xed.operands.xed-register-outside-64-bit` |  | 15 |  |
| `xed.operands.xed-segment-operand` |  | 23 | 6 |
| `xed.operands.xed-writemask-operand` | 2 |  |  |
| `xed.operands.xlat-table` | 25,782 | 24,481 | 13,736 |
| `xed.profile.force-reserved-nop` | 24,630 | 12,693 | 4,272 |
| `xed.profile.no-sev-es` | 25 | 17 | 7 |

### Triage before the campaign

Three exploratory rounds, with XED and without listing round trips, checked 28.4 million x86 inputs in 0.52 CPU-hours (seed 7 for 30 seconds and seed 11 for 90 seconds per configuration, pinned to the same cores). The first round left 8,506 unexplained differences in nine kinds. Its review gave the XED configuration (MPX and PPRO_UD0_SHORT removed from chip ALL), the form-based profiles for reserved NOPs and VMMCALL taken from the static comparison, and the REX2 ModRM position for 0F 1F in the identity rules. It also gave the reviewed XED categories for PadLock selectors, Zhaoxin operations, REX2 vendor opcodes, REX2 UDB, INVLPGB with 16-bit addressing, iced dialect decodings, COMX L'L, RMPQUERY and XED's PadLock and register-name listings. The second round (same seed) left 8: seven PAUSE with REX2 and one 32-bit INVLPGB with `addr16`, for which the variant now removes 67. The third round (seed 11) left 45: 39 PAUSE with REX2, one withdrawn AMX-TRANSPOSE operation (`xed-lacks-withdrawn-amx`), two 66 RDPRU (`xed-ignores-prefix-on-rdpru`, generalized from F2) and three LLVM differences. LLVM read `F2 66 F3 D5 A3 78 …` as INSERTQ, ignoring the conflicting mandatory prefixes. The earlier campaigns' categories did not cover this. Varcha and XED reject it (`llvm-only-accepts.xed-agrees`). No other kind recurred.

### Confirmation runs

The campaign harness then ran each x86 mode's structured generator, which produced all findings, with seed 20261217 for 180 seconds and two threads, plus 120 seconds of mixed A64 inputs. The A64 run shows that the XED changes left the A64 path intact. The x86-32 run found one new instruction-level difference, `8F A8 00 B6 3C A7 00` (VPMADCSWD). Its SIB.index is 100, which means no index outside 64-bit mode, and XED applied the inverted XOP.X bit and named R12D as the index. This is the cause already reviewed as `xed.operands.xed-register-outside-64-bit`, and commit `d1d5f2c` extends that category to the no-index encoding. Its reproducer replays as passing with the final harness. The final harness then repeated the three x86 runs with seed 20261218. Summaries are in [campaign/xed/confirm/](campaign/xed/confirm/) and [campaign/xed/confirm-final/](campaign/xed/confirm-final/).

| Harness | Family | Mode | Generator | Inputs | CPU-hours | Unexplained | Of which PAUSE with REX2 |
|---|---|---|---|---:|---:|---:|---:|
| `c0a3a18` | x86 | 64 | structured | 1,458,880 | 0.041 | 23 | 23 |
| `c0a3a18` | x86 | 32 | structured | 2,101,568 | 0.063 | 1 | 0 |
| `c0a3a18` | x86 | 16 | structured | 378,112 | 0.030 | 0 | 0 |
| `c0a3a18` | A64 | 64 | mix | 2,686,592 | 0.051 | 0 | 0 |
| `d1d5f2c` | x86 | 64 | structured | 2,085,312 | 0.055 | 30 | 30 |
| `d1d5f2c` | x86 | 32 | structured | 1,728,768 | 0.053 | 0 | 0 |
| `d1d5f2c` | x86 | 16 | structured | 711,744 | 0.057 | 0 | 0 |
| **Total** | | | | **11,150,976** | **0.35** | **54** | **53** |

With the final harness, `replay` reports the 74 earlier reproducers in `regressions/` as passing and the 10 PAUSE reproducers as open. Across all recorded campaigns and confirmation runs, the fuzzer has now checked about 212 million inputs in 6.0 CPU-hours. The only unexplained difference left was the PAUSE finding, fixed below.

### PAUSE with REX2 fixed

Commit `17f9d03` fixes the product finding. The reader decodes `F3 REX2 90` as PAUSE for every payload, as XED does, with the REX2 form ID 0x106390, the PAUSE ID with the REX2 bit. The form requires APX_F, and checked encoding emits `F3 D5 00 90`. The APX REX2 restrictions cited in the backend reserve map 0 rows 4, 7, A and E, the prefixes, 0F, 62, C4, C5 and D5 and map 1 rows 3, 8 and 0F. None of them mentions F3 90 or PAUSE, so XED's pattern, which has no REX2 condition, is the reference ([the rule](../backends/x86/README.md#legacy-selections-and-branches)). Under `NO_PAUSE`, REX2.B3 and B4 select the XCHG register as REX.B does. LLVM 21 still reads `F3 REX2 90` with B3 or B4 set as XCHG, as it reads `F3 41 90`. It agrees on the length, which is all the fuzzer compares for LLVM. With the harness at that commit, `replay` reports all 84 reproducers as passing, the 10 PAUSE files included, and the PAUSE files were removed from `regressions/`.

The confirmation runs repeated the campaign configuration for x86-64 random and structured inputs: XED enabled, two worker threads, `--asm-batch 30000 --stream-every 8`, 8 minutes per generator, pinned with `start "" /b /wait /affinity 0x05` to cores 0 and 2 at normal priority. Summaries are in [campaign/xed/confirm-pause/](campaign/xed/confirm-pause/).

| Harness | Seed | Generator | Inputs | XED agreements | XED classified differences | Instruction level | Operands equal | CPU-hours | Unexplained |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `17f9d03` | 20261219 | random | 5,666,944 | 5,152,412 | 514,532 | 4,806,942 | 4,416,652 | 0.224 | 0 |
| `17f9d03` | 20261219 | structured | 8,906,496 | 8,267,350 | 639,146 | 2,852,650 | 2,658,368 | 0.220 | 2 |
| `54a5846` | 20261220 | random | 5,730,240 | 5,209,939 | 520,301 | 4,860,574 | 4,467,115 | 0.226 | 0 |
| `54a5846` | 20261220 | structured | 9,563,584 | 8,873,974 | 689,610 | 3,059,779 | 2,851,099 | 0.231 | 3 |
| `021abc3` | 20261221 | random | 5,683,968 | 5,168,131 | 515,837 | 4,819,254 | 4,428,554 | 0.227 | 0 |
| `021abc3` | 20261221 | structured | 9,438,528 | 8,760,137 | 678,391 | 3,021,429 | 2,815,078 | 0.231 | 0 |
| **Total** | | | **44,989,760** | **41,431,943** | **3,557,817** | **23,420,628** | **21,636,866** | **1.36** | **5** |

The final harness left no unexplained difference. No run had a PAUSE difference, an XED failure, a panic, an API inconsistency, an encoding failure or a stream failure. Earlier structured runs had produced 23 to 97 PAUSE cases each. The unexplained cases were two harness gaps, both fixed in the classifier and covered by the final round:

* **WRMSRNS with an immediate address (seed 20261219).** `36 C4 C7 7A F6 C2 00 00 00 00` is WRMSRNS in VEX map 7 (MSR_IMM). XED and LLVM read Varcha's length and operands. iced 1.22 and yaxpeax 2.2.1 reject it, but iced knows the mnemonic from `0F 01 C6`, so `oracle-lacks-isa` did not apply. Commit `54a5846` extends that category to forms whose CPUID requirement names MSR_IMM. [EFFECTS.md](../backends/x86/EFFECTS.md#comparison-with-iced) already lists MSR immediates among the forms iced cannot decode.
* **UWRMSR with 66 and a cancelled REX (seed 20261220).** In `26 2E 66 F3 45 66 0F 38 F8 C2` the 66 after REX 45 cancels it, and XED and Varcha read `uwrmsr rax, rdx`. LLVM rejects 66 on USER_MSR, which `llvm-rejects-variant.operand-size-prefix` covers. Removing the 66 bytes made the REX adjacent to the opcode, so the variant read R8 and R10. Commit `021abc3` also removes a REX that a later prefix cancels. iced and yaxpeax then fall under `oracle-lacks-isa` again.

The five reproducers replay as passing with the final harness. They were not added to `regressions/`. All 74 files there replay as passing. All 45,759,958 Intel and AT&T listing round trips held, 30,372,125 of them byte-identical, and the runs checked 5,622,245 stream sequences at 103,626,097 split points. Across all recorded campaigns and confirmation runs, the fuzzer has now checked about 257 million inputs in 7.4 CPU-hours. No unexplained difference remains.

## Second campaign, after the fixes

Run on 14 December 2026 with a fuzzer built at commit `8c71db5`, which has the same product code as the formatter merge `486c6cc` and the fixes for all three product findings below, using `fuzz/campaign.sh 20 12 20261215`: a new seed, 20 minutes per x86-64 generator and 12 minutes for every other configuration. The runs shared the host with other workloads at below-normal priority, pinned to cores 0 and 2, so CPU time per wall second was lower than in the first campaign. Summaries are in [campaign/second/](campaign/second/).

| Family | Mode | Generator | Inputs | CPU-hours | Unexplained at the time | Unexplained now |
|---|---|---|---:|---:|---:|---:|
| x86 | 64 | random | 2,789,312 | 0.108 | 0 | 0 |
| x86 | 64 | structured | 4,118,592 | 0.101 | 0 | 0 |
| x86 | 64 | corpus | 2,566,464 | 0.139 | 6 | 0 |
| x86 | 32 | random | 2,664,000 | 0.097 | 0 | 0 |
| x86 | 32 | structured | 1,192,704 | 0.034 | 0 | 0 |
| x86 | 32 | corpus | 1,318,848 | 0.050 | 0 | 0 |
| x86 | 16 | random | 394,496 | 0.016 | 0 | 0 |
| x86 | 16 | structured | 118,208 | 0.009 | 0 | 0 |
| x86 | 16 | corpus | 674,560 | 0.062 | 0 | 0 |
| A64 | 64 | random | 11,863,680 | 0.142 | 0 | 0 |
| A64 | 64 | structured | 19,869,376 | 0.213 | 0 | 0 |
| A64 | 64 | corpus | 5,761,472 | 0.191 | 0 | 0 |
| **Total** | | | **53,331,712** | **1.16** | **6** | **0** |

No panic, API inconsistency or stream failure occurred. All 6 unexplained cases came from one x86-64 corpus input, `67 48 B9 F2 B8 FF FF FF FF FF FF`, in Intel and AT&T syntax. The listing `mov rcx, 0xffffffffffffb8f2` omits the 67h prefix, which has no effect without a memory operand, and LLVM MC reassembles the value as `48 C7 C1` with a sign-extended imm32. The re-read differs in text and in the address-size modifier, and no reviewed rule accepted that combination. It is not a product defect. The new category `equivalent.address-size-without-memory-dropped` accepts a dropped 67h only when neither instruction has a memory operand and both have identical effects, which keeps implicit address uses such as LOOP's count register out. LOOP with 67h keeps its `addr32` in the listing.

With that rule, the harness rebuilt at `790e5f3` reran the affected configuration, x86-64 corpus with the same seed, for 20 minutes at normal priority on the same two cores: 10,203,904 inputs, 0.54 CPU-hours, 0 unexplained. The new category matched 61 Intel and 25 AT&T listings. Its summary is in [campaign/second/confirm/](campaign/second/confirm/). All 76 reproducers in `regressions/` replay as passing. Following the practice of the first campaign, the two reproducers of the classified difference were removed.

Across both campaigns and their confirmation runs, the fuzzer has checked about 172 million inputs in 4.4 CPU-hours, with no unexplained difference left.

## Campaign

Inputs counts the generated cases. Each case runs the full single-input checks, including the encode, construct and replay round trips and, for instructions LLVM also accepts, Intel and AT&T (x86) or default (A64) listing round trips. Oracle agreements and classified differences count per oracle (three for x86-64; iced and LLVM, with yaxpeax as a vote only, for x86-32/16; LLVM for A64). "Unexplained now" counts the differences that are still unexplained with the final harness. All of them belong to the three product findings below.

| Family | Mode | Generator | Inputs | Oracle agreements | Classified differences | Stream sequences | Stream splits | CPU-hours | Unexplained: product findings | Unexplained: classified in triage | Unexplained now |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| x86 | 64 | random | 5,794,880 | 15,630,886 | 1,753,754 | 724,334 | 12,421,426 | 0.223 | 0 | 0 | 0 |
| x86 | 64 | structured | 11,935,808 | 30,796,872 | 5,009,921 | 1,493,959 | 28,696,800 | 0.273 | 632 | 0 | 632 |
| x86 | 64 | corpus | 5,270,720 | 14,773,269 | 1,038,869 | 659,177 | 17,775,875 | 0.278 | 22 | 14 | 22 |
| x86 | 32 | random | 5,734,016 | 11,257,757 | 210,275 | 716,507 | 11,376,177 | 0.201 | 0 | 0 | 0 |
| x86 | 32 | structured | 8,437,632 | 15,123,628 | 1,751,280 | 1,055,347 | 20,787,329 | 0.218 | 356 | 0 | 356 |
| x86 | 32 | corpus | 6,515,712 | 12,600,528 | 430,888 | 814,599 | 13,685,888 | 0.231 | 8 | 0 | 8 |
| x86 | 16 | random | 5,948,032 | 11,674,679 | 221,385 | 743,263 | 10,172,416 | 0.214 | 0 | 0 | 0 |
| x86 | 16 | structured | 1,815,168 | 3,249,447 | 380,806 | 227,856 | 4,291,604 | 0.131 | 83 | 0 | 83 |
| x86 | 16 | corpus | 809,152 | 1,563,748 | 54,554 | 101,164 | 1,484,963 | 0.073 | 2 | 0 | 2 |
| A64 | 64 | random | 16,880,832 | 16,648,003 | 232,804 | 2,108,722 | 25,427,265 | 0.200 | 0 | 25 | 0 |
| A64 | 64 | structured | 18,216,704 | 18,071,635 | 145,041 | 2,277,934 | 25,083,071 | 0.190 | 0 | 28 | 0 |
| A64 | 64 | corpus | 5,034,688 | 5,016,519 | 18,169 | 630,314 | 14,663,414 | 0.167 | 0 | 0 | 0 |
| **Total** | | | **92,393,344** | **156,406,971** | **11,247,746** | **11,553,176** | **185,866,228** | **2.40** | **1,103** | **67** | **1,103** |

The listing round trip held, with identical bytes, identical re-read text or a reviewed equivalence, for 34,664,974 x86 Intel listings (26,770,284 byte-identical), 34,984,281 x86 AT&T listings (27,385,086 byte-identical) and 17,374,857 A64 listings (17,211,647 byte-identical). Reviewed LLVM MC limitations account for 559,558 Intel, 240,250 AT&T and 157 A64 listings. The largest groups are LLVM truncating 64-bit absolute addresses in Intel syntax, the MASM `far` keyword, the `bnd` prefix keyword and listings LLVM cannot round-trip itself. The remaining AT&T listing is the ambiguous VCVTPH2BF8 of product finding 2. Canonical encoding succeeded for 53,185,175 available records, and every one re-decoded to an equivalent record (48,120,450 byte-identical). x86 construction from form ID, modifiers and operands reproduced the same bytes in all 35,785,224 cases. Structural records were refused 3,188,719 times, as required. Exact replay and snapshot views held for all 56,374,731 accepted inputs.

## Findings

No panic and no API inconsistency occurred. The API checks cover decode, compact views, summaries, expansion, formatting in six syntaxes, render spans, encoding, construction, replay, snapshots, diagnostics, and effect and usage queries. No stream check failed. Every unexplained difference in the recorded campaign is either one of the three product findings below or one of the 67 differences classified after the campaign. Reproducers are in [regressions/](regressions/). Run `cargo run --release --frozen -- replay` in `fuzz/` to see which are still open.

### Product findings (all fixed on 14 December 2026)

All three are fixed on main. GETSEC with a 66h prefix and register-form VCVTTBF162IBS/IUBS with EVEX.b now decode as unavailable forms, which strict decoding rejects and the encoder refuses (OPINFO.md#decoder-audit). The GAS formatter adds the `x`/`y` suffix to the ambiguous narrowing conversions (FORMAT.md). Their reproducers replay as passing.


1. **GETSEC with an operand-size prefix (x86, all modes).** `66 0F 37` decodes as an available `getsec`, and `66 REX.W 0F 37` as `getsecq`, in 16-, 32- and 64-bit mode. The SDM lists GETSEC as `NP 0F 37`, where a 66, F2 or F3 prefix causes #UD or selects another instruction. iced 1.22 rejects the encoding (its table lists 66/F2/F3 as invalid for 0F 37), yaxpeax has no GETSEC, and LLVM 21 accepts it. Varcha already returns `Unsupported` for `F2 0F 37` and `F3 0F 37`. Expected result: reject the encoding, or decode it as a structural record that is not available. Minimal reproducers: [x86-64](regressions/x86-64-diff_iced-getsec_len3_reject-660f37.repro), [x86-32](regressions/x86-32-diff_iced-getsec_len3_reject-660f37.repro) and the x86-16 file of the same name. All other `getsec` files are the same finding with extra prefixes. This finding produces all but one of the `diff.iced` and `diff.yaxpeax` failures in the table.
2. **Ambiguous AT&T listing for VCVTPH2BF8 and VCVTPH2BF8S with a memory source (x86, all modes, GAS formatter).** `62 F2 7E 28 74 00` (256-bit source) and `62 F2 7E 08 74 00` (128-bit source) both print `vcvtph2bf8 (%rax), %xmm0`. The listing does not identify the source width, so it cannot be reassembled unambiguously. LLVM MC requires `vcvtph2bf8y` or `vcvtph2bf8x`, as it does for `vcvtpd2psx/y`, which Varcha already gets right. The confirmation runs found the same problem for VCVTPH2BF8S and in 16- and 32-bit mode. The other xmm-destination AVX10.2 FP8 conversions probably share it. Intel syntax is unambiguous (`xmmword`/`ymmword ptr`). Reproducers: `regressions/*-asm_att_rejected-vcvtph2bf8*.repro`, for example [x86-64](regressions/x86-64-asm_att_rejected-vcvtph2bf8-626a7e2874bc24ef6f9cf0.repro).
3. **EVEX.b accepted on register-form VCVTTBF162IBS/VCVTTBF162IUBS (x86-64, AVX10.2).** `2E 62 65 7F FA 6A E8` decodes as an available `vcvttbf162iubs zmm29{k2}{z}, zmm0`. With EVEX.b = 1 in the register form, Varcha takes the vector length as 512 bits and prints no `{sae}`. These BF16 conversions have no SAE or embedded rounding: LLVM 21 refuses `{sae}` on them but accepts it on `vcvttph2iubs`. LLVM 21 rejects the encoding, while iced and yaxpeax do not know the instruction. Varcha itself rejects EVEX.b on the register forms of the non-truncating VCVTBF162IBS/IUBS and of VPADDD. Expected result: invalid (or structural), as for those forms. Reproducer: [x86-64-diff_llvm-vcvttbf162iubs](regressions/x86-64-diff_llvm-vcvttbf162iubs_len7_reject-2e62657ffa6ae8.repro). The `diff_iced` and `diff_yaxpeax` files with the same bytes are the same finding.

### Differences classified after the campaign

Triage of the recorded campaign found 67 unexplained differences that are not product defects. They are now reviewed categories, and their reproducers replay as passing with the final harness. They were removed from `regressions/`.

* 14 x86-64 corpus listings. `64 48 B8 FF FF FF FF FF FF FF FF` (FS-prefixed `mov rax, imm64`) reassembled as `48 C7 C0 FF FF FF FF`. The re-read differs only in the dropped FS prefix and the immediate encoding. An FS override without a memory operand has no effect, and the listing does not show it. Category: `equivalent.segment-without-memory-dropped`.
* 53 A64 words (25 random, 28 structured), with reproducers in two groups. One is the unpredicated SVE `UCVTF Zd.D, Zn.S` (form 0x65cc3400), the other the two-register narrowing `UQRSHRN Zd.B, {Zn.H-Zn+1.H}, #imm` (form 0x45a83800). LLVM 21 does not know either. They are the unsigned counterparts of SCVTF 0x65cc3000 and SQRSHRN 0x45a82800, which were already reviewed, and were added to `llvm21-lacks-newer-record` together with UCVTF 0x658c3400. The campaign binary deduplicated A64 reproducers by mnemonic, so not every instance was recorded on its own. Signatures now include the form ID. The confirmation runs below, with the same seed, found no other unknown form.

### Confirmation runs with the final harness

After triage the final harness ran each A64 generator with the campaign seed, and x86 structured inputs in each mode with seed 20261215, for 160 seconds each with two threads. Summaries are in [campaign/confirm/](campaign/confirm/).

| Family | Mode | Generator | Inputs | CPU-hours | Unexplained | Of which product findings |
|---|---|---|---:|---:|---:|---:|
| A64 | 64 | random | 4,831,872 | 0.058 | 0 | 0 |
| A64 | 64 | structured | 5,508,352 | 0.058 | 0 | 0 |
| A64 | 64 | corpus | 2,142,592 | 0.071 | 0 | 0 |
| x86 | 64 | structured | 1,936,256 | 0.046 | 81 | 81 |
| x86 | 32 | structured | 1,588,544 | 0.043 | 79 | 79 |
| x86 | 16 | structured | 485,056 | 0.035 | 33 | 33 |
| **Total** | | | **16,492,672** | **0.31** | **193** | **193** |

All 193 are findings 1 and 2. The runs added the reproducers for VCVTPH2BF8S and for 32- and 16-bit mode to finding 2.

## Streaming (D2)

The campaign checked 11,553,176 generated sequences: 174,313,052 bytes and 41,112,211 complete instructions, followed in many sequences by malformed or truncated tails. It checked them at all 185,866,228 split points, each with three visitors (full, compact and summary), the prefix as final input and `checkpoint_at`. No check failed.

| Family | Sequences | Bytes | Instructions | Split points | NeedMore requests | Non-final exact chunks | Early errors in a non-final chunk | Truncated final prefixes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| x86 (16, 32, 64) | 6,536,206 | 114,156,272 | 28,821,340 | 120,692,478 | 240,255,516 | 86,464,020 | 35,357,898 | 73,548,966 |
| A64 | 5,016,970 | 60,156,780 | 12,290,871 | 65,173,750 | 153,093,855 | 36,872,613 | 5,554,782 | 46,014,315 |

Every `NeedMore(n)` was positive, never asked for more bytes than the instruction or the 15-byte limit allows, and never occurred for a complete instruction. Resuming with the rest of the buffer always reproduced the whole-buffer records, result and cursor. An early error in a non-final chunk was always the whole buffer's error at the same position. A declared-final prefix never decoded a different shorter instruction (`stream.final-prefix-redecode` = 0) and never returned an error other than `Truncated` for a crossing instruction. `checkpoint_at` returned the expected boundary checkpoint, `Alignment` or fault at every split. The single-input checks separately compared each case's non-final read and `diagnose` with its final read: 92,393,344 cases, 36,018,613 of them rejected or truncated, with no failure.

## Triage history

Before the recorded campaign, development runs triaged all differences into the categories in README.md. They included exploratory mixed-generator runs of 0.2–0.4 million cases per configuration, repeated after each rule change, and a first campaign attempt (x86-64 random: 3,331,968 cases, 0 unexplained; x86-64 structured: 552 unexplained). Structured pre-checks followed: 8,347,520 x86 cases in three modes and 5,254,464 mixed A64 cases (0.26 CPU-hours). Each kind of unexplained difference was reviewed. If the cause was an oracle limitation or a reviewed equivalence, a rule was added and the reproducer replayed as passing. If it was a Varcha defect, the case stayed open. The triage found three harness errors, all now fixed:

* The LLVM-C triple `i386-unknown-linux-gnu-code16` gives environment `gnu-code16`, and LLVM then disassembles 32-bit code. `i386-unknown-unknown-code16` gives 16-bit decoding.
* Listing labels must use the relative field's own wrap width. `data32 jcc` in 16-bit code computes a 32-bit target.
* The iced dialect-option rule must require the same mnemonic. Otherwise an unrelated Cyrix decoding of equal length would explain away `66 0F 37`.

## Category counts

Counters summed over the three generators. `FAIL.*` rows are the unexplained findings at campaign time, explained above. `agree.*` counts agreements per oracle. Category names are explained in [README.md](README.md#classification-categories).

| Counter | x86-64 | x86-32 | x86-16 | A64 |
|---|---:|---:|---:|---:|
| `FAIL.asm.att.rejected` | 1 |  |  |  |
| `FAIL.asm.att.text-differs` | 7 |  |  |  |
| `FAIL.asm.intel.text-differs` | 7 |  |  |  |
| `FAIL.diff.iced` | 326 | 364 | 85 |  |
| `FAIL.diff.llvm` | 1 |  |  | 53 |
| `FAIL.diff.yaxpeax` | 326 |  |  |  |
| `agree.iced` | 20,613,145 | 19,803,350 | 8,336,296 |  |
| `agree.llvm` | 20,192,409 | 19,178,563 | 8,151,578 | 39,736,157 |
| `agree.yaxpeax` | 20,395,473 |  |  |  |
| `asm.att.equivalent.default-segment-dropped` | 14,120 | 13,210 | 3,504 |  |
| `asm.att.equivalent.encoding-choice` | 779 | 489 | 1,897 |  |
| `asm.att.equivalent.ignored-segment-dropped` | 60 |  |  |  |
| `asm.att.equivalent.x87-st0-st0` | 50 | 31 | 13 |  |
| `asm.att.equivalent.xchg-operand-order` | 18,922 | 13,961 | 10,415 |  |
| `asm.att.rejected.bnd-prefix-keyword` | 54,544 | 49,933 | 8,606 |  |
| `asm.att.rejected.llvm-imm32-requires-signed-spelling` | 1 |  |  |  |
| `asm.att.rejected.llvm-own-listing-also-fails` | 51,077 | 14,649 | 17,141 |  |
| `asm.att.rejected.llvm-rejects-addr32-in-code16` |  |  | 586 |  |
| `asm.att.rejected.llvm-size-prefix-keyword-sequence` |  | 12 | 1,645 |  |
| `asm.att.rejected.rel-target-unreachable-without-redundant-prefixes` | 175 | 45 | 1,748 |  |
| `asm.att.rejected.reservednop-mnemonic` | 7 | 15 | 1 |  |
| `asm.att.same-bytes` | 8,926,540 | 12,112,262 | 6,346,284 |  |
| `asm.att.same-text` | 4,303,794 | 2,558,460 | 658,601 |  |
| `asm.att.text-differs.equivalent.branch-relaxation-f2-spelling` | 3 | 6 |  |  |
| `asm.att.text-differs.equivalent.xchg-operand-order` | 692 | 152 | 36 |  |
| `asm.att.text-differs.llvm-data16-branch-rel32` | 2 | 23,867 |  |  |
| `asm.att.text-differs.llvm-drops-size-prefix-on-short-branch` |  |  | 5,031 |  |
| `asm.att.text-differs.llvm-own-listing-also-fails` | 1,813 | 8,358 | 945 |  |
| `asm.att.text-differs.llvm-urdmsr-register-order` | 49 |  |  |  |
| `asm.default.rejected.sys-alias-unknown-to-llvm21` |  |  |  | 12 |
| `asm.default.rejected.sysreg-name-unknown-to-llvm21` |  |  |  | 145 |
| `asm.default.same-bytes` |  |  |  | 17,211,647 |
| `asm.default.same-text` |  |  |  | 163,210 |
| `asm.intel.equivalent.default-segment-dropped` | 14,120 | 13,210 | 3,504 |  |
| `asm.intel.equivalent.encoding-choice` | 12,448 | 234,307 | 83,241 |  |
| `asm.intel.equivalent.ignored-segment-dropped` | 5,899 |  |  |  |
| `asm.intel.equivalent.x87-st0-st0` | 132 | 103 | 33 |  |
| `asm.intel.equivalent.xchg-operand-order` | 18,922 | 13,961 | 10,415 |  |
| `asm.intel.rejected.bnd-prefix-keyword` | 54,544 | 47,864 | 7,274 |  |
| `asm.intel.rejected.intel-far-keyword` | 573 | 59,371 | 51,271 |  |
| `asm.intel.rejected.llvm-imm32-requires-signed-spelling` | 1 |  |  |  |
| `asm.intel.rejected.llvm-own-listing-also-fails` | 57,636 | 23,710 | 17,704 |  |
| `asm.intel.rejected.llvm-rejects-addr32-in-code16` |  |  | 567 |  |
| `asm.intel.rejected.llvm-size-prefix-keyword-sequence` |  |  | 1,642 |  |
| `asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes` | 175 | 45 | 1,746 |  |
| `asm.intel.rejected.reservednop-mnemonic` | 7 | 15 | 1 |  |
| `asm.intel.same-bytes` | 8,800,639 | 11,813,519 | 6,156,126 |  |
| `asm.intel.same-text` | 4,261,329 | 2,532,305 | 689,872 |  |
| `asm.intel.text-differs.equivalent.branch-relaxation-f2-spelling` | 3 | 6 |  |  |
| `asm.intel.text-differs.equivalent.xchg-operand-order` | 692 | 152 | 36 |  |
| `asm.intel.text-differs.llvm-absolute-address-truncated` | 129,765 |  | 19 |  |
| `asm.intel.text-differs.llvm-data16-branch-rel32` | 2 | 23,867 |  |  |
| `asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch` |  |  | 5,031 |  |
| `asm.intel.text-differs.llvm-intel-code16-call-adds-data32` |  |  | 18,238 |  |
| `asm.intel.text-differs.llvm-intel-moffs64-truncated` | 1,288 |  |  |  |
| `asm.intel.text-differs.llvm-own-listing-also-fails` | 14,405 | 33,015 | 9,733 |  |
| `asm.intel.text-differs.llvm-urdmsr-register-order` | 49 |  |  |  |
| `construct.same-bytes` | 13,631,543 | 15,005,900 | 7,147,781 |  |
| `diff.iced.iced-dialect-option.cyrix` |  | 21,352 | 4,540 |  |
| `diff.iced.newer-than-oracles.ace` | 4 |  |  |  |
| `diff.iced.newer-than-oracles.avx10-bmm-bfly` | 12 | 1 |  |  |
| `diff.iced.newer-than-oracles.avx10.3` | 786 | 154 | 34 |  |
| `diff.iced.oracle-lacks-apx` | 667,722 |  |  |  |
| `diff.iced.oracle-lacks-isa` | 3,504 | 653 | 120 |  |
| `diff.iced.structural.i64-opcode` | 698,016 |  |  |  |
| `diff.iced.structural.iced-nic-length` | 567,973 | 626,881 | 140,325 |  |
| `diff.iced.structural.invalid-lock` | 102,100 | 16,048 | 3,557 |  |
| `diff.iced.structural.reserved-encoding` | 89,723 | 66,939 | 46,225 |  |
| `diff.iced.structural.unavailable` | 219,383 | 151,618 | 41,170 |  |
| `diff.iced.udb` | 38,714 |  |  |  |
| `diff.llvm.llvm-accepts-rex2-reserved-opcode` | 170,286 |  |  |  |
| `diff.llvm.llvm-accepts-rex2-vendor-opcode` | 2,251 |  |  |  |
| `diff.llvm.llvm-amd-rel16-branch` | 11,582 |  |  |  |
| `diff.llvm.llvm-apx-evex-short-modrm` | 41 |  |  |  |
| `diff.llvm.llvm-apx-length.iced-base-form-agrees` | 2 |  |  |  |
| `diff.llvm.llvm-apx-sib-base101` | 621 |  |  |  |
| `diff.llvm.llvm-decodes-retired-tme` |  |  |  | 973 |
| `diff.llvm.llvm-exceeds-15-bytes` | 57,459 | 32,052 | 7,094 |  |
| `diff.llvm.llvm-generic-sysreg-op0` |  |  |  | 15,588 |
| `diff.llvm.llvm-ignores-field.evex-aaa` | 1,359 |  |  |  |
| `diff.llvm.llvm-ignores-field.evex-b4` |  | 1,958 | 403 |  |
| `diff.llvm.llvm-ignores-field.evex-ll` | 7,418 | 1,390 | 288 |  |
| `diff.llvm.llvm-ignores-field.evex-pp` | 290 |  |  |  |
| `diff.llvm.llvm-ignores-field.evex-r4` | 317 |  |  |  |
| `diff.llvm.llvm-ignores-field.evex-u` | 1,650 | 731 | 155 |  |
| `diff.llvm.llvm-ignores-field.evex-v4` |  | 6,030 | 1,280 |  |
| `diff.llvm.llvm-ignores-field.evex-z` | 222 |  |  |  |
| `diff.llvm.llvm-ignores-field.mandatory-prefix` | 101,027 | 75,544 | 16,131 |  |
| `diff.llvm.llvm-ignores-field.modrm-reg` | 160 | 137 |  |  |
| `diff.llvm.llvm-ignores-field.prefix-and-fields` | 7,858 | 6,115 | 1,348 |  |
| `diff.llvm.llvm-ignores-field.rex-before-escape` | 3,620 |  |  |  |
| `diff.llvm.llvm-ignores-field.several` | 14,747 | 8,655 | 1,903 |  |
| `diff.llvm.llvm-ignores-field.vex-map` |  | 264 | 58 |  |
| `diff.llvm.llvm-ignores-field.vex-w` | 2 |  |  |  |
| `diff.llvm.llvm-lacks-apx-evex-form` | 31 |  |  |  |
| `diff.llvm.llvm-lacks-rex2-form` | 20,492 |  |  |  |
| `diff.llvm.llvm-length.iced-agrees` | 1 | 1,587 | 92 |  |
| `diff.llvm.llvm-only-accepts` | 6,191 | 19,891 | 4,376 |  |
| `diff.llvm.llvm-prefix-token` | 1,154,913 | 928,180 | 211,068 |  |
| `diff.llvm.llvm-rejects-variant.nf` | 1 |  |  |  |
| `diff.llvm.llvm-rejects-variant.operand-size-prefix` | 6,014 | 4,120 | 10 |  |
| `diff.llvm.llvm-rejects-variant.sal-alias` | 34,281 | 26,852 | 18,831 |  |
| `diff.llvm.llvm-rejects-variant.test-alias` | 14,408 | 10,567 | 6,305 |  |
| `diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form` | 216 | 41 | 10 |  |
| `diff.llvm.llvm-rejects.iced-agrees` | 95,722 | 113,200 | 52,903 |  |
| `diff.llvm.llvm-rejects.iced-dialect-option-agrees` |  | 21,352 | 4,540 |  |
| `diff.llvm.llvm-softfail-unpredictable` |  |  |  | 3,744 |
| `diff.llvm.llvm21-lacks-newer-record` |  |  |  | 20,242 |
| `diff.llvm.newer-than-oracles.ace` | 4 |  |  |  |
| `diff.llvm.newer-than-oracles.avx10-bmm-bfly` | 12 | 1 |  |  |
| `diff.llvm.newer-than-oracles.avx10.3` | 786 | 154 | 34 |  |
| `diff.llvm.prefix-before-vector-escape` | 30,618 | 14,314 | 3,015 |  |
| `diff.llvm.structural.i64-opcode` | 697,694 |  |  |  |
| `diff.llvm.structural.iced-nic-length` | 11,077 | 13,601 | 2,882 |  |
| `diff.llvm.structural.invalid-lock` | 13,537 | 4,947 | 1,074 |  |
| `diff.llvm.structural.reserved-encoding` | 85,848 | 66,020 | 45,917 |  |
| `diff.llvm.structural.unavailable` | 217,526 | 151,094 | 41,057 | 355,467 |
| `diff.llvm.udb` | 38,714 |  |  |  |
| `diff.yaxpeax.newer-than-oracles.ace` | 4 |  |  |  |
| `diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly` | 12 |  |  |  |
| `diff.yaxpeax.newer-than-oracles.avx10.3` | 786 |  |  |  |
| `diff.yaxpeax.oracle-lacks-apx` | 667,722 |  |  |  |
| `diff.yaxpeax.oracle-lacks-isa` | 5,804 |  |  |  |
| `diff.yaxpeax.prefix-before-vector-escape` | 13,347 |  |  |  |
| `diff.yaxpeax.structural.i64-opcode` | 698,016 |  |  |  |
| `diff.yaxpeax.structural.iced-nic-length` | 569,679 |  |  |  |
| `diff.yaxpeax.structural.invalid-lock` | 102,100 |  |  |  |
| `diff.yaxpeax.structural.reserved-encoding` | 87,342 |  |  |  |
| `diff.yaxpeax.structural.unavailable` | 219,383 |  |  |  |
| `diff.yaxpeax.udb` | 38,714 |  |  |  |
| `diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix` | 13 |  |  |  |
| `diff.yaxpeax.yaxpeax-ignores-field.other` | 1 |  |  |  |
| `diff.yaxpeax.yaxpeax-only-accepts` | 1,053 |  |  |  |
| `diff.yaxpeax.yaxpeax-rejects.iced-agrees` | 201,633 |  |  |  |
| `encode.identical` | 10,058,204 | 13,775,247 | 6,887,048 | 17,399,951 |
| `encode.ok` | 13,631,543 | 15,005,900 | 7,147,781 | 17,399,951 |
| `encode.refused-structural` | 1,679,390 | 864,063 | 231,827 | 413,439 |
| `encode.refused.rel8-out-of-range-without-redundant-prefixes` | 687 | 120 | 30 |  |
| `encode.roundtrip-equivalent` | 13,631,543 | 15,005,900 | 7,147,781 | 17,399,951 |
| `replay.exact` | 15,311,620 | 15,870,083 | 7,379,638 | 17,813,390 |
| `varcha.accepted` | 15,311,620 | 15,870,083 | 7,379,638 | 17,813,390 |
| `varcha.error.Invalid` | 3,603,437 | 1,849,249 | 428,760 | 2,976,045 |
| `varcha.error.Operand` | 3,861 | 834 | 176 |  |
| `varcha.error.Truncated` | 904,018 | 621,733 | 231,365 |  |
| `varcha.error.Unsupported` | 3,178,472 | 2,345,461 | 532,413 | 19,342,789 |
| `varcha.unavailable` | 1,679,390 | 864,063 | 231,827 | 413,439 |
