# Fuzzing results

Recorded campaign of 14 December 2026, run with `fuzz/campaign.sh 10 8 20261214`. x86-64 ran for 10 minutes per generator, and x86-32, x86-16 and A64 for 8 minutes per generator. Each run used two worker threads on a shared six-core Intel Core i5-9600KF under Windows 11. The toolchain was rustc 1.100.1 with iced-x86 1.22.0, yaxpeax-x86 2.2.1 and LLVM 21.1.0 (`LLVM-C.dll` and `llvm-mc.exe`). The harness source is commit d86dbbc, with the campaign flags `--asm-batch 30000 --stream-every 8` added in the next commit. Per-run summaries with every counter are in [campaign/](campaign/). See [README.md](README.md) for the checks and categories.

CPU time is measured, not wall time multiplied by threads. It is the sum of worker-thread time (`GetThreadTimes`) and the llvm-mc child processes (`GetProcessTimes`). Time spent waiting for llvm-mc to start is not counted.

## mishegos campaign (x86-64)

Run on 14 December 2026 with [mishegos](https://github.com/trailofbits/mishegos) (Trail of Bits, Apache-2.0) at commit 3880fcb, all 11 of its workers and the two Varcha workers of [mishegos/](mishegos/README.md). The host was an Intel Core Ultra 7 265 (20 cores) under Linux 7.0, with rustc 1.100.1. Each of mishegos's three mutation modes ran 100 million x86-64 inputs: `sliding` (15-byte windows slid over a random candidate of up to 28 bytes with four legacy prefixes), `havoc` (1–15 random bytes) and `structured` (0–4 prefixes, an optional REX, a random opcode with its escape, VEX, XOP or EVEX bytes, ModRM, SIB and up to five tail bytes, at most 15 bytes). Every process ran with `taskset -c 8-19`, on the efficiency cores. Cores 0–7 were kept free for benchmarks, and other users' long-running jobs shared cores 8–19. The Varcha workers were built from the product code of `c66cde7` with debug assertions and overflow checks (harness commit `8f0272d`). The sliding run used that commit. Its workers then waited after the filter had finished, because the run had started under `nohup` with SIGHUP ignored, and they were stopped by hand. Commit `9c7295c` restores SIGHUP for the havoc and structured runs, so their workers stop on their own. Idle workers use no CPU time, so the measurement is the same.

| Worker | Library | Configuration in the mishegos worker |
|---|---|---|
| bfd | GNU binutils 2.46 libopcodes (Ubuntu 2.46-3ubuntu2.1) | x86-64, `intel-mnemonic` |
| capstone | Capstone 6.0.0-Alpha11 (b2bf632) | `CS_MODE_64` |
| dynamorio | DynamoRIO 0a268b3f | `decode` with the global context, Intel syntax |
| fadec | fadec c9f78f5 | 64-bit mode |
| xed | Intel XED v2026.11.29 (65b44ab), mbuild v2025.11.23 | `LONG_64`, chip ALL |
| zydis | Zydis b4ebc9a | `LONG_64`, Intel formatter |
| bddisasm | bddisasm v3.1.2 (8d4420c) | `ND_CODE_64` |
| iced | iced-x86 1.22.0 (cae65b1) | `DecoderOptions::NONE` |
| yaxpeax | yaxpeax-x86 2.2.1 with yaxpeax-arch 0.3.3 | `long_mode`, default decoder |
| ghidra | Ghidra SLEIGH 8da16ded5, built with lifting-bits/sleigh 878b58f | `x86-64.sla` |
| llvm | LLVM 21.1.8 (Ubuntu 1:21.1.8-6ubuntu1) | LLVM-C disassembler, `x86_64-linux-gnu` |
| varcha | Varcha `c66cde7`, C ABI 5 | default x86-64 profile |
| varcha-strict | the same | default x86-64 profile with `strict-encoding` |

[campaign.py](mishegos/campaign.py) ran each mode as `mishegos -m MODE -s 0 | mishegos-filter | zstd` and reaped every process. CPU time is the user and system time of mishegos and all its workers from `wait4`, with the filter and zstd counted separately. Triage ran `varcha-fuzz mishegos` with 12 threads under the same pinning, with the final harness of commit `eeb2a0a`. It ran the fuzzer's single-input checks at IP 0 on every divergent record, against iced 1.22.0, yaxpeax-x86 2.2.1, LLVM 21.1.8 (`/usr/lib/llvm-21`) and the XED v2026.11.29 kit in `target/xed-linux`. "Divergent" counts the inputs on which some worker disagrees with the `varcha` worker. "Records" counts them once per distinct set of verdicts. Triage CPU time is the threads' CPU time plus the llvm-mc children.

| Mode | Inputs | Divergent | Records | mishegos wall seconds | mishegos and workers CPU-hours | Filter and zstd CPU-hours | Triage CPU-hours | Unexplained at the time | Unexplained now |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| sliding | 100,000,000 | 24,371,124 | 24,371,124 | 241.8 | 0.210 | 0.033 | 0.277 | 0 | 0 |
| havoc | 100,000,000 | 22,751,203 | 14,217,649 | 192.1 | 0.182 | 0.027 | 0.141 | 0 | 0 |
| structured | 100,000,000 | 25,659,397 | 24,735,122 | 290.5 | 0.196 | 0.030 | 0.184 | 2 | 0 |
| **Total** | **300,000,000** | **72,781,724** | **63,323,895** | **724.4** | **0.588** | **0.090** | **0.602** | **2** | **0** |

The campaign used 1.28 CPU-hours. A first triage with the harness of `9c7295c`, before the classifier change below, used another 0.61 CPU-hours. No worker crashed (`S_CRASH`) in any mode, and neither Varcha worker printed a panic. The default worker's verdict equalled the fuzzer's own Varcha verdict on every record.

### Workers against Varcha

Counts over all 300 million inputs. Two rejections (`S_FAILURE` or `S_PARTIAL`) agree, as in the fuzzer. A record counts as often as it occurred. For every worker, the classified disagreements equal the filter's count.

| Worker | Agree, same length | Agree, both reject | Disagree | Varcha accepts, worker rejects | Varcha rejects, worker accepts | Different length | Classified | Unexplained |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| bfd | 137,802,465 | 121,369,230 | 40,828,305 | 13,082,236 | 26,162,555 | 1,583,514 | 40,828,305 | 0 |
| capstone | 126,422,826 | 145,598,060 | 27,979,114 | 25,939,507 | 1,933,725 | 105,882 | 27,979,114 | 0 |
| dynamorio | 126,249,858 | 128,421,467 | 45,328,675 | 26,218,310 | 19,110,318 | 47 | 45,328,675 | 0 |
| fadec | 126,840,385 | 147,531,706 | 25,627,909 | 25,627,830 | 79 | 0 | 25,627,909 | 0 |
| xed | 127,300,658 | 147,516,573 | 25,182,769 | 25,117,654 | 15,212 | 49,903 | 25,182,769 | 0 |
| zydis | 126,721,234 | 147,528,164 | 25,750,602 | 25,746,981 | 3,621 | 0 | 25,750,602 | 0 |
| bddisasm | 127,349,138 | 147,508,026 | 25,142,836 | 25,119,077 | 23,759 | 0 | 25,142,836 | 0 |
| iced | 126,395,875 | 147,531,785 | 26,072,340 | 26,072,340 | 0 | 0 | 26,072,340 | 0 |
| yaxpeax | 126,011,748 | 147,300,834 | 26,687,418 | 26,456,467 | 230,951 | 0 | 26,687,418 | 0 |
| ghidra | 125,440,829 | 129,762,525 | 44,796,646 | 26,768,284 | 17,769,260 | 259,102 | 44,796,646 | 0 |
| llvm | 129,867,268 | 129,323,181 | 40,809,551 | 15,404,043 | 18,208,604 | 7,196,904 | 40,809,551 | 0 |
| varcha-strict | 127,010,200 | 147,531,785 | 25,458,015 | 25,458,015 | 0 | 0 | 25,458,015 | 0 |

`varcha-strict` never accepts an input that the default rejects and never gives another length. It rejects 25,074,879 structural records and 383,136 reserved hints (`reservednop`, and PREFETCH and PREFETCHW on their reserved ModRM.reg values) of the default decoding, as the strict-mode documentation describes. Wherever the mishegos iced, LLVM or yaxpeax worker disagreed with Varcha, the fuzzer's own oracle gave the same verdict. Where the mishegos XED worker disagreed with Varcha and with the fuzzer's XED, the cause was its chip ALL configuration: MPX in 0F 1A and 0F 1B, and the short UD0.

### Categories

Occurrences per worker, summed over the three modes. The categories are defined in [README.md](README.md#mishegos-workers). `fuzzer.*` is the fuzzer's own category for that oracle and `same-as-ORACLE.*` the fuzzer's category for an oracle with the worker's verdict.

| Category | bfd | capstone | dynamorio | fadec | xed | zydis | bddisasm | iced | yaxpeax | ghidra | llvm | strict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `accepts-i64-opcode` |  |  |  |  |  |  |  |  |  | 3,661 |  |  |
| `amd-rel16-branch` | 37,316 |  |  |  |  |  |  |  |  |  |  |  |
| `bfd-data-directive` | 11,000,276 |  |  |  |  |  |  |  |  |  |  |  |
| `fuzzer.llvm-accepts-rex2-reserved-opcode` |  |  |  |  |  |  |  |  |  |  | 76,445 |  |
| `fuzzer.llvm-accepts-rex2-vendor-opcode` |  |  |  |  |  |  |  |  |  |  | 1,151 |  |
| `fuzzer.llvm-amd-rel16-branch` |  |  |  |  |  |  |  |  |  |  | 154,029 |  |
| `fuzzer.llvm-apx-evex-short-modrm` |  |  |  |  |  |  |  |  |  |  | 12,951 |  |
| `fuzzer.llvm-apx-length.iced-base-form-agrees` |  |  |  |  |  |  |  |  |  |  | 1 |  |
| `fuzzer.llvm-apx-sib-base101` |  |  |  |  |  |  |  |  |  |  | 1,481 |  |
| `fuzzer.llvm-ignores-field.evex-aaa` |  |  |  |  |  |  |  |  |  |  | 2,531 |  |
| `fuzzer.llvm-ignores-field.evex-ll` |  |  |  |  |  |  |  |  |  |  | 18,928 |  |
| `fuzzer.llvm-ignores-field.evex-pp` |  |  |  |  |  |  |  |  |  |  | 602 |  |
| `fuzzer.llvm-ignores-field.evex-r4` |  |  |  |  |  |  |  |  |  |  | 634 |  |
| `fuzzer.llvm-ignores-field.evex-u` |  |  |  |  |  |  |  |  |  |  | 8,863 |  |
| `fuzzer.llvm-ignores-field.evex-z` |  |  |  |  |  |  |  |  |  |  | 351 |  |
| `fuzzer.llvm-ignores-field.mandatory-prefix` |  |  |  |  |  |  |  |  |  |  | 1,923,944 |  |
| `fuzzer.llvm-ignores-field.modrm-reg` |  |  |  |  |  |  |  |  |  |  | 974 |  |
| `fuzzer.llvm-ignores-field.prefix-and-fields` |  |  |  |  |  |  |  |  |  |  | 138,766 |  |
| `fuzzer.llvm-ignores-field.rex-before-escape` |  |  |  |  |  |  |  |  |  |  | 25,694 |  |
| `fuzzer.llvm-ignores-field.several` |  |  |  |  |  |  |  |  |  |  | 217,390 |  |
| `fuzzer.llvm-lacks-apx-evex-form` |  |  |  |  |  |  |  |  |  |  | 207 |  |
| `fuzzer.llvm-lacks-rex2-form` |  |  |  |  |  |  |  |  |  |  | 7,927 |  |
| `fuzzer.llvm-length.iced-agrees` |  |  |  |  |  |  |  |  |  |  | 28 |  |
| `fuzzer.llvm-only-accepts` |  |  |  |  |  |  |  |  |  |  | 29,282 |  |
| `fuzzer.llvm-only-accepts.xed-agrees` |  |  |  |  |  |  |  |  |  |  | 1 |  |
| `fuzzer.llvm-prefix-token` |  |  |  |  |  |  |  |  |  |  | 21,274,528 |  |
| `fuzzer.llvm-rejects-variant.operand-size-prefix` |  |  |  |  |  |  |  |  |  |  | 54,647 |  |
| `fuzzer.llvm-rejects-variant.sal-alias` |  |  |  |  |  |  |  |  |  |  | 329,668 |  |
| `fuzzer.llvm-rejects-variant.test-alias` |  |  |  |  |  |  |  |  |  |  | 176,339 |  |
| `fuzzer.llvm-rejects-variant.w1-on-w-ignored-form` |  |  |  |  |  |  |  |  |  |  | 349 |  |
| `fuzzer.llvm-rejects.iced-agrees` |  |  |  |  |  |  |  |  |  |  | 1,343,597 |  |
| `fuzzer.newer-than-oracles.ace` |  |  |  |  |  |  |  | 2 | 2 |  | 2 |  |
| `fuzzer.newer-than-oracles.avx10-bmm-bfly` |  |  |  |  |  |  |  | 10 | 10 |  | 10 |  |
| `fuzzer.newer-than-oracles.avx10.3` |  |  |  |  |  |  |  | 2,860 | 2,860 |  | 2,860 |  |
| `fuzzer.oracle-lacks-apx` |  |  |  |  |  |  |  | 334,900 | 334,900 |  |  |  |
| `fuzzer.oracle-lacks-isa` |  |  |  |  |  |  |  | 53,873 | 57,080 |  |  |  |
| `fuzzer.prefix-before-vector-escape` |  |  |  |  |  |  |  |  | 228,515 |  | 1,516,934 |  |
| `fuzzer.structural.i64-opcode` |  |  |  |  | 10,581,541 |  |  | 10,581,541 | 10,581,541 |  | 10,567,737 |  |
| `fuzzer.structural.iced-nic-length` |  |  |  |  | 11,782,069 |  |  | 11,782,069 | 11,797,023 |  | 235,038 |  |
| `fuzzer.structural.invalid-lock` |  |  |  |  | 1,088,551 |  |  | 1,088,551 | 1,088,551 |  | 504,419 |  |
| `fuzzer.structural.reserved-encoding` |  |  |  |  | 857,158 |  |  | 857,159 | 837,775 |  | 824,364 |  |
| `fuzzer.structural.unavailable` |  |  |  |  | 749,944 |  |  | 750,161 | 750,161 |  | 735,665 |  |
| `fuzzer.udb` |  |  |  |  |  |  |  | 621,214 | 621,214 |  | 621,214 |  |
| `fuzzer.xed-accepts-rex2-vendor-opcode` |  |  |  |  | 991 |  |  |  |  |  |  |  |
| `fuzzer.xed-ignores-prefix-on-rdpru` |  |  |  |  | 80 |  |  |  |  |  |  |  |
| `fuzzer.xed-lacks-withdrawn-amx` |  |  |  |  | 12 |  |  |  |  |  |  |  |
| `fuzzer.xed-lacks-zhaoxin-selector` |  |  |  |  | 2,374 |  |  |  |  |  |  |  |
| `fuzzer.xed-padlock-exact-selector` |  |  |  |  | 3,793 |  |  |  |  |  |  |  |
| `fuzzer.xed-rex2-udb` |  |  |  |  | 896 |  |  |  |  |  |  |  |
| `fuzzer.yaxpeax-ignores-field.mandatory-prefix` |  |  |  |  |  |  |  |  | 261 |  |  |  |
| `fuzzer.yaxpeax-only-accepts` |  |  |  |  |  |  |  |  | 2,175 |  |  |  |
| `fuzzer.yaxpeax-rejects.iced-agrees` |  |  |  |  |  |  |  |  | 385,350 |  |  |  |
| `majority-strict.xed-iced.worker-accepts` | 278 |  |  |  |  |  |  |  |  | 58 |  |  |
| `majority.iced-llvm.worker-accepts` | 892 |  |  |  |  |  | 896 |  |  | 47 |  |  |
| `majority.iced-llvm.worker-rejects` |  |  | 48 | 48 |  | 48 | 48 |  |  | 48 |  |  |
| `majority.xed-iced.worker-accepts` | 2,045,523 | 1,933,725 | 2,607,926 |  |  | 2,550 | 21,827 |  |  | 1,503,416 |  |  |
| `majority.xed-iced.worker-length` | 152,968 | 105,882 | 27 |  |  |  |  |  |  | 226,104 |  |  |
| `majority.xed-iced.worker-rejects` | 1,246,027 | 383,595 | 297,472 | 176,462 |  | 738 | 534 |  |  | 1,607,055 |  |  |
| `majority.xed-llvm.worker-length` |  |  |  |  |  |  |  |  |  | 16,629 |  |  |
| `majority.xed-llvm.worker-rejects` | 7,309 | 377,827 | 377,827 | 373,186 |  | 4,640 | 3 |  |  | 356,561 |  |  |
| `mpx-space` | 52,356 | 71,663 | 73,842 | 1,514 |  | 52,212 | 52,212 |  |  | 39,684 |  |  |
| `prefix-token` | 13,114,828 |  |  |  |  |  |  |  |  |  |  |  |
| `reads-past-input` |  |  | 16,489,895 |  |  |  |  |  |  | 16,254,335 |  |  |
| `same-as-iced.newer-than-oracles.ace` | 2 | 2 | 2 | 2 |  | 2 | 2 |  |  | 2 |  |  |
| `same-as-iced.newer-than-oracles.avx10-bmm-bfly` | 4 | 10 | 10 | 10 |  | 10 | 10 |  |  | 10 |  |  |
| `same-as-iced.newer-than-oracles.avx10.3` | 1,499 | 2,860 | 2,860 | 2,860 |  | 2,162 | 2,860 |  |  | 2,860 |  |  |
| `same-as-iced.oracle-lacks-apx` | 312 | 8,530 | 8,530 | 8,530 |  |  |  |  |  | 8,115 |  |  |
| `same-as-iced.oracle-lacks-isa` |  | 850 | 850 |  |  | 850 |  |  |  |  |  |  |
| `same-as-iced.udb` | 6,089 | 621,214 | 621,214 |  |  | 621,214 |  |  |  | 585,838 |  |  |
| `same-as-xed.xed-accepts-rex2-vendor-opcode` | 988 |  |  |  |  | 991 | 988 |  |  |  |  |  |
| `same-as-xed.xed-ignores-prefix-on-rdpru` | 48 |  |  | 79 |  | 80 | 48 |  |  | 47 |  |  |
| `same-as-xed.xed-lacks-withdrawn-amx` |  | 12 | 12 | 10 |  | 12 |  |  |  | 12 |  |  |
| `same-as-xed.xed-lacks-zhaoxin-selector` | 1,451 | 2,334 | 2,374 | 2,374 |  | 2,374 | 2,374 |  |  | 2,374 |  |  |
| `same-as-xed.xed-padlock-exact-selector` | 3,741 | 3,741 | 3,745 | 3,745 |  | 3,745 | 3,745 |  |  | 3,745 |  |  |
| `sixteen-bit-address-in-64-bit-mode` |  |  |  |  |  |  |  |  |  | 416 |  |  |
| `strict.reserved-hint` |  |  |  |  |  |  |  |  |  |  |  | 383,136 |
| `strict.structural` |  |  |  |  |  |  |  |  |  |  |  | 25,074,879 |
| `structural.i64-opcode` | 10,581,541 | 10,581,541 | 10,581,541 | 10,581,541 |  | 10,581,541 | 10,581,541 |  |  | 9,964,692 |  |  |
| `structural.iced-nic-length` | 224,802 | 11,206,139 | 11,655,545 | 11,781,713 |  | 11,781,809 | 11,782,069 |  |  | 11,582,630 |  |  |
| `structural.invalid-lock` | 988,410 | 1,088,551 | 1,088,551 | 1,088,551 |  | 1,088,551 | 1,088,551 |  |  | 1,087,070 |  |  |
| `structural.reserved-encoding` | 841,996 | 845,408 | 845,406 | 857,123 |  | 857,157 | 857,158 |  |  | 805,326 |  |  |
| `structural.unavailable` | 519,649 | 745,230 | 670,998 | 750,161 |  | 749,916 | 747,970 |  |  | 745,911 |  |  |
| `xed-chip-all-mpx` |  |  |  |  | 52,212 |  |  |  |  |  |  |  |
| `xed-chip-all-ud0-short` |  |  |  |  | 63,148 |  |  |  |  |  |  |  |
| **Total** | **40,828,305** | **27,979,114** | **45,328,675** | **25,627,909** | **25,182,769** | **25,750,602** | **25,142,836** | **26,072,340** | **26,687,418** | **44,796,646** | **40,809,551** | **25,458,015** |

The majority categories (`majority.*` and `majority-strict.*`) cover 13.8 million occurrences, all from workers outside the fuzzer. Their reviewed samples are summarized in [README.md](README.md#mishegos-workers): prefixes before VEX, XOP and EVEX accepted, reserved x87 aliases rejected, prefix runs and FWAIT printed or merged as instructions, AMD's rel16, Knights Corner operations in VEX space (Zydis) and 16-bit addressing in 64-bit code (Ghidra). Every category was checked by its predicate on every record, and the 12 samples per category and worker that triage keeps were read again for this record.

### Fuzzer checks on the divergent records

Each of the 63,323,895 records also went through the fuzzer's other checks. No panic, API inconsistency, encoding failure or stream failure occurred. Varcha accepted 29,401,277 records, and replay and snapshot views held for all of them. 24,127,340 were structural records, and the encoder refused every one. All 5,272,901 other records encoded to an equivalent instruction (1,755,862 byte-identical), and construction from form ID, modifiers and operands gave the same bytes. XED accepted 5,283,237 of them with Varcha's length. Availability and normalized identity matched, apart from one reviewed availability row (`reserved-bf16-sae`) and 39 RMPQUERY identities (`rmpquery-amd-assignment`). The operands were equal for 4,959,375, and ledger conventions of [DIFFERENCES.psv](../backends/x86/DIFFERENCES.psv) explained the other 323,862. All 2,178,811 Intel and 2,178,811 AT&T listings that LLVM could also decode reassembled with identical bytes, identical re-read text or a reviewed equivalence or LLVM limitation. One record in 16 was also checked as a stream: 3,957,746 sequences at 44,176,579 split points, without a failure.

### Exploration runs

Exploratory runs with the same workers came first: a 15-second sliding trial (3,866,624 inputs) and 10 million inputs of each mode, then 10 million havoc inputs to test the record weights. These about 44 million inputs took 0.087 CPU-hours in mishegos and its workers, measured for the 40 million that ran through `campaign.py`. Their review gave the worker categories of [README.md](README.md#mishegos-workers). It also gave the opcode test for MPX and the short UD0 in REX2 map 1, and restricted D5 in `accepts-i64-opcode` to listings that name AAD, because bfd and bddisasm read REX2 there. bfd's lone `rex2` was added to `prefix-token`, and the structural rule no longer needs XED to reject. The trial found one fuzzer gap. LLVM reads `F2 F0 0F 78` with a memory operand as `lock repne vmread`, while Varcha, iced and XED read F2 0F 78 as INSERTQ and need its two immediates. Removing either prefix alone did not give LLVM's reading, so `llvm-ignores-field` now also removes the mandatory prefixes together with LOCK (`several`, commit `8f0272d`).

### Unexplained at the time

The structured run left 2 unexplained records, both LLVM differences of one kind: `66 36 3E 4A 8F 0A 78 10 0A 44 BD` (XOP BEXTR) and `66 64 46 8F 4A 60 12 49 C7 BA AF` (XOP LWPVAL). The 66 and REX prefixes before the XOP escape cause #UD, and Varcha rejects. iced and XED need the four-byte immediate of the XOP form, which the input does not contain, and yaxpeax rejects. LLVM applies 66 to the immediate and reads 11 bytes. `llvm-only-accepts` required iced to reject. Commit `eeb2a0a` lets iced need more input as well, and the final triage leaves no unexplained difference. The reproducer replays as passing and was not added to `regressions/`.

### Result

The campaign found no product defect, so there is no product fix, form ID or ledger change. All 72,781,724 disagreements between a worker and Varcha fall into a reviewed category, with 0 unexplained. All 74 reproducers in `regressions/` replay as passing with the final harness on Linux.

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

## Varcha 0.2.0 re-run on rustbox, 20 December 2026

Re-ran the 300,000,000-input `mishegos` x86-64 campaign on Varcha `0.2.0` (`8f51f0a`, C ABI 7) with the same 11 mishegos workers and `taskset -c 8-19` pinning via [campaign.py](mishegos/campaign.py), followed by `varcha-fuzz mishegos` triage (12 threads, pinned to E-cores `8-19`, XED `v2026.11.29` and LLVM `21.1.8`). Compressed records, duplicate tables, per-mode stats and triage reports are preserved in `target/mishegos/campaign-0.2` (2.1 GB), replacing the raw records deleted on 15 December.

| Mode | Inputs | Divergent | Records | mishegos wall seconds | mishegos and workers CPU-hours | Filter and zstd CPU-hours | Triage CPU-hours | Records bytes (zstd) | Unexplained |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| sliding | 100,000,000 | 24,376,861 | 24,376,861 | 183.9 | 0.1800 | 0.0265 | 0.1992 | 881,411,356 | 0 |
| havoc | 100,000,000 | 22,761,728 | 14,225,701 | 105.4 | 0.1539 | 0.0208 | 0.1030 | 398,795,062 | 0 |
| structured | 100,000,000 | 25,656,844 | 24,733,396 | 216.4 | 0.1760 | 0.0255 | 0.1646 | 852,264,704 | 0 |
| **Total** | **300,000,000** | **72,795,433** | **63,335,958** | **505.7** | **0.5099** | **0.0728** | **0.4668** | **2,132,471,122** | **0** |

The campaign used 1.05 CPU-hours in total (`0.5099` mishegos tree, `0.0728` filter and zstd, `0.4668` triage over 10,308 `llvm-mc` runs). Every mode balanced to 100,000,000 inputs (`varcha` + `varcha-strict`), with 0 crashes (`S_CRASH`), 0 worker panics, 0 fuzzer findings and 0 unexplained disagreements (`unexplained.txt` is 0 bytes in all three modes).

### Workers against Varcha (`8f51f0a`)

Occurrences summed over all three modes (`target/mishegos/campaign-0.2/run-{sliding,havoc,structured}.tsv`):

| Worker | Agree, same length | Agree, both reject | Disagree | Varcha accepts, worker rejects | Varcha rejects, worker accepts | Different length | Unexplained |
|---|---:|---:|---:|---:|---:|---:|---:|
| bfd | 137,794,053 | 121,370,773 | 40,835,174 | 13,085,673 | 26,165,134 | 1,584,367 | 0 |
| capstone | 126,409,762 | 145,600,082 | 27,990,156 | 25,947,727 | 1,935,825 | 106,604 | 0 |
| dynamorio | 126,239,455 | 128,418,063 | 45,342,482 | 26,224,597 | 19,117,844 | 41 | 0 |
| fadec | 126,827,847 | 147,535,866 | 25,636,287 | 25,636,246 | 41 | 0 | 0 |
| xed | 127,288,344 | 147,520,780 | 25,190,876 | 25,125,343 | 15,127 | 50,406 | 0 |
| zydis | 126,709,898 | 147,532,260 | 25,757,842 | 25,754,195 | 3,647 | 0 | 0 |
| bddisasm | 127,337,343 | 147,512,876 | 25,149,781 | 25,126,750 | 23,031 | 0 | 0 |
| iced | 126,384,056 | 147,535,907 | 26,080,037 | 26,080,037 | 0 | 0 | 0 |
| yaxpeax | 125,999,965 | 147,304,558 | 26,695,477 | 26,464,128 | 231,349 | 0 | 0 |
| ghidra | 125,426,062 | 129,762,668 | 44,811,270 | 26,779,156 | 17,773,239 | 258,875 | 0 |
| llvm | 129,859,397 | 129,321,305 | 40,819,298 | 15,406,586 | 18,214,602 | 7,198,110 | 0 |
| varcha-strict | 126,998,942 | 147,535,907 | 25,465,151 | 25,465,151 | 0 | 0 | 0 |

`varcha-strict` rejected 25,082,169 structural occurrences and 382,982 reserved hints (`strict.structural` and `strict.reserved-hint`), never accepting an input rejected by default decoding and never changing a length.

### Multi-mode `varcha-fuzz` pass (`8f51f0a`)

Also ran 6,000,000 `varcha-fuzz` iterations (campaign seed `0x1352964` / `20261220`, 12 threads on E-cores `8-19`), covering A64 and 16/32-bit x86 with XED `v2026.11.29` and LLVM `21.1.8` (`target/fuzz/r20-*/summary-*.md`):

| Family | Mode | Generator | Cases | Wall seconds | CPU-hours | Agreements | Encode identical | Replay exact | Failures | Reproducers |
|---|---|---|---:|---:|---:|---|---:|---:|---:|---:|
| A64 | 64 | structured | 2,000,000 | 2.6 | 0.0083 | LLVM 1,984,023 | 700,306 | 715,827 | 0 | 0 |
| A64 | 64 | random | 2,000,000 | 3.3 | 0.0105 | LLVM 1,972,509 | 775,798 | 805,678 | 0 | 0 |
| x86 | 16 | mix | 1,000,000 | 70.8 | 0.2168 | XED 953,420; iced 953,417; LLVM 901,167 | 668,851 | 806,317 | 0 | 0 |
| x86 | 32 | mix | 1,000,000 | 7.0 | 0.0223 | XED 953,528; iced 953,525; LLVM 902,045 | 665,503 | 803,120 | 0 | 0 |
| **Total** | | | **6,000,000** | **83.7** | **0.2579** | | **2,810,458** | **3,130,942** | **0** | **0** |

No panic, API inconsistency, encoding failure, stream failure or unexplained difference occurred. All 74 reproducers in `regressions/` replay as passing (verified by `fullcheck.sh r20-v02`).

## A32, T32, and CIL/Mono campaign (`212339b`)

Run on 22 December 2026 with `varcha-fuzz` (debug assertions and overflow checks enabled, `--gen mix --seed 0x20261222 --iters 2000000 --threads 12 --regressions target/fuzz/repros-20261222`) pinned to E-cores `8-19` (`taskset -c 8-19`), LLVM 21.1.8 (`armv8.1a-unknown-linux-gnueabihf` and `thumbv8.1a-unknown-linux-gnueabihf`), and .NET 10.0.16 `System.Private.CoreLib.dll` as the optional CIL corpus source. `replay` passed `74/74` existing reproducers before and after.

| Family | Mode | Cases | Wall s | Worker CPU s | CPU-hours | Accepted (primary) | Stream seqs | Stream splits | Failures | Distinct reproducers |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `a32` | 32 | 2,000,000 | 5.2 | 62.2 | 0.0173 | 1,068,211 | 124,643 | 2,011,073 | 84 | 8 |
| `t32` | 16 | 2,000,000 | 5.1 | 60.6 | 0.0168 | 1,462,541 | 124,819 | 1,398,162 | 116 | 15 |
| `cil` | 335 | 2,000,000 | 3.0 | 35.4 | 0.0098 | 1,305,232 | 124,888 | 2,488,140 | 39 | 1 |
| **Total** | | **6,000,000** | **13.3** | **158.2** | **0.0439** | **3,835,984** | **374,350** | **5,897,375** | **239** | **24** |

### A32 and T32 LLVM-C 21.1.8 comparison (little-endian default state)

| Family | Agree accept | Agree reject | Agree unavail/reject | Varcha only | Varcha unavail / LLVM accept | LLVM only | Length mismatches |
|---|---:|---:|---:|---:|---:|---:|---:|
| `a32` | 1,048,316 | 819,842 | 10,837 | 8,118 | 940 | 111,947 | 0 |
| `t32` | 1,433,002 | 522,885 | 11,759 | 14,764 | 3,016 | 14,574 | 0 |

### CIL container, signature, and verifier checks

| Metric | Count |
|---|---:|
| Container runs | 499,996 |
| Signature blobs checked | 499,996 |
| MethodBody parsed / analyzed | 222,649 / 222,649 |
| PeImage parsed | 387,153 |
| `analyze_method` `Ok(Some)` | 102,877 |
| `verify_method(Valid)` `Ok(Some)` | 85,952 |
| `verify_method(Verifiable)` `Ok(Some)` | 73,196 |
| Soundness checks (`verifiable-vs-valid` failures) | 73,196 (0) |
| Soundness checks (`verifiable-vs-analyze` failures) | 73,196 (39) |
| `switch` `Inst`/`decode_inst` refused (`Unsupported`) | 36,022 |
| Short snapshots `Ok` / long snapshots refused (`Unsupported`) | 1,273,547 / 31,685 |
| Scratch allocations skipped (`> 4 MiB`) | 0 |

### Findings fixed and post-fix re-run (`0` failures across 6,000,000 inputs)

Both product findings were fixed on `main` right after merging `owner/arm32-cil-polish` (`d3627b5`) and `owner/fuzz-arm32-cil` (`d30a597`):

1. **`api.format-inst` on A32 (84 hits) and T32 (116 hits):** fixed in `backends/arm/src/print.rs` (`format_inst_legacy`) by passing the packed bytes from `pack_word(profile, inst.word(), inst.len())` into `inst.to_instruction(profile, &bytes[..len])` so negative-zero offsets (`#-0`) are preserved; regression test `format_inst_legacy_preserves_negative_zero_offset` added in `backends/arm/src/inst.rs`.
2. **`cil.verifier-soundness` `verifiable-vs-analyze` (39 hits):** fixed in `backends/cil/src/method/verify.rs` (calling `crate::Signature::parse` for owner and callee signatures) and `backends/cil/src/container.rs` (calling `resolve_method_spec_signature` on `T_METHODSPEC` in `resolve_call_inner`); regression test `rejects_malformed_owner_signatures_consistently` added in `backends/cil/tests/verify.rs`. `fuzz/src/check_cil.rs` was also tightened to assert `varcha::cil_effects(&inst) == i.effects` unconditionally (including grouped prefixes).

Re-run with the same flags (`--gen mix --seed 0x20261222 --iters 2000000 --threads 12 --regressions target/fuzz/repros-post-fix-20261222`):

| Family | Mode | Cases | Wall s | Worker CPU s | CPU-hours | Accepted (primary) | Stream seqs | Stream splits | Failures | Reproducers |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `a32` | 32 | 2,000,000 | 5.2 | 62.5 | 0.0174 | 1,068,295 | 124,624 | 2,010,797 | 0 | 0 |
| `t32` | 16 | 2,000,000 | 5.1 | 60.9 | 0.0169 | 1,462,531 | 124,813 | 1,397,966 | 0 | 0 |
| `cil` | 335 | 2,000,000 | 3.0 | 35.8 | 0.0099 | 1,305,234 | 124,897 | 2,488,287 | 0 | 0 |
| **Total** | | **6,000,000** | **13.3** | **159.2** | **0.0442** | **3,836,060** | **374,334** | **5,897,050** | **0** | **0** |

Post-fix LLVM-C 21.1.8 comparison (`0` length mismatches): `a32` agreed accept `1,048,411` / reject `819,762` / unavail-reject `10,835` (`varcha-only` `8,108`, `varcha-unavail-llvm-accept` `941`, `llvm-only` `111,943`); `t32` agreed accept `1,433,003` / reject `522,890` / unavail-reject `11,751` (`varcha-only` `14,763`, `varcha-unavail-llvm-accept` `3,014`, `llvm-only` `14,579`). Post-fix CIL container/verifier checks: `499,997` container/signature runs, `222,635` `MethodBody` parsed/analyzed, `387,164` `PeImage` parsed, `102,877` `analyze_method` `Ok(Some)`, `85,906` `verify_method(Valid)` `Ok(Some)`, `73,154` `verify_method(Verifiable)` `Ok(Some)` (`0` soundness failures against both `Valid` and `analyze_method`), `36,024` `switch` `Unsupported` refusals, `1,273,547` short snapshots `Ok` / `31,687` long snapshots refused `Unsupported`. `replay` passed `74/74` existing reproducers.

### Initial findings before fixes (resolved above)

Zero panics, zero arithmetic overflows, zero compact/native/record/stream/checkpoint mismatches, zero encode round-trip mismatches, zero LLVM length mismatches, and zero `verifiable-vs-valid` soundness violations occurred.

1. **`api.format-inst` on A32 (84 hits, 8 distinct) and T32 (116 hits, 15 distinct):** all 200 findings are negative-zero offsets (`#-0`, e.g. `vldr`, `vstr`, `ldc`, `ldcl`, `stc`, `stc2l`, `ldrd`, `strd`, `vldrb.u8`, `vldrh.u16`). `format_inst_legacy` in `backends/arm/src/print.rs:274` calls `inst.to_instruction(profile, &[])`, discarding the original encoded word bytes needed to preserve `#-0`.
   * Sample A32: `00ba5f6d` at `0xffffffe4` (`a32`): `inst="vldrvs s23, [pc]"` vs `full="vldrvs s23, [pc, #-0]"`.
   * Sample A32-BE: `8d46ba00` at `0xe7c5a854` (`a32-be`): `inst="vstrhi s23, [r6]"` vs `full="vstrhi s23, [r6, #-0]"`.
   * Sample T32: `57e90011` at `0x82e76862` (`t32`): `inst="ldrd r1, r1, [r7]"` vs `full="ldrd r1, r1, [r7, #-0]"`.
2. **`cil.verifier-soundness` `verifiable-vs-analyze` (39 hits, 1 distinct signature):** `verify_method(..., VerifyMode::Verifiable)` returned `Ok(Some((0, 1)))` while `analyze_method` returned `Err(Truncated)` or `Err(Invalid)`. `MethodSigCursor::parse` (`backends/cil/src/signature.rs:153-187`), called from `backends/cil/src/method/verify.rs:807,828`, does not eagerly validate parameter blobs or trailing bytes, whereas `Signature::parse` in `analyze_method` (`backends/cil/src/container.rs:1578`) does.
   * Minimal reproducer (`case_seed = 0xe95611bdaba564a3`, `rid = 1`, `p_opts = 0x0`): `sig = 000801` (8 declared parameters, 0 parameter bytes), `body = 062a` (tiny `ret`), `mv = (0, 1)` vs `analyze = Err(Truncated)`.
   * Trailing-bytes variant: `sig = 00000104000108080320000103070108040701110c0307011c0407020a0d0300000102`, `body = 062a`, `mv = (0, 1)` vs `analyze = Err(Invalid)`.

## A32 and T32 `llvm-mc` listing round-trip campaign

Run on 22 December 2026 on branch `owner/fuzz-arm32-asm` (`--gen mix --seed 0x20261223 --iters 500000 --threads 12 --out target/fuzz/arm32-asm-20261223`), pinned to E-cores `8-19` (`taskset -c 8-19`, `CARGO_INCREMENTAL=0`), using LLVM 21.1.8 (`armv8.9a-unknown-linux-gnueabihf` and `thumbv8.9a-unknown-linux-gnueabihf` with `-mattr=+neon,+crypto,+crc,+fullfp16,+dotprod,+bf16,+i8mm,+fp16fml,+ras`). `replay` passed `74/74` existing reproducers.

| Family | Mode | Cases | Wall s | Worker CPU s | `llvm-mc` CPU s (runs) | CPU-hours | Accepted (primary) | Stream seqs | Stream splits | Failures | Distinct reproducers |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `a32` | 32 | 500,000 | 3.1 | 21.2 | 2.0 (85) | 0.0064 | 267,518 | 31,382 | 506,306 | 9 | 1 |
| `t32` | 16 | 500,000 | 2.7 | 20.8 | 2.3 (100) | 0.0064 | 366,133 | 31,500 | 352,628 | 0 | 0 |
| **Total** | | **1,000,000** | **5.8** | **42.0** | **4.3 (185)** | **0.0128** | **633,651** | **62,882** | **858,934** | **9** | **1** |

### LLVM-C 21.1.8 comparison and `llvm-mc` round-trip outcomes

| Family | Agree accept | Agree reject | Agree unavail/reject | Varcha only | Varcha unavail / LLVM accept | LLVM only | Length mismatches |
|---|---:|---:|---:|---:|---:|---:|---:|
| `a32` | 262,422 | 204,413 | 2,087 | 2,140 | 869 | 28,069 | 0 |
| `t32` | 358,814 | 130,137 | 1,586 | 3,660 | 2,073 | 3,730 | 0 |

| Family | `same-bytes` | `same-text` | `relocated` | Excluded (`IT` `0xbf01`) | Failures |
|---|---:|---:|---:|---:|---:|
| `a32` | 231,457 | 6,952 | 24,004 | 0 | 9 |
| `t32` | 351,949 | 6 | 607 | 6,252 | 0 |

All 352,562 assembled/relocated T32 listings (including Thumb-16 `b`, `b<cc>`, `cbz`, `cbnz`, `adr`, literal `ldr`, and Thumb-32 `b.w`, `b<cc>.w`, `ldr.w`, `ldrd`) passed with 0 failures (`351,949` byte-identical, `6` same-text, `607` relocated `blx`). Zero panics, zero API inconsistencies, zero encoding round-trip failures, zero stream failures, and zero LLVM length mismatches occurred in either family. Upgrading `Llvm::Arm32` / `Llvm::Thumb32` to `armv8.9a` / `thumbv8.9a` with `ARM32_ATTRS` produced 0 regressions.

### Open finding: A32 `adr` alias for wrapped `ADD`/`SUB Rd, PC, #imm` (`imm >= 0x8000_0000`)

All 9 failures on `a32` share one root cause and remain unclassified (and `backends/arm/` is untouched in this branch). In `backends/arm/src/arm32/data.rs:407-415`, Varcha unconditionally aliases every A32 immediate `ADD`/`SUB Rd, PC, #imm` (`S=0`, `Rn=pc`, `Rd!=pc`) to `adr`, computing `t = pc.wrapping_add(value)` or `pc.wrapping_sub(value)` even when the rotated 32-bit modified immediate has bit 31 set (`value >= 0x8000_0000`). At `ip = 0` (`pc = 8`), `asm::listing` emits the signed 32-bit displacement `fz{k}±d`, which flips the sign relative to the encoded `ADD`/`SUB` opcode. `llvm-mc` interprets the signed offset literally, tries to encode the negated magnitude `value.wrapping_neg()` with the opposite opcode (`SUB` instead of `ADD`, or `ADD` instead of `SUB`), and rejects the line with `out of range pc-relative fixup value` because the negated value is not a representable A32 modified immediate. Even at absolute address `0`, `8cc24f32` (`sublo r12, pc, #0xc0000008`, target `0x40000000`) cannot be assembled as `adrlo` because `0x40000000 - 8 = +0x3ffffff8` is positive and not an `ADD` modified immediate. LLVM's own disassembler prints `add`/`sub` rather than `adr` for all sampled encodings (e.g. `addpl r2, pc, #188, #4`, `sublo r12, pc, #140, #4`).

| Bytes | Varcha listing (`ip = 0`) | `llvm-mc` error | LLVM-C disassembly | Case seed | Generator |
|---|---|---|---|---|---|
| `7bc18f22` | `adrhs r12, fz1046-1073741786` | `out of range pc-relative fixup value` | `addhs r12, pc, #-1073741794` | `0xc0fc89ad30e3e8a6` | `random` |
| `71738f72` | `adrvc r7, fz1199-1006632951` | `out of range pc-relative fixup value` | `addvc r7, pc, #-1006632959` | `0x71580bd2cac3c4e5` | `structured` |
| `8cc24f32` | `adrlo r12, fz809+1073741824` | `out of range pc-relative fixup value` | `sublo r12, pc, #140, #4` | `0xe82d2fc2f277f640` | `structured` |
| `bc228f52` | `adrpl r2, fz369-1073741805` | `out of range pc-relative fixup value` | `addpl r2, pc, #188, #4` | `0x7e3cdfd8f1491ebd` | `structured` |
| `fd828fb2` | `adrlt r8, fz824-805306345` | `out of range pc-relative fixup value` | `addlt r8, pc, #-805306353` | `0xbcc49169450ffc6a` | `structured` |
| `66c18f72` | `adrvc r12, fz41-2147483615` | `out of range pc-relative fixup value` | `addvc r12, pc, #-2147483623` | `0x9d53a74b254a2c9d` | `structured` |
| `67938f72` | `adrvc r9, fz816-1677721591` | `out of range pc-relative fixup value` | `addvc r9, pc, #-1677721599` | `0x5b4e3994159d36a2` | `random` |
| `d7118fd2` | `adrle r1, fz599-1073741763` | `out of range pc-relative fixup value` | `addle r1, pc, #-1073741771` | `0x8be21b58bacdaba2` | `random` |
| `f3418f22` | `adrhs r4, fz34-1073741756` | `out of range pc-relative fixup value` | `addhs r4, pc, #-1073741764` | `0xa9731ad93b70583e` | `random` |

### Resolution and post-merge confirmation (`a32`, `t32`, `cil`, 22 December 2026)

`render_adr` in `backends/arm/src/arm32/data.rs` now emits the explicit `add`/`sub` form whenever A32's unsigned rotated modified immediate has bit 31 set (`value >= 0x8000_0000`), preventing the signed PC-relative `adr` label from flipping the direction relative to the encoded opcode (regression test `a32_adr_wrapping_immediate_renders_explicit_add_sub` in `backends/arm/tests/a32.rs`). `fuzz/src/asm.rs` records `equivalent.a32-adr-rotation` when `llvm-mc` canonicalizes a non-canonical `S=0` A32 `adr` rotation (`bc228f52` -> `2f218f52`) to the identical code, mnemonic, operands, modifiers, and effects.

Re-running on the merged tree (`--gen mix --seed 0x20261223 --threads 12`, E-cores `8-19`, `CARGO_INCREMENTAL=0`, LLVM 21.1.8, summaries in `target/fuzz/summary-{a32-32,t32-16,cil-335}-mix-20261223.md`):

| Family | Cases | Wall s | Worker CPU s | `llvm-mc` CPU s (runs) | CPU-hours | `same-bytes` | `same-text` | `relocated` | Classified | Stream splits | Failures |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `a32` | 500,000 | 3.2 | 21.3 | 1.9 (80) | 0.0064 | 231,602 | 6,970 | 24,050 | 2 (`a32-adr-rotation`) | 503,966 | 0 |
| `t32` | 500,000 | 2.7 | 20.6 | 2.3 (96) | 0.0064 | 351,901 | 6 | 604 | 0 | 352,902 | 0 |
| `cil` | 2,000,000 | 5.4 | 44.6 | 0.0 (0) | 0.0124 | — | — | — | — | 2,477,061 | 0 |

The `cil` run exercised `499,995` container/signature checks, `222,850` `MethodBody` parses/analyses, `386,663` `PeImage` parses, `102,945` `analyze-ok`, `82,547` `valid-ok`, and `71,502` `verifiable-ok` / `soundness-checked` cases under the new Partition I.12.4.2.7/8 & III EH geometry and containment verifier with **0 failures**. `varcha-fuzz replay` passed `74/74` existing reproducers.

## Five-backend campaigns (`wasm`, `evm`, `lua`, `cpython`, `rv32`, `rv64`, 22 December 2026)

Run on the `owner/fuzz-5backends` branch (branched from `d05a472`, E-cores `8-19`, `--threads 12`, `--gen mix`, `--seed 0x20261224`, `CARGO_INCREMENTAL=0`, LLVM 21.1.8, `--regressions ../target/fuzz/repro-5backends`). Logs are in `target/fuzz/campaign-{wasm,evm,lua,cpython,rv32,rv64}.log`.

```sh
cd fuzz && taskset -c 8-19 ./target/release/varcha-fuzz run --family <FAM> --gen mix --seed 0x20261224 --iters <N> --threads 12 --regressions ../target/fuzz/repro-5backends
```

| Family | Cases | Wall s | Worker CPU s | `llvm-mc` CPU s (runs) | CPU-hours | Stream splits | `Inst` OK | Failures | Distinct reproducers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `wasm` | 1,000,000 | 3.7 | 22.7 | 0.0 (0) | 0.0063 | 944,951 | 575,710 | 737 | 2 |
| `evm` | 1,000,000 | 7.9 | 53.4 | 0.0 (0) | 0.0148 | 1,872,348 | 900,610 | 333,413 | 40 |
| `lua` | 1,000,000 | 4.4 | 31.1 | 0.0 (0) | 0.0086 | 1,197,538 | 560,649 | 0 | 0 |
| `cpython` | 1,000,000 | 1.8 | 14.5 | 0.0 (0) | 0.0040 | 1,147,864 | 268,945 | 37,608 | 20 |
| `rv32` | 500,000 | 4.4 | 21.6 | 9.2 (669) | 0.0085 | 477,854 | 750,350 | 77,853 | 68 |
| `rv64` | 500,000 | 4.4 | 22.4 | 9.4 (681) | 0.0088 | 490,831 | 777,896 | 81,281 | 74 |

Container/analyzer coverage across the runs:

* `wasm`: `249,995` modules checked, `132,291` `parse-ok`, `127,080` `validate-ok`, `126,239` `replace_checked` round-trips OK, `39,489` documented `Inst` `Unsupported` checks OK.
* `evm`: `1,000,000` static analyses OK (`build_jumpdests`/`validate_jumps`/`build_blocks`/`analyze_stack`), `249,996` EOF v1 containers checked (`88,535` `parse-ok`, `61,014` `validate-ok`), `82,850` documented high-limb `PUSH17..32` `Inst` `Unsupported` checks OK.
* `lua`: `249,995` PUC chunks checked (`77,990` `parse-ok` / `verify-ok`), `249,995` LuaJIT v2 dumps checked (`104,435` `parse-ok` / `verify-ok`), **0 failures**.
* `cpython`: `249,996` `.pyc` files checked (`112,194` `parse-ok`, `74,406` `analyze_stack` OK), `3,351` documented >6-cache-word `Inst` `Unsupported` checks OK.
* `rv32`: LLVM-C `370,344` agree-accept, `124,821` agree-reject, `4,831` varcha-only, `4` llvm-only, **0 length mismatches**; `llvm-mc` `default`: `367,906` same-bytes, `1,637` same-text, `56` llvm-own-listing-also-fails; `no-aliases`: `369,548` same-bytes, `269` llvm-own-listing-also-fails.
* `rv64`: LLVM-C `384,109` agree-accept, `111,047` agree-reject, `4,839` varcha-only, `5` llvm-only, **0 length mismatches**; `llvm-mc` `default`: `381,556` same-bytes, `1,714` same-text, `35` llvm-own-listing-also-fails; `no-aliases`: `383,326` same-bytes, `234` llvm-own-listing-also-fails.

Zero panics occurred across all 5,000,000 cases and 6,431,386 stream splits. `varcha-fuzz replay` passed `74/74` existing reproducers.

### Findings uncovered and resolved on `main`

1. **`wasm` — `Inst::from_instruction` / `CompactDecoder::decode_inst` / `visit_records` reject unavailable mode-2 immediates under `MVP`** (`737` failures: `545` `api.native-record`, `192` `stream.visitor-mismatch`). `backends/wasm/src/inst.rs` checks mode-2 restrictions (`return_call_indirect`/`call_indirect` nonzero table index, multi-memory, memory64) and returns `Err(Error::Profile)` even for structurally decoded instructions where `available == false`. Repro: `130101` (`return_call_indirect 1 1`), `wasm::MVP`, IP `0xdb9577d9f83ed3c0`; stream repro `4479e9456bb765ffc344c2fa734ecdbda7c61301020e0600ffffffff0f0002ffffffff0f027f1f4000fd1a`, `wasm::MVP`, base `0x1000` (`visit_records` returns `Err(Profile)` at byte 18 instead of `Err(Unsupported)` at byte 21).
2. **`evm` — `evm::encode_inst` vs `varcha::encode` error mismatch on unavailable/unassigned opcodes** (`333,413` `FAIL.api.evm-encode-inst`). `varcha::encode` (`crates/disasm/src/lib.rs:1118`) returns `Err(Error::Profile)` when `!i.available`; `evm::encode_inst` (`backends/evm/src/inst.rs:797`) calls `evm::encode` directly, returning `Err(Error::Unsupported)` for fork-gated opcodes (e.g. `5d` `TSTORE` on `Fork::Byzantium`, IP `0xfffffffffffffffc`) and `Err(Error::Invalid)` for unassigned opcodes (e.g. `ef` on `Fork::Byzantium`, IP `0x470ee3b9c80e0719`).
3. **`cpython` — `CompactDecoder` / `NativeDecoder` return `Error::Alignment` instead of `Error::Truncated` on empty input at odd IP** (`37,608` failures: `9,402` each on `api.compact-view`, `api.summary`, `api.native-view`, `api.native-record`). `varcha::step` checks `bytes.is_empty()` before calling into the backend; CPython's compact/native readers check `ip & 1 != 0` first. Repro: empty bytes ``, IP `0xf6951d6c83b4eebb`, all 5 CPython profiles.
4. **`rv32`/`rv64` — `riscv::encode_inst` accepts unavailable non-`STRICT` instructions while `varcha::encode` returns `Err(Error::Profile)`** (`76,581` on `rv32`, `79,928` on `rv64`). `riscv::encode_inst` calls `riscv::encode`, which only rejects `!available` under `opt::STRICT`. Repros: `rv32-base-i` `c104` (`c.addi`), `rv32-gc` `33a28228` (`xperm4`), `rv64-base-i` `a577` (`c.lui`), `rv64-gc` `939a5b10` (`sha512sum1`), IP `0x1000`.
5. **`rv32`/`rv64` — `format.rs` omits explicit `, dyn` rounding mode on `fcvt.{s.h,d.h,d.s,d.w,d.wu,q.d,q.s,q.w,q.wu,q.l,q.lu}`** (`asm.{default,no-aliases}.text-differs`). `llvm-mc` defaults an omitted rounding mode to `rne` (`0`), changing the encoded `rm` field from `7` (`dyn`) to `0` (`rne`). Repro: `d3f105d2` (`fcvt.d.w ft3, a1` -> `llvm-mc` emits `d38105d2`), `d37522d6` (`fcvt.q.l fa1, tp` -> `d30522d6`), IP `0x0`.
6. **`rv32`/`rv64` — `format.rs` `NO_ALIASES` emits `c.slli`/`c.srai`/`c.srli` with `shamt = 0` (HINT encodings), rejected by `llvm-mc`** (`210` on `rv32`, `214` on `rv64`). Repros (IP `0x0`, `no-aliases`): `rv32` `020a` (`c.slli x20, 0`), `0187` (`c.srai x14, 0`), `8180` (`c.srli x9, 0`); `rv64` `0202` (`c.slli x4, 0`), `0184` (`c.srai x8, 0`), `0180` (`c.srli x8, 0`).
7. **`rv64` — `format.rs` prints RV32-only CSR names in RV64 mode, rejected by `llvm-mc`** (`2` `FAIL.asm.default.rejected`). Repros (IP `0x0`, `default`): `f323a231` (`csrrs t2, menvcfgh, tp`), `f3640b31` (`csrrsi s1, mstatush, 22`).
8. **`rv32`/`rv64` — Benign `llvm-mc` canonicalizations (unclassified, kept visible)**: `beq zero, rs2` / `bne zero, rs2` operand swap (`6301e022` -> `63010722`, `6314804a` -> `6314044a`), `c.addi zero, -23` (`2510` -> `130090fe` `li zero, -23`), `c.li zero, 0` (`0140` -> `0100` `nop`), and `jal x0, off` compressed to `c.j` in `no-aliases` mode (`ef00003b`, `6f002056`).

Also noted in the external oracle: LLVM 21.1.8's `RISCVDisassembler` dereferences `Bytes[0]` before checking buffer length, segfaulting on empty Rust slices (dangling pointer `0x1`); `fuzz/src/llvm.rs` now returns `None` immediately when `bytes.is_empty()`.

### Post-fix verification (all 6 families, zero failures)

All seven product findings above were fixed with regression tests in `backends/{wasm,evm,cpython,riscv}/tests/records.rs`, and the benign `llvm-mc` canonicalizations in finding 8 were classified strictly in `fuzz/src/asm.rs`. Re-running with `--gen mix --seed 0x20261224 --threads 12` on E-cores `8-19` (LLVM 21.1.8; `lua` unchanged at `0` failures):

| Family | Cases | CPU hours | Stream splits | `Inst` OK | Failures | Highlights |
|---|---:|---:|---:|---:|---:|---|
| `wasm` | 1,000,000 | 0.0064 | 946,987 | 576,127 | **0** | Unavailable mode-2 immediates pack with `available == false` |
| `evm` | 1,000,000 | 0.0146 | 1,865,783 | 900,452 | **0** | `encode_inst` returns `Err(Error::Profile)` for `!available` |
| `lua` | 1,000,000 | 0.0086 | 1,197,538 | 560,649 | **0** | Initial run already clean |
| `cpython` | 1,000,000 | 0.0040 | 1,148,035 | 269,182 | **0** | Empty input checked before odd-IP alignment (`Truncated` / `NeedMore(2)`) |
| `rv32` | 500,000 | 0.0076 | 479,295 | 750,686 | **0** | LLVM-C `370,475` accept / `124,653` reject / `0` len mismatch; `llvm-mc` `368,230` default + `370,120` no-aliases same-bytes |
| `rv64` | 500,000 | 0.0079 | 489,243 | 778,048 | **0** | LLVM-C `384,181` accept / `110,971` reject / `0` len mismatch; `llvm-mc` `381,897` default + `383,880` no-aliases same-bytes |

`varcha-fuzz replay`: **74 reproducers: 0 still fail, 74 pass**.

## MIPS and Power campaigns (`mips`, `power`, 22 December 2026)

Run directly on `main` (E-cores `8-19`, `--threads 12`, `--gen mix`, `--seed 20261222` (`0x1352966`), `--asm-batch 8000`, `CARGO_INCREMENTAL=0`, LLVM 21.1.8, scratch `--regressions` directory).

```sh
taskset -c 8-19 ./fuzz/target/release/varcha-fuzz run --family mips --gen mix --seed 20261222 --iters 1500000 --threads 12 --asm-batch 8000
taskset -c 8-19 ./fuzz/target/release/varcha-fuzz run --family power --gen mix --seed 20261222 --iters 1500000 --threads 12 --asm-batch 8000
```

| Family | Profiles | Cases | Wall s | Worker CPU s | `llvm-mc` CPU s (runs) | CPU-hours | Stream splits | `Inst` OK | Failures |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `mips` | 42 | 1,500,000 | 13.6 | 54.5 | 28.0 (2,995) | 0.0229 | 1,581,946 | 996,055 | **0** |
| `power` | 15 | 1,500,000 | 10.0 | 57.3 | 4.9 (447) | 0.0173 | 1,700,084 | 925,681 | **0** |

Detail across both sweeps:

* `mips`: `749,757` random / `750,243` structured; `944,400` `exact.ok` / `encode.identical` / `encode.roundtrip-ok` (`1,551` `refused.Operand` on unpredictable encodings); `155,340` delay slots opened, `48,701` delay-slot followers verified, `47,746` `encode_pair` round-trips verified, `25,866` R6 `FORBIDDEN_NEXT` checks; `93,613` stream sequences (`394,175` instructions, `1,581,946` splits); LLVM-C `448,109` standard + `208,873` microMIPS agree-accept, `416,307` agree-reject, `21,185` agree-unavail-reject, `10,017` varcha-only, `12,592` llvm-only, `25,978` varcha-unavail-llvm-accept, **0 length mismatches**; `llvm-mc`: `64,815` same-bytes, `1,387` text-differs same-mnemonic, `22` text-differs other, `574` classified LLVM 21.1.8 quirks (`152` 20-bit `break`, `80` 2-op `div`/`ddiv`, `21` `jalr16`/`jalrc16`, `10` paired reservations, `239` microMIPS R6 `PC21`/`PC7` S1 fixup, `72` `wait 0`), **0 unexplained rejections**. All 17 presets in both LE and BE plus 8 extra option combinations executed (`18,824`–`27,346` accepted instructions per profile).
* `power`: `749,993` random / `750,007` structured; `923,986` `exact.ok` / `encode.identical` / `encode.roundtrip-ok`; `9` VLE SCI8 synthetic canonicalizations verified (`from_instruction` with empty `bytes` selects scale `0` while preserving exact semantic expansion); `93,579` stream sequences (`363,354` instructions, `1,700,084` splits); LLVM-C `708,515` classic + `127,849` POWER10 agree-accept, `406,523` agree-reject, `96` agree-unavail-reject, `12,890` varcha-only, `142,592` llvm-only, `1,599` varcha-unavail-llvm-accept, **0 length mismatches**; `llvm-mc`: `103,383` same-bytes, `11` `alias-fallback.same-bytes`, `535` text-differs same-mnemonic, `34` non-one-hot `FXM`, `270` `llvm-own-also-fails`, **0 unexplained rejections**. All 8 presets in BE and LE (VLE BE only) executed (`54,265`–`74,732` accepted instructions per profile).

Zero panics and zero real product bugs were found in `backends/mips` or `backends/power` across 3,000,000 cases and 3,282,030 stream splits.

### Cross-API note for Stage 4

* On unavailable Power instructions (`!i.available`), `power::encode` and `power::encode_inst` (and therefore `NativeRecord::Power::encode` in `crates/disasm/src/records.rs`) return `Err(Error::Invalid)` — pinned by existing unit tests in `backends/power/tests/{alu,alu_inventory,extended,extended_inventory,native,system,system_inventory}.rs` — whereas facade `varcha::encode` (`crates/disasm/src/lib.rs`) checks `!i.available` first and returns `Err(Error::Profile)`. Left unchanged to preserve the existing `varcha-power` test contract and avoid editing `crates/disasm/`.

`varcha-fuzz replay`: **74 reproducers: 0 still fail, 74 pass**.
