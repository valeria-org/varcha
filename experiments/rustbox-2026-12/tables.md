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
