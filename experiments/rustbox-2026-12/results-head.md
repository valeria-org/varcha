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

