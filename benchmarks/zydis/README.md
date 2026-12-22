# Native decoder stages compared with Zydis

## Current standing on rustbox (Gates C4 and C6)

On `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1`, clang 21.1.8, Zydis 5.0.0 development `b4ebc9a`, `CARGO_INCREMENTAL=0`), **Gates C4 and C6 Pass** across all 18 streams (including `floating16`, `floating32` and `floating64` after the [x87 rounds](../inst/X87.md)):

- **C6 (`va_x86_decode` batch vs Rust `inst`, confirmed at `c7c688c`, 20 December 2026):** `0.815–1.035×` median (highest run `1.038` on `holdout`, limit `1.15`). C batch with header and operands reads `compiler32` `13.48`, `floating32` `13.45` and `floating64` `15.08` ns/insn (`0.33–0.50×` Zydis 5.0.0 visible operands and `0.29–0.43×` full decoding on the merged tree and [x87 rounds](../inst/X87.md#gate-readings-on-rustbox)).
- **C4 vs Zydis 5.0.0 (`28e66ec`, [c4/README.md](../c4/README.md#zydis-on-current-main)):** Intel formatting `0.73–0.93×`, GAS `0.78–0.94×` Zydis AT&T, encoding `0.17–0.29×`.

> **Historical sections below.** The sections up to [Reproduction](#reproduction) record a 13 December 2026 Windows run against Zydis 4.1.1. [A same-host Linux run](#rustbox-zydis-500-development-14-december-2026) and [15 December main](#rustbox-current-main-15-december-2026) record the earlier `rustbox` baseline before the x87 rounds closed `floating16` and `floating32`.

On the three large x86-64 compiler streams the compact Varcha record took 12.40–16.50 ns per instruction. Zydis needed 51.12–57.94 ns to produce an instruction with a retained decoder context. The cost shifted on vector-heavy code. **Requesting operands on every compact AVX and EVEX instruction took longer than decoding a full Varcha record directly.** On those streams Zydis was faster in every measured stage. The two x87 compiler streams also favored Zydis once operands were needed.

This experiment times Varcha's Rust API and the [Zydis split decoder API](https://github.com/zyantific/zydis/blob/v4.1.1/include/Zydis/Decoder.h) with native loops on the same buffers. See [the x86 C interface comparison](../x86-native/RESULTS.md) for per-instruction ABI and formatting costs, Capstone, and wider instruction-set coverage. See [the previous Rust comparisons](../stages/results/amd64/README.md) for iced and yaxpeax. Those runs use other workloads, builds and consumers.

## Measured output

Medians in nanoseconds per instruction on one Windows x64 i5-9600KF host, 13 December 2026. Each descriptive pair below lists Varcha first and Zydis second. The [complete table](windows/medians.csv) covers all 17 streams.

| Stream | Summary / minimal | Compact / context | Operands / visible | Expanded / full |
|---|---:|---:|---:|---:|
| Rust backend | 16.66 / 50.20 | 16.50 / 57.94 | 48.82 / 93.44 | 85.28 / 109.81 |
| C++ | 12.89 / 44.51 | 12.40 / 51.12 | 41.78 / 82.25 | 79.93 / 102.12 |
| Rust holdout | 15.28 / 50.65 | 15.23 / 56.83 | 45.98 / 92.77 | 83.11 / 112.05 |
| SSE | 47.60 / 51.71 | 49.70 / 56.13 | 150.34 / 93.19 | 156.11 / 108.27 |
| AVX | 78.85 / 52.25 | 80.37 / 60.39 | 256.65 / 97.01 | 226.55 / 115.80 |
| EVEX | 92.32 / 55.28 | 90.16 / 66.07 | 274.66 / 106.70 | 238.44 / 120.25 |
| 16-bit compiler | 12.83 / 44.78 | 13.15 / 49.86 | 42.71 / 85.98 | 78.76 / 98.69 |
| 16-bit floating point | 24.33 / 42.44 | 25.09 / 47.27 | 97.30 / 73.72 | 115.91 / 96.21 |
| 32-bit compiler | 12.03 / 43.09 | 11.94 / 45.78 | 37.62 / 66.83 | 72.43 / 82.66 |
| 32-bit floating point | 21.76 / 39.81 | 22.41 / 46.06 | 85.46 / 67.51 | 108.83 / 86.98 |

The pairs represent common requests. The [output storage](windows/sizes.csv) and information returned differ.

- Varcha summary contains position, IP, length, advance, code, flow and availability in 40 bytes. Zydis minimal mode exposes its mnemonic, raw encoding fields, widths and limited attributes in a 328-byte instruction.
- The Varcha compact record borrows source and configuration, taking 48 bytes. Its operands can require replay. The Zydis instruction with ordinary semantics takes 328 bytes and the retained context another 32 bytes. That pair can materialize operands later.
- Varcha compact plus five operand slots adds 160 bytes. Zydis split decoding fills only the visible subset of a five-slot, 400-byte array. Its context is temporary here. Each time includes the preceding decode.
- Direct Varcha expansion returns an editable 304-byte instruction with ordinary flag effects and operands. Zydis full decoding fills an instruction plus a ten-slot, 800-byte operand array including hidden operands. Varcha has separate queries for extended analysis. Neither loop requests them.
- These sizes exclude source, alignment between values, internal temporaries and decoder setup. The benchmark uses a 40-byte Varcha decoder or profile and a 12-byte Zydis decoder. These figures do not measure stack depth or cache misses.

The [Rust driver](main.rs) and [C bridge](bridge.c) make one native call per stream pass. Each pass initializes the relevant decoder or profile, receives the same remaining suffix, advances by its own length and exposes each output to a compiler barrier. A pass has to reproduce its preflight count and sum of end offset XOR native ID. The IDs are engine-specific. The timed loops receive no width hints. Each engine runs once untimed before the first sample. Sixteen rounds rotate all eight stages through every slot twice. Stream order also rotates. Each sample covers whole passes reaching at least 65,536 instructions. The [2,176 samples](windows/samples.csv) cover 156,660,736 decodes. Processor affinity and clock were unrestricted on a shared host. This is warm throughput with small repeated inputs alongside large streams. Small differences may reflect code placement and scheduling.

## Correctness gate

All 1,314,176 bytes and 309,981 instructions in the [pinned inputs](streams.csv) passed before timing, with zero skipped records. The [audit](windows/checks.csv) reports separate per-stream counts. Both engines used the same mode, matching native stack width and byte position as IP for target checks. Varcha used its default feature profile. Zydis used ordinary legacy 16/32 or long 64 settings, plus minimal mode only where specified. The inputs are data and are never executed.

Both the split and full Zydis APIs must agree on every visible operand. Minimal decoding must agree on length, mnemonic and physical operand spans. Varcha compact expansion must agree with direct decoding, including the field map, ordinary effects, summary and availability. Thirteen streams also have frozen LLVM-C or iced fixture widths. The four legacy compiler inputs have pinned counts and a direct Varcha–Zydis comparison at every position.

Cross-engine checks include lengths, normalized mnemonics, LOCK, 202,347 ModRM offsets, 35,347 SIB offsets, displacement and both immediate spans, 60,569 conditional, branch, call or return classifications, 55,952 relative targets and 9,858 IP-relative addresses. The gate checks 290,460 register operands, 77,333 immediates at their Zydis widths and 97,906 visible memory addresses including active index scale and effective displacement at address width. Legacy near targets are compared modulo 32 bits after any 16-bit target wrapping. EVEX mask slots and zeroing map to modifiers.

The gate accepts five documented presentation differences under the following conditions.

| Difference | Count | Required agreement |
|---|---:|---|
| Jcc, SETcc and CMOVcc names | 35,836 | Only E/Z, NE/NZ, A/NBE, AE/NB, G/NLE and GE/NL suffix pairs |
| Wide NOP | 1,199 | Zydis extra operand is register zero of the matching width, ModRM.reg is zero, remaining operand agrees |
| FXCH | 2 | Varcha explicitly lists ST(0) before the matching source |
| MOVSQ | 53 | Zydis hidden destination and source use RDI and RSI with the same 64-bit widths as Varcha's explicit pair |
| LEA differing widths | 2,481 | Varcha describes destination width, Zydis describes effective address width, register and address agree |

Hidden operands are counted separately. The gate does not establish agreement on all hidden state, flags, traps, operand access modes, CPU availability or formatting. Malformed input, processor-specific options, APX and whole-ISA coverage are outside this workload.

## Reproduction

Use Python 3.11.4+ with tar extraction filters, rustc supporting edition 2024, clang and a working native linker. The [recorded build](windows/build.csv) used rustc 1.100.1, one codegen unit, all x86 features, clang 21.1.0 at O3, and separate translation units without LTO. The Rust source digest visits `crates/core/src` then `backends/x86/src`, with Rust paths sorted within each tree. It hashes each repository-relative slash path, a zero byte and LF-normalized source bytes.

Provide the [Zydis 4.1.1 archive](https://codeload.github.com/zyantific/zydis/tar.gz/refs/tags/v4.1.1) and [Zycore-C 1.5.2 archive](https://codeload.github.com/zyantific/zycore-c/tar.gz/refs/tags/v1.5.2) locally. The [runner](run.py) checks SHA-512 before extracting into temporary storage. It compiles only benchmark objects and independent Rust libraries under a fresh output directory. It does not download libraries or add any product dependencies.

For a reproducible subset from current sources, use the [vector compiler workload](../comparison/VECTOR.md) and [legacy fixtures](../x86-legacy/PAIRED.md). Generating the latter also requires llvm-objcopy and the [pinned iced fork](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33). Run from the repository root in PowerShell.

```powershell
$refs = @("--zydis", "D:/refs/zydis-4.1.1.tar.gz", "--zycore", "D:/refs/zycore-c-1.5.2.tar.gz")
python -I -B benchmarks/zydis/run.py @refs --legacy-tests ../iced/src/UnitTests/Intel/Decoder --out target/zydis-legacy
python -I -B benchmarks/comparison/prepare_vector.py --llvm C:/LLVM21/bin/LLVM-C.dll --clang C:/LLVM21/bin/clang.exe --out target/vectors
python -I -B benchmarks/zydis/run.py @refs --amd64 target/vectors --only sse --only avx --only evex --out target/zydis-vectors
```

By default the runner performs the full gate without timing. For the recorded suite, preserve the original [frozen compiler streams](../comparison/COMPACT.md) and [holdout](../comparison/prepare_holdout.py) alongside the three vector inputs. Later compiler builds and backend revisions can change bytes. The runner rejects unrecognized inputs. The archived bytes and third-party libraries are external.

```powershell
python -I -B benchmarks/zydis/run.py @refs --amd64 D:/refs/amd64 --legacy target/zydis-legacy/legacy --out target/zydis-measured --rounds 16
python -I -B benchmarks/zydis/summarize.py target/zydis-measured
```

The [summarizer](summarize.py) rechecks sample order, pass counts, instruction totals and engine checksums before computing medians. Supply the same `--rounds` and `--minimum` if changing either setting.

## rustbox, Zydis 5.0.0 development, 14 December 2026

The Zydis 4.1.1 and Zycore-C 1.5.2 archives are not available on rustbox (Intel Core Ultra 7 265, Linux 7.0.0, rustc 1.100.1, clang 21.1.8). This run builds Zydis from the source checkout in the local mishegos tree instead: commit `b4ebc9a5a8ba3dc38c6097fa8e4438fe54726486` of 2 November 2026, whose `ZYDIS_VERSION` is 5.0.0.0, a development version, with Zycore-C 1.5.2 at `75a36c45ae1ad382b0f4e0ede0af84c11ee69928` from its `dependencies/zycore`. The runner compiles the checkout in place with the same flags as the Windows build, clang at O3 with separate translation units and no LTO, and writes only to its output folder. The prebuilt `libZydis.a` of that tree, a GCC build at O2, is not used. [build.csv](rustbox/build.csv) and [c4-build.csv](rustbox/c4-build.csv) record the commits, versions, a source digest of each tree and that neither tree had modified files.

Builds and gates ran on the efficiency cores 8–19. The timed runs ran on performance core 6 through the host's benchmark runner, which pins with `taskset`, raises the priority to nice -20 and waits until the one-minute load is below 80. The one-minute load was 35–59, from a fuzz campaign and a CI runner on the efficiency cores. The core reported 3.77–4.20 GHz at the start of each run.

### Decoder stages

Medians in nanoseconds per instruction, Varcha first and Zydis second, in the same layout as the Windows table. The [complete table](rustbox/medians.csv) covers all 17 streams. It is one run of 16 rounds and 2,176 samples ([samples](rustbox/samples.csv)). A second run on the same core afterwards ([medians](rustbox/medians-r2.csv)) agreed within 3.6% in every cell.

| Stream | Summary / minimal | Compact / context | Operands / visible | Expanded / full |
|---|---:|---:|---:|---:|
| Rust backend | 10.36 / 41.86 | 10.62 / 45.73 | 34.54 / 65.37 | 74.72 / 74.74 |
| C++ | 8.86 / 35.60 | 8.90 / 38.65 | 31.27 / 56.84 | 69.74 / 68.51 |
| Rust holdout | 10.05 / 41.71 | 9.96 / 45.75 | 34.03 / 65.73 | 74.27 / 74.72 |
| SSE | 7.86 / 35.44 | 10.81 / 39.04 | 36.21 / 59.83 | 80.26 / 68.30 |
| AVX | 8.11 / 37.58 | 12.47 / 40.38 | 43.86 / 61.69 | 90.11 / 70.42 |
| EVEX | 8.90 / 38.98 | 17.17 / 42.21 | 54.57 / 68.68 | 96.19 / 76.86 |
| 16-bit compiler | 5.79 / 27.86 | 5.87 / 31.04 | 30.99 / 50.02 | 78.01 / 61.81 |
| 16-bit floating point | 11.84 / 27.57 | 15.03 / 30.71 | 57.93 / 46.63 | 89.65 / 61.09 |
| 32-bit compiler | 3.64 / 24.72 | 5.16 / 27.89 | 27.69 / 42.42 | 75.26 / 52.17 |
| 32-bit floating point | 9.57 / 24.47 | 12.78 / 27.56 | 51.07 / 41.10 | 85.18 / 53.46 |

On the three large compiler streams the compact record takes 8.90–10.62 ns against 38.65–45.75 ns for a Zydis instruction with its context, and compact plus operands 31.27–34.54 ns against 56.84–65.73 ns for Zydis's visible operands. The editable Varcha record and Zydis full decoding are level there: 69.74–74.72 against 68.51–74.74 ns. Since the Windows run, Varcha's vector stages have changed and Zydis is a different version on a different processor. Compact plus operands is now below Zydis's visible operands on the SSE, AVX and EVEX streams as well. Zydis stays ahead of the expanded record on the vector and legacy streams, and of compact plus operands on both x87 streams. Zydis's own times on this host are 0.57–0.83 of its Windows times. That ratio mixes the processor, the compiler and the Zydis version and is not a version comparison.

[sizes.csv](rustbox/sizes.csv) gives the stored outputs. `ZydisDecodedInstruction` grew from 328 to 352 bytes. The decoder (12 bytes), its context (32) and an operand (80) did not change.

### Decoder gate with Zydis 5

All 17 streams, 1,314,176 bytes and 309,981 instructions, passed the gate with the unchanged bridge. Every count in the [audit](rustbox/checks.csv) equals the Windows audit, including the 35,836 condition-name aliases, 1,199 wide NOPs, 2 FXCH, 53 MOVSQ and 2,481 LEA width differences, 290,460 registers, 77,333 immediates and 97,906 addresses. Only `zydis_sum` differs, because Zydis 5 renumbers its mnemonics and the checksum adds native IDs. The bridge already compiled against the Zydis 5 headers with `-Wall -Wextra -Werror`. Three differences from 4.1.1 showed, and none needs a bridge change:

- The decoded instruction is 24 bytes larger, as above.
- Mnemonic IDs changed, which changes the Zydis checksums. The runner derives each expected checksum from the gate, so no recorded value depends on it.
- `ZydisDecoderInit` enables the new APX decoder mode by default, which accepts REX2 and the APX EVEX forms in 64-bit mode. The bridge keeps Zydis's defaults, and Varcha recognizes APX forms in every profile as well. None of the 17 streams contains an APX encoding.

The 16- and 32-bit streams were regenerated with `--legacy-tests` from the pinned iced tests, clang 21.1.8 and llvm-objcopy 21.1.8. All ten match the hashes in [streams.csv](streams.csv), including `compiler` and `floating` from clang 21.1.0 on Windows. The restored `target/inputs-legacy` has no `floating16` or `floating32`.

### Formatting and encoding for gate C4

[c4.c](c4.c) and [c4.rs](c4.rs) give Zydis's figures for the C4 gate rows `format-intel-inst`, `format-gas-inst` and `encode-inst` on the four C4 streams `mixed`, `backend`, `cpp` and `holdout`. The [C4 benchmark](../c4/README.md#zydis-on-rustbox-14-december-2026) compares them with Varcha and iced from the same session. The driver links no Varcha crate. Zydis decodes each stream once, untimed, with `ZydisDecoderDecodeFull` in 64-bit mode. Each stream starts at address `0x1_4000_1000`, as in `benchmarks/c4`. It keeps every `ZydisDecodedInstruction`, its visible operands packed one after another and the `ZydisEncoderRequest` from `ZydisEncoderDecodedInstructionToEncoderRequest`. The timed rows are:

| Row | Timed call per instruction | Zydis record read |
|---|---|---|
| `format-intel` | `ZydisFormatterFormatInstruction`, default Intel style, into a reused 256-byte buffer at the instruction's address | 352-byte instruction plus 80 bytes per visible operand |
| `format-att` | The same with the default AT&T style | as above |
| `encode` | `ZydisEncoderEncodeInstruction` of the stored request into a reused 15-byte buffer | 400-byte request |
| `encode-decoded` | The conversion to a request, then the same encode | instruction plus visible operands |

Both formatters are created once per stream. The formatted text carries absolute branch and RIP-relative targets. The timed loop reads the first byte of each text, while the gate checks full lengths, so no `strlen` is timed. The request keeps relative operands relative, so the encoder reproduces the instruction at its original address. `encode` is the gate row. `encode-decoded` also shows the cost of starting from Zydis's decoded records, which is where iced's and Varcha's encoders start. Sixteen rounds rotate the four rows through every slot four times, stream order rotates as well, and each sample covers whole passes of at least 200,000 instructions. Every pass must reproduce the gate's instruction count and checksum, and the [summarizer](summarize.py) checks rotation, counts and checksums again.

Before timing, the gate requires the following:

- Zydis's length agrees with every saved boundary of the `.widths` files.
- Every instruction formats in both styles.
- Every request encodes. The bytes either equal the original or decode back, at the same address, to an equivalent instruction. An equivalent instruction has the same request, the same Intel text and the same absolute targets.

| Stream | Instructions | Same bytes | Equivalent | Shorter | Same length | Of which `66 90` | Different |
|---|---:|---:|---:|---:|---:|---:|---:|
| mixed | 282 | 282 | 0 | 0 | 0 | 0 | 0 |
| backend | 103,117 | 102,884 | 233 | 218 | 15 | 7 | 0 |
| cpp | 79,790 | 78,813 | 977 | 963 | 14 | 32 | 0 |
| holdout | 120,891 | 120,891 | 0 | 0 | 0 | 0 | 0 |

[c4-encodings.csv](rustbox/c4-encodings.csv) lists all 1,210 changed encodings. There are four kinds:

| Original | Zydis encoding | backend | cpp |
|---|---|---:|---:|
| Multi-byte NOP `0F 1F /0`, often with repeated `66` and a `2E` prefix | `0F 19 /0`, a reserved-NOP opcode that Zydis also decodes as `nop`, with the shortest displacement, one `66` at most and no `2E`. 0 to 10 bytes shorter. | 226 | 931 |
| Two-byte NOP `66 90` | `90`. The requests differ only in the operand-size hint, which the encoder ignores for a NOP without operands. The gate accepts exactly this difference. | 7 | 32 |
| `jmp` through a register or memory with a redundant REX.W (`48 FF E0`, `48 FF 60 08`) | Without REX.W | 0 | 13 |
| `cmp ecx, [r8]` with a zero 32-bit displacement | Without the displacement, 4 bytes shorter | 0 | 1 |

Zydis therefore re-encodes padding NOPs with an opcode that assemblers do not emit. Because it drops their padding prefixes and displacements, its encode pass writes 0.2% fewer bytes than the backend stream holds and 1.4% fewer for C++. Its record sizes are in [c4-sizes.csv](rustbox/c4-sizes.csv) and the gate counts in [c4-checks.csv](rustbox/c4-checks.csv).

Medians in ns per instruction: the mean of six runs on core 6, alternating with the C4 benchmark, and the range of the six. The per-run [medians](rustbox/c4-medians-r1.csv) and samples are `rustbox/c4-medians-rN.csv` and `rustbox/c4-samples-rN.csv`.

| Stream | `format-intel` | `format-att` | `encode` | `encode-decoded` |
|---|---:|---:|---:|---:|
| mixed | 31.1 (30.7–31.3) | 28.6 (28.2–28.8) | 60.4 (59.6–60.8) | 69.6 (68.2–69.9) |
| backend | 43.9 (42.0–45.5) | 44.4 (41.3–47.8) | 82.0 (77.8–85.9) | 93.8 (89.7–96.0) |
| cpp | 39.0 (37.0–41.0) | 39.1 (36.2–42.0) | 72.8 (69.1–75.6) | 85.4 (81.3–87.8) |
| holdout | 44.4 (42.5–46.1) | 44.3 (41.8–46.4) | 85.4 (81.5–89.1) | 97.8 (93.8–100.3) |

On the three large streams Zydis's times varied by 7–16% between runs, while Varcha's and iced's in the same runs varied by 1–6%. Zydis's stored records for a large stream do not fit in the 30 MB L3 cache: 28–43 MB of instructions plus their operands for formatting, and 32–48 MB of requests for encoding. Varcha's and iced's records take 3–6 MB. Zydis's large-stream rows therefore also measure reading records from memory, and probably vary with the memory traffic of the busy efficiency cores. Its fastest run had the lowest load, 35 against 55–59. On the 282-instruction mixed stream, which stays in cache, Zydis varied by 2.5% at most.

Zydis has no counterpart for the other two C4 rows. Instruction information has no separate query. `ZydisDecoderDecodeFull` already fills operand actions and CPU flag effects, so the decoder stage `full` above includes them. Zydis has no block relocation. `ZydisEncoderEncodeInstructionAbsolute` re-encodes one instruction with absolute targets at a new address. It does not lay out a block, resize branches or move targets that point into the moved block. Neither was timed.

### Linux reproduction

Run these from the repository root. Restore `target/inputs` and `target/inputs-vector` as in [the packed-record benchmark](../inst/README.md). `ZYDIS` is a Zydis checkout with Zycore-C in `dependencies/zycore`. Each run builds and gates first. `--rerun` then times a build that has passed its gate, so building and timing can use different cores. With `--c4` the rounds must be a multiple of four, and the floor defaults to 200,000 instructions.

```sh
ZYDIS=/path/to/zydis   # here src/worker/zydis/zydis of a mishegos tree
TREES="--zydis-tree $ZYDIS --zycore-tree $ZYDIS/dependencies/zycore"
python3 -I -B benchmarks/zydis/run.py $TREES --amd64 target/inputs --amd64 target/inputs-vector \
    --legacy-tests ../iced/src/UnitTests/Intel/Decoder --out target/zydis-rustbox-c6
python3 -I -B benchmarks/zydis/run.py $TREES --c4 --amd64 target/inputs --out target/zydis-rustbox-c4
taskset -c 6 python3 -I -B benchmarks/zydis/run.py --rerun --out target/zydis-rustbox-c6 --rounds 16
taskset -c 6 python3 -I -B benchmarks/zydis/run.py --rerun --out target/zydis-rustbox-c4 --rounds 16
```

## rustbox, current main, 15 December 2026

On 15 December 2026 the user decided that rustbox alone decides the performance gates; the Windows figures stay as history. Gate C6 passed on rustbox on 14 December, on trees older than current `main`. Since then the seventh, eighth and ninth x86 decode rounds, the E1 renames and the second B2/B3 round have changed product code. This section repeats both halves of C6 on `28e66ec`, current `main`: the C batch against the Rust packed loop, and C decoding with header and operands against Zydis. Nothing in the product changed for it. The [C4 rows against Zydis](../c4/README.md#zydis-on-current-main) were re-run in the same session.

All runs were pinned to performance core 6 at nice -20, through the host's runner, which waits for a one-minute load below 80. The load was 2.3–2.7 during the runs of the 64-bit streams, against 35–59 on 14 December. Zydis's stage times are 0.75–0.81 of their 14 December values, and so are those of Varcha's operands and expanded record (0.76–0.81), so the times below are not comparable with the earlier tables. Varcha's summary and compact view, which the decode rounds changed, take 0.57–0.91 of their earlier times. [Raw output](rustbox/main-28e66ec/) holds the Zydis medians and samples of both runs, the C batch figures of each run (`c-batch.csv`) and the load of every run (`runs.csv`). For the [16- and 32-bit streams](#c-rows-on-the-16--and-32-bit-streams) it holds `c-batch-legacy.csv`, `runs-legacy.csv` and the six further Zydis runs, `medians-sN.csv` and `samples-sN.csv`.

### C batch against the Rust packed loop

`libvarcha.so` was built with `CARGO_INCREMENTAL=0` (`cargo build --release -p varcha-c`) from `28e66ec`, and [c_bench.c](../inst/c_bench.c) was compiled against it with clang 21.1.8 at `-O2`. The Rust packed loop is the `inst` job of the [packed-record benchmark](../inst/README.md), built with `CARGO_INCREMENTAL=0`. There were three rotations: the packed-record benchmark (five rounds of at least 300,000 instructions, all streams), then `c_bench` (seven rounds of at least 300,000) on the four compiler streams and on the three vector streams. These runs use `c_bench`'s default 64-bit profile; the 16- and 32-bit streams are [below](#c-rows-on-the-16--and-32-bit-streams). Medians of the three runs in ns per instruction, and the range of the per-run ratios:

| Stream | Rust `inst` | C batch | C batch with header and operands | C batch / Rust `inst` |
|---|---:|---:|---:|---:|
| Mixed Rust | 6.37 | 5.75 | 15.59 | 0.89–0.91 |
| Rust backend | 11.76 | 12.30 | 25.63 | 1.04–1.05 |
| C++ client | 8.46 | 8.69 | 20.96 | 1.03 |
| Held-out Rust | 11.60 | 12.17 | 25.72 | 1.05–1.06 |
| SSE | 6.78 | 6.54 | 16.94 | 0.96–0.97 |
| AVX | 6.73 | 7.15 | 17.88 | 0.99–1.07 |
| EVEX | 7.28 | 7.54 | 18.35 | 1.02–1.06 |

The C batch is 0.89–1.06 times the Rust packed loop on all seven streams, within gate C6's 15%. On 14 December it was 0.92–1.10 on the four compiler streams.

### C decoding with details against Zydis 5

[run.py](run.py) built the decoder comparison again from this tree into `target/zydis-main-c6`. It used the same Zydis 5.0.0 development checkout `b4ebc9a` with Zycore-C `75a36c4`, both unmodified, and Varcha's crates at `28e66ec` ([build.csv](rustbox/main-28e66ec/build.csv)). The 16- and 32-bit streams were regenerated from the pinned iced tests. All 17 streams passed the gate before timing, with an audit identical to that of 14 December ([checks.csv](rustbox/checks.csv)), checksums included. Two runs of 16 rounds followed, agreeing within 4.5% in every cell. C decoding with header and operands, from the runs above, against Zydis decoding with visible operands and full decoding: means of the two Zydis runs with their range, and ratio ranges over every pair of a C run and a Zydis run:

| Stream | C batch with header and operands | Zydis visible | Zydis full | C / visible | C / full |
|---|---:|---:|---:|---:|---:|
| Mixed Rust | 15.59 | 40.39 (40.36–40.43) | 50.35 (49.94–50.76) | 0.38–0.39 | 0.30–0.31 |
| Rust backend | 25.63 | 50.94 (50.89–50.99) | 58.09 (58.04–58.13) | 0.50–0.51 | 0.44 |
| C++ client | 20.96 | 44.20 (44.09–44.32) | 53.13 (53.06–53.20) | 0.47–0.48 | 0.39–0.40 |
| Held-out Rust | 25.72 | 51.14 (51.10–51.17) | 58.21 (58.12–58.30) | 0.50–0.51 | 0.44–0.45 |
| SSE | 16.94 | 46.64 (46.54–46.75) | 53.38 (53.27–53.48) | 0.35–0.37 | 0.31–0.32 |
| AVX | 17.88 | 47.92 (47.68–48.16) | 54.42 (54.26–54.58) | 0.36–0.38 | 0.32–0.34 |
| EVEX | 18.35 | 52.62 (52.36–52.88) | 59.61 (59.42–59.79) | 0.34–0.36 | 0.30–0.32 |

C decoding with header and operands takes 15.6–25.7 ns on the four compiler streams and 16.9–18.4 ns on the vector streams. That is 0.34–0.51 times Zydis's decoding with visible operands and 0.30–0.45 times its full decoding on all seven streams.

The Rust stages of run 1, in the layout of the earlier table. The [complete table](rustbox/main-28e66ec/medians-r1.csv) covers all 17 streams, and so does [run 2](rustbox/main-28e66ec/medians-r2.csv):

| Stream | Summary / minimal | Compact / context | Operands / visible | Expanded / full |
|---|---:|---:|---:|---:|
| Rust backend | 9.37 / 32.56 | 7.89 / 35.56 | 26.89 / 50.99 | 57.46 / 58.04 |
| C++ | 6.72 / 27.78 | 6.32 / 29.92 | 24.32 / 44.32 | 53.51 / 53.20 |
| Rust holdout | 9.19 / 32.41 | 7.41 / 35.73 | 26.44 / 51.17 | 57.08 / 58.30 |
| SSE | 5.05 / 27.80 | 7.98 / 30.52 | 27.93 / 46.75 | 61.26 / 53.48 |
| AVX | 4.63 / 28.80 | 9.00 / 31.52 | 33.69 / 47.68 | 69.26 / 54.26 |
| EVEX | 5.15 / 30.55 | 12.55 / 33.25 | 42.26 / 52.88 | 74.17 / 59.42 |
| 16-bit compiler | 4.44 / 21.69 | 4.61 / 24.05 | 24.21 / 38.90 | 60.60 / 48.17 |
| 16-bit floating point | 9.31 / 21.05 | 11.54 / 23.36 | 46.94 / 36.92 | 69.68 / 47.65 |
| 32-bit compiler | 2.76 / 19.22 | 4.07 / 21.58 | 21.72 / 33.20 | 58.26 / 40.71 |
| 32-bit floating point | 7.56 / 18.90 | 9.83 / 21.49 | 41.01 / 32.06 | 65.96 / 41.67 |

The stage comparison has the same exceptions as on 14 December. Varcha's compact view plus operands is slower than Zydis's visible operands on the 16- and 32-bit floating-point streams: 46.94 against 36.92 and 41.01 against 32.06 ns. The 304-byte expanded record is level with Zydis's full decoding on the three large compiler streams (53.51–57.46 against 53.20–58.30 ns) and slower on the vector and legacy streams. None of these is a C row.

### C rows on the 16- and 32-bit streams

[c_bench.c](../inst/c_bench.c) now takes an optional fourth argument, the mode: 16, 32 or 64. It sets the `mode` field of the `va_default` profile, as the C client does, and starts the stream at the packed-record benchmark's address for that mode: 0x1000, 0x401000 or 0x140001000. Without the argument, `c_bench` runs and prints as before. It was compiled as above, against `libvarcha.so` rebuilt after merging `main` at `04af33c`, which changed no product code; the library is byte-identical to the `28e66ec` build. It ran on the ten 16- and 32-bit streams that run.py regenerated from the pinned iced tests (`target/zydis-main-c6/legacy`). Through the C interface each stream decodes to its pinned instruction count. The packed-record benchmark has eight of these streams; it lists no `floating16` or `floating32`.

**Same protocol.** Three rotations on core 6: the packed-record benchmark on every stream, then `c_bench` with seven rounds of at least 300,000 instructions on each of the ten streams. Another user's build kept the one-minute load at 16.7–18.6. The Zydis columns are the two runs above, made at a load of 2.4–2.7. Ratios cover every pair of a C run and a Zydis run. Medians in ns per instruction:

| Stream | Rust `inst` | C batch | C batch with header and operands | Zydis visible | Zydis full | C batch / Rust `inst` | C / visible | C / full |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| address16 | 6.07 | 7.50 | 20.85 | 42.35 | 50.20 | 1.00–1.24 | 0.40–0.50 | 0.33–0.42 |
| arithmetic16 | 8.42 | 8.94 | 21.97 | 39.00 | 48.43 | 0.98–1.09 | 0.45–0.57 | 0.37–0.46 |
| branch16 | 7.85 | 7.38 | 18.97 | 33.09 | 47.89 | 0.94–1.01 | 0.46–0.58 | 0.32–0.40 |
| compiler16 | 8.07 | 8.01 | 20.29 | 39.00 | 48.30 | 0.97–1.02 | 0.44–0.54 | 0.35–0.43 |
| floating16 | – | 55.02 | 68.09 | 36.87 | 47.69 | – | 1.50–1.86 | 1.16–1.44 |
| address32 | 7.32 | 6.76 | 20.20 | 42.03 | 49.97 | 0.90–0.92 | 0.39–0.49 | 0.33–0.41 |
| arithmetic32 | 9.03 | 9.03 | 22.23 | 39.48 | 49.02 | 0.98–1.02 | 0.45–0.57 | 0.36–0.46 |
| branch32 | 7.95 | 7.62 | 19.53 | 33.25 | 47.88 | 0.96–0.98 | 0.47–0.59 | 0.32–0.41 |
| compiler32 | 5.93 | 6.20 | 17.97 | 33.12 | 40.75 | 1.01–1.07 | 0.44–0.55 | 0.36–0.44 |
| floating32 | – | 46.66 | 58.47 | 32.09 | 41.64 | – | 1.53–1.84 | 1.18–1.42 |

The core's clock changed during these runs. Rotation 1 ran about 20% faster than rotations 2 and 3, for both programs. In rotation 2 the packed-record benchmark timed `address16`, its first 16-bit stream, before the change and `c_bench` timed it after, which gives the one C/Rust ratio above 1.15. The C runs' higher load also raises their ratios to the Zydis runs.

**Alternated with Zydis.** Six more rotations, at a load of 13.0–15.6. Each ran `c_bench` on the ten streams, the packed-record benchmark on its eight 16- and 32-bit streams only (`VARCHA_BENCH_STREAMS`), then Zydis again (`run.py --rerun --rounds 16`). Each ratio pairs runs of the same rotation:

| Stream | Rust `inst` | C batch | C batch with header and operands | Zydis visible | Zydis full | C batch / Rust `inst` | C / visible | C / full |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| address16 | 6.55 | 6.65 | 18.38 | 47.84 | 58.49 | 0.99–1.03 | 0.32–0.48 | 0.27–0.40 |
| arithmetic16 | 7.95 | 7.88 | 19.73 | 43.71 | 55.34 | 0.97–1.00 | 0.37–0.56 | 0.30–0.45 |
| branch16 | 6.93 | 6.69 | 16.95 | 36.97 | 53.64 | 0.94–0.99 | 0.39–0.57 | 0.26–0.40 |
| compiler16 | 7.13 | 7.09 | 18.21 | 43.50 | 54.56 | 0.95–1.00 | 0.35–0.53 | 0.28–0.42 |
| floating16 | – | 48.49 | 60.68 | 41.02 | 53.76 | – | 1.24–1.82 | 0.95–1.40 |
| address32 | 6.73 | 5.97 | 17.73 | 47.50 | 58.30 | 0.84–0.93 | 0.31–0.47 | 0.26–0.40 |
| arithmetic32 | 8.23 | 7.93 | 19.58 | 44.12 | 55.57 | 0.92–1.03 | 0.37–0.55 | 0.30–0.45 |
| branch32 | 7.16 | 6.61 | 17.04 | 37.48 | 53.73 | 0.90–0.97 | 0.37–0.58 | 0.26–0.41 |
| compiler32 | 5.53 | 5.53 | 16.00 | 36.96 | 46.05 | 0.99–1.13 | 0.36–0.55 | 0.29–0.45 |
| floating32 | – | 40.80 | 51.83 | 35.89 | 47.38 | – | 1.21–1.82 | 0.93–1.40 |

**The x87 streams in the packed-record benchmark.** The packed-record benchmark has no width file for its two compiler streams. It takes their boundaries from iced and checks Varcha's records against them and against the full decoder. Linked under those two names, `floating16` and `floating32` passed both checks. Six rotations followed at a load of 7.0–8.8, each running `c_bench` on the two streams and then the packed-record benchmark on them alone:

| Stream | Rust `inst` | C batch | C batch with header and operands | C batch / Rust `inst` |
|---|---:|---:|---:|---:|
| floating16 | 47.07 | 53.89 | 67.01 | 1.14–1.16 |
| floating32 | 39.60 | 45.61 | 57.80 | 1.13–1.20 |

* **The eight integer streams pass both halves.** C decoding with header and operands is 0.31–0.59× Zydis's visible operands and 0.26–0.46× its full decoding in every run of both sets. Even the slowest C run against the fastest Zydis run is at most 0.59× and 0.46×. The C batch is 0.84–1.13× the Rust packed loop in the alternated runs.
* **The x87 streams `floating16` and `floating32` miss the Zydis half.** Across the 15 runs of the three sets, C decoding with header and operands takes 53.2–68.5 ns on `floating16` and 46.0–59.0 ns on `floating32`. Zydis takes 36.8–47.8 and 32.1–41.4 ns with visible operands, and 47.7–61.8 and 41.6–53.5 ns for full decoding. Fastest run against fastest run, C is 1.45× Zydis's visible operands and 1.12× its full decoding on `floating16`, and 1.43× and 1.10× on `floating32`. In the first two sets the per-run ratios are 1.21–1.86 against visible operands and 0.93–1.44 against full decoding. They fall below 1.0 only in rotations where Zydis ran about 20% slower than in its other runs. Even the C batch without header and operands, 42.8 and 36.1 ns at its fastest, takes longer than Zydis's decoding with visible operands.
* **The x87 streams straddle the 15% half.** The C batch is 1.14–1.16× the Rust packed loop on `floating16` and 1.13–1.20× on `floating32`, above 1.15 in one and in three of the six runs. On the other fifteen streams it is 0.84–1.13×, apart from the one rotation with a clock change above.
* **Where the time goes.** On the x87 streams the packed record itself is slow. The Rust packed loop takes 47.1 and 39.6 ns there, against 5.5–8.2 ns on the integer 16- and 32-bit streams, while the compact view takes 9.8–15.0 ns in the Zydis runs. The Rust stage comparison above already shows compact view plus operands above Zydis's visible operands on both streams. The C interface adds 6–7 ns per record on the x87 streams, against −0.8 to +0.1 ns on the integer ones.

**C6 on rustbox at `28e66ec`.** The C batch is within 15% of the Rust packed loop on the seven 64-bit streams and the eight integer 16- and 32-bit streams (0.84–1.13×, apart from the one rotation with a clock change). On the two x87 streams it is 1.13–1.20×, at the limit. C decoding with header and operands is below Zydis on 15 of the 17 streams: 0.31–0.59× its visible operands and 0.26–0.46× its full decoding. It misses on `floating16` and `floating32`, fastest run against fastest run at 1.43–1.45× Zydis's visible operands and 1.10–1.12× its full decoding. C6 therefore does not hold on the two x87 streams.

> **Closed by the x87 rounds (15–19 December 2026).** Adding `X87_HEADS` in the 16/32-bit plain reader and long-mode `x87_record` heads brought `floating16` and `floating32` to `16.06` and `14.20` ns/insn (`0.41–0.50×` and `0.42–0.45×` Zydis visible operands; `0.32–0.38×` and `0.32–0.34×` full decoding; C batch `0.89–1.04×` and `0.91–0.98×` Rust `inst`). See [benchmarks/inst/X87.md](../inst/X87.md#gate-readings-on-rustbox) and [STATUS.md](../../STATUS.md#performance).
