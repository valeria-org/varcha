# Native decoder stages compared with Zydis 4.1.1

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
