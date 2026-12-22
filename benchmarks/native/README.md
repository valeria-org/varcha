# Selecting compact decoders at runtime

> **Scope note (ABI 10, 22 December 2026).** `NativeDecoder`, `NativeView` (`48` bytes) and `NativeRecord` (`56` bytes) now cover all 10 active targets (`1..=10`). The timings below are a historical 13 December 2026 Windows x64 snapshot covering x86 and A64; see [../README.md](../README.md) for current `rustbox` measurements across all 10 backends.

For code that knows its architecture, `CompactStream` can use the typed x86 or A64 decoder. When the input determines the architecture, [NativeDecoder](../../crates/disasm/src/native.rs) validates its profile once and selects a typed visitor once per chunk. `NativeView` borrows the decoder and input. The [stream adapter](../../crates/disasm/src/compact.rs) supports alternating records, summaries, snapshots and batches. A batch writes only its accepted prefix. On error the stream remains at the first unaccepted instruction.

The decoder, borrowed view and optional view slot each occupied **48 bytes** in the measured x64 build with both targets enabled. A 64-slot native batch therefore needs 3,072 bytes of caller storage. The visitor needs no batch array. For retained records, `view.snapshot(at)` checks the instruction pointer and A64 state against the incoming checkpoint and copies the original span. It uses the caller's byte position.

## Visitor and batch measurements

The [harness](bench.rs) compares five paths on the same buffers. Expanded visits return editable instructions. Typed and native visits return borrowed views. Batch loops reuse a 64-slot array and read each accepted result back. Every loop exposes its records to a compiler barrier and computes the same rolling digest of instruction codes and lengths. The batch timings include the second traversal, so differences include the cost of consuming the array.

The table reports median nanoseconds per instruction on one Intel Core i5-9600KF host running Windows x64, with rustc 1.100.1, the release profile and `varcha` features `all`. One warm-up rotation precedes 20 timed rounds per stream. Each round visits all five methods, rotating the starting method. Every sample covers complete passes totaling at least 131,072 instructions. [700 raw samples](samples.csv) · [Medians by candidate](medians.csv)

| Stream | Count | Expanded visit | Typed visit | Native visit | Typed batch | Native batch | Native batch before |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| x86 16-bit | 197 | 82.49 | 20.21 | 20.14 | 19.92 | 16.28 | 27.80 |
| x86 32-bit | 258 | 77.25 | 19.85 | 19.38 | 19.30 | 15.94 | 26.47 |
| Rust backend | 103,117 | 85.34 | 18.86 | 18.74 | 18.77 | 16.68 | 24.93 |
| Held-out Rust | 120,891 | 85.53 | 17.95 | 17.83 | 17.85 | 15.79 | 24.18 |
| C++ | 79,790 | 84.71 | 17.89 | 17.70 | 17.71 | 14.78 | 24.36 |
| A64 compiler | 90,536 | 43.82 | 12.30 | 12.96 | 14.09 | 14.50 | 21.18 |
| A64 SIMD | 290 | 51.69 | 18.90 | 19.62 | 20.99 | 21.60 | 29.86 |

**Native batch medians decreased by 27.7–41.4%** across these inputs relative to the [first implementation](before.csv). Runtime visits were within 2.4% of typed visits on x86. A64 runtime visits cost 3.8–5.4% more than typed visits. The two builds ran separately on the same host. Small differences between builds can reflect compiler layout and system variation.

## What changed

The earlier implementation omitted inline hints from `NativeView::summary`, the `CompactView` forwarding methods and `CompactReader::profile` on `NativeDecoder`. The compiler emitted two calls to the summary code in the native batch consumer. Adding ordinary `#[inline]` hints removed those calls, kept the existing generic batch loop, and let the compiler project the fields used for advancement and checksum. The typed batch and visitor functions retained the same code and frame sizes. On this compiler, the native batch consumer also inlined x86 compact reads that the typed batch kept out of line.

[Local code and frame sizes](resources.csv) come from optimized compiler assembly, assembled with LLVM 21.1.0 `llvm-mc -triple x86_64-pc-windows-msvc -filetype=obj` and inspected by [the COFF reporter](../stages/prepare.py). The native batch function grew from 3,054 to 3,180 executable bytes. Its local stack allocation including saved registers dropped from 3,448 to 3,400 bytes. These values include the slots and exclude nested calls and return addresses. They describe the benchmark consumer. Public Rust record sizes have no fixed ABI.

Three other experiments passed the same preflight. The [candidate medians](medians.csv) are exploratory. Each experiment used a separate executable and none of these three changes is enabled.

* `visit` selected a typed visitor once per batch. A64 took 13.87 and 20.43 ns per record. The x86 runtime batch times increased to 17.56–20.13 ns.
* `force_read` forced the x86 `read_at` adapter to inline. The typed x86 visitor shrank to 14.18–15.55 ns per record but grew from 604 to 1,547 executable bytes.
* `force_both` also forced `CompactStream::try_decode` to inline. Typed x86 batches fell to 13.66–15.64 ns. Runtime batches on the same x86 streams rose to 15.23–19.84 ns. The complete consumer object grew from 34,816 to 39,500 executable bytes. Forcing either variant increased both the x86 typed and native visitor frames by 32 bytes.

The [additional controls](smoke.csv) report six-run medians from the existing [seek](../seek/bench.rs) and [snapshot](../snapshots/bench.rs) checks over 1,024 instructions per pass. The three variants rotated through the run order twice. AMD64 seek ranged from 6.69 to 7.03 ns and compact snapshot capture from 19.56 to 19.99 ns. A64 seek ranged from 11.52 to 12.06 ns and compact snapshot capture from 19.86 to 20.52 ns. These operations primarily use summary paths.

## Checks

Before timing, the harness compares native and typed views with expanded decoding. It checks incoming checkpoints, instruction lengths, complete expansion, modifiers, opcode offsets and operands. Every timed call must match the expected digest. The offline checker validates all 700 rows for order, positive timings, expected counts, pass counts and per-stream checksums.

The AMD64 streams reuse [LLVM boundaries](../comparison/compiler/README.md). The 16- and 32-bit programs use the expanded decoder to obtain boundaries in this harness. Their exact input hashes and counts also match the [separate Zydis comparison](../zydis/streams.csv). Both [A64 corpora](../arm/word/streams.csv) use four-byte boundaries. They are decoded on the same x64 host. No input instructions execute.

The [Rust tests](../../crates/disasm/tests/native.rs) compare visitor, batch, snapshot and summary outcomes at every cut of the shared parity rows, including non-final input, retries, retained views, instruction pointer wrap and overflow. A custom reader independently exercises zero progress, overlong views, a failing read, non-unit address advances and cursor overflow following a successful record. It also checks that untouched slots retain their previous contents.

## Reproduction

Run the offline checks from the repository root with Python 3. New timings require a Rust toolchain, the frozen x86 and A64 inputs and the existing dependency-free Cargo workspace. Use the [input manifest](inputs.csv) to identify matching files. The script verifies lengths and hashes before compiling. It also checks the benchmark source. Executable fingerprints in [artifacts.csv](artifacts.csv) refer to the measured host and toolchain.

```powershell
python -I -B benchmarks/native/compare.py
python -I -B benchmarks/native/compare.py --csv benchmarks/native/before.csv
cargo test --frozen -p varcha --features all --test native
python -I -B benchmarks/native/compare.py --streams $x86Corpus $armCorpus --csv target/native-new.csv
```

The streams come from the [legacy x86](../x86-legacy/README.md), [AMD64 compiler](../comparison/compiler/README.md) and [A64 word](../arm/word/README.md) measurements. Assemble the five x86 inputs and three AMD64 width files in one directory and the two A64 inputs in another. Regenerating a compiler workload under a different toolchain can change its hash. Compare revisions using the same bytes.
