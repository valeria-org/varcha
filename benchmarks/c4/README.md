# Gate C4 comparisons with iced

This standalone crate times formatting, encoding, instruction information and block relocation for Varcha and iced on the same pre-decoded compiler streams. Before timing, both engines must decode the same instruction boundaries. iced lives only in this workspace.

```powershell
cargo build --offline --release --manifest-path benchmarks/c4/Cargo.toml
cmd /c start "" /b /wait /high /affinity 0x20 target\c4-bench\release\varcha-c4.exe target\inputs 5 200000
```

Prepare `target\inputs` as described in [the packed-record benchmark](../inst/README.md). The arguments are the input folder, rounds, the minimum instructions per sample and an optional operation prefix such as `format`. `VARCHA_C4_ONLY=encode,relocate` restricts a run to the named operations. The output gives the median ns per instruction for each engine and their ratio.

| Operation | Varcha | iced |
|---|---|---|
| `format-*` | `x86::format` of the general record into a reused `String` | The matching formatter into a reused `String` |
| `format-*-inst` | `InstFormatter::format` of the packed `x86::Inst` with its source bytes into a reused `String` | as above |
| `encode` | `x86::encode` at the original IP | `Encoder::encode` at the original IP, reusing the buffer |
| `encode-inst` | `InstEncoder::encode` of the packed `x86::Inst` at the original IP, one encoder per pass | as above |
| `info` | `x86::analyze` plus a full `x86::usage` visit | `InstructionInfoFactory::info`, both use lists, and the read and written flags |
| `info-inst` | A full `x86::usage_inst` visit on pre-decoded `x86::Inst` records, flags from its summary | As `info` |
| `relocate` | `relocate` of the whole stream to IP + 16 MiB, caller storage preallocated | `BlockEncoder::encode` of the pre-decoded stream to the same address |
| `relocate-bytes` | as `relocate` | Decoding the stream into a reused `Vec`, then `BlockEncoder::encode` as above |

Each formatter, Varcha's `InstFormatter` and iced's, is created once per stream and reused across rounds. The two engines report different information. Varcha's usage also covers implicit stack and segment uses, and its effects keep conditional and undefined flags apart. Treat these figures as costs of the respective public APIs.

## Which record each row measures

iced's formatters, encoder and instruction information take `iced::Instruction`, its 40-byte decoded record. Varcha's counterpart is the packed 48-byte `x86::Inst`, which `CompactDecoder::decode_inst` returns. The 304-byte general `Instruction` carries the source bytes, effects and an operand array, and on the three large streams merely reading it costs about 20 ns per instruction. Gate C4 therefore compares iced's record with the packed record:

| Gate row | Varcha | iced | Also reported |
|---|---|---|---|
| Formatting | `format-*-inst`: `InstFormatter::format` | `format-*` | `format-*`, the general record |
| Encoding | `encode-inst`: `InstEncoder::encode` | `encode` | `encode`, the general record |
| Instruction information | `info-inst`: `usage_inst` | `info` | `info`, the general record |
| Relocation | `relocate-bytes`: `relocate` from the stream's bytes | iced decoding the bytes, then `BlockEncoder::encode` | `relocate`, against the block encoder alone |

Varcha has no relocation entry point that takes pre-decoded records: `relocate` takes bytes and decodes them itself, and the layout engine works on general records. iced's `BlockEncoder` cannot start from bytes. The like-for-like task is therefore bytes in, relocated bytes out, with each engine's decoder in the timed call. The `relocate` row, which leaves iced's decoding untimed, stays in every table. Both rows share the same Varcha call.

**Decision, 14 December 2026.** The user left the choice of the iced side to the maintainers. Gate C4 uses `relocate-bytes`. Timing iced's block encoder alone would compare a bytes-to-bytes call with half of a task, and adding a Varcha entry point that relocates pre-decoded records only to match iced's shape would add API surface no caller has asked for. The `relocate` row keeps showing the stricter comparison.

## rustbox, 14 December 2026

The second host: Intel Core Ultra 7 265 under Linux 7.0.0, rustc 1.100.1, commit `a43b44a`, built with `CARGO_INCREMENTAL=0` (see the [packed-record benchmark](../inst/README.md#rustbox-14-december-2026) for why, and for the host). Pinned to performance core 3 at nice −20 with `taskset`, five rounds of at least 200,000 instructions, three runs alternated with the other suites while another user's CI builds kept the one-minute load average at 40–55. Cells give Varcha / iced in ns per instruction (medians of the three runs) and the range of the per-run ratios.

```sh
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=target/bench-ni cargo build --release --offline --manifest-path benchmarks/c4/Cargo.toml
sudo nice -n -20 sudo -u "$USER" taskset -c 3 target/bench-ni/release/varcha-c4 target/inputs 5 200000
```

The gate rows, on packed records:

| Row | mixed | backend | cpp | holdout |
|---|---|---|---|---|
| format-intel-inst | 26.4 / 32.9, 0.80 | 40.8 / 52.0, 0.78 | 35.7 / 46.8, 0.76–0.77 | 41.6 / 52.0, 0.80–0.81 |
| format-masm-inst | 26.8 / 34.7, 0.77–0.79 | 41.1 / 55.5, 0.74–0.75 | 36.1 / 50.2, 0.71–0.72 | 42.4 / 55.9, 0.75–0.76 |
| format-nasm-inst | 26.4 / 32.5, 0.81–0.82 | 40.6 / 52.5, 0.76–0.78 | 35.5 / 47.3, 0.75–0.76 | 42.0 / 53.1, 0.79 |
| format-gas-inst | 33.6 / 31.9, 1.02–1.06 | 45.1 / 54.0, 0.83–0.84 | 39.5 / 46.9, 0.83–0.84 | 45.9 / 54.2, 0.84–0.85 |
| format-fast-inst | 10.3 / 10.9, 0.93–0.99 | 24.2 / 19.5, 1.24–1.25 | 18.5 / 16.0, 1.15–1.16 | 24.2 / 19.9, 1.21–1.22 |
| encode-inst | 15.4 / 14.4, 1.06–1.11 | 25.8 / 28.3, 0.91–0.93 | 20.8 / 21.0, 0.98–0.99 | 25.8 / 28.6, 0.90–0.91 |
| info-inst | 10.2 / 11.0, 0.90–0.93 | 18.3 / 18.4, 0.98–1.00 | 14.6 / 15.9, 0.89–0.94 | 17.5 / 18.9, 0.91–0.94 |
| relocate-bytes | 101.5 / 77.1, 1.32 | 274.1 / 179.6, 1.41–1.54 | 231.9 / 147.4, 1.51–1.75 | 205.5 / 179.3, 1.11–1.23 |

On this host the packed rows pass for Intel, MASM and NASM formatting and for instruction information on all four streams, and for encoding on the three large streams. They miss for Fast formatting on the three large streams (1.15–1.25), for GAS formatting (1.02–1.06) and encoding (1.06–1.11) on the mixed stream, and for relocation on all four (1.11–1.75). The relocation ratios moved most between runs: the C++ stream measured 1.57, 1.51 and 1.75 in the three runs.

The rows on general records, same runs:

| Row | mixed | backend | cpp | holdout |
|---|---|---|---|---|
| format-intel | 27.2 / 32.8, 0.83 | 46.6 / 52.0, 0.87–0.91 | 39.6 / 46.8, 0.81–0.86 | 45.4 / 52.0, 0.86–0.91 |
| format-masm | 27.3 / 34.5, 0.77–0.80 | 46.6 / 56.1, 0.82–0.85 | 40.1 / 50.1, 0.76–0.84 | 46.0 / 56.3, 0.80–0.85 |
| format-nasm | 27.5 / 32.2, 0.85–0.87 | 45.5 / 53.2, 0.84–0.87 | 39.6 / 46.8, 0.81–0.85 | 45.4 / 53.5, 0.84–0.88 |
| format-gas | 34.9 / 31.9, 1.07–1.10 | 50.1 / 54.3, 0.91–0.95 | 44.1 / 47.4, 0.90–0.97 | 50.1 / 54.3, 0.91–0.94 |
| format-fast | 9.4 / 11.2, 0.83–0.84 | 33.2 / 19.5, 1.67–1.75 | 27.9 / 15.9, 1.56–2.00 | 32.5 / 20.0, 1.52–1.76 |
| encode | 18.3 / 14.5, 1.26–1.28 | 37.9 / 28.3, 1.20–1.37 | 30.1 / 21.0, 1.35–1.78 | 36.5 / 28.6, 1.23–1.69 |
| info | 30.9 / 11.1, 2.67–2.82 | 38.5 / 18.4, 2.04–2.12 | 37.9 / 15.9, 2.38–2.40 | 38.5 / 18.8, 2.02–2.05 |
| relocate | 101.9 / 63.6, 1.60–1.62 | 269.4 / 161.9, 1.63–1.76 | 224.2 / 130.3, 1.70–2.05 | 205.4 / 162.5, 1.26–1.42 |

## Zydis on rustbox, 14 December 2026

[benchmarks/zydis](../zydis/README.md#formatting-and-encoding-for-gate-c4) times Zydis's formatter and encoder on the same four streams. Zydis 4.1.1 is not available on rustbox (Intel Core Ultra 7 265, Linux 7.0.0), so it builds a Zydis 5.0.0 development checkout, commit `b4ebc9a5` of 2 November 2026, with clang 21.1.8 at O3 and without LTO. Zydis decodes each stream once, untimed. The timed loops then format the stored records with `ZydisFormatterFormatInstruction` into a reused buffer at each instruction's address, or encode the `ZydisEncoderRequest` that `ZydisEncoderDecodedInstructionToEncoderRequest` made from them. Zydis's AT&T style is the counterpart of `format-gas-inst`. Each engine uses its default formatter options. Varcha and iced come from this crate's `varcha-c4`, built by cargo with `CARGO_INCREMENTAL=0` from `a43b44a` (rustc 1.100.1), with `VARCHA_C4_ONLY=format-intel-inst,format-gas-inst,encode-inst` and the arguments `5 200000`. Six pairs of runs alternated the two executables on performance core 6, pinned at nice -20. A fuzz campaign and a CI runner kept the efficiency cores busy, at a one-minute load of 35–59.

Means of the six runs in ns per instruction, and the range of the six paired ratios:

| Stream | Row | Varcha | iced | Zydis | Varcha / iced | Varcha / Zydis |
|---|---|---:|---:|---:|---:|---:|
| mixed | format-intel-inst | 25.8 | 32.1 | 31.1 | 0.80–0.82 | 0.82–0.85 |
| mixed | format-gas-inst | 32.9 | 31.3 | 28.6 | 1.03–1.08 | 1.14–1.16 |
| mixed | encode-inst | 14.9 | 13.9 | 60.4 | 1.06–1.08 | 0.24–0.25 |
| backend | format-intel-inst | 39.5 | 50.4 | 43.9 | 0.78–0.80 | 0.86–0.94 |
| backend | format-gas-inst | 43.7 | 52.8 | 44.4 | 0.81–0.84 | 0.91–1.06 |
| backend | encode-inst | 25.1 | 27.5 | 82.0 | 0.91–0.92 | 0.29–0.32 |
| cpp | format-intel-inst | 34.7 | 45.3 | 39.0 | 0.76–0.78 | 0.85–0.94 |
| cpp | format-gas-inst | 38.4 | 45.6 | 39.1 | 0.83–0.86 | 0.92–1.06 |
| cpp | encode-inst | 20.1 | 20.5 | 72.8 | 0.97–0.99 | 0.26–0.29 |
| holdout | format-intel-inst | 40.6 | 50.2 | 44.4 | 0.80–0.82 | 0.88–0.96 |
| holdout | format-gas-inst | 44.3 | 52.5 | 44.3 | 0.84–0.85 | 0.96–1.07 |
| holdout | encode-inst | 24.9 | 27.6 | 85.4 | 0.87–0.92 | 0.28–0.31 |

- **Intel formatting** from packed records is below Zydis on all four streams.
- **GAS formatting** is 1.14–1.16× Zydis's AT&T style on the mixed stream. In these runs it is also 1.03–1.08× iced there, against 0.97–0.98 on Windows. On the large streams the paired ratios straddle 1.0, at 0.91–1.07.
- **Encoding** costs 0.24–0.32× Zydis. Zydis's encoder takes 60–85 ns per instruction from its stored requests, 2.8–4.4× iced.

Zydis's records are much larger than the other two engines'. Its formatter reads a 352-byte `ZydisDecodedInstruction` plus 80 bytes per visible operand, and its encoder a 400-byte request. Varcha reads a 48-byte `x86::Inst` with its source bytes, and iced a 40-byte record. On the three large streams Zydis's records exceed the 30 MB L3 cache, and its times varied by 7–16% between runs, against 1–6% for Varcha and iced. Its fastest run had the lowest load. Zydis's large-stream figures are therefore less certain than the others, and the GAS comparison there is open within that spread.

Before timing, Zydis had to decode every saved boundary of the four streams, and it did. It also had to format every instruction in both styles. Its encoder reproduced 302,870 of the 304,080 instructions byte for byte. The other 1,210 decode back, at the same address, to the same encoder request, Intel text and absolute targets. 1,157 of these are padding NOPs (`0F 1F /0`) that it re-encodes with the reserved-NOP opcode `0F 19`, shorter displacements and fewer prefixes. 39 are `66 90` re-encoded as `90`, 13 a redundant REX.W on an indirect `jmp`, and 1 a zero 32-bit displacement. The [Zydis README](../zydis/README.md#formatting-and-encoding-for-gate-c4) lists them.

Zydis has no counterpart for the other two gate rows. Its operand actions and flag effects come out of `ZydisDecoderDecodeFull` itself, so instruction information has no separate query to time after decoding. Zydis also has no block relocation. `ZydisEncoderEncodeInstructionAbsolute` re-encodes one instruction at a new address, but it does not lay out a block or adjust branches within one.

## Third round, 14 December 2026

The second formatting round left Fast at 1.05–1.40× iced and GAS at 0.97–1.16×. Encoding was 1.40–1.52× and relocation 1.06–1.36×. A sampling profiler found the costs this time. It was a local scratch tool, not part of the repository: a thread that suspends the timed thread every millisecond, records its instruction pointer and maps the samples to inlined source lines with `llvm-symbolizer`. [`c4-probe`](src/bin/c4-probe.rs) times the pieces: `touch`, `mnemonic` and operand reads alone; single instructions of each operand shape repeated without misprediction (`single-fast`, `single-gas`, `single-intel`); and, with `VARCHA_PROBE_SORTED=1`, the backend stream sorted by form.

Pinned to core 4 (`/affinity 0x10`) at high priority, five rounds of at least 200,000 instructions, three alternating runs of the previous commit (`d979746`) and this round's final build. Cells give Varcha / iced in ns per instruction (means of the three runs) and the range of the paired ratios. A fuzz campaign shared the machine on cores 0 and 2. Both binaries link the same iced, but its times differ by up to 5% between them with code placement, so compare the paired ratios.

| Stream | Row | Before | After |
|---|---|---:|---:|
| mixed | format-intel-inst | 62.8 / 62.8, 0.99–1.01 | 55.1 / 65.8, 0.83–0.84 |
| mixed | format-masm-inst | 63.0 / 64.1, 0.98–0.99 | 55.5 / 68.3, 0.81–0.82 |
| mixed | format-nasm-inst | 62.7 / 61.4, 1.01–1.03 | 55.4 / 66.2, 0.83–0.84 |
| mixed | format-gas-inst | 75.6 / 64.7, 1.15–1.18 | 64.9 / 66.8, 0.97–0.98 |
| mixed | format-fast-inst | 22.4 / 19.8, 1.11–1.15 | 17.4 / 20.3, 0.84–0.87 |
| mixed | encode-inst | | 33.4 / 28.5, 1.15–1.19 |
| mixed | info-inst | 19.7 / 22.9, 0.84–0.87 | 20.2 / 25.5, 0.76–0.82 |
| mixed | relocate-bytes | | 187.6 / 166.4, 1.11–1.15 |
| backend | format-intel-inst | 73.6 / 81.2, 0.90–0.91 | 64.9 / 82.5, 0.78–0.80 |
| backend | format-masm-inst | 73.8 / 84.8, 0.86–0.88 | 65.9 / 87.2, 0.75–0.77 |
| backend | format-nasm-inst | 73.5 / 82.3, 0.88–0.91 | 65.7 / 84.4, 0.77–0.79 |
| backend | format-gas-inst | 83.2 / 82.4, 0.99–1.02 | 72.4 / 84.6, 0.85–0.87 |
| backend | format-fast-inst | 36.6 / 26.2, 1.39–1.40 | 29.6 / 26.5, 1.10–1.14 |
| backend | encode-inst | | 36.9 / 38.2, 0.96–0.98 |
| backend | info-inst | 25.5 / 25.2, 1.01–1.02 | 25.3 / 26.7, 0.94–0.96 |
| backend | relocate-bytes | | 343.0 / 281.4, 1.20–1.25 |
| cpp | format-intel-inst | 71.3 / 75.1, 0.94–0.96 | 63.1 / 76.0, 0.82–0.84 |
| cpp | format-masm-inst | 72.2 / 79.7, 0.90–0.91 | 65.0 / 81.3, 0.79–0.81 |
| cpp | format-nasm-inst | 72.7 / 76.9, 0.93–0.96 | 63.8 / 76.7, 0.82–0.84 |
| cpp | format-gas-inst | 80.4 / 75.6, 1.05–1.08 | 67.7 / 75.1, 0.90–0.91 |
| cpp | format-fast-inst | 34.4 / 24.5, 1.39–1.43 | 27.4 / 24.3, 1.11–1.15 |
| cpp | encode-inst | | 34.5 / 32.1, 1.07–1.08 |
| cpp | info-inst | 24.8 / 25.5, 0.96–0.98 | 25.1 / 26.9, 0.92–0.94 |
| cpp | relocate-bytes | | 303.9 / 244.3, 1.22–1.27 |
| holdout | format-intel-inst | 75.4 / 81.7, 0.92–0.93 | 67.4 / 83.9, 0.79–0.82 |
| holdout | format-masm-inst | 75.4 / 85.5, 0.87–0.90 | 67.6 / 87.3, 0.77–0.78 |
| holdout | format-nasm-inst | 75.0 / 81.5, 0.91–0.92 | 67.2 / 84.0, 0.79–0.80 |
| holdout | format-gas-inst | 83.6 / 83.0, 1.00–1.02 | 73.9 / 83.9, 0.88 |
| holdout | format-fast-inst | 37.0 / 26.7, 1.38–1.40 | 29.8 / 26.9, 1.09–1.14 |
| holdout | encode-inst | | 36.8 / 39.2, 0.93–0.94 |
| holdout | info-inst | 24.8 / 26.2, 0.92–0.97 | 25.1 / 27.9, 0.89–0.90 |
| holdout | relocate-bytes | | 275.2 / 284.8, 0.94–0.99 |

The rows on general records and against iced's block encoder alone, same runs:

| Stream | Row | Before | After |
|---|---|---:|---:|
| mixed | format-intel | 52.7 / 62.8, 0.84 | 51.5 / 65.4, 0.78–0.79 |
| mixed | format-masm | 53.2 / 65.4, 0.81–0.82 | 52.0 / 67.3, 0.77–0.78 |
| mixed | format-nasm | 52.7 / 62.8, 0.83–0.85 | 51.9 / 65.9, 0.77–0.80 |
| mixed | format-gas | 66.3 / 63.9, 1.02–1.05 | 65.7 / 66.9, 0.98–1.00 |
| mixed | format-fast | 18.1 / 19.8, 0.90–0.94 | 17.6 / 20.6, 0.83–0.88 |
| mixed | encode | 40.2 / 26.9, 1.48–1.51 | 37.6 / 28.2, 1.29–1.36 |
| mixed | relocate | 186.2 / 142.7, 1.29–1.32 | 187.7 / 153.1, 1.22–1.24 |
| backend | format-intel | 74.0 / 82.0, 0.89–0.92 | 72.1 / 85.2, 0.84–0.85 |
| backend | format-masm | 73.9 / 86.4, 0.84–0.88 | 73.8 / 89.9, 0.82 |
| backend | format-nasm | 73.5 / 83.5, 0.88 | 72.7 / 85.6, 0.83–0.86 |
| backend | format-gas | 87.3 / 84.8, 1.02–1.03 | 82.6 / 85.0, 0.96–1.00 |
| backend | format-fast | 43.8 / 26.2, 1.66–1.70 | 44.7 / 26.6, 1.55–1.74 |
| backend | encode | 55.4 / 36.5, 1.51–1.53 | 54.1 / 38.6, 1.37–1.45 |
| backend | relocate | 346.6 / 258.4, 1.32–1.36 | 340.7 / 265.6, 1.27–1.31 |
| cpp | format-intel | 73.8 / 76.1, 0.95–0.99 | 69.5 / 76.3, 0.89–0.92 |
| cpp | format-masm | 73.6 / 80.6, 0.91–0.92 | 71.9 / 82.0, 0.86–0.91 |
| cpp | format-nasm | 72.7 / 76.7, 0.93–0.96 | 69.6 / 76.1, 0.90–0.93 |
| cpp | format-gas | 82.9 / 75.7, 1.09–1.11 | 78.9 / 75.1, 1.04–1.06 |
| cpp | format-fast | 44.2 / 24.1, 1.68–1.93 | 41.5 / 24.2, 1.61–1.83 |
| cpp | encode | 53.1 / 31.4, 1.63–1.79 | 48.7 / 32.1, 1.48–1.56 |
| cpp | relocate | 300.4 / 220.7, 1.34–1.38 | 298.2 / 226.7, 1.28–1.34 |
| holdout | format-intel | 74.5 / 82.0, 0.91 | 71.5 / 82.5, 0.85–0.88 |
| holdout | format-masm | 75.7 / 86.1, 0.87–0.90 | 74.0 / 89.3, 0.82–0.83 |
| holdout | format-nasm | 77.1 / 83.7, 0.91–0.93 | 73.1 / 85.0, 0.85–0.87 |
| holdout | format-gas | 85.4 / 82.7, 1.03–1.04 | 83.4 / 85.9, 0.96–0.99 |
| holdout | format-fast | 44.8 / 26.6, 1.65–1.75 | 45.3 / 27.3, 1.60–1.70 |
| holdout | encode | 56.0 / 37.8, 1.46–1.51 | 51.9 / 39.1, 1.30–1.35 |
| holdout | relocate | 273.3 / 255.0, 1.05–1.08 | 267.4 / 266.1, 1.00–1.02 |

With the packed record as the gate representation, Intel, MASM, NASM and GAS formatting, instruction information, and encoding on the backend and held-out streams are below iced. Fast is 0.84–0.87× on the mixed stream and 1.09–1.15× on the others; encoding is 1.15–1.19× on the mixed and 1.07–1.08× on the C++ stream; relocation from bytes is 0.94–0.99× on the held-out stream and 1.11–1.27× on the others. Gate C4 does not pass yet.

### Third-round formatting

Kept, in order. Figures in ns come from `c4-probe` runs against the step before; ratios to iced come from paired harness runs.

* **Scalar operand reads** ([view.rs](../../backends/x86/src/print/view.rs)). The listing paths read packed operands through `Inst::operand`, which is not inlined into them: it walks the earlier operand kinds with a branch each, dispatches on the kind through a jump table and returns its 48-byte `Operand` through memory. A local function builds the same operand from `op_kind`, `op_register`, `op_immediate` and the memory accessors, which inline. A unit test compares the two for every operand shape. Fast from packed records on the backend stream: 35.4 to 34.3 ns.
* **One kind test for Fast.** A packed record lists in Fast unless an operand is an index (its memory scales are 1, 2, 4 or 8), so one test of all five kind fields replaces a branch chain on the operand count: backend 33.1 to 31.6 ns.
* **Fast size keywords as literals.** `byte ptr [` and the other keywords were copied a character at a time from a table. A `match` on the width now writes each as a literal, which a `String` copies in fixed-size pieces: `movzx ecx,byte ptr [r8-1h]` repeated, 31.5 to 26.7 ns (iced 28.3); backend 31.6 to 30.4 ns.
* **No operand array in the plain path** ([plain.rs](../../backends/x86/src/print/plain.rs)). The plain path built all five operands through `View::ops` before listing them, 12% of the GAS samples on the backend stream, mostly waiting for the wide copies of the array. It now reads each operand where it lists it, and the MASM `mmword` and width rules count register operands without the array. GAS from packed records: backend 87 to 75.6 ns, mixed 79 to 68.
* **The plain operand body out of line.** Inlined into the operand loop, the reads of every option that any operand kind consults, about 60 instructions with spills, were hoisted in front of the loop and paid by every instruction (11% of the GAS samples on the mixed stream). The body is now one out-of-line call per operand. Paired against the inline loop, 3–6% faster on every buffered row, for example GAS from packed records 1.04–1.05 to 0.97–0.99× iced on the mixed stream.
* **Fast hex digits from a byte table** ([fast.rs](../../backends/x86/src/print/fast.rs)). Digit pairs sliced from a `&str` paid two boundary checks per pair (13% of the Fast samples on the backend stream). One character per digit from a byte table: Fast from packed records 1.16–1.20 to 1.07–1.10× iced on the backend stream, 0.94–0.96 to 0.84–0.87× on the mixed stream.

Cost: `format_equal.exe` shrinks by 7.3 KB of `.text` (597,224 to 589,944 bytes) and 264 bytes of `.rdata`. The frame of `packed_buffered` drops from 1,352 to 680 bytes; it calls the plain operand body, whose frame is 744 bytes for packed records and 136 for general records, so the deepest packed listing needs 1,424 bytes, 72 more than before.

Checks: `format_equal` reproduces every listing of the previous build, all 494,838 packed listings included. `format_reassemble` with LLVM MC 21 over the four streams and the XED witnesses gives the same log as the previous build for every option set. ML64 and GNU as were not available on this host.

Tried and not kept:

* **A `String` sink with fixed-size windows.** `InstFormatter::format_string`, behind a new `alloc` feature, appended each Fast piece as a 16-byte window of a compile-time blob and cut the string back to the piece's length, which removes the branch on each piece's length. In the large Fast function LLVM stopped inlining `push_str` and `truncate`, and each window cost boundary checks: 25.2 against 22.8 ns on the mixed stream, 33.9 against 36.3 on the backend stream. With fat-pointer window tables and the per-key form facts below the backend stream took 40–43 ns. Not kept.
* **A `String` sink for the buffered syntaxes.** The same API pushed the validated 64-byte line window and truncated it, avoiding the `dyn Write` call and the variable-length copy: GAS 44.7 against 44.8 ns for a repeated `ret`, no change on the streams. Not kept, and with it the `alloc` feature.
* **Forms from compile-time tables.** `Form::direct` read the mnemonic window, plain-path facts and Fast width rule of plain primary and 0F forms from tables indexed by opcode and group, without the 1,024-entry cache. Together with the windows it was slower; a single-shape test showed `mov r8,rdx` at 24.4 against 18.9 ns.
* **An operand loop in Fast.** Writing the operands in a loop instead of five constant-index copies: 27.8 against 22.8 ns on the mixed stream; a repeated `mov r8,rdx` took 25.3 against 18.9 ns with the same writer.
* **The mode out of the form cache's slot hash**, so the slot address does not wait for it: no change (1.10–1.11× on the backend stream either way).

What remains in Fast on the large streams, from the profile of the backend stream: the form cache lookup (`Names::get`) 12%, the per-character `String::push` 25–30%, the operand reads 10% and the hex digits 8%. Sorted by form (before the hex change), the backend stream took 23.3 ns against iced's 22.7, so most of the gap is misprediction between forms: Varcha's operand kind dispatch and its character loops of varying length, against iced's fixed-size copies through raw pointers.

### Third-round encoding

* **`InstEncoder` and `encode_inst`** ([write.rs](../../backends/x86/src/write.rs)). The direct path of the second round is generic over a `Record`: the general record, or the packed record with the encoder's profile. A packed record supplies its operands from the scalar accessors, counts its operands from its kinds, and needs no name check where `Inst::mnemonic` takes its name from the plain recipe of its key, the same recipe the direct table's name comes from. Elsewhere (SSE entries, opcodes 40, 48 and E0–E3) it compares the rebuilt mnemonic as the general record does. `InstEncoder::new` checks the profile once. Any record the direct path declines is expanded with `to_instruction` and goes to `encode`, so the result is that of `encode` on the expansion by construction. `encode-inst` against `encode` at this step: mixed 34.8 against 38.2 ns, backend 41.1 against 54.5.
* **The direct path writes into the caller's buffer.** It returned its 32-byte buffer by value, and the copy waited for the buffer's byte stores (18% of the samples on the mixed stream). It now fills a buffer in the caller's frame: `encode-inst` 1.30–1.35 to 1.19–1.21× iced on the mixed stream, 1.16–1.17 to 1.05× on the backend and 1.12–1.13 to 1.01× on the held-out stream. The general record's `encode` gains about 3 ns too.
* **Two overlapping fixed-size copies instead of `memcpy`** when committing the bytes: `encode-inst` 1.02–1.05 to 0.98–1.01× on the backend, 1.12 to 1.08× on the C++ and 1.00–1.01 to 0.96–0.97× on the held-out stream, the mixed stream unchanged.

Cost: `varcha-c4.exe` grows by 10.7 KB of `.text` (1,314,280 to 1,325,016 bytes, with the new harness rows) and 1.7 KB of `.rdata`; `relocate_digest.exe`, which uses only the general encoder, shrinks by 560 bytes of `.text`. Frames: `encode` 128 to 80 bytes, the direct path 296 to 280 for general records and 280 for packed records, the SSE path 168 to 152 and 184, and the packed fallback that expands the record 408 bytes plus the general encoder's 744.

Checks: `encode_digest` gives identical lines and summaries to the previous build. With `VARCHA_ENCODE_INST=1` it also encodes every variant that packs into an `x86::Inst` through `encode_inst` and compares result and buffer with `encode` of the expansion: 141,503,378 comparisons in the 26 sections, no difference. The direct-path unit test does the same for its randomized records under two profiles each.

Tried and not kept: **assembling the encoding in a `u128`** with one shift and OR per byte, so that the commit copies from a single wide store: 13 ns slower on the mixed stream (46.3 against 33.2 ns), as each variable 128-bit shift takes several instructions.

What remains: on the cache-resident mixed stream the packed direct path takes about 31 ns against iced's 26 with no single hot spot in the profile; the entry lookup, operand checks, the size selection and the byte emission each take 2–5%.

### Third-round relocation

Varcha's relocation times move by 0–2% with the general encoder, which the layout passes call; the ratios above move more because iced's times in the new binary are 2–7% higher. Its profile on the backend stream: the layout loops 23%, direct encoding 20%, the hinted search for moved targets (`floor`) 16%, `prepared` 6%, decoding 6%. Each search ends in a random read of the 8 MB map of 80-byte entries.

Tried and not kept: **interpolation in `floor`.** After at most eight outward probes, the bracket search estimated the target's position from the known bracket addresses instead of bisecting, alternating with bisection when an estimate left more than half the bracket. With it the backend stream measured 1.35–1.38× iced against 1.30–1.32× for the previous build in the same session (the final build, without it, 1.27–1.31×), and the 128-bit division took 3.6% of the samples: the cost is the final cache miss, which no search order avoids. The unit test of the search now also covers maps of up to 400 entries with large gaps.

Checks: `relocate_digest` gives the same 12 digests as the previous build, and `relocate_compare` reports 0 unexplained differences from iced's block encoder.

What remains: the passes read every 320-byte statement and 80-byte mapping, and the emission encodes every instruction again. A cheaper layout needs a smaller per-statement record or caller storage for a compact source index, both API changes.

## 14 December 2026

Pinned on one core, five rounds, ns per instruction. Varcha relocation in this table predates the layout fix below.

| Stream | Intel | MASM | NASM | GAS | fast | encode | info | relocate |
|---|---|---|---|---|---|---|---|---|
| Mixed Rust | 175 / 62 | 177 / 64 | 180 / 63 | 207 / 65 | 164 / 18 | 225 / 26 | 131 / 23 | 961 / 139 |
| Rust backend | 186 / 80 | 191 / 84 | 192 / 81 | 210 / 80 | 173 / 25 | 244 / 36 | 145 / 25 | 451,878 / 256 |
| C++ client | 186 / 73 | 187 / 77 | 187 / 72 | 202 / 71 | 169 / 23 | 238 / 30 | 141 / 25 | 264,618 / 221 |
| Held-out Rust | 192 / 81 | 195 / 86 | 196 / 84 | 216 / 83 | 178 / 26 | 246 / 37 | 146 / 26 | 554,395 / 260 |

Each cell gives Varcha / iced.

### Linear-time layout

Relocation was quadratic in the statement count. The layout engine compared each source span with every earlier one, checked cross-block overlap for every pair of entries, and searched the whole map for every moved branch target on each pass. Now it tracks whether source spans arrive in increasing, disjoint order. When they do, the per-source check is constant time and target resolution uses a binary search. Cross-block overlap is checked on the block spans, which are contiguous, and the exact statement is located only when a block overlap exists.

[`relocate_digest`](src/bin/relocate_digest.rs) relocates each stream 16 MiB forward, 8 MiB back and in place. It hashes the output bytes and every mapping field. All 12 digests matched between the previous and the new engine. Elapsed time per relocation:

| Stream | Instructions | Before | After |
|---|---:|---:|---:|
| Rust backend | 103,117 | 36.1–73.0 s | 138–151 ms |
| C++ client | 79,790 | 23.0–24.9 s | 101–122 ms |
| Held-out Rust | 120,891 | 69.7–98.7 s | 124–144 ms |

That is about 1.1–1.4 µs per instruction, against about 0.22–0.26 µs for iced's BlockEncoder. Relocation re-decodes into the general record and re-encodes every instruction, so the remaining cost tracks the decode and encode rows above.

## Formatting

### Second round: packed records and a minimal Fast path

Median ns per instruction of two paired runs, five rounds of at least 200,000 instructions each, pinned to core 4 at high priority, i5-9600KF, rustc 1.100.1. "Record" formats the general `Instruction`, "packed" the 48-byte `x86::Inst` through a reused `InstFormatter`. Each cell gives Varcha / iced and the ratio, with iced paired separately for each row.

| Stream | Syntax | Record | Packed |
|---|---|---:|---:|
| mixed | Intel | 50.6 / 60.2, 0.84 | 60.3 / 60.1, 1.00 |
| mixed | MASM | 50.8 / 63.6, 0.80 | 60.7 / 62.8, 0.97 |
| mixed | NASM | 51.2 / 61.1, 0.84 | 60.4 / 60.0, 1.01 |
| mixed | GAS | 63.6 / 61.5, 1.03 | 70.6 / 61.2, 1.15 |
| mixed | Fast | 17.5 / 20.9, 0.84 | 21.9 / 20.8, 1.05 |
| backend | Intel | 68.8 / 77.5, 0.89 | 70.7 / 78.1, 0.91 |
| backend | MASM | 69.6 / 81.6, 0.85 | 70.8 / 81.3, 0.87 |
| backend | NASM | 69.5 / 78.6, 0.88 | 70.8 / 78.3, 0.90 |
| backend | GAS | 79.6 / 77.9, 1.02 | 79.2 / 78.9, 1.00 |
| backend | Fast | 41.0 / 27.3, 1.50 | 34.8 / 27.3, 1.28 |
| cpp | Intel | 66.8 / 72.0, 0.93 | 68.1 / 72.2, 0.94 |
| cpp | MASM | 67.2 / 76.3, 0.88 | 67.9 / 76.4, 0.89 |
| cpp | NASM | 67.1 / 72.4, 0.93 | 68.5 / 71.8, 0.95 |
| cpp | GAS | 75.5 / 71.3, 1.06 | 75.1 / 71.2, 1.05 |
| cpp | Fast | 39.6 / 24.9, 1.59 | 32.4 / 25.1, 1.29 |
| holdout | Intel | 69.3 / 77.0, 0.90 | 72.0 / 77.2, 0.93 |
| holdout | MASM | 70.1 / 81.1, 0.87 | 72.0 / 81.8, 0.88 |
| holdout | NASM | 69.9 / 77.9, 0.90 | 72.5 / 78.2, 0.93 |
| holdout | GAS | 79.6 / 77.6, 1.03 | 81.2 / 78.8, 1.03 |
| holdout | Fast | 41.2 / 28.0, 1.47 | 35.4 / 28.0, 1.26 |

Intel, MASM and NASM stay below iced from general records on every stream, and from packed records within 1% on the mixed stream and below iced on the others. Fast from general records moved from 48.6 to 17.5 ns on the mixed stream, below iced. Fast from packed records is 1.05× iced on the mixed stream and 1.26 to 1.29× on the others. GAS is 1.02 to 1.06× iced from general records and 1.00 to 1.15× from packed records. Gate C4 formatting does not pass.

Fast during development, from the C4 harness and, for the third row, an equivalent loop over the same records:

| Step | Record mixed | Record backend | Packed mixed | Packed backend |
|---|---:|---:|---:|---:|
| Start of round (`051c23f`) | 48.6 | 72.9 | | |
| Packed entry point through the plain path, with a line buffer for Fast | 29.1 | 50.6 | 49.0 | 60.3 |
| Per-form cache of mnemonic and plain-path facts, operands read singly with constant indices | 27.0 | 47.0 | 30.0 | 38.1 |
| Fast writes compile-time validated pieces to a generic writer, no line buffer | 19.0 | 45.9 | 22.7 | 37.5 |
| Fast's width rule cached per form, GAS name rules gated on the first letter (final) | 17.5 | 41.0 | 21.9 | 34.8 |

Rejected variants: pieces written with `write_str` called `memcpy` per piece (1 to 2 ns slower), length-dispatched copies of constant size were slower still, and a line buffer with a fixed UTF-8 window lost 7 ns on the mixed stream while gaining nothing on the backend stream. A 4,096-entry form table was 1.3 ns faster than 512 entries on the backend stream. The final 1,024 entries keep the formatter at about 40 KiB.

Costs found in this round, measured in isolation:

* `Inst::mnemonic` rebuilds the name through the form table, 23 ns per call on the mixed stream and 28 on the backend stream. `Inst::operands` materializes five operands in 17 to 20 ns. Reading them one at a time with constant indices takes 6 to 11 ns. `InstFormatter` caches the mnemonic, the plain-path decision and Fast's width rule per form. The streams contain 74 (mixed) to 285 (backend) distinct forms.
* `core::str::from_utf8` costs about 6 ns on an 11-byte line and about 4 ns on an aligned 16- to 64-byte window. Fast therefore writes validated `&'static str` pieces, such as `,rax` or `,qword ptr [`, a character at a time. The other syntaxes keep their line buffer and check a fixed aligned 64-byte window, whose trailing bytes are zero.
* The format functions now take any `fmt::Write` writer, so a `String` is written without a trait-object call. Callers passing `&mut dyn Write` are unchanged.
* Sorting the backend stream by form brings Fast from packed records to 28.1 ns and iced to 23.5. Branch mispredictions therefore cost Varcha about 7 ns and iced about 5 ns on the large streams. Varcha writes pieces of varying length character by character, because safe Rust cannot store a fixed-size block into a `String` and truncate it as iced does through raw pointers. The remaining 5 ns is the per-form lookup and the operand reads through `Inst`'s public accessors.
* From general records, Fast on the three large streams reads 304-byte records, which costs about 20 ns per instruction before any formatting.

[`format_equal`](src/bin/format_equal.rs) also lists all 494,838 packable records through `format_inst`, a reused `InstFormatter` and two option sets with byte-dependent and optional rules, and compares each text with the general record's. No listing differs. The AT&T vector-length fix for narrowing conversions changed 407 XED witness listings, and the baseline was regenerated after it.

### First round

Medians in ns per instruction, five rounds of at least 200,000 instructions, i5-9600KF, rustc 1.100.1. The development runs used core 4 (`/affinity 0x10`) because other benchmarks occupied core 5 at high priority. The final build pinned to core 5 gave the same figures within 3%.

| Stream | Syntax | Before | After | iced | After / iced |
|---|---|---:|---:|---:|---:|
| mixed | Intel | 172.4 | 51.5 | 63.5 | 0.81 |
| mixed | MASM | 172.5 | 51.9 | 65.8 | 0.79 |
| mixed | NASM | 168.4 | 52.5 | 64.6 | 0.81 |
| mixed | GAS | 197.3 | 62.8 | 68.9 | 0.91 |
| mixed | Fast | 162.0 | 48.6 | 19.4 | 2.51 |
| backend | Intel | 185.8 | 73.1 | 80.5 | 0.91 |
| backend | MASM | 186.7 | 70.9 | 81.5 | 0.87 |
| backend | NASM | 187.9 | 71.9 | 78.9 | 0.91 |
| backend | GAS | 204.5 | 79.7 | 80.5 | 0.99 |
| backend | Fast | 168.4 | 71.5 | 25.3 | 2.83 |
| cpp | Intel | 184.3 | 67.8 | 72.0 | 0.94 |
| cpp | MASM | 186.7 | 68.3 | 77.9 | 0.88 |
| cpp | NASM | 187.6 | 68.6 | 71.7 | 0.96 |
| cpp | GAS | 198.8 | 75.9 | 77.0 | 0.99 |
| cpp | Fast | 168.1 | 68.0 | 23.9 | 2.84 |
| holdout | Intel | 186.3 | 72.0 | 79.1 | 0.91 |
| holdout | MASM | 189.6 | 73.5 | 80.8 | 0.91 |
| holdout | NASM | 190.3 | 73.1 | 77.2 | 0.95 |
| holdout | GAS | 207.3 | 80.3 | 81.5 | 0.99 |
| holdout | Fast | 172.4 | 69.5 | 25.8 | 2.69 |

"Before" is commit `b7ce4e1` and "After" commit `93ecd94`, measured back to back. Intel, MASM and NASM are below iced on every stream. GAS is below iced on the mixed stream and within 1% on the others, which is inside the run-to-run spread of about 3%. Fast remains 2.5 to 2.8 times slower than iced's specialized fast formatter.

Each kept step on the mixed stream, measured in the same session:

| Step | Intel | MASM | NASM | GAS | Fast |
|---|---:|---:|---:|---:|---:|
| Baseline: `core::fmt` through a `Printer` and `dyn Write` per token | 172.4 | 172.5 | 168.4 | 197.3 | 162.0 |
| One generic body writing into a 128-byte buffer, register names from a compile-time table, explicit number writer | 160.8 | 162.2 | 158.7 | 172.5 | 151.2 |
| Default options as statics, a plain path for unprefixed instructions without form-specific rules, and a key bitmap gating the size-keyword rules | 60.4 | 61.9 | 61.7 | 77.0 | 59.7 |
| Short writes as two fixed-size copies, hex digits written in place, byte-string patterns for mnemonic lists | 52.5 | 53.2 | 53.2 | 65.9 | 52.2 |
| Lean memory operand path for unprefixed instructions | 49.1 | 48.9 | 48.4 | 60.7 | 46.1 |
| GAS width-suffix list selected by first letter (final) | 51.5 | 51.9 | 52.5 | 62.8 | 48.6 |

Two experiments were dropped because they were slower: forcing inlining of the operand helpers (Fast 46 to 55 ns), and replacing the mnemonic lists with compile-time sorted or hashed sets (GAS 62 to 71 and 85 ns). Slice comparisons of constant length compile to integer compares, while a set needs a runtime-length comparison or packing.

### Where the time goes

* A `format` call that writes one byte costs 14.5 ns on the mixed stream. The harness itself, a direct `write_str` of the mnemonic into the `String`, costs 6.3 ns. The rest is the buffer, UTF-8 validation and the function frames.
* On the three large streams the 304-byte `Instruction` records do not fit in the cache. A loop that only reads the code, mnemonic, modifiers and operand count of each record takes 20 ns per instruction there and 0.2 ns on the mixed stream. iced's 40-byte records stay in the L3 cache. The second round added a formatting entry point on the packed 48-byte `x86::Inst` for this reason.
* With a single repeated instruction (no branch misprediction), Fast takes 34 ns for `mov rax, rbx`, 46 ns for `add rax, 0x10` and 50 ns for `mov rax, [rax]`, against 14, 16 and 21 ns for iced. The remaining gap is instruction count in Varcha's general rule checks, not misprediction.

### Output equality

[`format_equal`](src/bin/format_equal.rs) decodes every instruction of the four streams in 64-bit mode and all 73,294 XED witness inputs in 16-, 32- and 64-bit mode, 523,962 decodes in all. For each it writes the `format` text and four `render` variants (token spans, decimal radix with upper case, hexadecimal radix without aliases, and a resolver naming every offered address) in all six syntaxes. Every kept step reproduced the baseline files byte for byte.

```powershell
target\c4-bench\release\format_equal.exe target\inputs target\xed-inventory\inputs.tsv target\fmt-base
target\c4-bench\release\format_equal.exe target\inputs target\xed-inventory\inputs.tsv target\fmt-new target\fmt-base
```

[`format_reassemble`](src/bin/format_reassemble.rs) assembles option listings with LLVM MC and ML64. See [the x86 formatting guide](../../backends/x86/FORMAT.md#options). [`fmt_probe`](src/bin/fmt_probe.rs) prints every style for hexadecimal inputs.

## Instruction information

`c4-info` runs the `info` row alone with the same streams, rounds and medians. `--parts` adds `analyze` and `usage` on their own and `touch`, a loop that reads only the code, modifiers and operand count of each record. `--stream NAME` selects one stream.

```powershell
cmd /c start "" /b /wait /high /affinity 0x20 target\c4-bench\release\c4-info.exe target\inputs 5 200000
```

Pinned runs on the i5-9600KF, 14 December 2026, ns per instruction:

| Stream | Varcha before | Varcha after | iced | Ratio after |
|---|---:|---:|---:|---:|
| mixed | 122.2 | 46.5 | 23.9 | 1.94 |
| backend | 137.4 | 59.3 | 26.3 | 2.26 |
| cpp | 140.7 | 61.0 | 26.5 | 2.30 |
| holdout | 140.2 | 57.6 | 27.0 | 2.14 |

The change dispatches the common integer and legacy SSE move forms directly in `analyze` and `usage` (see [USAGE.md](../../backends/x86/USAGE.md#cost)). Results are unchanged: the [effects digest](../../backends/x86/examples/effects_digest.rs) matched the previous build on all 15,957,076 records. On the backend stream `touch` alone takes 11–14 ns, because each 304-byte `Instruction` is streamed from memory, against iced's 40-byte record. `analyze` takes about 31 ns and `usage` about 52 ns when run alone. Only 1.5% of the instructions in the three large streams still take the general rules.

### Packed records

`info-inst` runs the same query on a pre-decoded `Vec<x86::Inst>` of the same instructions, packed with `Inst::from_instruction`. `x86::usage_inst` visits every use like `usage` and returns a `UsageSummary` whose `effects` equal `analyze_inst(i, profile, None)`, so one call gives the flags and both use lists, as iced's `info` with `rflags_read` and `rflags_written` does. `c4-info --parts` adds `analyze+usage-inst`, both queries as in the record row, `analyze-inst` and `usage-inst` alone, and `touch-inst`. The main `varcha-c4` binary has the same `info-inst` row.

Three pinned runs on core 1 (`/affinity 0x02`), 14 December 2026, ns per instruction (medians of five rounds each, range over the runs):

| Stream | Record `info` | `info-inst` | `analyze+usage-inst` | iced | `info-inst` / iced |
|---|---:|---:|---:|---:|---:|
| mixed | 48.7–50.1 | 18.7–19.3 | 25.2 | 24.3–25.1 | 0.75–0.77 |
| backend | 59.2–61.2 | 25.3–25.5 | 33.5 | 25.9–26.5 | 0.96–0.98 |
| cpp | 60.1–60.8 | 24.5–25.1 | 31.1 | 26.4–27.7 | 0.90–0.93 |
| holdout | 58.7–60.7 | 24.1–24.7 | 30.7 | 26.6–28.0 | 0.88–0.91 |

`info-inst` is below iced on all four streams. Calling `analyze_inst` and `usage_inst` separately, as the record row does with `analyze` and `usage`, computes the effects twice and stays 1.05–1.25× iced. The record row is unchanged by this work (46.6, 59.8, 60.7 and 59.8 ns for the previous build in the same session).

How the packed path got there, `usage-inst` on the mixed and backend streams from `c4-info --parts`:

* **Rule templates.** A compile-time index maps the opcode key and group of each fast form to a rule and to the conditions of the fast visit. Each rule holds the flag masks, the explicit read and write masks for zero to three operands (product forms resolved), the stack and implicit uses and one operand-dependent fix. Zero idioms and scalar register moves select the next rule. The table replaces the dispatch on the form's kind.
* **No operand array.** The first version read `Inst::operands`, which is not inlined into a large caller and builds five 48-byte operands: 44 and 49 ns. Reading only the present operands with `Inst::operand`: 37 and 42 ns.
* **No patched aggregates.** Building an `Effects` from a template and then storing single fields, and keeping the visit state in a struct passed to an out-of-line helper, made later wide copies wait for store forwarding. Building the effects and the summary once from scalars: 25 and 30 ns.
* **Scalar accessors.** `Inst::op_kind`, `op_register` and the memory accessors replace the remaining `operand` calls, and the out-of-line fallbacks take the profile by reference: `info-inst` 20 and 25 ns.

Tried and not kept: building the memory operand once before the visit, for every instruction, was 5–10% slower; reading all operands through one inlined `operands()` call depends on that call being the only one in its codegen unit, and was up to 2.5× slower otherwise.

`touch-inst` takes 0.9–3 ns per record against 10–12 ns for the 304-byte record. The [effects digest](../../backends/x86/examples/effects_digest.rs) compares the packed queries with the record queries on every record it decodes: 15,630,990 packed records, no difference.

## Encoding and relocation, 14 December 2026

Same host and pinning as above, two alternating runs of the previous build (`a0e6ad8`) and this one, both with the current harness. The harness now allocates relocation storage once per stream, as the table above describes. Before this change it allocated and filled the statement slots inside every timed call, which added 100–150 ns per instruction to Varcha. Cells give Varcha / iced in ns per instruction from the second run. The first run is within 3%.

| Stream | encode before | encode after | relocate before | relocate after |
|---|---:|---:|---:|---:|
| Mixed Rust | 220 / 26 | 36 / 26 | 689 / 130 | 221 / 127 |
| Rust backend | 234 / 35 | 51 / 35 | 1,133 / 248 | 361 / 235 |
| C++ client | 236 / 30 | 47 / 30 | 1,109 / 202 | 320 / 198 |
| Held-out Rust | 235 / 36 | 51 / 36 | 803 / 231 | 303 / 245 |

Encoding is 4.6–6.0 times faster and relocation 2.6–3.5 times. Both still trail iced: encoding by 1.4–1.6×, relocation by 1.2–1.7×. Gate C4 is not met for these rows.

### What changed

* **Direct encoding of common forms** ([write/plain.rs](../../backends/x86/src/write/plain.rs)). The checked encoder rebuilt the form, validated it and walked the generic slot and prefix rules on every call: about 85 ns for the form and its checks, 50 for the operand slots and 58 for the prefixes. A table evaluated at compile time from the explicit recipes now covers the plain integer forms of the primary and 0F maps, the wide NOP and the legacy SSE forms with XMM operands. Each entry holds the recipe name and operand layout, the LOCK policy, the operand size that 66h or REX.W selects in each mode and the SSE memory width. The path accepts only records the checked encoder accepts, with the same bytes. Any other record, every error included, goes to the general encoder, which keeps validation and error precedence. On the pinned streams 99.6–99.9% of instructions take the direct path. The rest are mostly UD2, CDQE, TZCNT, MOVD and MOVQ.
* **Smaller per-call costs.** Register field checks use a table derived from the `Register` predicates. Compressed displacements divide by a power of two with a shift. Decoded mnemonics are separate copies of the recipe names, so pointer equality never holds; names are compared with word loads instead of a `memcmp` call. The general encoder and the direct path stay out of line.
* **Layout passes** ([layout](../../crates/layout/src/lib.rs)). Passes borrow statements instead of copying the 320-byte statement and instruction values, and copy an instruction only when the pass edits it. After a pass in which every statement encoded, an instruction without relative or IP-relative operands keeps its size without being encoded again until emission. The x86 driver reports this through the new `Engine::position_independent` hook. Moved targets are searched outward from the referring statement before the binary search: the full binary search took about 90 ns per target, 15–19 ns per instruction per pass. Placement skips reading statements when none aligns, the wrap check is skipped when no instruction has a narrow address space, and group queries are skipped for x86 through `Engine::implicit_groups`.
* **Relocation** ([relocate.rs](../../crates/disasm/src/relocate.rs)) runs the assembler's profile check on each instruction while decoding it instead of in a separate pass.

Approximate effect of each step on the development runs, with the old per-call allocation still in the harness for the first three: direct integer path, encode 225–244 to 47–84 and relocate 720–1,245 to 356–777. Layout borrowing and reuse, held-out assembly 373 to 253. SSE entries, C++ encode 84 to 57. Trims, encode about 57 to 48. Target search and the fused check, relocate 15–60 lower. Alignment-free placement, 10–20 lower. Wide NOP, C++ encode about 3 lower.

### Equality checks

```powershell
cargo run --offline --release --manifest-path benchmarks/c4/Cargo.toml --bin encode_digest -- D:\binsnake\disassemblers\varcha\target\inputs D:\binsnake\disassemblers\varcha\target\xed-inventory\inputs.tsv target\encode_lines.txt
```

[`encode_digest`](src/bin/encode_digest.rs) decodes every instruction of the four pinned streams and every XED witness input under 26 profiles: the three modes, Knights Corner, early 16-bit, strict, MPX, historical, Cyrix and AMD branch dialects and the processor table. Each record is encoded as decoded and in edited variants: six other addresses, every output size from 0 to 15, a cleared source span, three mnemonics, availability, every modifier and form-ID bit with and without the span, 5 to 23 edits per operand and 17 profile changes. It hashes each result with its exact error and the full contents of a canary-filled buffer. About 171 million encodes of 1.7 million decoded records produce one digest line per record. The lines and the per-section summary are identical to the previous build. So is the output of `relocate_digest` for all 12 placements. The encoder comparison with iced, the per-form round trip and all workspace tests pass. Unit tests check the table against `forms::form`, `profile_size`, `invalid_mode` and the memory rules for every entry, compare the public and general encoders on about 158,000 randomized records shaped after the entries, compare the inline memory and name rules with the general ones and the hinted search with a linear search from every hint, and compare relocation with decoding followed by the checked assembler.

### Cost, code size and stack

`relocate_digest.exe` grows by 12.8 KB of code (381,864 to 394,616 bytes of `.text`) and 18.7 KB of read-only data (161,376 to 180,096), mostly the entry, slot and register tables. `x86::encode` used a 712-byte frame. It now uses 128 bytes and calls the direct path (296) or the general encoder (744). A record that falls back therefore needs about 160 bytes more stack than before. The layout passes no longer hold copies of statements or instructions on the stack except for edited instructions.

### Where the time goes

Encoding reads the 304-byte record: on these streams that alone costs 15–18 ns per instruction, against 2–5 ns when the records fit in cache. On a cache-resident subset the direct path takes 36–41 ns, spread over the profile and form checks (about 16), operands (9), prefixes and opcode (5) and fields.

For the held-out stream, relocation spends about 95 ns decoding into statements, 23 on the source map, 5 on group fields, 12 per pass placing statements, 84 in its single sizing pass and 90 emitting. The Rust backend and C++ client streams need a second sizing pass, which re-encodes only the 16–25% of instructions with relative operands but still reads every statement. Of the decoding, 30–40 ns is the eager effects analysis of the general record, and the stream decoder with its 320-byte statement writes adds about 15 over a plain `x86::decode` loop.

### Relocation through packed records

Measured after the merge, on core 2 (`/affinity 0x04`), with five rounds of at least 200,000 instructions. `relocate`, `relocate_with`, `relocate_with_pairs` and `relocate_owned` now decode x86 input with `CompactDecoder::decode_inst` and expand each record with `Inst::to_instruction`, which computes no effects. Layout never reads effects. `CodeBlock::decode_in` still returns complete records, and the `relocate` documentation states that its scratch statements carry no x86 effects. `Inst::mnemonic` now takes the name of plain primary and 0F forms straight from the recipe, at about 1 ns instead of 17. Forms named by address size (LOOP and JCXZ, opcodes E0–E3), address-size overrides, PPX and ZU still rebuild the form.

| Stream | relocate before | relocate after | iced | after / iced | encode | iced |
|---|---:|---:|---:|---:|---:|---:|
| Mixed Rust | 221 | 182 | 130 | 1.40 | 39.8 | 26.7 |
| Rust backend | 361 | 326 | 228 | 1.43 | 54.8 | 36.6 |
| C++ client | 320 | 283 | 199 | 1.42 | 46.9 | 30.9 |
| Held-out Rust | 303 | 262 | 250 | 1.05 | 51.2 | 36.6 |

Decoding one instruction into the general record took 74–80 ns through `x86::decode` with effects. Through `decode_inst` and `to_instruction` it took 61–65 ns before the mnemonic change and 44–48 ns after.

Checks:

* `relocate_digest` output is identical for all 12 placements.
* The packed-record check matches all 24,598,228 decodes, including the rebuilt mnemonic.
* [`relocate_records`](../../crates/disasm/tests/relocate_records.rs) generates 24 random x86 streams in each mode and relocates each one, plus two truncated copies of it, to one of three kinds of destination. `relocate` and `relocate_owned` must give the same bytes, mappings and failures as `decode_in` followed by `assemble`. The scratch statements must equal `decode_in`'s apart from their effects, and `decode_in`'s effects must equal `x86::decode`'s. 51 of the 216 cases relocate successfully, and the rest fail with `Range` or `Truncated`. Two mutations fail the test: `decode_in` without effects, and a shifted failure index.

Merging this branch with the second decode round exposed a bug: round 2 had added opcode E3 to the plain recipes under the single name `jrcxz`, and the direct encoding table assumes a recipe name holds in every address size. The direct path then encoded `jrcxz` in 32-bit mode, where the general encoder refuses it. The unit tests of the direct table caught it after the merge. E3 now takes the general path (`b93e1e0`). `encode_digest` gives identical lines and summaries before the encoder change (`364c24f`) and after it with this fix.

### Absolute relocation kinds

The layout now binds labels to absolute memory addresses, address immediates and far pointer offsets, reduces labels and moved targets past a 16- or 32-bit IP wrap, and redirects absolute data addresses in moved code (see [BLOCKS.md](../../backends/x86/BLOCKS.md#data-addresses-in-moved-code)). None of the four streams has a flat absolute data address: the C++ stream's one displacement-only operand uses FS or GS. The passes therefore keep their previous shape. While layout reads the statements to build the source map, it notes whether any moved statement has a memory operand without base, index or IP-relative target, and asks the engine about that statement only. Only a layout that has one checks moved statements for redirection in every pass and re-encodes them after the sizes settle.

Pinned to core 4 (`/affinity 0x10`) at high priority, `VARCHA_C4_ONLY=relocate,encode`, five rounds of at least 200,000 instructions, three alternating runs each of `main` (`b5cd06d`) and this change merged into it. Medians in ns per instruction, Varcha / iced. Other builds shared the machine, so single runs vary by up to 15%.

| Stream | relocate before | relocate after | encode before | encode after |
|---|---:|---:|---:|---:|
| Mixed Rust | 188.3 / 145.2 | 187.8 / 139.9 | 39.5 / 27.4 | 39.0 / 27.0 |
| Rust backend | 339.4 / 254.7 | 341.7 / 252.8 | 53.1 / 35.8 | 52.3 / 35.9 |
| C++ client | 293.0 / 217.7 | 291.8 / 217.4 | 47.9 / 31.0 | 48.1 / 30.7 |
| Held-out Rust | 269.2 / 250.9 | 261.6 / 243.9 | 51.7 / 36.6 | 52.6 / 36.9 |

A layout-only loop, which lays out the decoded statements of each stream again and again and keeps the fastest run, resolves smaller differences. On the cache-resident mixed stream layout costs 127.3 ns per statement on `main` and 129–131 ns for this change before the merge, 134 ns after it with the same layout code. The larger streams stay within 1–4%: 277.6 against 279.3 ns (backend), 229.9 against 234.5 (C++) and 206.1 against 214.4 (held-out). Function sizes did not change with the merge, so the remaining spread on the mixed stream follows code placement.

Checks: `relocate_digest` gives the same 12 digests as `main` (`b5cd06d`) and as the commit before the change, and `encode_digest` gives identical lines and summaries.

### RIP-relative targets follow moved code

A RIP- or EIP-relative target in moved code that starts a moved instruction now follows that instruction, and any other target keeps its address, as iced's block encoder does (see [BLOCKS.md](../../backends/x86/BLOCKS.md#data-addresses-in-moved-code)). Before, every such target kept its old address. The four streams have 9,857 RIP-relative operands whose targets lie in their own address range: 9,428 at an instruction start, which now follow, and 429 inside an instruction, which stay. A moved instruction with an IP-relative operand therefore goes through the editing path of a branch in each pass.

`relocate_digest` changes for 10 of the 12 placements. Output lengths and instruction counts are unchanged. The in-place placements of the mixed and held-out streams keep their digests, because every followed target lands at its old address there. In place, the backend and C++ streams shift where a re-encoding changes an instruction's length.

| Stream | Placement | Before | After |
|---|---|---|---|
| mixed | `0x141001000` | `eae1a52498128277` | `e19b8c91c6a91a57` |
| mixed | `0x13f801000` | `3361936e266e7de5` | `97552a023c6fd95d` |
| mixed | `0x140001000` | `28253234731dd9ee` | `28253234731dd9ee` |
| backend | `0x141001000` | `4d1fdb09d192a142` | `9a65db5a76a5c97b` |
| backend | `0x13f801000` | `1d77dc6cb5895694` | `7199552c513c6deb` |
| backend | `0x140001000` | `f26715390589281a` | `9b4dea5033c09012` |
| cpp | `0x141001000` | `e60b2815a11b39f0` | `ecdddc411a539910` |
| cpp | `0x13f801000` | `677eb9effc91a0bc` | `2372cc92ecf063e2` |
| cpp | `0x140001000` | `7449bbc92df7bb9e` | `394beaf13c9931cc` |
| holdout | `0x141001000` | `711631fcabf32de0` | `7f8d222f814573df` |
| holdout | `0x13f801000` | `ad3ec5569ffbe643` | `71e261401f715061` |
| holdout | `0x140001000` | `609ec08ad43f919e` | `609ec08ad43f919e` |

[`relocate_compare`](src/bin/relocate_compare.rs) relocates each stream to the same placements with iced's `BlockEncoder` and checks every branch and IP-relative target of the decoded outputs. Both engines follow or keep the same targets at all 12 placements, with no other difference class. Instructions byte-identical to iced's: 282 of 282 (mixed), 98,827 of 103,117 (backend), 77,927 of 79,790 (C++) and 119,277 of 120,891 (held-out). `encode_digest` lines and summaries are unchanged.

Pinned to core 4 at high priority, `VARCHA_C4_ONLY=relocate,encode`, three alternating runs each of the previous commit (`26049ce`) and this change. Medians in ns per instruction, Varcha / iced:

| Stream | relocate before | relocate after | encode before | encode after |
|---|---:|---:|---:|---:|
| Mixed Rust | 173.3 / 136.6 | 184.7 / 138.0 | 37.6 / 27.2 | 38.1 / 26.2 |
| Rust backend | 320.4 / 250.5 | 331.8 / 243.7 | 52.6 / 35.6 | 55.0 / 35.8 |
| C++ client | 277.9 / 209.7 | 282.3 / 208.2 | 48.8 / 31.3 | 50.4 / 31.0 |
| Held-out Rust | 247.5 / 239.6 | 263.4 / 247.6 | 51.8 / 36.7 | 54.4 / 36.5 |

Relocation is 2–7% slower, and its ratio to iced moves from 1.01–1.33 to 1.06–1.36. The encoder did not change; its rows move within the spread of earlier runs. On the layout-only loop the mixed stream takes 136–137 ns per statement against 131–134 before, and the backend stream 284–287 against 272–286. Most of the backend cost is the editing path of its 3,551 RIP-relative instructions, which now resolve their targets in every pass as branches do.

### Tried and not kept

* **Exact replay of unchanged instructions.** Re-encoding is canonical and changes 211 instructions of the backend stream and 931 of the C++ stream, some at equal length, for example by reordering prefixes. Replay would need the sizing pass's comparison to reach emission, and the public `Mapping` has no field for it.
* **Writing output during the final sizing pass** to skip the emission encode. A later check can still fail, and layout promises no bytes before all checks pass.
* **Decoding relocation input into `x86::Inst`.** The caller's slots must hold the decoded statements afterwards, for example for `visit_layout`, and a packed record converts back without effects, so it saves nothing while slots keep the general record. The [follow-up](#relocation-through-packed-records) keeps this path for `relocate`, whose slots are scratch storage, and keeps complete records for `decode_in`: skipping the effects is itself the saving.
* **Decoding with one copy per record** in relocation: no measurable change.
* **Pointer comparison of mnemonics:** never true, as noted above.
* **Inlining the direct path into `encode`:** the same speed and a 360-byte frame under every fallback.
* **A runtime cache of recipes or mnemonic pointers:** it would add mutable global state to the encoder.
* **Absolute relocation kinds, measured on a layout-only loop over the mixed stream** (base 127–128 ns per statement): checking every moved statement for an absolute operand in `prepared`, 139; a single fused operand scan, 139; returning a map index from the target search instead of the address, 138; forcing the hinted search inline into both of its callers, 137; specializing the whole layout on a constant redirect flag, 136; a runtime flag tested inside `prepared`, 133. The kept version tests the flag before calling `prepared`, which stays as it was, at 129–131. A second pass over all statements to confirm candidates cost 20 ns per statement on the C++ stream and was replaced by asking the engine only about the candidate statement.
* **IP-relative targets, same loop** (before 131–132 ns on the mixed stream, 271–286 on the backend stream): accumulating a target flag and a data flag over all five operands in `prepared`, 141 and 294–298. One early-exit scan for either kind followed by the engine's two answers, 136–137 and 284–287, is kept. The backend stream's remaining cost is the editing path that its 3,551 RIP-relative instructions now take in every pass.
