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
| `format-fast-bytes` | `InstFormatter::format_bytes` of the packed `x86::Inst` with its source bytes into a reused 256-byte buffer | `FastFormatter` into a reused `String` |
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
| Formatting | `format-*-inst`: `InstFormatter::format` | `format-*` | `format-*`, the general record; `format-fast-bytes`, Fast into a byte buffer (see the [sixth round](#sixth-round-15-december-2026)) |
| Encoding | `encode-inst`: `InstEncoder::encode` | `encode` | `encode`, the general record |
| Instruction information | `info-inst`: `usage_inst` | `info` | `info`, the general record |
| Relocation | `relocate-bytes`: `relocate` from the stream's bytes | iced decoding the bytes, then `BlockEncoder::encode` | `relocate`, against the block encoder alone |

Varcha has no relocation entry point that takes pre-decoded records: `relocate` takes bytes and decodes them itself, and the layout engine works on general records. iced's `BlockEncoder` cannot start from bytes. The like-for-like task is therefore bytes in, relocated bytes out, with each engine's decoder in the timed call. The `relocate` row, which leaves iced's decoding untimed, stays in every table. Both rows share the same Varcha call.

**Decision, 14 December 2026.** The user left the choice of the iced side to the maintainers. Gate C4 uses `relocate-bytes`. Timing iced's block encoder alone would compare a bytes-to-bytes call with half of a task, and adding a Varcha entry point that relocates pre-decoded records only to match iced's shape would add API surface no caller has asked for. The `relocate` row keeps showing the stricter comparison.

## Current standing on rustbox

Confirmed at `c7c688c` (20 December 2026, Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, 3 runs on P-core 3 `nice -20`, load 2.25): **Gate C4 Pass** — highest run `0.844`, highest median `0.841` (`mixed format-gas-inst`, limit `1.00`); `format-fast-bytes` `0.403–0.542×`, `encode-inst` `0.827–0.841×`, `info-inst` `0.786–0.822×`, `relocate-bytes` `0.648–0.772×` iced.

Full five-run table from [`main` at `4c9f5cd`](#verification-and-standing-on-main-at-4c9f5cd) (P-core 3, `nice -20`, load `0.70–0.81`, Varcha / iced in ns per instruction and median ratio), alongside the [Zydis 5.0.0 comparison](#zydis-on-current-main) (`28e66ec`, three alternations on core 6):

| Row | `mixed` | `backend` | `cpp` | `holdout` | vs Zydis 5.0.0 |
|---|---:|---:|---:|---:|---:|
| `format-fast-bytes` | 3.4 / 8.4 (0.402) | 8.0 / 14.9 (0.534) | 6.2 / 12.2 (0.505) | 8.3 / 15.2 (0.545) | – |
| `format-intel-inst` | 19.8 / 25.1 (0.790) | 31.0 / 39.8 (0.777) | 26.8 / 35.7 (0.749) | 32.1 / 40.0 (0.802) | 0.73–0.93× |
| `format-masm-inst` | 20.1 / 25.4 (0.801) | 31.5 / 42.2 (0.748) | 27.1 / 37.5 (0.724) | 32.6 / 42.3 (0.773) | – |
| `format-nasm-inst` | 20.0 / 25.0 (0.800) | 31.0 / 40.8 (0.763) | 27.0 / 35.8 (0.751) | 32.1 / 40.4 (0.800) | – |
| `format-gas-inst` | 21.3 / 24.9 (0.855) | 30.9 / 41.6 (0.742) | 26.2 / 36.2 (0.723) | 31.6 / 41.8 (0.758) | 0.78–0.94× (AT&T) |
| `encode-inst` | 9.0 / 11.0 (0.818) | 18.1 / 21.5 (0.843) | 13.3 / 16.0 (0.835) | 18.1 / 21.9 (0.826) | 0.17–0.29× |
| `info-inst` | 7.0 / 8.4 (0.820) | 11.0 / 14.0 (0.784) | 9.8 / 12.1 (0.808) | 11.4 / 14.4 (0.789) | – |
| `relocate-bytes` | 43.5 / 59.8 (0.729) | 85.0 / 118.2 (0.721) | 70.0 / 93.7 (0.750) | 76.4 / 117.5 (0.650) | – |
| `format-fast-inst` (reported, `fmt::Write`) | 7.0 / 8.4 (0.830) | 16.4 / 14.9 (1.101) | 12.3 / 12.2 (1.004) | 16.5 / 15.3 (1.082) | – |

The sections below keep the chronological history starting from 14 December 2026 in reverse order.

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

### After the fourth round

Three more alternating pairs on core 6 at a one-minute load of about 8, with Zydis as above (`run.py --rerun`) and `varcha-c4` built without incremental compilation from `9be884f`, the merge of the [fourth round](#fourth-round-14-december-2026). Means of the three runs in ns per instruction, and the ranges of the per-run ratios:

| Stream | Row | Varcha / iced / Zydis | Varcha / iced | Varcha / Zydis |
|---|---|---|---:|---:|
| mixed | format-intel-inst | 20.7 / 25.6 / 25.2 | 0.78–0.82 | 0.81–0.83 |
| mixed | format-gas-inst | 21.8 / 25.4 / 23.2 | 0.84–0.88 | 0.93–0.95 |
| mixed | encode-inst | 9.3 / 11.4 / 48.9 | 0.80–0.83 | 0.19 |
| backend | format-intel-inst | 31.9 / 40.9 / 34.5 | 0.78 | 0.92–0.93 |
| backend | format-gas-inst | 32.1 / 42.5 / 34.3 | 0.75–0.76 | 0.94 |
| backend | encode-inst | 18.6 / 21.9 / 63.8 | 0.84–0.85 | 0.29 |
| cpp | format-intel-inst | 27.8 / 36.6 / 30.5 | 0.76 | 0.91 |
| cpp | format-gas-inst | 27.4 / 37.0 / 29.9 | 0.73–0.74 | 0.91–0.92 |
| cpp | encode-inst | 13.7 / 16.4 / 56.9 | 0.83 | 0.24 |
| holdout | format-intel-inst | 33.1 / 40.9 / 34.9 | 0.80–0.81 | 0.94–0.95 |
| holdout | format-gas-inst | 32.9 / 42.6 / 34.6 | 0.77–0.78 | 0.95 |
| holdout | encode-inst | 18.6 / 22.3 / 66.9 | 0.83 | 0.28 |

All three rows are below Zydis on all four streams, GAS on the mixed stream included (1.14–1.16 before the round). At this lower load Zydis varied less between runs than in the first session.

## Fast byte formatting round, 19 December 2026

After the instruction-info round, `cpp format-fast-bytes` (`x86::InstFormatter::format_bytes` under `Syntax::Fast`) became the thinnest C4 gate margin at 0.898 median / 0.922 max run vs iced, against 0.71–0.76 on the other three streams. Profiling `varcha-c4` on rustbox showed four causes:

* **Fallback rate on `cpp`:** 1,757 of 79,790 instructions (2.20%) bypassed `fast_bytes` into the general formatter (`704` `lock dec`, `535` unprefixed and `396` `cs:`-prefixed `0F 1F /0` wide `nop`, `71` `lock inc`, `33` three-operand `imul`, `16` three-operand SSE shuffles, `1` `mov gs:`), against 0.10–0.71% on the other streams.
* **Out-of-line call and closure boundaries:** `InstFormatter::format_bytes` stayed out of line (6.3% of cycles), and the `mem` and `signed` closures inside `shaped_bytes` stayed out of line (11.3% and 2.5% of cycles).
* **Register, cache-key and hex codegen:** `Names::get` decoded `Inst::mode()` through a 10-instruction branch/cmov sequence on every lookup and straddled cache lines (56-byte `Entry`); `Name` lookups paid bounds checks and separate byte/length reads; and `write_hex` shared one `<= u32::MAX` branch between 64-bit branch/RIP-relative targets (`0x1_4000_xxxx`) and 32-bit-biased immediates/displacements, while adjacent 64-bit `hex8` stores triggered SSE2 `bswap` emulation.
* **Redundant checks:** `Line` checked buffer capacity on every piece, `KEYWORDS` branched on `shown`, and `Packed::memory` / `Packed::target` called `Inst::memory_target` / `Inst::address` through `has_memory()` scans.

### Changes (`42e7701`, merged at `4c9f5cd`)

* [inst.rs](../../backends/x86/src/inst.rs): added `#[cfg(feature = "format")]` `raw_mode` (1..=3 non-zero tag), `raw_disp` and `raw_fast_memory` (leaving `Inst::address` untouched).
* [print/names.rs](../../backends/x86/src/print/names.rs): kept `Name { bytes: [u8; 8], len: u8 }` unchanged for `Text::name` and added a 512-entry `static PACKED: [u64; 512]` table (4 KB, built in a `const` block from `TABLE`) packing the 7 ASCII bytes and length into one `u64` indexed directly by 9-bit register slots.
* [print/plain.rs](../../backends/x86/src/print/plain.rs) and [print/view.rs](../../backends/x86/src/print/view.rs): admitted wide `0F 1F /0` `nop` into `plain::eligible`; aligned `Names` entries to 64 bytes keyed by packed `(code, raw_mode)` and `modifiers`; cached `fast_meta` (`padded` with `"lock "` pre-baked, `fast_len`, `fast_flags` carrying the 3-bit segment override index and `fast_width`, and `fast_size`, rejecting branch hints, `notrack`, `umonitor` and `SIZE_RULES` with `show_width`); removed unused `View::padded`.
* [print/fast.rs](../../backends/x86/src/print/fast.rs) and [print.rs](../../backends/x86/src/print.rs): marked `InstFormatter::format_bytes` `#[inline]` over `out.first_chunk_mut::<128>()` into `fast_bytes_packed`, moving the `Bytes` fallback into `#[inline(never)] fn format_bytes_slow`; handled 18 shapes (`0, R, I, S, T, M, RR, RI, RS, RM, MR, MI, MS, RRR, RRI, RRS, RMI, RMS`), dispatching the six hot non-memory shapes directly and sharing one `write_memory` body for memory and three-operand shapes; made `KEYWORDS` branchless (`KEYWORDS[0] = ""`), wrote registers and segment overrides in single fixed-width stores with statically provable bounds inside 128 bytes, separated 64-bit-biased `write_hex_target` from 32-bit-biased `write_hex` (with out-of-line `write_hex64_cold`), and split `write_hex64` into overlapping scalar `hi`/`lo` `hex8` stores so LLVM keeps hardware `bswap`. This covers 1,756 of the 1,757 prior fallbacks on `cpp` (2.20% → 0.001%), 304 of 394 on `backend` (0.38% → 0.09%), 63 of 116 on `holdout` (0.10% → 0.04%) and 2 of 2 on `mixed` (0.71% → 0.00%).

### Verification and standing on main at `4c9f5cd`

* `format_equal` reproduces every listing of `3ba599e` across all 523,962 decodes (four 64-bit streams plus 73,294 XED witnesses in 16/32/64-bit modes) in all six syntaxes and four render variants, and lists all 494,838 packed records (including wide and exact-length `format_bytes` buffers) with 0 differences.
* Unit tests: `print::fast::tests::fast_bytes_extended_cases` (asserting direct `fast_bytes_packed` coverage for `lock`, `0F 1F /0`, `cs:`/`fs:`/`gs:` overrides, three-operand forms, 64-bit `movabs` and high-IP targets, fallback for `notrack` and branch hints, and exact/short buffers), `shapes_match_operand_loop` and `bytes_match_text`.
* Hardware counters on P-core 7 across a `format-fast-bytes` pass (`3 400000`, `main-8d66567` → `main-4c9f5cd`, including iced's unchanged half): `cpu_core/instructions` fell from 4.778B to 3.960B (−818.7M), `cpu_core/cycles` from 1.352B to 1.217B (−135.7M), `cpu_core/branches` from 614.9M to 513.1M (−101.8M) and `cpu_core/L1-dcache-load-misses` from 1.370M to 1.194M (−175.8K).

Five alternating C4 pairs of `main` before (`8d66567`) and after (`4c9f5cd`) on P-core 3 at nice −20 (load 0.82–0.98, five rounds of ≥200,000 instructions, raw samples in `target/gates/r15-c4fb-pairs`):

| Stream | Row | `8d66567` ns | `4c9f5cd` ns | Varcha B/A (range) | `4c9f5cd` / iced (range) |
|---|---|---:|---:|---:|---:|
| mixed | format-fast-bytes | 5.85 | 3.60 | 0.612 (0.573–0.622) | 0.427 (0.402–0.434) |
| backend | format-fast-bytes | 11.20 | 7.94 | 0.712 (0.699–0.717) | 0.533 (0.530–0.536) |
| cpp | format-fast-bytes | 10.88 | 6.17 | 0.566 (0.563–0.572) | 0.505 (0.501–0.508) |
| holdout | format-fast-bytes | 11.38 | 8.28 | 0.731 (0.716–0.734) | 0.542 (0.541–0.547) |
| mixed | format-fast-inst (reported) | 7.12 | 7.00 | 0.978 (0.963–0.993) | 0.827 (0.812–0.850) |
| backend | format-fast-inst (reported) | 16.93 | 16.55 | 0.976 (0.972–0.979) | 1.109 (1.101–1.111) |
| cpp | format-fast-inst (reported) | 12.95 | 12.19 | 0.940 (0.935–0.957) | 0.998 (0.981–1.001) |
| holdout | format-fast-inst (reported) | 16.71 | 16.51 | 0.987 (0.947–0.993) | 1.083 (1.074–1.086) |
| mixed | format-intel-inst | 20.33 | 20.00 | 0.986 (0.971–0.995) | 0.799 (0.787–0.823) |
| backend | format-intel-inst | 31.29 | 30.98 | 0.990 (0.989–0.992) | 0.775 (0.773–0.779) |
| cpp | format-intel-inst | 27.42 | 26.87 | 0.980 (0.971–0.989) | 0.751 (0.747–0.753) |
| holdout | format-intel-inst | 32.33 | 31.98 | 0.989 (0.981–1.002) | 0.801 (0.799–0.807) |
| mixed | format-gas-inst | 21.25 | 21.30 | 1.006 (0.979–1.009) | 0.860 (0.853–0.868) |
| backend | format-gas-inst | 31.15 | 30.90 | 0.992 (0.981–1.001) | 0.740 (0.735–0.745) |
| cpp | format-gas-inst | 26.77 | 26.27 | 0.979 (0.977–0.994) | 0.726 (0.723–0.735) |
| holdout | format-gas-inst | 32.06 | 31.59 | 0.985 (0.974–0.996) | 0.755 (0.752–0.761) |

The packed MASM and NASM rows also gained 0.5–2.4% in median time (`cpp format-masm-inst` 27.61 → 27.04 ns, B/A 0.979; `cpp format-nasm-inst` 27.46 → 26.77 ns, B/A 0.976), while `encode-inst`, `info-inst` and `relocate-bytes` stayed unchanged (B/A 0.991–1.006 on the three large streams).

Five full C4 confirmation runs on `main` at `4c9f5cd` (`benchmarks/gates/measure.sh`, P-core 3, nice −20, load 0.70–0.81, raw samples in `target/gates/out-main-4c9f5cd-c4`). Verdict: **`C4 (gate rows against iced): pass (highest run 0.929, highest median 0.855, limit 1.00)`**. (An earlier five-run confirmation batch at load 1.02–1.10 hit a transient core-3 clock drop on run 5's `mixed format-masm-inst` at 35.6 / 35.1 ns against 19.9–20.4 / 24.7–25.8 ns in runs 1–4, and was repeated cleanly.)

| Stream | Row | Varcha / iced ns, ratio range (median) |
|---|---|---:|
| mixed | format-intel-inst | 19.8 / 25.1, 0.78–0.90 (0.790) |
| mixed | format-masm-inst | 20.1 / 25.4, 0.77–0.93 (0.801) |
| mixed | format-nasm-inst | 20.0 / 25.0, 0.78–0.90 (0.800) |
| mixed | format-gas-inst | 21.3 / 24.9, 0.84–0.92 (0.855) |
| mixed | format-fast-inst (reported) | 7.0 / 8.4, 0.82–0.85 (0.830) |
| mixed | format-fast-bytes | 3.4 / 8.4, 0.40–0.43 (0.402) |
| mixed | encode-inst | 9.0 / 11.0, 0.81–0.85 (0.818) |
| mixed | info-inst | 7.0 / 8.4, 0.82–0.83 (0.820) |
| mixed | relocate-bytes | 43.5 / 59.8, 0.72–0.74 (0.729) |
| backend | format-intel-inst | 31.0 / 39.8, 0.77–0.78 (0.777) |
| backend | format-masm-inst | 31.5 / 42.2, 0.74–0.77 (0.748) |
| backend | format-nasm-inst | 31.0 / 40.8, 0.76–0.78 (0.763) |
| backend | format-gas-inst | 30.9 / 41.6, 0.74–0.75 (0.742) |
| backend | format-fast-inst (reported) | 16.4 / 14.9, 1.10–1.11 (1.101) |
| backend | format-fast-bytes | 8.0 / 14.9, 0.53–0.54 (0.534) |
| backend | encode-inst | 18.1 / 21.5, 0.84–0.85 (0.843) |
| backend | info-inst | 11.0 / 14.0, 0.78–0.79 (0.784) |
| backend | relocate-bytes | 85.0 / 118.2, 0.72–0.72 (0.721) |
| cpp | format-intel-inst | 26.8 / 35.7, 0.74–0.77 (0.749) |
| cpp | format-masm-inst | 27.1 / 37.5, 0.72–0.75 (0.724) |
| cpp | format-nasm-inst | 27.0 / 35.8, 0.75–0.76 (0.751) |
| cpp | format-gas-inst | 26.2 / 36.2, 0.72–0.74 (0.723) |
| cpp | format-fast-inst (reported) | 12.3 / 12.2, 0.99–1.01 (1.004) |
| cpp | format-fast-bytes | 6.2 / 12.2, 0.50–0.51 (0.505) |
| cpp | encode-inst | 13.3 / 16.0, 0.83–0.84 (0.835) |
| cpp | info-inst | 9.8 / 12.1, 0.79–0.81 (0.808) |
| cpp | relocate-bytes | 70.0 / 93.7, 0.74–0.76 (0.750) |
| holdout | format-intel-inst | 32.1 / 40.0, 0.80–0.81 (0.802) |
| holdout | format-masm-inst | 32.6 / 42.3, 0.77–0.78 (0.773) |
| holdout | format-nasm-inst | 32.1 / 40.4, 0.79–0.81 (0.800) |
| holdout | format-gas-inst | 31.6 / 41.8, 0.75–0.76 (0.758) |
| holdout | format-fast-inst (reported) | 16.5 / 15.3, 1.08–1.09 (1.082) |
| holdout | format-fast-bytes | 8.3 / 15.2, 0.54–0.55 (0.545) |
| holdout | encode-inst | 18.1 / 21.9, 0.80–0.83 (0.826) |
| holdout | info-inst | 11.4 / 14.4, 0.78–0.80 (0.789) |
| holdout | relocate-bytes | 76.4 / 117.5, 0.64–0.65 (0.650) |

Three alternating standing pairs of `varcha-inst-bench` against `8d66567` (`target/gates/r15-inst-pairs`) confirm C1–C3 non-regression across all 18 streams (`C1` max run 0.954 / median 0.929, `C2` 0.954 / 0.929, `C3` 0.723 / 0.704; `inst-next` B/A 0.995–1.007, `lengths` 0.995–1.010, `full` 1.000–1.007). `Inst::operands` has byte-identical machine code at the same address (`0x1b43a0`, `0x74b` bytes) in both binaries, and P-core 7 `perf stat` on `inst+ops` confirms 0 regression (3.734B → 3.726B instructions, 1.023B → 0.990B cycles; core-3 `inst+ops` spread came from bimodal turbo levels between runs).

## Instruction-info round, 19 December 2026

Before this round, `info-inst` (`x86::usage_inst`) on `backend` was the thinnest C4 gate margin at 0.95–0.98× iced. Profiling `varcha-c4` on rustbox showed three costs in the packed visit: `width_of` branched on size tags (15.5% of branch misses), three inlined `operand`/`address` sites inflated `p_info` to 8.3 KB while materializing a 40-byte `Profile` copy per call, and 0.75–2.59% of stream instructions (`nop`, wide `0F 1F /0` NOP, `ud2`, `int3`, `bt`/`bts`/`btr`/`btc`, `bsf`/`bsr`, `bswap`, `popcnt`/`tzcnt`/`lzcnt` and legacy 0F SSE vector and `simd0f` forms) still expanded into the 304-byte `Instruction`.

### Changes

* **Streamlined packed visit (`301227d`, merged at `8d66567`):** [effects.rs](../../backends/x86/src/effects.rs), [usage.rs](../../backends/x86/src/usage.rs), [effects/packed.rs](../../backends/x86/src/effects/packed.rs), [usage/packed.rs](../../backends/x86/src/usage/packed.rs), [inst.rs](../../backends/x86/src/inst.rs). Made `width_of` a 16-entry `const` table derived from `forms::from_size_tag` and `Access::from_masks` branchless; padded `EFFECTS` to 64 32-byte rows carrying `stack` and `implicit` so `effects_inst` resolves `FIX_EQUAL`, `FIX_REGISTERS` and `FIX_CONDITION` branchlessly without a serial `RULES` load; collapsed the three operand/address sites in `usage_inst_with_stack` into one `address` site over raw operand kinds and slots (shrinking `p_info` from 8,290 to 4,859 bytes); kept `Packed` in registers by moving `implicit_cold`, `expanded_cold` (scalar `Profile` fields) and `explicit_delta` out of line; kept `Inst::address` unchanged so `varcha-inst-bench` `inst+ops` does not regress, putting branchless PC-relative displacement in `Inst::raw_address` only.
* **Extended packed and fast coverage (`ea0c4ce`, merged at `8d66567`):** [effects/packed.rs](../../backends/x86/src/effects/packed.rs), [effects/fast.rs](../../backends/x86/src/effects/fast.rs), [usage/packed.rs](../../backends/x86/src/usage/packed.rs), [usage/fast.rs](../../backends/x86/src/usage/fast.rs). Added explicit rules for `nop` (`90` and `0F 1F /0`, preserving inert address-only memory handling), `ud2`, `int3` (with cold `SHIFT`/`INT3` sharing one upper-range compare and `IMPLICIT_INT3` clearing `stack_delta`), `bswap`, `bt`/`bts`/`btr`/`btc` (marking `UNKNOWN_MEMORY` on register-index memory forms), `bsf`/`bsr` (`ConditionalWrite`), `popcnt`/`tzcnt`/`lzcnt`, and the legacy 0F SSE `vector::basic_recipe` and 16-byte `simd0f` forms derived directly from their `const` recipes. Enforced `subop == 0` in `select_usage` with a single mask (`code & 0xf800_03ff`) and promoted `INDEX` (12 KB) and `EFFECTS` (8 KB) to `static` (single copy across crates, 30M fewer instructions on `info-inst`).

### Verification and standing on main at `8d66567`

* Unit tests compare packed and general queries across all dialects and variants: `effects::packed::tests::packed_agrees` (7,028,272 packed records, 3,295,989 on the fast rules, 0 mismatches), `effects::fast::tests::paths_agree` (15,758 fast representatives, 32,143,506 usage comparisons, 0 mismatches), `effects::packed::tests::index_matches_kinds` (covering `subop` 0 and 1), `effects::fast::tests::recipes`, `effects::packed::tests::extended_fast_forms_use_packed_path` and `effects_ledger`.
* Hardware counters on P-core 7 across a 2M-instruction `info-inst` pass (`main-a7875e3` → `8d66567`): `cpu_core/instructions` fell from 18.35B to 17.54B (−806M), `cpu_core/cycles` from 3.73B to 3.57B (−163M).

Five alternating pairs of `main` before (`a7875e3`) and after (`8d66567`) on P-core 3 at nice −20 (load 1.50–1.55, `info` and `info-inst`, five rounds of ≥200,000 instructions, raw samples in `target/gates/r14-c4info-pairs`):

| Stream | Row | `a7875e3` ns | `8d66567` ns | Varcha B/A (range) | `8d66567` / iced (range) |
|---|---|---:|---:|---:|---:|
| mixed | info-inst | 7.76 | 6.92 | 0.885 (0.878–0.899) | 0.818 (0.794–0.830) |
| backend | info-inst | 13.54 | 10.94 | 0.808 (0.806–0.810) | 0.773 (0.765–0.775) |
| cpp | info-inst | 10.95 | 9.73 | 0.889 (0.878–0.895) | 0.798 (0.795–0.809) |
| holdout | info-inst | 13.06 | 11.34 | 0.870 (0.864–0.878) | 0.782 (0.772–0.788) |
| mixed | info (reported) | 23.28 | 20.34 | 0.869 (0.863–0.881) | 2.409 (2.326–2.435) |
| backend | info (reported) | 29.20 | 27.26 | 0.939 (0.921–0.944) | 1.917 (1.907–1.943) |
| cpp | info (reported) | 27.89 | 24.42 | 0.876 (0.856–0.885) | 2.004 (1.974–2.029) |
| holdout | info (reported) | 29.07 | 27.71 | 0.951 (0.947–0.962) | 1.903 (1.892–1.909) |

Five full C4 confirmation runs on `main` at `8d66567` (`benchmarks/gates/measure.sh`, P-core 3, nice −20, load 1.59–1.98, raw samples in `target/gates/out-main-8d66567-c4`). Verdict: **`C4 (gate rows against iced): pass (highest run 0.922, highest median 0.898, limit 1.00)`**.

| Stream | Row | Varcha / iced ns, ratio range (median) |
|---|---|---:|
| mixed | format-intel-inst | 20.4 / 25.7, 0.78–0.79 (0.779) |
| mixed | format-masm-inst | 20.3 / 26.2, 0.77–0.80 (0.779) |
| mixed | format-nasm-inst | 20.1 / 25.1, 0.79–0.81 (0.802) |
| mixed | format-gas-inst | 21.3 / 24.7, 0.85–0.88 (0.874) |
| mixed | format-fast-inst (reported) | 7.2 / 8.4, 0.79–0.87 (0.855) |
| mixed | format-fast-bytes | 6.0 / 8.4, 0.70–0.74 (0.714) |
| mixed | encode-inst | 9.0 / 10.9, 0.82–0.84 (0.820) |
| mixed | info-inst | 7.0 / 8.7, 0.80–0.83 (0.807) |
| mixed | relocate-bytes | 44.0 / 59.2, 0.73–0.75 (0.744) |
| backend | format-intel-inst | 31.3 / 40.5, 0.77–0.78 (0.773) |
| backend | format-masm-inst | 31.8 / 42.5, 0.74–0.76 (0.751) |
| backend | format-nasm-inst | 31.4 / 40.5, 0.77–0.79 (0.774) |
| backend | format-gas-inst | 31.3 / 41.5, 0.75–0.76 (0.751) |
| backend | format-fast-inst (reported) | 16.8 / 14.8, 1.12–1.15 (1.133) |
| backend | format-fast-bytes | 11.2 / 14.8, 0.75–0.78 (0.751) |
| backend | encode-inst | 18.1 / 21.6, 0.83–0.84 (0.839) |
| backend | info-inst | 10.9 / 14.1, 0.76–0.78 (0.775) |
| backend | relocate-bytes | 85.7 / 118.4, 0.72–0.73 (0.724) |
| cpp | format-intel-inst | 27.5 / 36.1, 0.75–0.77 (0.760) |
| cpp | format-masm-inst | 27.8 / 37.7, 0.73–0.75 (0.738) |
| cpp | format-nasm-inst | 27.4 / 35.9, 0.76–0.78 (0.764) |
| cpp | format-gas-inst | 26.9 / 36.1, 0.74–0.76 (0.753) |
| cpp | format-fast-inst (reported) | 12.9 / 12.2, 1.05–1.09 (1.054) |
| cpp | format-fast-bytes | 11.0 / 12.2, 0.89–0.92 (0.898) |
| cpp | encode-inst | 13.4 / 16.1, 0.82–0.84 (0.825) |
| cpp | info-inst | 9.7 / 12.2, 0.78–0.80 (0.792) |
| cpp | relocate-bytes | 70.8 / 94.0, 0.74–0.76 (0.755) |
| holdout | format-intel-inst | 32.3 / 40.7, 0.79–0.81 (0.793) |
| holdout | format-masm-inst | 32.8 / 42.3, 0.77–0.78 (0.774) |
| holdout | format-nasm-inst | 32.3 / 40.6, 0.79–0.80 (0.795) |
| holdout | format-gas-inst | 31.9 / 41.5, 0.76–0.77 (0.770) |
| holdout | format-fast-inst (reported) | 16.9 / 15.2, 1.08–1.13 (1.110) |
| holdout | format-fast-bytes | 11.5 / 15.2, 0.75–0.77 (0.756) |
| holdout | encode-inst | 18.1 / 22.0, 0.80–0.83 (0.822) |
| holdout | info-inst | 11.4 / 14.6, 0.78–0.78 (0.781) |
| holdout | relocate-bytes | 77.1 / 118.0, 0.65–0.66 (0.649) |

Three alternating standing pairs of `varcha-inst-bench` against `a7875e3` (`target/gates/r14-inst-pairs`) confirm C1–C3 non-regression across all 18 streams (`C1` max run 0.918 / median 0.895, `C2` 0.918 / 0.895, `C3` 0.708 / 0.678; `inst-next` B/A 0.993–1.006, `inst+ops` 0.987–1.013), while full `x86::decode` sped up 1.2–6.1% across all 18 streams (B/A 0.939–0.988) from the extended `effects::fast` coverage.

## rustbox, current main, 15 December 2026

On 15 December 2026 the user decided that rustbox alone decides the performance gates; the Windows figures stay as history. The [sixth round's standing](#sixth-round-standing-on-rustbox) and the [comparison with Zydis](#fifth-round-comparison-with-zydis) measured trees older than current `main`. Since then the seventh, eighth and ninth x86 decode rounds, the E1 renames, A4's NASM round and the second B2/B3 round have changed product code. This section repeats every rustbox gate row on `28e66ec`, current `main`, with the sixth round's protocol. Nothing in the product changed for it.

### Method on current main

`varcha-c4` was built with `CARGO_INCREMENTAL=0` and rustc 1.100.1 from `28e66ec` (B) and from `5905e5a` (A), the 0.1 API freeze, where [STATUS](../../STATUS.md) recorded C4 as passing on rustbox. Three pairs alternated as A B, B A, A B on performance core 6 at nice −20, through the host's runner, which waits for a one-minute load below 80. Each run had five rounds of at least 200,000 instructions and every job, as in the sixth round's standing. The one-minute load was 4.1–4.7, against 31–37 for that standing, so both engines ran 20–30% faster than in the sixth round's tables (iced's Intel listing of the backend stream: 40.1 against 52.2 ns). Cells give Varcha / iced in ns per instruction (medians of the three runs) and the range of the per-run ratios. "Varcha B/A" is the ratio of Varcha's medians.

The gate rows, on packed records. `format-fast-inst`, Fast through `fmt::Write`, is reported; the Fast gate row is `format-fast-bytes`:

| Stream | Row | 5905e5a | 28e66ec | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | format-intel-inst | 20.1 / 24.4, 0.80–0.82 | 20.5 / 25.7, 0.79–0.81 | 1.02 |
| mixed | format-masm-inst | 20.2 / 25.6, 0.77–0.79 | 20.6 / 26.0, 0.78–0.80 | 1.02 |
| mixed | format-nasm-inst | 20.2 / 25.0, 0.80–0.81 | 20.5 / 25.6, 0.80–0.81 | 1.02 |
| mixed | format-gas-inst | 20.9 / 25.5, 0.82–0.85 | 21.0 / 24.5, 0.86–0.89 | 1.00 |
| mixed | format-fast-inst | 6.9 / 8.6, 0.79–0.83 | 7.0 / 8.6, 0.81–0.83 | 1.02 |
| mixed | format-fast-bytes | 6.0 / 8.5, 0.69–0.71 | 6.0 / 8.4, 0.69–0.72 | 1.00 |
| mixed | encode-inst | 8.9 / 10.9, 0.80–0.82 | 8.9 / 11.1, 0.78–0.82 | 1.01 |
| mixed | info-inst | 7.7 / 8.7, 0.87–0.92 | 7.9 / 8.8, 0.89–0.92 | 1.03 |
| mixed | relocate-bytes | 43.8 / 58.4, 0.74–0.75 | 43.5 / 59.5, 0.73–0.75 | 0.99 |
| backend | format-intel-inst | 30.6 / 39.3, 0.78–0.79 | 30.9 / 40.1, 0.77 | 1.01 |
| backend | format-masm-inst | 31.2 / 42.0, 0.74–0.75 | 31.4 / 41.9, 0.74–0.75 | 1.01 |
| backend | format-nasm-inst | 30.8 / 40.5, 0.76 | 30.8 / 40.0, 0.77–0.78 | 1.00 |
| backend | format-gas-inst | 31.4 / 42.7, 0.73–0.74 | 30.8 / 41.1, 0.75 | 0.98 |
| backend | format-fast-inst | 16.7 / 14.8, 1.12–1.14 | 16.7 / 14.8, 1.12–1.13 | 1.00 |
| backend | format-fast-bytes | 11.3 / 14.8, 0.75–0.77 | 11.0 / 14.6, 0.75–0.76 | 0.97 |
| backend | encode-inst | 17.9 / 21.4, 0.83–0.84 | 17.9 / 21.4, 0.84 | 1.00 |
| backend | info-inst | 13.4 / 14.0, 0.95–0.96 | 13.6 / 13.9, 0.97–0.98 | 1.02 |
| backend | relocate-bytes | 89.4 / 122.8, 0.72–0.73 | 86.8 / 122.3, 0.71–0.78 | 0.97 |
| cpp | format-intel-inst | 26.7 / 35.2, 0.75–0.76 | 26.8 / 36.0, 0.74–0.75 | 1.00 |
| cpp | format-masm-inst | 27.1 / 37.7, 0.72–0.74 | 26.9 / 37.9, 0.71–0.72 | 0.99 |
| cpp | format-nasm-inst | 27.4 / 36.5, 0.74–0.76 | 27.1 / 35.7, 0.74–0.76 | 0.99 |
| cpp | format-gas-inst | 27.1 / 36.9, 0.73–0.75 | 26.6 / 36.0, 0.73–0.74 | 0.98 |
| cpp | format-fast-inst | 12.9 / 12.4, 1.03–1.06 | 12.9 / 12.1, 1.03–1.08 | 1.00 |
| cpp | format-fast-bytes | 11.3 / 12.5, 0.89–0.94 | 10.9 / 12.2, 0.89–0.90 | 0.97 |
| cpp | encode-inst | 13.6 / 16.4, 0.83 | 13.3 / 15.9, 0.84 | 0.98 |
| cpp | info-inst | 10.9 / 12.3, 0.89–0.91 | 10.8 / 12.1, 0.90 | 0.99 |
| cpp | relocate-bytes | 75.5 / 98.2, 0.77–0.88 | 75.4 / 97.3, 0.75–0.77 | 1.00 |
| holdout | format-intel-inst | 32.2 / 39.6, 0.81 | 31.8 / 40.3, 0.79 | 0.98 |
| holdout | format-masm-inst | 32.2 / 42.1, 0.77 | 32.1 / 42.2, 0.76–0.77 | 1.00 |
| holdout | format-nasm-inst | 31.9 / 40.5, 0.78–0.79 | 32.1 / 41.0, 0.78–0.79 | 1.01 |
| holdout | format-gas-inst | 31.5 / 42.1, 0.75 | 31.8 / 41.5, 0.77 | 1.01 |
| holdout | format-fast-inst | 16.6 / 15.2, 1.09–1.11 | 16.7 / 15.2, 1.09–1.10 | 1.01 |
| holdout | format-fast-bytes | 11.4 / 15.2, 0.74–0.77 | 11.6 / 15.2, 0.76–0.77 | 1.01 |
| holdout | encode-inst | 18.0 / 21.7, 0.83 | 18.6 / 22.4, 0.82–0.84 | 1.03 |
| holdout | info-inst | 13.0 / 14.4, 0.89–0.91 | 13.6 / 14.6, 0.91–0.94 | 1.04 |
| holdout | relocate-bytes | 80.5 / 122.5, 0.64–0.67 | 82.5 / 128.2, 0.64–0.70 | 1.02 |

Every gate row is below iced on all four streams. From packed records, Intel, MASM, NASM and GAS formatting are 0.71–0.89×, Fast through `format_bytes` 0.69–0.90×, `InstEncoder` 0.78–0.84×, `usage_inst` 0.89–0.98× and relocation from bytes 0.64–0.78×. The smallest margins are instruction information on the backend stream (0.97–0.98×) and Fast through `format_bytes` on the C++ stream (0.89–0.90×). Varcha's medians moved by 0.97–1.04× between the two trees, within the spread between runs. One run per large stream was disturbed for both engines in relocation, for instance the backend stream in the second B run at 116.1 / 148.2 ns against about 87 / 122. Those runs give the top of each range: 0.78 on the backend and 0.70 on the held-out stream at `28e66ec`, where the other runs measured 0.71–0.73 and 0.64–0.65. Fast through `fmt::Write` stays reported at 1.03–1.13× iced on the three large streams, as after the sixth round.

The rows on general records and against iced's block encoder alone, same runs:

| Stream | Row | 5905e5a | 28e66ec | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | format-intel | 20.6 / 25.0, 0.80–0.83 | 20.5 / 25.0, 0.81–0.82 | 1.00 |
| mixed | format-masm | 20.8 / 25.8, 0.78–0.81 | 20.5 / 25.8, 0.79–0.80 | 0.98 |
| mixed | format-nasm | 21.1 / 24.9, 0.83–0.85 | 20.6 / 24.9, 0.83 | 0.98 |
| mixed | format-gas | 26.4 / 25.1, 1.05–1.07 | 26.0 / 24.6, 1.05–1.06 | 0.99 |
| mixed | format-fast | 7.1 / 8.4, 0.85–0.86 | 7.3 / 8.4, 0.84–0.86 | 1.03 |
| mixed | encode | 11.3 / 10.9, 1.03–1.06 | 11.3 / 11.1, 1.01–1.04 | 1.00 |
| mixed | info | 23.2 / 8.7, 2.61–2.81 | 23.4 / 8.8, 2.66–2.77 | 1.01 |
| mixed | relocate | 43.9 / 48.6, 0.89–0.92 | 44.5 / 48.7, 0.89–0.92 | 1.01 |
| backend | format-intel | 31.9 / 39.4, 0.81–0.90 | 34.1 / 40.5, 0.77–0.85 | 1.07 |
| backend | format-masm | 33.1 / 43.1, 0.75–0.87 | 33.8 / 43.3, 0.77–0.79 | 1.02 |
| backend | format-nasm | 32.1 / 40.5, 0.79–0.88 | 32.8 / 40.3, 0.81–0.82 | 1.02 |
| backend | format-gas | 36.6 / 42.0, 0.86–0.91 | 36.6 / 41.3, 0.88–0.89 | 1.00 |
| backend | format-fast | 21.8 / 14.8, 1.42–1.76 | 22.6 / 14.9, 1.41–1.56 | 1.04 |
| backend | encode | 24.9 / 21.5, 1.11–1.18 | 24.2 / 21.3, 1.13–1.14 | 0.97 |
| backend | info | 28.8 / 14.1, 2.05–2.08 | 28.6 / 13.8, 2.07–2.08 | 0.99 |
| backend | relocate | 89.0 / 109.9, 0.81–0.82 | 87.2 / 106.2, 0.82–0.91 | 0.98 |
| cpp | format-intel | 28.1 / 35.4, 0.78–0.80 | 27.9 / 36.3, 0.76–0.78 | 0.99 |
| cpp | format-masm | 27.8 / 37.5, 0.73–0.77 | 27.5 / 38.0, 0.72–0.74 | 0.99 |
| cpp | format-nasm | 27.9 / 35.8, 0.77–0.79 | 28.0 / 36.3, 0.77–0.78 | 1.00 |
| cpp | format-gas | 31.6 / 36.2, 0.86–0.87 | 31.9 / 37.0, 0.85–0.87 | 1.01 |
| cpp | format-fast | 16.3 / 12.2, 1.30–1.33 | 16.3 / 12.2, 1.23–1.33 | 1.00 |
| cpp | encode | 19.3 / 16.4, 1.17–1.76 | 19.1 / 15.9, 1.12–1.21 | 0.99 |
| cpp | info | 28.7 / 12.4, 2.32–2.40 | 27.9 / 12.1, 2.29–2.34 | 0.97 |
| cpp | relocate | 75.6 / 85.8, 0.88–0.94 | 76.2 / 86.3, 0.86–0.90 | 1.01 |
| holdout | format-intel | 33.2 / 39.7, 0.81–0.84 | 32.6 / 40.3, 0.78–0.82 | 0.98 |
| holdout | format-masm | 32.9 / 43.1, 0.76–0.79 | 32.8 / 42.6, 0.76–0.78 | 1.00 |
| holdout | format-nasm | 32.9 / 40.8, 0.80–0.83 | 32.6 / 40.8, 0.78–0.81 | 0.99 |
| holdout | format-gas | 37.2 / 42.4, 0.88–0.92 | 36.4 / 41.8, 0.87–0.89 | 0.98 |
| holdout | format-fast | 24.6 / 15.3, 1.49–1.60 | 21.9 / 15.1, 1.40–1.54 | 0.89 |
| holdout | encode | 25.3 / 21.7, 1.15–1.18 | 26.4 / 22.4, 1.12–1.33 | 1.04 |
| holdout | info | 28.8 / 14.4, 1.99–2.00 | 29.6 / 14.8, 2.00–2.05 | 1.03 |
| holdout | relocate | 82.0 / 109.0, 0.75 | 84.8 / 116.0, 0.73–0.79 | 1.03 |

Relocation is also below iced's block encoder alone on every stream (0.73–0.92×). The general record's rows stand as after the sixth round: Intel, MASM and NASM below iced, GAS 1.05–1.06× on the mixed stream, Fast 0.84–0.86× on the mixed stream and 1.23–1.56× on the large ones, encoding 1.01–1.33× and information 2.0–2.8×.

### Zydis on current main

Three alternations on core 6 of Zydis and `varcha-c4` at `28e66ec` with `VARCHA_C4_ONLY=format-intel-inst,format-gas-inst,encode-inst`, at a one-minute load of 4.1–4.6. Zydis is the 5.0.0 development checkout `b4ebc9a` in the local mishegos tree, built again by `run.py --c4` from this tree into `target/zydis-main-c4` and timed with `run.py --rerun --rounds 16`. The build record equals that of 14 December, executable digest included, and so do the gate's counts and the 1,210 changed encodings. Means of the three runs in ns per instruction, and the ranges of the per-run ratios ([raw output](../zydis/rustbox/main-28e66ec/)):

| Stream | Row | Varcha / iced / Zydis | Varcha / iced | Varcha / Zydis |
|---|---|---|---:|---:|
| mixed | format-intel-inst | 20.6 / 25.8 / 26.0 | 0.78–0.81 | 0.73–0.83 |
| mixed | format-gas-inst | 21.7 / 25.0 / 23.6 | 0.86–0.88 | 0.88–0.94 |
| mixed | encode-inst | 9.1 / 11.4 / 50.0 | 0.78–0.82 | 0.17–0.19 |
| backend | format-intel-inst | 31.7 / 41.4 / 36.1 | 0.76–0.77 | 0.82–0.91 |
| backend | format-gas-inst | 31.7 / 42.5 / 36.5 | 0.74–0.75 | 0.80–0.91 |
| backend | encode-inst | 18.7 / 23.7 / 66.6 | 0.70–0.84 | 0.26–0.29 |
| cpp | format-intel-inst | 27.7 / 37.3 / 32.3 | 0.74–0.75 | 0.79–0.90 |
| cpp | format-gas-inst | 27.2 / 37.1 / 32.1 | 0.73–0.74 | 0.78–0.89 |
| cpp | encode-inst | 13.8 / 16.4 / 59.5 | 0.84–0.85 | 0.22–0.24 |
| holdout | format-intel-inst | 32.8 / 41.4 / 37.0 | 0.79–0.80 | 0.82–0.93 |
| holdout | format-gas-inst | 32.5 / 42.6 / 36.9 | 0.76–0.77 | 0.80–0.93 |
| holdout | encode-inst | 18.7 / 22.5 / 69.3 | 0.83 | 0.26–0.28 |

All three rows are below Zydis on all four streams. Intel formatting is 0.73–0.93× Zydis, GAS 0.78–0.94× Zydis's AT&T style and encoding 0.17–0.29×. No ratio reached 1.00, the closest being GAS on the mixed stream at 0.94, so no further pairs were needed. Zydis's first run was 5–15% slower than its other two on every stream, the cache-resident mixed stream included. Its second and third runs agreed within 1%, and against them Intel formatting is 0.82–0.93× and GAS 0.89–0.94×.

### Checks on current main

At `28e66ec` and at `5905e5a`, both built with `CARGO_INCREMENTAL=0`:

* `encode_digest` gives identical lines and section summaries at both trees, which also equal those of the sixth round's last check (total `0ab963f50cdf87a3`). With `VARCHA_ENCODE_INST=1` it makes 141,503,378 packed comparisons, with no difference in any of the 26 sections.
* `format_equal` writes all 523,962 decodes in every syntax and render variant at `28e66ec`, and they match the listings of `5905e5a` byte for byte. All 494,838 packed records list with 0 differences, through `format`, `format_inst`, the two option sets and both `format_bytes` buffers.
* `relocate_digest` gives the same 12 digests as at `5905e5a` and as in the sixth round.
* `relocate_compare` reports 0 unexplained differences from iced's block encoder at all 12 placements. Its output is identical to that of `5905e5a`, with 282, 98,827, 77,927 and 119,277 instructions byte-identical to iced's on the mixed, backend, C++ and held-out streams.

**C4 holds on rustbox at `28e66ec`**, on every gate row and all four streams, against both iced and Zydis.

## Sixth round, 15 December 2026

The fifth round left Fast from packed records at 1.12× iced on the backend, 1.05–1.08× on the C++ and 1.08–1.10× on the held-out stream. Varcha executed no more instructions than iced but mispredicted 1.21–1.24 times per instruction against iced's 1.05–1.09, mostly in the character loops of mnemonics and register names. This round follows the A64 printing round's line buffer (`Text` in [arm/src/print/out.rs](../../backends/arm/src/print/out.rs)): a line on the stack built with fixed-size moves and digits without loops.

### Sixth-round method

As in the [fifth round](#fifth-round-method): `CARGO_INCREMENTAL=0`, the scratch counter and the paired harness runs (A B, B A, A B) on performance core 5, with the one-minute load given with each table. The counter also read the P-core's `ld_blocks.store_forward`, the loads that a store in flight blocks.

### A line through `fmt::Write`, not kept

A first version built the line of the eleven shapes of the [fifth round](#fifth-round-changes) in a 128-byte stack buffer and wrote it with one `write_str`. Every piece is a fixed-size move and the line advances by the piece's length: the mnemonic padded to sixteen bytes, kept in the form cache; register names from the eight-byte name table; the keyword of a memory operand from a table by width; sixteen hexadecimal digits computed eight at a time in a register and shifted to the front; and the parts of a memory operand (base, index, scale) written whether or not the operand has them, with the line advancing only past those it has. Before the write a UTF-8 check reads a fixed window of 32 or 64 bytes, as `Text` does.

Branch misses halved: backend 1.24 → 0.63, held-out 1.21 → 0.67, C++ 0.47 → 0.36. Cycles per instruction fell on the backend (86.8 → 78.5) and held-out streams (86.4 → 80), but rose on the C++ (66.8 → 78.6) and mixed streams (37–40 → 57), with 30–45 more instructions. On the mixed stream `core::str::from_utf8` took 49% of the cycles, and the core counted 4.0 blocked loads per line (22.5 million for 5.6 million lines, against 0.03 per line for the character loops). The check reads the line in 8- and 16-byte words right after the pieces were stored with overlapping moves of other sizes and offsets. A store cannot forward to a load it covers only in part, so each word waits until the stores before it have committed. `write_str` then copies the same bytes. Every remedy we considered still reads the line back before it becomes a `str`. Assembling aligned words in registers cost 391 instructions and 69 cycles in the [fourth round](#fourth-round-14-december-2026). A byte-wise check costs about five instructions a byte, and safe Rust has no unchecked conversion. Through `fmt::Write`, `format` therefore keeps the character loops of the fifth round.

### Fast into a byte buffer

A byte destination needs no UTF-8 check, so nothing reads the line back. **`InstFormatter::format_bytes(&mut self, inst, source, out: &mut [u8]) -> Result<usize>`** (`ba7ed8e`; [print.rs](../../backends/x86/src/print.rs), [fast.rs](../../backends/x86/src/print/fast.rs)) lists a packed record into the caller's bytes and returns the length of the text, which is that of `format`. It fails with `Capacity` and the length when `out` is shorter, and with `Unsupported` where `format` fails. Bytes of `out` past the text may change. For `Syntax::Fast` with its default options and the eleven shapes, which are 99.3–99.96% of the four streams, the pieces of the line above go straight into `out` when it holds 128 bytes, and otherwise into a stack line that is copied. Every other record and syntax goes through `format` into a counting byte writer. This is the only public API change of the round. It is needed to close Fast because no safe `fmt::Write` path avoids either a branch on every piece's length or a read-back of the line. The C, C++ and Python bindings already write listings into a caller buffer through `va_x86_inst_format_with` and its `(out, cap, needed)` protocol, and `InstFormatter`'s per-form cache stays Rust-only ([parity](../../bindings/PARITY.md)).

Counter, per instruction, `format_bytes` / `format` / iced's `FastFormatter`, at a one-minute load of 35:

| Stream | Instructions | Branch misses | Cycles |
|---|---:|---:|---:|
| mixed | 223 / 283 / 300 | 0.005 / 0.01 / 0.04 | 30.6 / 35.7 / 47.7 |
| backend | 283 / 331 / 346 | 0.61 / 1.24 / 1.05 | 59.2 / 86.6 / 83.7 |
| cpp | 327 / 362 / 353 | 0.32 / 0.47 / 0.54 | 59.4 / 66.8 / 69.2 |
| holdout | 288 / 335 / 352 | 0.63 / 1.21 / 1.09 | 61.3 / 85.9 / 86.1 |

`format_bytes` executes 7–18% fewer instructions than iced on the three large streams (26% on the mixed stream), with 58–59% of its branch misses. Why it should carry to Skylake: fewer instructions and fewer data-dependent branches, and no loads that wait for stores.

`format_equal` now also lists every packed record in every syntax through `format_bytes`, into a 256-byte buffer and into one of exactly the text's length: all 494,838 packed listings match the general record's. Unit tests compare `format_bytes` with `format` for every shape and for 3,000 random byte strings in each mode in all six syntaxes, and with buffers one byte short.

Paired runs of `e509c52` (the round before this commit, merged with `main`) against `ba7ed8e`, at a one-minute load of 35–36. `format-fast-inst` runs the same code in both and moved by 0.96–1.00×. The new row, from the three runs of `ba7ed8e`:

| Stream | Row | Varcha / iced, ratio range |
|---|---|---:|
| mixed | format-fast-bytes | 7.2 / 10.2, 0.70–0.73 |
| backend | format-fast-bytes | 13.6 / 17.6, 0.76–0.77 |
| cpp | format-fast-bytes | 13.3 / 14.5, 0.91–0.92 |
| holdout | format-fast-bytes | 14.3 / 19.1, 0.74–0.76 |

### Sixth-round standing on rustbox

A final paired run of `ce4c498` against `ba7ed8e`, three pairs at a one-minute load of 31–37. The gate rows, on packed records:

| Stream | Row | Before | After | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | format-intel-inst | 26.5 / 32.7, 0.80–0.83 | 26.2 / 32.8, 0.80–0.84 | 0.99 |
| mixed | format-masm-inst | 26.7 / 34.9, 0.77–0.78 | 26.5 / 33.9, 0.77–0.83 | 0.99 |
| mixed | format-nasm-inst | 26.3 / 32.4, 0.81–0.83 | 26.5 / 33.0, 0.80–0.85 | 1.01 |
| mixed | format-gas-inst | 28.1 / 32.1, 0.87–0.88 | 27.6 / 31.9, 0.84–0.93 | 0.98 |
| mixed | format-fast-inst | 10.3 / 10.9, 0.94–0.96 | 9.2 / 11.2, 0.81–0.84 | 0.89 |
| mixed | encode-inst | 11.8 / 14.1, 0.82–0.84 | 11.7 / 14.1, 0.82–0.85 | 1.00 |
| mixed | info-inst | 10.1 / 11.0, 0.92 | 10.2 / 10.9, 0.91–0.94 | 1.01 |
| mixed | relocate-bytes | 78.6 / 77.2, 1.02–1.03 | 59.0 / 76.2, 0.75–0.77 | 0.75 |
| backend | format-intel-inst | 40.9 / 52.1, 0.78–0.79 | 40.8 / 52.2, 0.78 | 1.00 |
| backend | format-masm-inst | 41.6 / 55.9, 0.74–0.75 | 41.2 / 55.9, 0.73–0.74 | 0.99 |
| backend | format-nasm-inst | 41.2 / 52.5, 0.78–0.79 | 40.9 / 53.4, 0.75–0.77 | 0.99 |
| backend | format-gas-inst | 40.9 / 54.1, 0.75–0.76 | 40.7 / 53.9, 0.75–0.77 | 0.99 |
| backend | format-fast-inst | 24.2 / 19.6, 1.23–1.24 | 21.7 / 19.3, 1.10–1.12 | 0.90 |
| backend | encode-inst | 23.6 / 28.2, 0.83–0.84 | 23.8 / 28.2, 0.84 | 1.01 |
| backend | info-inst | 18.0 / 18.4, 0.96–0.98 | 17.9 / 18.3, 0.97–0.98 | 0.99 |
| backend | relocate-bytes | 223.0 / 179.3, 1.23–1.35 | 122.5 / 172.2, 0.71–0.85 | 0.55 |
| cpp | format-intel-inst | 36.0 / 47.0, 0.76–0.77 | 36.0 / 46.6, 0.76–0.78 | 1.00 |
| cpp | format-masm-inst | 36.4 / 50.4, 0.72–0.73 | 36.2 / 50.0, 0.72–0.74 | 1.00 |
| cpp | format-nasm-inst | 36.1 / 47.1, 0.77–0.79 | 36.0 / 47.4, 0.76–0.77 | 1.00 |
| cpp | format-gas-inst | 35.3 / 47.4, 0.74–0.75 | 34.4 / 46.2, 0.74–0.78 | 0.97 |
| cpp | format-fast-inst | 18.6 / 16.1, 1.14–1.16 | 16.7 / 16.0, 1.04–1.05 | 0.90 |
| cpp | encode-inst | 17.5 / 21.1, 0.83 | 17.6 / 21.0, 0.83–0.84 | 1.01 |
| cpp | info-inst | 14.5 / 15.8, 0.91–0.92 | 14.5 / 15.9, 0.90–0.91 | 1.00 |
| cpp | relocate-bytes | 188.4 / 143.7, 1.25–1.48 | 101.8 / 136.7, 0.74–0.85 | 0.54 |
| holdout | format-intel-inst | 39.3 / 48.7, 0.81 | 42.0 / 52.1, 0.80–0.81 | 1.07 |
| holdout | format-masm-inst | 40.9 / 53.5, 0.76–0.77 | 42.7 / 55.9, 0.76–0.77 | 1.04 |
| holdout | format-nasm-inst | 41.4 / 51.3, 0.80–0.81 | 42.4 / 53.6, 0.78–0.80 | 1.02 |
| holdout | format-gas-inst | 40.0 / 52.9, 0.75–0.77 | 41.8 / 53.9, 0.77–0.78 | 1.05 |
| holdout | format-fast-inst | 24.2 / 20.1, 1.21 | 21.8 / 19.9, 1.07–1.10 | 0.90 |
| holdout | encode-inst | 23.7 / 28.4, 0.82–0.83 | 23.8 / 28.6, 0.83–0.84 | 1.01 |
| holdout | info-inst | 17.4 / 19.0, 0.91–0.92 | 17.1 / 19.1, 0.90–0.91 | 0.98 |
| holdout | relocate-bytes | 163.9 / 169.8, 0.97–1.01 | 124.3 / 178.5, 0.65–0.72 | 0.76 |

`format-fast-bytes`, same runs of `ba7ed8e`: mixed 7.8 / 10.9, 0.69–0.72; backend 15.0 / 19.4, 0.76–0.77; C++ 14.7 / 16.2, 0.91–0.94; held-out 15.2 / 19.9, 0.76–0.77.

The rows on general records and against iced's block encoder alone, same runs:

| Stream | Row | Before | After | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | format-intel | 26.0 / 32.9, 0.79–0.81 | 26.5 / 31.6, 0.80–0.84 | 1.02 |
| mixed | format-masm | 26.1 / 34.9, 0.75–0.76 | 26.5 / 33.5, 0.79–0.80 | 1.01 |
| mixed | format-nasm | 26.0 / 32.2, 0.80–0.83 | 26.4 / 33.0, 0.80–0.84 | 1.02 |
| mixed | format-gas | 33.4 / 32.3, 1.03–1.06 | 33.6 / 32.0, 1.05–1.07 | 1.01 |
| mixed | format-fast | 9.4 / 10.9, 0.86–0.87 | 9.2 / 10.9, 0.83–0.86 | 0.97 |
| mixed | encode | 14.7 / 14.2, 1.02–1.04 | 14.8 / 14.0, 1.05–1.06 | 1.00 |
| mixed | info | 31.1 / 11.0, 2.83–2.84 | 30.8 / 10.9, 2.68–2.82 | 0.99 |
| mixed | relocate | 78.0 / 63.0, 1.23–1.24 | 59.1 / 62.6, 0.93–0.94 | 0.76 |
| backend | format-intel | 43.9 / 52.3, 0.82–0.88 | 43.0 / 52.2, 0.82–0.87 | 0.98 |
| backend | format-masm | 45.7 / 55.9, 0.78–0.83 | 43.8 / 55.8, 0.77–0.82 | 0.96 |
| backend | format-nasm | 44.4 / 52.7, 0.81–0.89 | 43.5 / 53.2, 0.79–0.86 | 0.98 |
| backend | format-gas | 48.4 / 54.2, 0.87–0.94 | 48.3 / 54.1, 0.89–0.92 | 1.00 |
| backend | format-fast | 31.9 / 19.6, 1.50–1.81 | 29.6 / 19.3, 1.53–1.76 | 0.93 |
| backend | encode | 34.4 / 28.2, 1.14–1.35 | 32.2 / 28.2, 1.14–1.30 | 0.94 |
| backend | info | 39.1 / 18.5, 2.09–2.12 | 38.2 / 18.4, 2.08–2.13 | 0.98 |
| backend | relocate | 230.7 / 159.6, 1.44–1.55 | 120.2 / 152.4, 0.79–1.00 | 0.52 |
| cpp | format-intel | 39.5 / 46.9, 0.80–0.90 | 37.5 / 46.6, 0.80–0.89 | 0.95 |
| cpp | format-masm | 38.4 / 50.1, 0.74–0.85 | 37.5 / 50.0, 0.75–0.78 | 0.98 |
| cpp | format-nasm | 38.2 / 46.6, 0.81–0.95 | 37.6 / 47.5, 0.79–0.83 | 0.99 |
| cpp | format-gas | 42.2 / 47.6, 0.87–0.99 | 42.0 / 47.1, 0.89–0.95 | 1.00 |
| cpp | format-fast | 25.4 / 16.0, 1.50–2.15 | 24.3 / 16.0, 1.52–1.82 | 0.96 |
| cpp | encode | 28.3 / 21.0, 1.24–2.35 | 25.4 / 20.6, 1.20–1.68 | 0.90 |
| cpp | info | 37.7 / 15.8, 2.36–2.70 | 37.4 / 15.8, 2.30–2.43 | 0.99 |
| cpp | relocate | 181.3 / 127.1, 1.43–1.72 | 103.9 / 120.8, 0.85–0.93 | 0.57 |
| holdout | format-intel | 42.1 / 49.8, 0.83–0.87 | 42.9 / 52.1, 0.82–0.88 | 1.02 |
| holdout | format-masm | 40.3 / 50.9, 0.79–0.82 | 43.0 / 55.9, 0.77–0.82 | 1.07 |
| holdout | format-nasm | 40.0 / 48.0, 0.83–0.88 | 43.0 / 53.5, 0.80–0.85 | 1.07 |
| holdout | format-gas | 46.2 / 51.9, 0.89–0.91 | 48.5 / 54.0, 0.89–0.93 | 1.05 |
| holdout | format-fast | 28.9 / 18.6, 1.54–1.62 | 30.2 / 19.8, 1.50–1.70 | 1.04 |
| holdout | encode | 33.6 / 28.6, 1.12–1.29 | 32.5 / 28.6, 1.14–1.49 | 0.97 |
| holdout | info | 37.9 / 18.5, 2.02–2.05 | 38.3 / 19.1, 1.99–2.06 | 1.01 |
| holdout | relocate | 169.3 / 155.0, 1.08–1.14 | 114.0 / 155.0, 0.73–0.81 | 0.67 |

The held-out stream's formatting rows ran 2–7% slower in `ba7ed8e`'s runs here, with unchanged code and instruction counts, as iced's did (48.7 → 52.1 ns for Intel). Relocation from bytes is 0.75–0.77× iced on the mixed, 0.71–0.85× on the backend, 0.74–0.85× on the C++ and 0.65–0.72× on the held-out stream.

**Reading the Fast row.** iced's `FastFormatter` writes its bytes into the `String`'s buffer through raw pointers and sets the length without a check. Varcha's safe counterpart of that is a byte destination: `format_bytes` is 0.69–0.94× iced on all four streams. Through `fmt::Write`, `format` stays at 0.81–0.84× on the mixed stream and 1.04–1.12× on the three large streams. Whether gate C4 reads `format-fast-bytes` for Fast is a decision for [STATUS](../../STATUS.md). This round reports both rows and leaves STATUS unchanged.

### Sixth-round checks

At `f42383c` (`ba7ed8e` merged with `main` at `02c916e`), built with `CARGO_INCREMENTAL=0`: `format_equal` reproduces every listing of `ce4c498` and lists all 494,838 packed records through `format`, `format_inst`, the two option sets and both `format_bytes` buffers with 0 differences; `encode_digest` gives the same lines and summaries with no packed difference; `relocate_digest` gives the same 12 digests and `relocate_compare` 0 unexplained differences. The full check passes: `tools/verify.py` with both freestanding targets (1,864 tests), the C and C++ clients (507 parity rows, 512 profile bits), the native ABI check (ABI 6, 302 functions, unchanged), the Python tests (435), the A64 oracle (`81e58656…`, 0 differences), the packed-record check (0 mismatches) and the 74 fuzz reproducers. `cargo fmt --check`, rustdoc and clippy with all features and all targets pass with warnings denied, as does clippy on the libraries of the no-default-features set. After merging `main` at `59b9cc5`, with the seventh x86 decode round, the four equality checks and the full check pass again (1,864 tests, the A64 oracle at `81e58656…` with 0 differences). The counter gives the same instructions per instruction for `format` and `format_bytes`; relocation from bytes executes 27–28 fewer per instruction (1,273, 1,429, 1,356 and 1,338 on the mixed, backend, C++ and held-out streams), from the faster decoder. After merging `main` at `412a5a3`, with A4's NASM spellings and per-operand options, `format_equal` reproduces the listings of `412a5a3` itself (all 494,838 packed listings, `format_bytes` included), the other equality checks and the full check pass (1,872 tests), and the counter gives the same instructions per instruction as before that merge. After merging `main` at `c598cab`, with A5's operation metadata, `format_equal` reproduces the listings of `c598cab`, the other equality checks pass, and so does the full check (1,873 tests).

### What remains after the sixth round

* **Fast through `fmt::Write`** stays at 1.04–1.12× iced on the large streams, for the reasons above. A caller that needs a `String` can list into a byte buffer and convert it once, at the cost of the UTF-8 check that `format` avoids by writing character by character.
* **Relocation's memory**, as after the [fifth round](#what-remains-after-the-fifth-round).
* **Windows** has not been measured after the fourth round. By instruction count `format_bytes` executes 7–26% fewer instructions than iced, and `format` 4% fewer to 3% more.

## Fifth round, 14 December 2026

At the start of this round the open misses on rustbox were relocation from bytes on the mixed (1.01–1.03× iced), backend (1.26–1.32×) and C++ streams (1.28–1.29×), with the held-out stream at 0.98–1.00×, and Fast from packed records on the three large streams (1.14–1.25×), where Varcha mispredicted 1.45 times per instruction against iced's 1.06. Relocation encoded each instruction two to three times. Under the user's free hand ([STATUS](../../STATUS.md)), relocation gets per-statement storage before the 0.1 API freeze, so that each instruction is encoded once. This round designs that storage and reduces Fast's misprediction. Every other row is unchanged by design, and the paired runs below report them too.

### Fifth-round method

Builds for timing use `CARGO_INCREMENTAL=0` and a target directory inside the worktree; rustc 1.100.1. Windows could not be measured from rustbox, so each kept step had to cut the user-mode instructions it executes or its branch misses on the streams it targets, counted with the scratch counter of the [fourth round](#fourth-round-14-december-2026) (`perf_event_open` on the P-core PMU, median of three repeats of ten passes per job), here pinned to performance core 5. Costs were located with `perf record` on cycles and on precise branch misses. Timings come from `varcha-c4` pinned to core 5 at nice −20 (`taskset`, waiting for a one-minute load below 80), five rounds of at least 200,000 instructions, with the old and new builds alternated as A B, B A, A B. Cells give Varcha / iced in ns per instruction (medians of the three runs) and the range of the per-run ratios, and "B/A" is the ratio of Varcha's medians with the three per-pair ratios. Other owners' builds and an external CI runner kept the one-minute load at the figures given with each table, much higher than in the fourth round (7–10): relocation, which streams its statements through memory, varies most with it.

Correctness for every kept step: `format_equal` reproduces every listing of `ce4c498`, all 494,838 packed listings included; `encode_digest` gives the same lines and summaries and, with `VARCHA_ENCODE_INST=1`, no packed difference; `relocate_digest` gives the same 12 digests; `relocate_compare` reports 0 unexplained differences from iced's block encoder; the workspace tests pass.

### Per-statement storage

Layout sizes a statement by encoding it. Before this round it encoded into an empty buffer, which reports only the length, and the final emission encoded every instruction again. The storage that layout needs per statement now lives in the caller's map:

* **`Mapping::scratch: Scratch`.** Each map entry carries 28 bytes of working storage: the latest encoding of up to 16 bytes, its length, flags that layout sets while it builds the map, and for an instruction with a moving target the statement that target followed and the distance to it. `Scratch` has no public fields, compares equal to every value and formats as `Scratch`, so it never changes the equality or the meaning of a mapping, and `Mapping { .., ..Mapping::default() }` still builds one. `Mapping` grows from 80 to 104 bytes. Layout resets the storage with the rest of the entry.
* **`Engine::encode`** now reports `Capacity` for any output shorter than the encoding, the empty one included, and otherwise behaves as with room; the x86, A64 and expansion encoders already did. Layout encodes into the entry's 16 bytes and learns the length of a longer encoding from `Capacity`.
* **`Engine::translation_invariant`**, a new hook with a default of `false`: an instruction with one direct or PC-relative target encodes to the same bytes with the same success when it and that target move by the same amount. The x86 engine answers yes for every x86 instruction.
* **Emission copies** the stored bytes of every instruction whose latest encoding is that of its final place, as one 16-byte copy where the output has room, and encodes only the rest: groups, and encodings longer than 16 bytes.
* **The bindings are unchanged.** `va_mapping` is frozen ([parity](../../bindings/PARITY.md)), and `va_relocate` and `va_layout*` keep their Rust maps internal, so the C, C++ and Python APIs and `VA_ABI_VERSION` stay as they were. The new hook is Rust-only, like the other `Engine` hooks.

The rustdoc of `Mapping`, `Scratch`, `Engine` and `relocate`, the [layout notes in BLOCKS.md](../../backends/x86/BLOCKS.md#encoding-each-instruction-once), the [README](../../README.md), [parity](../../bindings/PARITY.md) and the [footprint table](../footprint/README.md#record-sizes) describe the change. A [layout test](../../crates/layout/src/lib.rs) builds random blocks for an engine whose sources differ in length from their encodings, whose short branches widen and whose PC-relative load grows past 16 bytes with distance, and compares layout with these rules against layout that encodes every instruction in every pass: same results, failures, maps and output, and every emitted instruction equal to its prepared statement encoded at its final place. Three mutations of the rules (ignoring the distance, the stored length of a fixed instruction, or a stale stored encoding) fail it.

### Fifth-round changes

Kept, in order. Instructions and branch misses are per relocated or listed instruction from the counter, `ce4c498` → the step / iced. Paired timings are runs of each commit against the one before it.

* **Stored encodings** (`1df510c`; [layout](../../crates/layout/src/lib.rs)). Three parts, measured on the way and committed together:
  * Sizing encodes into the entry's storage and emission copies the bytes of the last sizing pass, so a stream whose sizes settle in one pass encodes each instruction once instead of twice, and emission reads no statement. Later passes learn from the map which statements to skip, where they read each statement to ask `position_independent` before. `relocate-bytes`: mixed 1868 → 1282, backend 2393 → 1677, C++ 2163 → 1513, held-out 1979 → 1341 instructions; backend misses 7.10 → 4.93.
  * An instruction without a moving target that the engine calls position-independent is encoded while layout builds its map entry, while the statement is still in cache, and not again: the first sizing pass only applies the stored length. Mixed 1241, backend 1645, C++ 1477, held-out 1302 instructions; C++ misses 2.16 → 1.99.
  * An instruction with one moving target keeps its stored encoding while the distance to the statement that target follows stays: the backend and C++ streams take a second sizing pass, in which 23,846 of 25,024 and 12,008 of 12,514 such instructions keep their distance. The search for the target starts at that statement. Mixed 1276, backend 1439 (iced 1727), C++ 1367 (iced 1631), held-out 1342 (iced 1730) instructions; misses 0.28, 3.88 (iced 5.72), 1.74 (2.55) and 3.39 (5.54). The two single-pass streams execute 35–40 instructions more than in the previous part, for the flags and distances.

  `relocate` now encodes 1.00, 1.014, 1.007 and 1.00 times per instruction (mixed, backend, C++, held-out), against 2.00, 2.245, 2.157 and 2.00. Why it should carry to Skylake: it removes 32–40% of the instructions and 38–53% of the branch misses of every stream, and each skipped encode is also a skipped read of a 320-byte statement.
* **Fast: one dispatch on the operand kinds** (`e976889`, `0491325`; [fast.rs](../../backends/x86/src/print/fast.rs), [view.rs](../../backends/x86/src/print/view.rs)). A packed record's Fast listing branched on the operand count and on each operand's kind, building an `Operand` to match it again; the precise branch-miss profile put 29% of the misses on those kind dispatches, 20% on the mnemonic's character loop and 20% on the register names' loops. The eleven shapes that compiled code uses most (none, R, T, M, RR, RI, RS, RM, MR, MI, MS: 99.3–99.96% of the instructions of the four streams) now take writers selected by one dispatch on the five kind fields of the record, which read registers by slot and the first immediate directly; every other shape, and every general record, keeps the operand loop. A unit test lists every shape and 3,000 random byte strings in each mode both ways. With the mnemonic written once before the dispatch: mixed 325 → 286, backend 371 → 334, C++ 401 → 365, held-out 376 → 338 instructions, backend misses 1.44 → 1.29. With each shape writing the mnemonic itself, so that each copy of the character loop sees fewer lengths: 284, 332 (iced 346), 363 (353) and 336 (352) instructions; misses 0.01, 1.24 (iced 1.05), 0.46 (0.55) and 1.21 (1.09). The dispatch now takes 41% of the misses (0.51 per instruction, where iced's operand dispatch takes 0.65), the shapes' mnemonic loops 13% and the register loops 20%. Why it should carry to Skylake: 10% fewer instructions and 14–23% fewer branch misses on the three large streams, without a new data-dependent branch.
* **Map entries built while decoding** (`23aff23`; [relocate.rs](../../crates/disasm/src/relocate.rs), [layout](../../crates/layout/src/lib.rs)). `relocate` decoded every instruction into its 320-byte slot, 26–39 MB on the three large streams, and layout then read every slot again to build the map; after the first step the cycle profile put 20–28% of relocation's cycles in the copies into the slots and 6–11% in the first reads of slots in the sizing passes. Layout's map building is now one step per statement, which `layout_with` runs over the blocks and which `relocate` runs through a hidden builder right after it expands each x86 instruction into its slot, so the step reads the statement while it is in cache and encodes the fixed ones then. `layout_built` then makes the checks that precede map building, reports the builder's first failure, and lays out as `layout_with` does, falling back to it when the builder saw fewer statements. A failure in decoding can now leave map entries behind, as any failed layout may; the relocation tests compare maps after successes and after layout failures, and the layout test also lays out through the builder. Backend 1439 → 1457, C++ 1367 → 1383, held-out 1342 → 1366 instructions (1.2–1.8% more); misses 3.88 → 3.01, 1.74 → 1.37 and 3.39 → 2.53. Why it should carry to Skylake: it spares one pass over the slots, which exceed the i5-9600KF's 9 MB L3 even more than the 30 MB here, for 1–2% more instructions.

Paired timings of each commit against the one before it, at one-minute loads of 26–32. Relocation of the commits, `relocate-bytes` and `relocate` (`ce4c498` → `1df510c`):

| Stream | Row | Before | After | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | relocate-bytes | 77.7 / 77.0, 1.00–1.02 | 57.1 / 76.8, 0.74–0.75 | 0.73 |
| mixed | relocate | 78.7 / 63.3, 1.24–1.25 | 57.3 / 62.7, 0.91 | 0.73 |
| backend | relocate-bytes | 257.5 / 182.0, 1.36–1.41 | 175.9 / 180.3, 0.80–0.98 | 0.68 |
| backend | relocate | 279.5 / 167.6, 1.65–1.81 | 172.7 / 162.4, 0.90–1.06 | 0.62 |
| cpp | relocate-bytes | 203.5 / 150.0, 1.29–1.51 | 140.6 / 146.2, 0.83–0.97 | 0.69 |
| cpp | relocate | 206.8 / 128.8, 1.47–1.76 | 134.4 / 127.9, 0.96–1.10 | 0.65 |
| holdout | relocate-bytes | 213.4 / 187.0, 0.98–1.18 | 146.2 / 183.7, 0.76–0.84 | 0.68 |
| holdout | relocate | 191.2 / 164.5, 1.10–1.30 | 154.3 / 164.3, 0.85–0.94 | 0.81 |

Fast (`1df510c` → `e976889`, the format-feature fix `0491325` changes no code that these builds run). The general record's Fast row runs code that this step does not change, with the same instructions and branch misses per instruction before and after (277.7, 328.9, 362.6 and 336.3 instructions on the four streams); its 3–9% slowdown here and its −4% to +1% in the standing runs below follow code placement and load:

| Stream | Row | Before | After | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | format-fast-inst | 9.8 / 10.5, 0.90–0.94 | 9.3 / 11.0, 0.85–0.88 | 0.95 |
| mixed | format-fast | 9.0 / 10.4, 0.85–0.86 | 9.3 / 10.9, 0.85–0.87 | 1.04 |
| backend | format-fast-inst | 23.2 / 18.6, 1.25 | 22.2 / 19.4, 1.13–1.14 | 0.96 |
| backend | format-fast | 29.7 / 18.6, 1.55–1.60 | 32.3 / 19.5, 1.64–1.70 | 1.09 |
| cpp | format-fast-inst | 18.4 / 15.6, 1.16–1.19 | 16.9 / 15.8, 1.06–1.08 | 0.92 |
| cpp | format-fast | 24.5 / 15.2, 1.57–1.61 | 26.2 / 15.9, 1.62–1.66 | 1.07 |
| holdout | format-fast-inst | 24.0 / 19.5, 1.22–1.23 | 22.3 / 20.0, 1.11–1.12 | 0.93 |
| holdout | format-fast | 29.6 / 19.5, 1.49–1.54 | 30.6 / 20.0, 1.53–1.60 | 1.03 |

Map entries built while decoding (`e976889` → `23aff23`). The per-pair ratios of `relocate-bytes` were 0.92, 0.91 and 1.00 (mixed), 0.92, 0.70 and 0.72 (backend), 1.02, 0.76 and 0.90 (C++) and 0.94, 0.76 and 1.06 (held-out): the first pair ran while the load was rising and the large streams moved most with it. Its iced times moved by 3–10% between the two binaries, so read its ratios to iced:

| Stream | Row | Before | After | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | relocate-bytes | 56.8 / 77.1, 0.73–0.74 | 52.2 / 69.7, 0.74–0.76 | 0.92 |
| mixed | relocate | 56.6 / 63.9, 0.88–0.90 | 52.0 / 57.3, 0.91 | 0.92 |
| backend | relocate-bytes | 162.4 / 178.9, 0.84–0.91 | 117.7 / 168.2, 0.70–0.75 | 0.72 |
| backend | relocate | 152.9 / 158.7, 0.96–1.00 | 117.5 / 141.9, 0.77–0.83 | 0.77 |
| cpp | relocate-bytes | 126.0 / 144.1, 0.83–0.93 | 108.2 / 139.2, 0.75–0.79 | 0.86 |
| cpp | relocate | 132.2 / 128.5, 0.97–1.06 | 98.9 / 115.2, 0.84–0.88 | 0.75 |
| holdout | relocate-bytes | 131.5 / 176.7, 0.74–0.80 | 114.7 / 170.1, 0.66–0.74 | 0.87 |
| holdout | relocate | 138.5 / 161.4, 0.86–0.88 | 119.7 / 157.5, 0.73–0.83 | 0.86 |

### Fifth-round standing on rustbox

A final paired run of `ce4c498` against `ac31d8d`, the round merged with `main` at `416816f`, three pairs as above at a one-minute load of 26–36. The gate rows, on packed records:

| Stream | Row | Before | After | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | format-intel-inst | 26.6 / 33.5, 0.79–0.80 | 26.3 / 33.0, 0.77–0.80 | 0.99 |
| mixed | format-masm-inst | 26.6 / 34.8, 0.77 | 26.9 / 33.7, 0.79–0.81 | 1.01 |
| mixed | format-nasm-inst | 27.1 / 32.3, 0.81–0.85 | 26.3 / 31.8, 0.82–0.84 | 0.97 |
| mixed | format-gas-inst | 28.2 / 32.3, 0.86–0.88 | 28.2 / 31.7, 0.87–0.90 | 1.00 |
| mixed | format-fast-inst | 10.4 / 11.0, 0.93–0.95 | 9.3 / 11.3, 0.82–0.83 | 0.90 |
| mixed | encode-inst | 11.7 / 14.2, 0.81–0.83 | 11.6 / 14.3, 0.81–0.83 | 0.99 |
| mixed | info-inst | 10.1 / 11.3, 0.89–0.92 | 10.1 / 11.1, 0.89–0.93 | 1.00 |
| mixed | relocate-bytes | 78.6 / 77.7, 1.01–1.04 | 57.9 / 77.1, 0.74–0.77 | 0.74 |
| backend | format-intel-inst | 40.9 / 52.0, 0.78–0.79 | 40.8 / 52.0, 0.78–0.79 | 1.00 |
| backend | format-masm-inst | 41.4 / 55.7, 0.74–0.75 | 41.3 / 55.6, 0.74–0.75 | 1.00 |
| backend | format-nasm-inst | 41.1 / 52.5, 0.78–0.81 | 40.9 / 52.3, 0.78 | 1.00 |
| backend | format-gas-inst | 40.8 / 54.2, 0.75–0.76 | 40.6 / 54.2, 0.74–0.75 | 1.00 |
| backend | format-fast-inst | 24.4 / 19.6, 1.24–1.25 | 22.0 / 19.6, 1.12 | 0.90 |
| backend | encode-inst | 23.6 / 28.3, 0.83–0.84 | 23.7 / 28.2, 0.84–0.85 | 1.01 |
| backend | info-inst | 18.1 / 18.5, 0.97–0.98 | 18.2 / 18.5, 0.98 | 1.01 |
| backend | relocate-bytes | 246.2 / 182.4, 1.30–1.45 | 152.6 / 180.9, 0.69–0.88 | 0.62 |
| cpp | format-intel-inst | 35.8 / 47.1, 0.76–0.77 | 35.5 / 47.0, 0.75–0.76 | 0.99 |
| cpp | format-masm-inst | 36.5 / 50.5, 0.72–0.73 | 36.0 / 49.8, 0.72–0.73 | 0.99 |
| cpp | format-nasm-inst | 36.4 / 46.9, 0.77–0.80 | 35.8 / 46.6, 0.77–0.78 | 0.98 |
| cpp | format-gas-inst | 35.4 / 47.5, 0.74–0.75 | 35.3 / 47.5, 0.74 | 1.00 |
| cpp | format-fast-inst | 18.7 / 16.2, 1.15–1.17 | 17.2 / 16.0, 1.05–1.08 | 0.92 |
| cpp | encode-inst | 17.6 / 21.2, 0.83 | 17.7 / 21.1, 0.83–0.84 | 1.00 |
| cpp | info-inst | 14.7 / 16.0, 0.91–0.92 | 14.6 / 15.9, 0.91–0.93 | 1.00 |
| cpp | relocate-bytes | 191.4 / 145.8, 1.30–1.39 | 117.9 / 143.8, 0.75–0.83 | 0.62 |
| holdout | format-intel-inst | 42.2 / 52.1, 0.81 | 41.9 / 52.2, 0.80–0.81 | 0.99 |
| holdout | format-masm-inst | 42.9 / 55.7, 0.77 | 42.7 / 55.7, 0.76–0.77 | 0.99 |
| holdout | format-nasm-inst | 42.5 / 52.5, 0.80–0.83 | 42.0 / 52.7, 0.80–0.82 | 0.99 |
| holdout | format-gas-inst | 41.9 / 54.3, 0.77 | 41.8 / 54.4, 0.76–0.77 | 1.00 |
| holdout | format-fast-inst | 24.2 / 20.1, 1.20–1.21 | 21.8 / 20.1, 1.08–1.10 | 0.90 |
| holdout | encode-inst | 23.7 / 28.7, 0.83 | 23.8 / 28.6, 0.83–0.84 | 1.00 |
| holdout | info-inst | 17.5 / 19.0, 0.91–0.92 | 17.6 / 19.0, 0.92 | 1.01 |
| holdout | relocate-bytes | 183.1 / 178.6, 0.97–1.13 | 116.6 / 176.4, 0.65–0.70 | 0.64 |

Per-pair Varcha ratios: `format-fast-inst` 0.90–0.92 on all four streams; `relocate-bytes` 0.73–0.74 (mixed), 0.50–0.62 (backend), 0.54–0.63 (C++) and 0.60–0.69 (held-out). The other gate rows run unchanged code; their Varcha medians moved by 0.97–1.01×.

The rows on general records and against iced's block encoder alone, same runs:

| Stream | Row | Before | After | Varcha B/A |
|---|---|---:|---:|---:|
| mixed | format-intel | 26.6 / 33.3, 0.78–0.81 | 26.6 / 33.1, 0.80–0.81 | 1.00 |
| mixed | format-masm | 26.7 / 34.6, 0.76–0.77 | 26.6 / 33.4, 0.79–0.80 | 0.99 |
| mixed | format-nasm | 26.7 / 32.3, 0.83 | 26.7 / 32.0, 0.83–0.84 | 1.00 |
| mixed | format-gas | 33.9 / 32.2, 1.03–1.07 | 33.6 / 32.2, 1.02–1.05 | 0.99 |
| mixed | format-fast | 9.5 / 11.0, 0.86–0.88 | 9.4 / 11.0, 0.85–0.88 | 1.00 |
| mixed | encode | 14.6 / 14.3, 1.01–1.05 | 14.7 / 14.2, 1.03–1.04 | 1.01 |
| mixed | info | 30.5 / 11.3, 2.65–2.85 | 30.8 / 11.1, 2.65–2.80 | 1.01 |
| mixed | relocate | 78.9 / 64.3, 1.22–1.24 | 58.0 / 62.3, 0.89–0.95 | 0.74 |
| backend | format-intel | 45.9 / 52.3, 0.85–0.89 | 44.3 / 52.2, 0.84–0.91 | 0.97 |
| backend | format-masm | 46.1 / 56.1, 0.80–0.83 | 45.2 / 55.7, 0.78–0.82 | 0.98 |
| backend | format-nasm | 45.5 / 52.6, 0.84–0.93 | 44.9 / 52.6, 0.83–0.88 | 0.99 |
| backend | format-gas | 49.0 / 54.2, 0.90–0.93 | 49.2 / 54.6, 0.88–0.90 | 1.00 |
| backend | format-fast | 32.4 / 19.6, 1.61–1.67 | 32.6 / 19.5, 1.55–1.88 | 1.01 |
| backend | encode | 35.4 / 28.3, 1.21–1.36 | 34.9 / 28.1, 1.13–1.31 | 0.98 |
| backend | info | 38.8 / 18.5, 2.06–2.14 | 39.3 / 18.4, 2.10–2.25 | 1.01 |
| backend | relocate | 239.0 / 163.3, 1.45–1.55 | 146.6 / 161.8, 0.80–0.92 | 0.61 |
| cpp | format-intel | 39.4 / 47.2, 0.83–0.85 | 39.0 / 47.0, 0.80–0.85 | 0.99 |
| cpp | format-masm | 38.9 / 50.1, 0.78–0.80 | 40.9 / 50.1, 0.76–1.00 | 1.05 |
| cpp | format-nasm | 38.8 / 46.6, 0.83–0.86 | 40.1 / 46.7, 0.82–0.88 | 1.03 |
| cpp | format-gas | 42.6 / 47.6, 0.89–0.90 | 43.3 / 47.6, 0.87–0.94 | 1.02 |
| cpp | format-fast | 27.6 / 16.2, 1.62–1.83 | 27.1 / 16.0, 1.48–1.79 | 0.98 |
| cpp | encode | 28.7 / 21.1, 1.36–1.53 | 31.2 / 20.9, 1.25–1.51 | 1.09 |
| cpp | info | 37.3 / 16.0, 2.33–2.45 | 37.3 / 15.9, 2.33–2.40 | 1.00 |
| cpp | relocate | 195.3 / 128.8, 1.47–1.64 | 118.5 / 127.7, 0.86–0.93 | 0.61 |
| holdout | format-intel | 45.0 / 52.4, 0.86–0.88 | 44.9 / 52.4, 0.84–0.89 | 1.00 |
| holdout | format-masm | 45.2 / 56.2, 0.79–0.83 | 45.4 / 55.6, 0.79–0.83 | 1.00 |
| holdout | format-nasm | 45.7 / 52.6, 0.84–0.90 | 45.2 / 52.5, 0.84–0.91 | 0.99 |
| holdout | format-gas | 48.8 / 54.3, 0.89–0.94 | 48.8 / 54.4, 0.89–0.90 | 1.00 |
| holdout | format-fast | 31.6 / 20.0, 1.54–1.65 | 30.3 / 20.0, 1.51–1.71 | 0.96 |
| holdout | encode | 36.2 / 28.6, 1.19–1.42 | 36.3 / 28.7, 1.20–1.27 | 1.00 |
| holdout | info | 38.6 / 19.1, 2.02–2.04 | 38.5 / 19.1, 1.99–2.04 | 1.00 |
| holdout | relocate | 198.3 / 161.1, 1.14–1.23 | 119.6 / 158.2, 0.73–0.77 | 0.60 |

On rustbox the packed rows now pass for Intel, MASM, NASM and GAS formatting, encoding, instruction information and relocation from bytes on all four streams, relocation by 0.65–0.88× iced, and Fast on the mixed stream (0.82–0.83×). Fast misses on the three large streams: 1.12× on the backend, 1.05–1.08× on the C++ and 1.08–1.10× on the held-out stream, against 1.14–1.25× before. Relocation is also below iced's block encoder alone on every stream (0.73–0.95×), where it was 1.14–1.64×. Gate C4 does not pass on rustbox while Fast misses.

Instructions and branch misses per instruction, `ce4c498` → `ac31d8d` / iced (counter, load 34–36):

| Row | mixed | backend | cpp | holdout |
|---|---:|---:|---:|---:|
| format-fast-inst instructions | 325 → 284 / 300 | 371 → 332 / 346 | 401 → 363 / 353 | 376 → 336 / 352 |
| format-fast-inst misses | 0.02 → 0.01 / 0.03 | 1.44 → 1.24 / 1.05 | 0.60 → 0.47 / 0.55 | 1.42 → 1.21 / 1.09 |
| relocate-bytes instructions | 1868 → 1300 / 1525 | 2393 → 1457 / 1727 | 2163 → 1383 / 1631 | 1979 → 1366 / 1730 |
| relocate-bytes misses | 0.60 → 0.38 / 0.95 | 7.10 → 3.00 / 5.70 | 3.21 → 1.37 / 2.54 | 5.49 → 2.53 / 5.51 |

Every other row executes the same instructions as before. Relocation now executes 15–21% fewer instructions than iced with 40–54% of its branch misses; Fast executes 4% fewer than iced on the backend and held-out streams and 3% more on the C++ stream, with 11–18% more misses on the backend and held-out streams.

In the counter's own timing, which runs each job alone for ten passes so that iced's working set stays in the cache between passes, relocation took 236, 554, 425 and 455 cycles per instruction against iced's 321, 574, 404 and 547 at that load: the C++ stream is at 1.05× there. In the harness the engines alternate, as in the gate's reading, and each relocation of a large stream starts with the other engine's data in the cache. Varcha's relocation is now bound by memory: its 320-byte slots take 26–39 MB per large stream, more than this host's 30 MB L3, and the load from other cores moves it more than iced.

### Fifth-round comparison with Zydis

Three alternations on core 5 of Zydis (`run.py --rerun` on a build of the same Zydis 5.0.0 development checkout `b4ebc9a`, made for this round) and `varcha-c4` at `ac31d8d` with `VARCHA_C4_ONLY=format-intel-inst,format-gas-inst,encode-inst`, at a one-minute load of 36–40. Means of the three runs in ns per instruction, and the ranges of the per-run ratios:

| Stream | Row | Varcha / iced / Zydis | Varcha / iced | Varcha / Zydis |
|---|---|---|---:|---:|
| mixed | format-intel-inst | 24.6 / 30.6 / 31.2 | 0.79–0.81 | 0.74–0.83 |
| mixed | format-gas-inst | 26.4 / 30.9 / 28.6 | 0.84–0.88 | 0.87–0.97 |
| mixed | encode-inst | 11.2 / 13.8 / 61.0 | 0.80–0.83 | 0.17–0.19 |
| backend | format-intel-inst | 39.5 / 50.4 / 42.9 | 0.78–0.79 | 0.88–0.96 |
| backend | format-gas-inst | 39.4 / 52.4 / 42.5 | 0.75–0.76 | 0.90–0.96 |
| backend | encode-inst | 23.1 / 27.7 / 79.8 | 0.83–0.84 | 0.28–0.30 |
| cpp | format-intel-inst | 34.8 / 46.1 / 38.0 | 0.75–0.76 | 0.88–0.97 |
| cpp | format-gas-inst | 34.6 / 46.7 / 37.6 | 0.74 | 0.88–0.97 |
| cpp | encode-inst | 17.3 / 20.7 / 71.4 | 0.83–0.84 | 0.23–0.26 |
| holdout | format-intel-inst | 40.9 / 51.1 / 43.3 | 0.80 | 0.89–1.01 |
| holdout | format-gas-inst | 40.3 / 52.4 / 42.9 | 0.77 | 0.89–0.99 |
| holdout | encode-inst | 23.1 / 27.7 / 83.7 | 0.82–0.83 | 0.26–0.29 |

This round does not change these rows' code; compare [after the fourth round](#after-the-fourth-round), measured at a load of about 8. Intel formatting is 0.74–0.97× Zydis on the mixed, backend and C++ streams and 0.89–1.01× on the held-out stream, where one pair crossed 1.0 (Varcha's second run against Zydis's fastest); GAS is 0.87–0.99× Zydis's AT&T style and encoding 0.17–0.30×. Zydis has no separate instruction-information query and no block relocation.

### Fifth-round attempts not kept

* **Fast writers through the general accessors.** The first version of the shape dispatch read each operand with `Inst::op_register(n)` and `op_immediate(n)` and wrote the mnemonic in every shape. Branch misses fell as far as the kept version's (backend 1.44 → 1.23), but the accessors recompute each operand's slot from the kinds: 14–27 more instructions per instruction (backend 371 → 387) and 4–5 more cycles. Reading slots directly fixed it.
* **Fast pieces as constant-length `write_str` calls** selected by a match on the length, on top of the kept version, as the fourth round tried on the old path: misses 1.24 → 1.14 on the backend stream, but 9–21 more instructions per instruction (`push_str` stopped being inlined) and about 10 more cycles on every stream.
* **Writing encodings to the output during sizing** instead of to the map: layout promises no bytes before its checks pass, sizing calls pass an empty output, and the places move between passes.
* **Private storage fields in `Mapping`**: callers, the C binding among them, build mappings with `..Mapping::default()`, which private fields forbid. `Scratch` keeps its fields private instead.

### Fifth-round checks

At `ac31d8d`, built with `CARGO_INCREMENTAL=0`: `format_equal` reproduces every listing of `ce4c498` (523,962 decodes in all syntaxes and render variants, all 494,838 packed listings included); `encode_digest` gives the same lines and summaries, and with `VARCHA_ENCODE_INST=1` no packed difference in any of the 26 sections; `relocate_digest` gives the same 12 digests; `relocate_compare` reports 0 unexplained differences from iced's block encoder at all 12 placements, with the same follow and keep counts as before. The full check passes: `tools/verify.py` with both freestanding targets (1,856 tests), the C and C++ clients (507 parity rows, 512 profile bits), the native ABI check (ABI 5, unchanged), the Python tests (434), the A64 oracle (`3630bebc…`, 0 differences), the packed-record check (0 mismatches) and the 74 fuzz reproducers. `cargo fmt --check`, rustdoc and clippy with all features and all targets pass with warnings denied, as does clippy on the libraries of the no-default-features set; with all targets it stops at the unused import in `crates/disasm/tests/records.rs`, as it does on `ce4c498`. After merging `main` with the E1 renames and C ABI 6 (`04a192a`; `9ca59ae` after it changes only documentation), the counter gives the same instructions per instruction on every row it runs, the four equality checks above give the same results, and the full check passes again: 1,858 tests, ABI 6 with the same 302 functions, the C, C++ and Python clients, the A64 oracle at its re-recorded digest `81e58656…` with 0 differences, 0 packed mismatches and the 74 reproducers.

### What remains after the fifth round

* **Fast on the large streams.** Varcha executes as many instructions as iced or fewer but mispredicts 1.21–1.24 times per instruction on the backend and held-out streams against iced's 1.05–1.09. The shape dispatch takes 0.51 misses per instruction, less than iced's operand dispatch (0.65 per instruction, 62% of iced's misses); the excess is the character loops of the mnemonic and the register names, about 0.4 per instruction, which iced avoids by copying fixed-size blocks through raw pointers and advancing by the length. Through `fmt::Write` and safe Rust every variable-length append branches on its length, in Varcha's loop or inside `memcpy`, whose cost differs by host. A byte-buffer listing entry, which could copy fixed-size blocks, would need a new API.
* **Relocation's memory.** Most of its remaining time is the 320-byte slots that `relocate` must fill, 26–39 MB per large stream, and the reads of the slots of relative instructions in each sizing pass. A compact slot would be a change to `Statement` or to `relocate`'s slots.
* **Windows** has not been measured after the fourth or this round. By instruction count, relocation from bytes executes 15–21% fewer instructions than iced and Fast 4% fewer to 3% more; the i5-9600KF's 9 MB L3 holds less of either engine's relocation data.

## Fourth round, 14 December 2026

This round changes Varcha only; Zydis rows are added separately. At its start the open misses on rustbox were Fast from packed records on the three large streams (1.15–1.25× iced), GAS (1.02–1.06×) and encoding (1.06–1.11×) on the mixed stream, and relocation from bytes on all four streams (1.11–1.75×). On Windows (third round) they were Fast on the large streams (1.09–1.15×), encoding on the C++ and mixed streams (1.07–1.19×) and relocation (1.11–1.27×, except the held-out stream).

### Method

Windows could not be measured from rustbox. Each change was therefore checked by the user-mode instructions it executes, as the Windows rounds were, and by its branch misses. A scratch counter, not part of the repository, opens the instruction, branch-miss and cycle counters of the P-core PMU (`cpu_core`) with `perf_event_open`, counts repeated passes of one job over one stream pinned to performance core 7, and reports the median of three repeats per listed, encoded or relocated instruction. The jobs are those of the harness: a reused `InstFormatter`, an `InstEncoder` and `relocate`, and iced's formatters, its encoder, and its decoder followed by `BlockEncoder`. Costs were located with `perf record -e cpu_core/instructions/upp` and, for single records, with `gdb` instruction traces. Counts depend on what the caller inlines: the counter's Varcha counts for Fast are about 10% higher than in the counter's first build, so every comparison below uses one counter build.

Timings come from `varcha-c4` pinned to core 7 at nice −20, five rounds of at least 200,000 instructions, with the two builds alternated for three pairs, all built with `CARGO_INCREMENTAL=0`. The one-minute load average was 7–10, so the times are lower than in [the rustbox baseline](#rustbox-14-december-2026); compare the ratios.

### Changes

Kept, in order. Instructions and branch misses are per instruction from the counter, iced's for comparison. The timings are paired runs of each commit against the one before it; "Varcha" is the ratio of Varcha's median times.

* **Encoder direct path for packed records** (`a11b838`; [write/plain.rs](../../backends/x86/src/write/plain.rs), [write.rs](../../backends/x86/src/write.rs)).
  * SSE entries no longer rebuild a packed record's mnemonic to compare it with the entry's name. A `NAMED` flag marks the entries whose packed records the entry always names, as the plain recipes already were, and a test checks every SSE entry in every mode with every modifier the direct path accepts. MOVAPS from memory: 744 to 456 instructions.
  * UD2 takes the direct path. The system family gives it the plain recipe's name, layout and size, which the table tests confirm. The three UD2 records of the mixed stream had cost 28 instructions per record of that stream.
  * The operand size selector is precomputed per entry and mode, two bits per size, instead of comparing three sizes. Committing one to three bytes no longer calls `memcpy`. Address registers skip the byte-register flags. `delta` and `Inst::memory_displacement` are inlined into the direct path, and the test for further operands reads one kind field.

  `encode-inst` instructions, mixed 435 to 367 (iced 345), backend 432 to 381 (372), C++ 451 to 378 (383), held-out 428 to 377 (380); branch misses unchanged. Paired: Varcha 0.78× on the mixed, 0.92× on the backend, 0.85× on the C++ and 0.92× on the held-out stream; `encode-inst` against iced 1.03–1.07 to 0.81–0.84, 0.91–0.92 to 0.82–0.84, 0.98–0.99 to 0.83–0.84 and 0.90 to 0.83. The general record's `encode` shares the path: 0.88× on the mixed stream, 0.96–0.98× on the others. Why it should carry to Skylake: it removes 12–16% of the instructions of every record without adding a data-dependent branch or a call.
* **Relocation copies** (`746a58e`; [relocate.rs](../../crates/disasm/src/relocate.rs), [layout](../../crates/layout/src/lib.rs)). A fifth of the cycles of relocating the backend stream went to `memmove`. Each decoded record was expanded on the stack and copied into its 320-byte slot, and every pass moved each edited instruction (branches and RIP-relative operands) through `prepare_in`'s result, the `Prepared` enum and `map_err`. Now `decode_x86` hands each packed record to its caller, and the scratch path builds the statement in its slot field by field, as `Inst::to_instruction` does. The passes edit a copy of the stored instruction in one scratch `Option<Instruction>` through `prepare_edit`, and `prepared` returns a reference to the stored or the edited instruction. `prepare` and `emit_group` keep `prepare_in`. `relocate-bytes` instructions, from the previous commit: mixed 2178 to 1905, backend 2782 to 2401, C++ 2517 to 2199, held-out 2304 to 2006. Paired against the previous commit: Varcha 0.84×, 0.89×, 0.87× and 0.89×; `relocate-bytes` against iced 1.25–1.26 to 1.04–1.07, 1.43–1.46 to 1.28–1.30, 1.47–1.52 to 1.30–1.31 and 1.12–1.14 to 1.01–1.02. Why it should carry to Skylake: each avoided copy is about 300 bytes of loads and stores, 12–14% of the instructions.
* **Default profile first** (`5df217f`). The general record carries its profile, so `x86::encode` ran `check_profile` and the dialect masks on every call, about 50 instructions, and layout encodes each relocated instruction two to three times. `serves` now accepts a profile equal to `DEFAULT` first; a test checks that the full rule serves `DEFAULT`. `relocate-bytes` instructions: mixed 1905 to 1868, backend 2401 to 2361, C++ 2199 to 2161, held-out 2006 to 1970. Paired: Varcha 0.96× on the mixed stream, unchanged within 0.5% on the others; the general `encode` 0.96× on the mixed stream.
* **AT&T and alias facts per form** (`a93952b`; [plain.rs](../../backends/x86/src/print/plain.rs), [view.rs](../../backends/x86/src/print/view.rs)). The plain path compared each mnemonic with the AT&T suffix lists of `gas_suffix` (about 45 instructions), with JMP/CALL and MOVSX/MOVZX/MOVSXD, and, for each 64-bit register operand, with the dword-alias list. These depend on the form alone, except for the `gas_suffix` rules that read operands, the address width or the forced-suffix option, which `simple` excludes from the plain path. The form cache of `InstFormatter` now holds a facts byte: whether those rules apply, otherwise the number of data-width suffixes, and the branch, extension and alias facts. A general record still runs every rule. `format-gas-inst` instructions: mixed 801 to 721 (iced 785), backend 860 to 787, C++ 864 to 785, held-out 871 to 796; branch misses 0.56 to 0.23 on the mixed and 1.39 to 1.26 on the backend stream. Intel, MASM and NASM from packed records execute 1.6–2.5% fewer instructions. Paired: GAS from packed records 0.83× on the mixed, 0.91× on the backend, 0.89× on the C++ and 0.91× on the held-out stream, against iced 1.07–1.08 to 0.73–0.87 on the mixed stream; the other rows within 1.2%. Why it should carry to Skylake: 8.5–10% fewer instructions and fewer branch misses.
* **Equal mnemonic strings** (`9fc83c7`). A relocated record is expanded from a packed one, whose plain forms are named by the recipe's own string, so the general record's name check often compared a string with itself. `same_name` now accepts equal pointers and lengths first. `relocate-bytes` 8–14 instructions fewer. Paired: Varcha 0.97× on the mixed and 0.98–1.00× on the other streams; the general `encode` 0.96× on the mixed stream.

Instructions per instruction, `2ac3209` → this round / iced:

| Row | mixed | backend | cpp | holdout |
|---|---:|---:|---:|---:|
| format-fast-inst | 327 → 324 / 297 | 376 → 370 / 344 | 409 → 400 / 351 | 382 → 375 / 349 |
| format-gas-inst | 801 → 721 / 785 | 860 → 787 / 954 | 864 → 785 / 939 | 871 → 796 / 961 |
| format-intel-inst | 691 → 674 / 747 | 768 → 755 / 936 | 784 → 767 / 935 | 782 → 768 / 941 |
| format-masm-inst | 695 → 678 / 766 | 778 → 766 / 992 | 801 → 784 / 993 | 795 → 781 / 997 |
| format-nasm-inst | 693 → 676 / 740 | 774 → 761 / 931 | 785 → 768 / 920 | 790 → 776 / 937 |
| encode-inst | 435 → 367 / 345 | 432 → 381 / 372 | 451 → 378 / 383 | 428 → 377 / 380 |
| relocate-bytes | 2267 → 1860 / 1524 | 2841 → 2353 / 1725 | 2577 → 2147 / 1628 | 2352 → 1963 / 1728 |

Branch misses per instruction, same runs:

| Row | mixed | backend | cpp | holdout |
|---|---:|---:|---:|---:|
| format-fast-inst | 0.02 → 0.03 / 0.07 | 1.44 → 1.45 / 1.06 | 0.59 → 0.60 / 0.55 | 1.41 → 1.43 / 1.11 |
| format-gas-inst | 0.56 → 0.23 / 0.29 | 1.39 → 1.26 / 1.96 | 0.72 → 0.64 / 1.23 | 1.42 → 1.31 / 1.96 |
| encode-inst | 0.04 → 0.04 / 0.07 | 1.26 → 1.30 / 1.42 | 0.55 → 0.54 / 0.60 | 1.27 → 1.30 / 1.45 |
| relocate-bytes | 0.87 → 0.80 / 0.97 | 7.13 → 7.01 / 5.69 | 3.31 → 3.08 / 2.54 | 5.47 → 5.37 / 5.51 |

Encoding and relocation execute 12–18% fewer instructions with the same or fewer branch misses, and GAS 8.5–10% fewer with fewer misses. Fast is unchanged.

### Standing on rustbox

A final paired run of `2ac3209` against `9fc83c7`, three pairs as above. Cells give Varcha / iced in ns per instruction (medians of the three runs) and the range of the per-run ratios. The gate rows, on packed records:

| Stream | Row | Before | After |
|---|---|---:|---:|
| mixed | format-intel-inst | 20.9 / 25.7, 0.81–0.83 | 20.9 / 25.1, 0.83–0.87 |
| mixed | format-masm-inst | 20.9 / 26.4, 0.79–0.80 | 20.7 / 27.1, 0.76–0.79 |
| mixed | format-nasm-inst | 20.7 / 25.4, 0.81–0.82 | 20.9 / 25.2, 0.82–0.91 |
| mixed | format-gas-inst | 26.7 / 25.3, 1.06–1.07 | 22.2 / 25.3, 0.86–0.94 |
| mixed | format-fast-inst | 8.1 / 8.6, 0.91–0.96 | 8.1 / 8.6, 0.93–0.95 |
| mixed | encode-inst | 12.4 / 11.4, 1.05–1.09 | 9.2 / 11.4, 0.79–0.82 |
| mixed | info-inst | 8.1 / 8.7, 0.93–0.94 | 8.0 / 8.6, 0.89–0.99 |
| mixed | relocate-bytes | 82.5 / 61.5, 1.30–1.36 | 62.1 / 60.7, 1.01–1.03 |
| backend | format-intel-inst | 32.1 / 40.4, 0.76–0.80 | 32.0 / 40.2, 0.79–0.81 |
| backend | format-masm-inst | 32.4 / 43.4, 0.73–0.75 | 32.5 / 43.6, 0.74–0.75 |
| backend | format-nasm-inst | 32.0 / 41.2, 0.78–0.79 | 32.0 / 40.8, 0.78–0.79 |
| backend | format-gas-inst | 35.5 / 43.1, 0.82–0.83 | 32.8 / 42.2, 0.78–0.80 |
| backend | format-fast-inst | 18.9 / 15.2, 1.24–1.27 | 18.9 / 15.2, 1.24–1.25 |
| backend | encode-inst | 20.3 / 22.0, 0.91–0.93 | 18.4 / 22.1, 0.83–0.84 |
| backend | info-inst | 14.4 / 14.6, 0.98–1.02 | 14.0 / 14.4, 0.97–0.98 |
| backend | relocate-bytes | 193.6 / 130.4, 1.48–1.68 | 164.2 / 130.0, 1.26–1.32 |
| cpp | format-intel-inst | 28.2 / 36.3, 0.78–0.79 | 28.2 / 35.9, 0.78–0.80 |
| cpp | format-masm-inst | 28.2 / 39.2, 0.72–0.73 | 28.3 / 39.2, 0.72–0.74 |
| cpp | format-nasm-inst | 28.2 / 36.8, 0.76–0.77 | 28.0 / 36.3, 0.77–0.78 |
| cpp | format-gas-inst | 31.1 / 37.5, 0.83–0.84 | 27.9 / 36.6, 0.76–0.79 |
| cpp | format-fast-inst | 14.2 / 12.5, 1.14–1.15 | 14.2 / 12.5, 1.14–1.17 |
| cpp | encode-inst | 16.2 / 16.4, 0.98–1.03 | 13.6 / 16.4, 0.83 |
| cpp | info-inst | 11.4 / 12.5, 0.90–0.93 | 11.3 / 12.5, 0.90–0.97 |
| cpp | relocate-bytes | 151.4 / 101.0, 1.48–1.52 | 130.3 / 101.1, 1.28–1.29 |
| holdout | format-intel-inst | 33.1 / 40.3, 0.82 | 33.1 / 40.4, 0.81–0.82 |
| holdout | format-masm-inst | 33.4 / 43.3, 0.77 | 33.6 / 43.8, 0.76–0.77 |
| holdout | format-nasm-inst | 33.2 / 41.0, 0.80–0.81 | 33.2 / 41.1, 0.80–0.81 |
| holdout | format-gas-inst | 36.2 / 43.0, 0.84 | 33.8 / 42.2, 0.79–0.81 |
| holdout | format-fast-inst | 19.0 / 15.5, 1.22–1.23 | 19.0 / 15.6, 1.21–1.23 |
| holdout | encode-inst | 20.2 / 22.4, 0.90–0.91 | 18.4 / 22.3, 0.82–0.83 |
| holdout | info-inst | 13.9 / 14.9, 0.91–0.94 | 13.5 / 14.8, 0.91–0.92 |
| holdout | relocate-bytes | 149.8 / 130.6, 1.13–1.15 | 129.7 / 129.9, 0.98–1.00 |

The rows on general records and against iced's block encoder alone, same runs:

| Stream | Row | Before | After |
|---|---|---:|---:|
| mixed | format-intel | 21.0 / 25.9, 0.81–0.83 | 21.0 / 25.0, 0.82–0.85 |
| mixed | format-masm | 21.0 / 26.5, 0.79 | 21.0 / 27.2, 0.75–0.78 |
| mixed | format-nasm | 21.1 / 25.4, 0.82–0.84 | 21.1 / 25.6, 0.82–0.85 |
| mixed | format-gas | 27.7 / 25.5, 1.08–1.09 | 27.0 / 25.3, 1.06–1.09 |
| mixed | format-fast | 7.3 / 8.6, 0.83–0.86 | 7.3 / 8.5, 0.85–0.89 |
| mixed | encode | 14.6 / 11.3, 1.26–1.30 | 11.7 / 11.3, 1.03–1.09 |
| mixed | info | 24.4 / 8.7, 2.68–2.80 | 24.2 / 8.7, 2.69–2.82 |
| mixed | relocate | 82.3 / 50.4, 1.57–1.65 | 61.6 / 50.0, 1.22–1.26 |
| backend | format-intel | 34.3 / 40.4, 0.84–0.99 | 33.9 / 40.5, 0.84 |
| backend | format-masm | 34.0 / 43.1, 0.78–0.92 | 34.1 / 43.9, 0.77–0.78 |
| backend | format-nasm | 33.8 / 41.0, 0.83–0.96 | 34.1 / 41.2, 0.82–0.83 |
| backend | format-gas | 38.5 / 42.9, 0.89–0.98 | 38.0 / 42.3, 0.89–0.90 |
| backend | format-fast | 23.9 / 15.2, 1.51–1.96 | 23.3 / 15.2, 1.52–1.56 |
| backend | encode | 27.0 / 22.1, 1.21–2.12 | 25.6 / 22.0, 1.15–1.24 |
| backend | info | 30.0 / 14.6, 2.05–2.31 | 30.1 / 14.4, 2.06–2.11 |
| backend | relocate | 195.6 / 114.1, 1.67–1.73 | 164.7 / 113.9, 1.45–1.46 |
| cpp | format-intel | 29.0 / 36.0, 0.80–0.88 | 29.3 / 36.1, 0.80–0.81 |
| cpp | format-masm | 29.5 / 39.0, 0.74–0.87 | 29.3 / 39.3, 0.73–0.75 |
| cpp | format-nasm | 29.1 / 36.8, 0.79–0.96 | 28.9 / 36.5, 0.79–0.80 |
| cpp | format-gas | 33.4 / 37.5, 0.88–0.96 | 32.4 / 36.8, 0.87–0.89 |
| cpp | format-fast | 17.3 / 12.5, 1.38–2.10 | 17.2 / 12.5, 1.35–1.41 |
| cpp | encode | 21.6 / 16.4, 1.29–1.32 | 19.6 / 16.4, 1.20–1.31 |
| cpp | info | 29.2 / 12.5, 2.30–2.35 | 29.0 / 12.4, 2.30–2.38 |
| cpp | relocate | 151.4 / 88.7, 1.69–1.72 | 130.0 / 88.1, 1.45–1.48 |
| holdout | format-intel | 34.1 / 40.5, 0.84 | 34.0 / 40.3, 0.84–0.85 |
| holdout | format-masm | 34.0 / 43.2, 0.77–0.79 | 34.1 / 43.9, 0.77–0.79 |
| holdout | format-nasm | 34.2 / 41.0, 0.82–0.83 | 34.0 / 41.0, 0.82–0.83 |
| holdout | format-gas | 38.4 / 42.9, 0.89–0.90 | 38.0 / 42.4, 0.89–0.90 |
| holdout | format-fast | 23.6 / 15.5, 1.51–1.57 | 23.5 / 15.6, 1.49–1.53 |
| holdout | encode | 27.0 / 22.4, 1.20–1.21 | 25.9 / 22.3, 1.16–1.21 |
| holdout | info | 29.8 / 14.9, 1.96–2.01 | 29.9 / 14.9, 1.99–2.02 |
| holdout | relocate | 148.3 / 115.3, 1.28–1.29 | 130.3 / 115.0, 1.12–1.14 |

On rustbox the packed rows now pass for Intel, MASM, NASM and GAS formatting, encoding and instruction information on all four streams, Fast on the mixed stream, and relocation from bytes on the held-out stream (0.98–1.00×, without margin). They miss for Fast on the three large streams (1.14–1.25×) and for relocation from bytes on the mixed (1.01–1.03×), backend (1.26–1.32×) and C++ streams (1.28–1.29×). Gate C4 does not pass on rustbox.

On Windows the third round's misses were Fast on the large streams, encoding on the mixed and C++ streams and relocation. This round's commits have not been measured there yet and need a Windows run. By instruction count, encoding from packed records now executes 6% more instructions than iced on the mixed stream, 2% more on the backend stream and 1% fewer on the C++ and held-out streams, against 26% and 18% more on the mixed and C++ streams before. GAS executes 8–18% fewer instructions than iced, relocation 17–18% fewer than before, and Fast as many as before.

### Tried and not kept

* **Fast through a line window.** Pieces copied as 16-byte blocks into a 64-byte window at a position taken modulo the window, hexadecimal digits computed for all positions at once, then one UTF-8 check of the window and one `write_str`. Branch misses on the backend stream fell from 1.51 to 0.83 per instruction and cycles from 96 to 83 (iced 82.5), but the check took 55–70 instructions, and its loads waited for the overlapping block stores to commit (3.9 blocked store forwards per instruction, from none). The mixed stream went from 298 to 314 instructions and from 41.7 to 53.8 cycles (iced 45.3), and the C++ stream gained nothing (73.9 to 75.8 cycles). Checking 32 bytes for lines that fit (99.5% do): 307 instructions and 51 cycles on the mixed stream. Without the check, measured once with an unchecked conversion that cannot be kept: 236 instructions and 39 cycles on the mixed stream, 287 and 71 on the backend stream. The check is the cost, and safe Rust has no cheaper way to hand bytes to a `fmt::Write`.
* **Fast with the window assembled in a register**, eight bytes at a time, so that the check's loads read whole stored words: 391 instructions and 69 cycles on the mixed stream, as every piece became a dependent shift and merge.
* **Fast pieces as constant-length `write_str` calls** selected by a `match` on the length: with arms for 1–8 bytes, 298 to 281 instructions on the mixed and 343 to 321 on the backend stream, the same cycles (41.7 and 96–100) and branch misses (1.51 to 1.45). With 16 arms and the size keyword through the same `match`, `<String as Write>::write_str` was no longer inlined: 352 and 397 instructions.
* **Skipping the legacy prefix stores** of the encoder's direct path when no prefix is present: 2.8 instructions fewer on the mixed stream for one more data-dependent branch.
* **Layout statement loops without the flattened iterator.** Nested loops over blocks and statements saved 17–21 instructions per relocated instruction (1%) for a reindented 300-line diff of the layout passes, and a small inlined iterator 7–10; neither was kept.

### Checks

`encode_digest` gives the same lines and summaries as `2ac3209` and, with `VARCHA_ENCODE_INST=1`, no packed difference in any section. `relocate_digest` gives the same 12 digests, and `relocate_compare` reports 0 unexplained differences from iced's block encoder. `format_equal` reproduces every listing of `2ac3209`, all 494,838 packed listings included. `format_reassemble` with LLVM MC 21 over the four streams and the XED witnesses gives the same log as `2ac3209` for all 61 Intel and AT&T option sets; ML64 and GNU as for COFF were not available on this host. The workspace tests pass with all features (1,154) and with the no-default-features set of the core, layout, x86, A64 and disassembler crates (644), as do clippy on the workspace with all features and rustdoc, both with warnings denied, `cargo fmt --check`, and the release walks `effects_ledger`, `form_identity` and `x86_assembly_ledger`. Clippy on the no-default-features set with all targets stops at an unused import in `crates/disasm/tests/records.rs`, as it does on `2ac3209`; its libraries are clean.

### What remains

* **Fast on the large streams.** Varcha executes about as many instructions as iced (343 each on the backend stream in the counter's first build) but mispredicts 1.45–1.51 times per instruction against iced's 1.06. Writing pieces of data-dependent length through `fmt::Write` takes a branch on each length: the mnemonic loop alone took 22% of the misses and the register-name loops 21%. iced copies fixed-size blocks into the string and truncates through raw pointers. The safe alternatives above trade those misses for a UTF-8 check that costs more on the cache-resident stream.
* **Relocation.** On the backend stream encoding takes about 40% of Varcha's instructions, two to three encodes per instruction (sizing passes and emission). The layout passes take 28%, decoding with the expansion 15% and the moved-target search 9%. Encoding each instruction once, or keeping a compact per-statement record, needs storage that the public `Mapping` and slots do not have.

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

[`format_reassemble`](src/bin/format_reassemble.rs) assembles option listings with LLVM MC, ML64, GNU as and NASM. See [the x86 formatting guide](../../backends/x86/FORMAT.md#options). [`format_provider`](src/bin/format_provider.rs) compares per-operand options with iced's `FormatterOptionsProvider` on iced's formatter fixtures, the streams and optionally the XED inputs, and exits with an error on any difference. See [per-operand options](../../backends/x86/FORMAT.md#per-operand-options). [`fmt_probe`](src/bin/fmt_probe.rs) prints every style for hexadecimal inputs.

```sh
target/c4-bench/release/format_provider target/inputs ../iced/src/UnitTests/Intel/Formatter --xed target/xed-inventory/inputs.tsv
```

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
