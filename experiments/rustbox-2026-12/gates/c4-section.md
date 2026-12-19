## rustbox, current main, 15 December 2026

On 15 December 2026 the user decided that rustbox alone decides the performance gates; the Windows figures stay as history. The [sixth round's standing](#sixth-round-standing-on-rustbox) and the [comparison with Zydis](#fifth-round-comparison-with-zydis) measured trees older than current `main`. Since then the seventh, eighth and ninth x86 decode rounds, the E1 renames, A4's NASM round and the second B2/B3 round have changed product code. This section repeats every rustbox gate row on `28e66ec`, current `main`, with the sixth round's protocol. Nothing in the product changed for it.

### Method on current main

`varcha-c4` was built with `CARGO_INCREMENTAL=0` and rustc 1.100.1 from `28e66ec` (B) and from `5905e5a` (A), the 0.1 API freeze, where [STATUS](../../STATUS.md) recorded C4 as passing on rustbox. Three pairs alternated as A B, B A, A B on performance core 6 at nice −20, through the host's runner, which waits for a one-minute load below 80. Each run had five rounds of at least 200,000 instructions and every job, as in the sixth round's standing. The one-minute load was 4.1–4.7, against 31–37 for that standing, so both engines ran 20–30% faster than in the tables below (iced's Intel listing of the backend stream: 40.1 against 52.2 ns). Cells give Varcha / iced in ns per instruction (medians of the three runs) and the range of the per-run ratios. "Varcha B/A" is the ratio of Varcha's medians.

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

Every gate row is below iced on all four streams. From packed records, Intel, MASM, NASM and GAS formatting are 0.71–0.89×, Fast through `format_bytes` 0.69–0.90×, `InstEncoder` 0.78–0.84×, `usage_inst` 0.89–0.98× and relocation from bytes 0.64–0.78×. The smallest margins are instruction information on the backend stream (0.97–0.98×) and Fast through `format_bytes` on the C++ stream (0.89–0.90×). Varcha's medians moved by 0.97–1.04× between the two trees, within the spread between runs. One run per large stream was disturbed for both engines in relocation: the backend stream in the second B run, 116.1 / 148.2 ns against about 87 / 122. The ratios of those runs stay within the ranges above. Fast through `fmt::Write` stays reported at 1.03–1.13× iced on the three large streams, as after the sixth round.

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
* `relocate_compare` reports 0 unexplained differences from iced's block encoder at all 12 placements. Its output is identical to that of `5905e5a`, with 282, 98,827, 77,927 and 119,277 instructions byte-identical to iced's.

**C4 holds on rustbox at `28e66ec`**, on every gate row and all four streams, against both iced and Zydis.

