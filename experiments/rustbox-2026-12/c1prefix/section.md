
## Eleventh round: prefixed long-mode heads, 15 December 2026

rustbox, from `main` at `1069bb3`, on branch `owner/c1-prefix`. At the start every stream passed C1 but `floating64` (64-bit x87 code), which straddled the limit at 0.96–1.03 per run, ten-pair medians 0.993–0.997 ([X87.md](X87.md), fourth and fifth sections). What it took out of line was 14 heads with a lead 66 (5 of them alignment padding, 6 with a REX byte after the 66) and 3 FLDZ. A head with a lead 66 left the long-mode plain head at the vector exit for `other_inst`, about 105 instructions and 13 to 15 cycles more than its unprefixed form, and the cursor read the next start from the out-of-line record. Every earlier placement of a reader for it cost the long-mode records 1.4 to 21% (X87.md, the [ninth](#tried-and-rejected-in-the-ninth-round) and [tenth](#tried-and-rejected-in-the-tenth-round) rounds). This round reads it in the cursor's plain head, joining the unprefixed path before the reads by the opcode, and C1 closes.

### Method

* Host and build as in the tenth round: rustc 1.100.1 (checked in each timed binary's `.comment`), release builds with one codegen unit and `CARGO_INCREMENTAL=0` on the efficiency cores, each timed binary copied to a scratch name first. Timing on performance core 3, counting on cores 4, 6 and 7. The one-minute load was 0.7 to 3.9 during the pairs and 1.2 to 1.3 during the final standing and gate pairs.
* The x87 streams were generated into `target/inputs-x87` by the benchmark's generator ([X87.md](X87.md#streams)); all eleven SHA-256 digests match [streams.csv](../zydis/streams.csv) (`floating64` `57b8638a…`).
* Instructions, cycles and branch misses per record come from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u` over the benchmark binary itself, one job and stream at 3 and 13 rounds, the smallest of three runs each, and over [`shapes`](src/bin/shapes.rs) for repeated shapes (1,000 and 20,000 passes, the smallest of three or five runs). Decisions used the benchmark binary. On a quiet core these counts repeat within 0.1 to 0.2 cycles per record.
* The long-mode record loop's register assignment moved with every formulation of the new path, often by more than the path gained, and differently in the loops whose mode is a constant (`inst-next`, as a decoder for a known mode would run) and in those whose mode is a runtime value and which therefore inline the readers of all three modes: the facade's record cursor (`stream`), `decode_inst` in the `inst` job, and the C batch. Each formulation was therefore built and counted on both kinds before any timing: `inst-next` on `floating64`, mixed, cpp and evex; `stream` on mixed, cpp, sse, `address16`, `compiler32` and `floating32`; `inst` on `floating64`, mixed, cpp and sse. More than forty formulations were counted (tried and rejected below).
* Steps were paired against their parent as in the ninth and tenth rounds: 10 alternating pairs of 11 rounds, the gate's jobs (`iced`, `yaxpeax`, `inst-next`) and the facade's `stream`, and `inst` from step 55 on, each run's job divided by its own iced ("norm") and the two trees' times divided per pair ("raw").
* The standing is three alternating pairs (A B, B A, A B) of `1069bb3` and the round's end, five rounds of every job on all 18 streams; the gate pairs are ten alternating pairs of iced, yaxpeax and `inst-next` through `VARCHA_BENCH_JOBS`, each run divided by its own iced or the faster reference.

### 53. Lead-66 heads in the record cursor's plain head

`recognize_full` has a const parameter `OPSIZE`, which `plain_record` (the record cursor, `decode_inst_next` and `decode_inst`) sets and `plain_with` (the summary and the compact view) does not. With it, a lead 66 still leaves at the lead table's exit (`LEADS[0x66]` is `VECTOR`), the branch the plain path already takes, and there a short path reads the head after it: the REX byte or zero by a select on the second byte, the opcode and ModRM word chosen by the REX test between the window's words from its second and third bytes, and a test of `OPSIZE_HEADS`. That table, built in a `const` block from the plain cache, admits an opcode byte where every member of it is a `Flow::Next` head whose tail the override leaves, so that `SHORT_LENGTHS` measures it: the escape, misses, branches and the opcodes with an immediate of the operand size (C7, 81, B8 to BF, 05 and the like) have no entry. The short path then joins the unprefixed one before the reads by the opcode with four values, the word, its position, the REX byte and the width's variant (2, or 1 with REX.W), from which REX.W is taken again; the cache entry, the group, `SHORT_LENGTHS`, the width, the cold length branch, the head and the record fill are the unprefixed path's. Where the table has no entry, the path reads alignment padding (`alignment_full`) and passes its head to the same closure; in the cache's miss exit it read the x87 heads apart (step 55 removes that).

Two details decided whether the unprefixed loop kept its registers. A separate lead-66 head with its own record fill, the first formulation, kept the plain heads' length in a stack slot (mixed 21.9 → 25.3 cycles per record); joining with five values instead of four spilled the window pointer and the position (mixed 140.9 → 150.4 instructions). And the summary's instance keeps its code only if its width index stays `usize::from(wide)`: with the variant there, the summary loop changed and took 18.2 → 19.6 cycles per record on mixed. The summary, length-scan and 16/32-bit record loops are byte-identical to `1069bb3` (`objdump`, addresses normalized); the long-mode record loop, the facade's loop and `visit` changed.

Repeated shapes, `inst-next` in `shapes`, cycles per record: `66 89 0C 47` 37.6 → 25.7, `66 41 01 CA` 34.8 → 23.4, `66 2E 0F 1F 84 00 00 00 00 00` 31.9 → 24.1, FLDZ 42.6 → 23.8, `89 0C 47` 24.8 → 23.6. A unit test compares the cursor's head with `recognize` with the override after a lead 66 and each kind of REX byte for every opcode and ModRM byte with three SIB bytes under four profiles, with `alignment_full` for padding, and with the plain head without the lead; `cargo test -p varcha-x86` passed 435 tests.

Ten pairs against `1069bb3` (load 0.9 to 1.0), raw `inst-next`: `floating64` 0.935, avx 0.953, evex 0.961, mixed 0.967, sse 0.975, cpp 0.987, holdout 0.999, backend 1.000, the 16/32-bit streams 0.997 to 1.002 (the same code). C1 on `floating64` 0.997 (0.963–1.026) → 0.956 (0.901–0.973). The facade's `stream`, raw: sse 1.060, mixed 1.023, `address16` 1.021, `address32` 1.023, `compiler16` 1.015; holdout 0.986, `floating32` 0.988.

### 54. SSE records with a lead 66 leave at once

Where `OPSIZE_HEADS` has no entry, the path tries the padding reader only for a 66 or 2E after the lead or `0F 1F`, so that an SSE record with a mandatory 66 goes on to the vector heads without its tests: a repeated `66 0F 58 C1` took 27.7 cycles per record at `1069bb3`, 29.6 at step 53 and 26.8 after this step. Ten pairs against step 53 (load 1.1 to 3.9), raw: `inst-next` 0.996 to 1.004, `stream` 0.991 to 1.011.

### 55. The x87 heads apart leave the cursor's head again

Step 53's exit for the x87 heads apart gained the per-mode record loop but cost every loop whose mode is a runtime value. In cycles per record (counted, step 54 against `1069bb3`), `inst` took 32.3 → 34.3 on `floating64`, 29.3 → 30.5 on mixed, 39.6 → 41.5 on cpp and 33.7 → 34.9 on sse, and the facade 2 to 5% more on the long-mode streams; in the standing of step 54 `inst` was 2 to 7% slower on every long-mode stream, and the C batch did not gain on `floating64` (5.9 ns in both trees). Without the exit those loops are within 1.6% of `1069bb3` (below), and FLDZ goes to `other_inst` again. The fixed-register x87 forms were to be taken only where they are free, and in the head they are not.

Ten pairs against step 54 (load 1.5 to 3.4), raw: `inst-next` `floating64` 1.027, sse 1.025, avx 1.014, cpp 1.012, evex 1.010, mixed 1.007, the 16/32-bit streams 0.994 to 1.011; `stream` 0.959 to 1.004 and `inst` 0.947 to 0.973 on the long-mode streams; on the 16/32-bit streams `stream` 0.982 to 1.017 and `inst` 1.007 to 1.037, where the counts put `inst` within 1.6% of `1069bb3`.

### 56. The x87 heads apart in `other_inst`'s small frame

`other_inst` reads the long-mode x87 heads apart in a complete window in its small frame, with the record fill that the lead-66 heads and the padding there share, and `other_inst_rest` drops its x87 test, which only `other_inst` reached. Every inline loop is byte-identical to step 55; `other_inst_rest` shrinks from 23,053 to 18,045 bytes of code. Repeated shapes: FLDZ 42.8 → 39.8 cycles per record, `66 C7 40 08 01 00` 47.5 → 46.5, `F0 FF 00` 54.7 → 52.9. Ten pairs against step 55 (load 0.9 to 3.8), raw: `inst-next` 0.989 to 1.005, `stream` 0.982 to 1.009, `inst` 0.994 to 1.001.

### Tried and rejected in the eleventh round

Cycles per record unless stated, counted in the benchmark binary; at `1069bb3` `inst-next` took 24.2 on `floating64`, 21.9 on mixed and 34.2 on cpp, `stream` 20.8 on mixed, 19.8 on `compiler32` and 23.3 on `branch16`.

| Change | Result |
|---|---|
| A lead-66 head (`opsize_full`) and its own record fill in `decode_inst_len`, after the plain head and the vector lead test: a second inline path for prefixed heads | `floating64` 26.5, mixed 25.3: the plain heads' length went through a stack slot. With a cold hint, 26.6 and 25.7 |
| The paths joined with five values (word, position, REX byte, REX.W, variant) | mixed 140.9 → 150.4 instructions and 22.2 cycles, cpp 36.9: the window pointer and the position spilled. With four values, step 53 |
| The lead-66 values from an out-of-line helper, packed in one register | mixed 24.6, cpp 37.6 |
| The opcode word read at the position the REX test gives, not chosen | `floating64` 23.9, no gain |
| The summary's instance with the variant as its width index | summary on mixed 18.2 → 19.6, with fewer instructions; kept byte-identical in step 53 |
| Thirty-five formulations of the short path: the REX byte from `LEADS` with or without the vector test, or by a select; the word by a select or a shift; a cold hint or none; with and without the x87 and padding exits | `inst-next` on `floating64` 22.6 to 24.5, on cpp 33.7 to 35.5; `stream` on `branch16` 23.2 to 25.2, on `compiler32` 19.4 to 21.1, on `address16` 24.5 to 25.8; `inst` on `floating64` 31.5 to 34.5. Step 53 took the REX byte and the word by selects, with a cold hint and both exits, the best `inst-next`; step 55 keeps it without the x87 exit, the best balance of the three kinds of loop |
| A test of 0F right after the lead, before the table | `inst-next`, `inst` and `stream` within 0.6 of the same paths without it, in both directions |
| The x87 heads apart in the head's miss exit (steps 53 and 54) | Gains the per-mode loop (`floating64` 23.2 → 22.7) but costs `inst` 1.0 to 1.9 on the long-mode streams, and with the padding exit the facade 1 to 4% (step 55's pairs); removed in step 55 |
| One shared record call for the padding and x87 exits | mixed 22.2, cpp 36.3 |
| The fixed-register x87 forms from cache members | Not built: their form ID carries a sub-opcode from ModRM.rm at bit 27, beyond the 16 bits of `Entry.key`, and an addition to the shared path costs every plain head |
| Heads with an immediate of the operand size (66 C7, 66 81, 66 B8+r) in the short path | Not built: their length is two less than `SHORT_LENGTHS` gives, which takes a fifth joined value or an adjustment on the shared path. They stay in `other_inst` (46.4 cycles as a repeated `66 C7 40 08 01 00`, 45.9 at `1069bb3`) |

### Instructions per record

Benchmark binary, `1069bb3` → end (`1934feb`), whole streams, counted as above:

| Stream | Job | Instructions | Cycles | Branch misses |
|---|---|---:|---:|---:|
| mixed | inst-next | 140.9 → 136.4 | 21.8 → 21.1 | 0.003 → 0.003 |
| backend | inst-next | 143.9 → 139.5 | 53.0 → 52.4 | 1.043 → 1.029 |
| cpp | inst-next | 143.2 → 138.8 | 34.1 → 33.9 | 0.395 → 0.415 |
| holdout | inst-next | 144.7 → 139.6 | 52.6 → 51.8 | 1.020 → 1.012 |
| sse | inst-next | 174.9 → 170.3 | 27.4 → 26.8 | 0.006 → 0.006 |
| avx | inst-next | 187.5 → 179.3 | 26.5 → 25.7 | 0.006 → 0.005 |
| evex | inst-next | 205.4 → 197.7 | 29.2 → 28.3 | 0.013 → 0.014 |
| floating64 | inst-next | 157.0 → 150.5 | 24.2 → 23.0 | 0.006 → 0.007 |
| compiler16 | inst-next | 154.0 → 153.8 | 24.1 → 24.2 | 0.007 → 0.008 |
| compiler32 | inst-next | 127.4 → 127.2 | 18.6 → 18.5 | 0.011 → 0.011 |
| mixed | stream | 150.7 → 142.1 | 20.9 → 20.5 | 0.004 → 0.004 |
| cpp | stream | 152.4 → 144.8 | 33.9 → 34.4 | 0.426 → 0.444 |
| sse | stream | 181.5 → 177.3 | 26.3 → 26.8 | 0.006 → 0.009 |
| floating64 | stream | 165.8 → 155.7 | 23.0 → 23.1 | 0.005 → 0.007 |
| address16 | stream | 175.7 → 176.3 | 24.4 → 25.0 | 0.044 → 0.044 |
| compiler32 | stream | 132.1 → 131.7 | 19.8 → 19.6 | 0.016 → 0.021 |
| floating32 | stream | 131.8 → 132.1 | 20.7 → 20.7 | 0.025 → 0.028 |
| mixed | inst | 145.6 → 140.1 | 29.4 → 29.3 | 0.003 → 0.003 |
| cpp | inst | 148.0 → 142.2 | 39.6 → 39.2 | 0.405 → 0.394 |
| floating64 | inst | 160.7 → 153.0 | 32.3 → 32.6 | 0.006 → 0.006 |
| compiler32 | inst | 134.6 → 131.5 | 25.1 → 24.5 | 0.016 → 0.014 |

In `shapes` on `floating64` 156.5 → 151.9 instructions and 23.9 → 23.2 cycles. Weighting each of the stream's 154 encodings, as a repeated shape, by its count gives 22.92 → 22.13 cycles; the costliest left are FLDZ (39.8, three in the stream), the 0F escapes (alignment NOPs `0F 1F`, MOVZX and a Jcc at 25 to 28) and the heads with a lead 66 (24.2 to 26.5). The long-mode record loop grows from 12,257 to 12,672 bytes of code, the facade's from 26,304 to 27,496 and `inst`'s from 27,108 to 27,402; `.rodata` grows by 168 bytes.

### Standing after the eleventh round

Three alternating pairs of `1069bb3` and `1934feb`, five rounds of every job on all 18 streams, on core 3 at a load of 1.2 to 1.3. Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from the end's binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C2 `inst-next` over iced, C3 `lengths` over iced; the ranges are per run, start → end.

| Stream | iced | yaxpeax | inst-next | stream | summary | lengths | compact | C1 inst-next | C1 stream | C2 | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.45 | 4.90 | 4.23 → 4.09 | 4.05 → 3.98 | 3.51 → 3.49 | 3.24 → 3.22 | 4.55 → 4.57 | 0.89–0.94 → 0.91–0.92 | 0.86–0.90 → 0.89–0.90 | 0.89–0.94 → 0.91–0.92 | 0.68–0.72 → 0.72–0.73 |
| backend | 11.54 | 13.04 | 10.29 → 10.17 | 10.21 → 10.01 | 6.74 → 6.65 | 3.74 → 3.76 | 8.01 → 8.10 | 0.89 → 0.88 | 0.88–0.89 → 0.87 | 0.89 → 0.88 | 0.32 → 0.33 |
| cpp | 7.16 | 8.08 | 6.70 → 6.66 | 6.77 → 6.85 | 5.02 → 4.98 | 3.76 → 3.77 | 6.09 → 6.21 | 0.92–0.93 → 0.90–0.93 | 0.93–0.95 → 0.92–0.96 | 0.92–0.93 → 0.90–0.93 | 0.52 → 0.51–0.53 |
| holdout | 11.54 | 13.09 | 10.15 → 10.05 | 10.23 → 9.89 | 6.56 → 6.50 | 3.57 → 3.58 | 7.61 → 7.72 | 0.87–0.88 → 0.87 | 0.87–0.89 → 0.86 | 0.87–0.88 → 0.87 | 0.30–0.31 → 0.31 |
| sse | 6.75 | 6.61 | 5.30 → 5.22 | 5.13 → 5.25 | 4.44 → 4.43 | 3.45 → 3.48 | 8.04 → 8.03 | 0.80–0.81 → 0.78–0.79 | 0.77–0.78 → 0.79–0.80 | 0.76–0.79 → 0.77–0.78 | 0.50–0.51 → 0.51–0.52 |
| avx | 5.83 | 7.37 | 5.19 → 4.93 | 5.03 → 4.84 | 3.68 → 3.68 | 3.66 → 3.64 | 8.59 → 8.78 | 0.86–0.91 → 0.84–0.85 | 0.83–0.89 → 0.82–0.83 | 0.86–0.91 → 0.84–0.85 | 0.61–0.64 → 0.62 |
| evex | 6.16 | 11.09 | 5.74 → 5.59 | 5.56 → 5.41 | 3.93 → 3.93 | 3.87 → 3.86 | 12.20 → 12.40 | 0.92–0.95 → 0.89–0.91 | 0.89–0.92 → 0.86–0.89 | 0.92–0.95 → 0.89–0.91 | 0.62–0.64 → 0.62–0.63 |
| floating64 | 4.57 | 5.74 | 4.70 → 4.44 | 4.46 → 4.48 | 3.80 → 3.78 | 3.12 → 3.13 | 4.95 → 5.18 | 0.96–1.04 → 0.97–0.98 | 0.91–0.99 → 0.97–0.99 | 0.96–1.04 → 0.97–0.98 | 0.64–0.69 → 0.68–0.69 |
| address16 | 5.67 | 6.67 | 4.66 → 4.67 | 4.71 → 4.82 | 3.67 → 3.65 | 2.73 → 2.73 | 4.21 → 4.14 | 0.77–0.82 → 0.82–0.83 | 0.78–0.83 → 0.85–0.86 | 0.77–0.82 → 0.82–0.83 | 0.45–0.48 → 0.48 |
| arithmetic16 | 6.76 | 7.28 | 5.47 → 5.44 | 5.43 → 5.44 | 5.12 → 5.13 | 3.51 → 3.48 | 5.29 → 5.25 | 0.80–0.81 → 0.80–0.82 | 0.79–0.80 → 0.80–0.81 | 0.80–0.81 → 0.80–0.82 | 0.51–0.52 → 0.51–0.52 |
| branch16 | 5.46 | 6.67 | 4.57 → 4.57 | 4.59 → 4.56 | 4.13 → 4.15 | 3.15 → 3.11 | 4.33 → 4.35 | 0.82–0.84 → 0.82–0.84 | 0.83–0.85 → 0.82–0.84 | 0.82–0.84 → 0.82–0.84 | 0.56–0.58 → 0.56–0.58 |
| compiler16 | 5.15 | 5.67 | 4.71 → 4.72 | 4.78 → 4.83 | 4.27 → 4.25 | 3.18 → 3.15 | 4.63 → 4.69 | 0.89–0.92 → 0.91–0.93 | 0.91–0.93 → 0.93–0.95 | 0.89–0.92 → 0.91–0.93 | 0.60–0.62 → 0.61–0.62 |
| floating16 | 4.86 | 6.22 | 4.41 → 4.45 | 4.55 → 4.58 | 3.68 → 3.65 | 2.92 → 2.87 | 4.28 → 4.14 | 0.87–0.91 → 0.91–0.92 | 0.89–0.95 → 0.93–0.95 | 0.87–0.91 → 0.91–0.92 | 0.57–0.59 → 0.59 |
| address32 | 5.13 | 5.49 | 4.41 → 4.40 | 4.33 → 4.44 | 3.10 → 3.07 | 2.19 → 2.20 | 3.95 → 3.94 | 0.78–0.86 → 0.85–0.86 | 0.77–0.85 → 0.86–0.87 | 0.78–0.86 → 0.85–0.86 | 0.39–0.43 → 0.43 |
| arithmetic32 | 6.66 | 6.72 | 5.90 → 5.89 | 5.86 → 5.89 | 5.21 → 5.21 | 3.74 → 3.75 | 5.34 → 5.32 | 0.87–0.89 → 0.88–0.89 | 0.87–0.88 → 0.88–0.89 | 0.86–0.89 → 0.88–0.89 | 0.54–0.57 → 0.56 |
| branch32 | 5.51 | 5.85 | 5.04 → 5.03 | 4.87 → 4.89 | 4.25 → 4.24 | 3.14 → 3.19 | 4.37 → 4.38 | 0.90–0.94 → 0.90–0.96 | 0.87–0.91 → 0.88–0.93 | 0.90–0.94 → 0.90–0.96 | 0.56–0.58 → 0.57–0.60 |
| compiler32 | 3.91 | 5.06 | 3.60 → 3.59 | 3.87 → 3.88 | 2.59 → 2.64 | 2.41 → 2.39 | 3.69 → 3.65 | 0.89–0.90 → 0.91–0.94 | 0.96–0.97 → 0.98–1.02 | 0.89–0.90 → 0.91–0.94 | 0.59–0.61 → 0.60–0.62 |
| floating32 | 4.03 | 5.43 | 3.60 → 3.65 | 4.05 → 4.08 | 2.60 → 2.68 | 2.53 → 2.57 | 3.67 → 3.66 | 0.88–0.90 → 0.90–0.96 | 0.98–1.01 → 1.00–1.06 | 0.88–0.90 → 0.90–0.96 | 0.60–0.63 → 0.63–0.67 |

Ten gate pairs of the same two binaries (11 rounds, core 3, load 1.2) give C1 by `inst-next`, medians start → end with the end's per-run range: mixed 0.932 → 0.913 (0.887–0.934), backend 0.890 → 0.867 (0.845–0.953), cpp 0.931 → 0.926 (0.901–0.931), holdout 0.873 → 0.868 (0.845–0.873), sse 0.802 → 0.791 (0.779–0.797), avx 0.878 → 0.844 (0.823–0.854), evex 0.921 → 0.897 (0.884–0.920), `floating64` 1.014 → 0.973 (0.947–0.991), `address16` 0.805 → 0.820 (0.782–0.826), `arithmetic16` 0.804 → 0.805 (0.793–0.817), `branch16` 0.835 → 0.825 (0.819–0.870), `compiler16` 0.905 → 0.908 (0.901–0.931), `floating16` 0.883 → 0.897 (0.841–0.915), `address32` 0.840 → 0.858 (0.798–0.866), `arithmetic32` 0.878 → 0.889 (0.878–0.897), `branch32` 0.927 → 0.921 (0.908–0.945), `compiler32` 0.942 → 0.938 (0.884–0.950) and `floating32` 0.946 → 0.948 (0.883–0.963). C2 medians equal C1's but for sse (0.776) and `address32` (0.858). `inst-next` per pair in time: `floating64` 0.953, avx 0.959, mixed 0.966, evex 0.967, backend 0.988, sse 0.990, holdout 0.991, cpp 0.994, and 0.994 to 1.005 on the 16- and 32-bit streams, whose record loops are the code of `1069bb3`.

### Gate readings on rustbox

* **C1** with `inst-next` passes on all 18 streams. Every per-run ratio of the standing's end is at most 0.98 (`floating64` 0.97–0.98, from 0.96–1.04; `branch32` and `floating32` 0.90–0.96), and every median of the ten gate pairs at most 0.973 (`floating64`), single runs at most 0.991 (`floating64`).
* **C1** with the facade's `stream` passes on 16 streams and straddles on `compiler32` (0.98–1.02, 0.96–0.97 at `1069bb3` in this standing) and `floating32` (1.00–1.06, 0.98–1.01), whose 32-bit reader is the code of `1069bb3` in both trees, as in the earlier rounds; `floating64` 0.97–0.99, from 0.91–0.99.
* **C2** passes on every stream, at most 0.98 times iced (`floating64`).
* **C3** with `lengths`, whose code did not change, passes on all 18 streams at 0.73 at most (mixed 0.72–0.73, `floating64` 0.68–0.69).
* **C6** on `floating64` did not move: three rotations of [c_bench.c](c_bench.c) against `libvarcha.so` of both trees (clang 21.1.8 at `-O2`, every library by rustc 1.100.1, core 3, load 0.7) put the C batch at 5.97 → 5.87 ns and C decoding with header and operands at 15.77 → 15.95 ns, against 40.28 ns for Zydis's visible operands in X87.md's third section; the C batch takes 0.94 times the Rust packed loop (`inst`, 6.26 ns). On mixed 5.61 → 5.29 and 15.48 → 15.25, cpp 8.33 → 8.27 and 20.65 → 20.59, `compiler32` 5.19 → 5.28 and 14.63 → 14.83 ns. The C batch is a loop whose mode is a runtime value; step 55 is why it did not lose.
* **The other jobs.** In the standing's raw ratios the 16- and 32-bit streams' jobs moved by up to 3% in both directions with the code of `1069bb3` (the summary of `floating32` 2.60 → 2.68). The facade's `stream` was faster on mixed, backend, evex, holdout and avx (1.7 to 3.8%) and slower on cpp (1.2%), sse (2.3%), `address16` (2.3%) and `address32` (2.5%); the counts above put it within 2.5% everywhere. `inst` is within 1.6% of `1069bb3` in the counts.

### Checks

After each step: `cargo test -p varcha-x86` with `CARGO_INCREMENTAL=0` (435 tests passed by the count of test-result lines, with the new `cursor_heads_match_recognize`), `check` (`ok 13713930 matching-errors 5804182 mismatches 0`), the length scan's `lengths` check (`lengths 17338476 errors 370920 streams 1325386 mismatches 0`), clippy with warnings denied on `varcha-x86` and `rustfmt`. Every timing run checked all 18 streams' boundaries and records against the full decoder before timing. The full verification at `1934feb`, the round's last code commit, passed: `tools/verify.py` (formatting, rustdoc and clippy with warnings denied, 1,898 tests passed by the count of test-result lines; the freestanding consumers linked at 2,042,712 bytes for `aarch64-unknown-none` and 1,908,352 for `x86_64-unknown-none`, against 2,037,912 and 1,910,424 at the fourth x87 round), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` as above, the 74 fuzz reproducers and the clippy cross-checks for the two Windows targets with Rust 1.99.0 and 1.97.1.

### Remaining work

* `floating64` passes C1 with less margin than the other streams: 0.97–0.98 in the standing, single gate-pair runs up to 0.991, with iced bimodal on this stream (4.4 to 4.8 ns). What it still takes out of line: 3 FLDZ (39.8 cycles as a repeated shape, against about 22 for an x87 register form), whose form ID needs ModRM.rm; in the head they cost the loops whose mode is a runtime value (step 55). The 0F escapes (8 records, 25 to 28 cycles each) wait on the cache entry for their length, where the one-byte heads read `SHORT_LENGTHS`.
* Heads with a lead 66 and an immediate of the operand size (66 C7, 66 81, 66 B8 to BF, 66 05 and the like: about 1.3% of backend's records, 0.5% of holdout's) stay in `other_inst` at about 46 cycles each. The short path would take them with the length adjusted by two.
* The facade's `stream` straddles C1 on `compiler32` and `floating32`, as before; its one loop for every mode moves by a few percent with any change to the long-mode reader.
