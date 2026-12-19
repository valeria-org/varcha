
## Tenth round, 15 December 2026

rustbox alone, on performance core 3 (instruction counts on core 4), with the ninth round's compiler, inputs and checks. The user decided on 15 December 2026 that rustbox alone decides the performance gates; the i5-9600KF no longer constrains the design. The external CI runner and other owners' work kept the one-minute load between 1 and 33. Every timed build was non-incremental, and its binary was copied to a scratch name before timing. The round started from `28e66ec`, where C1 missed on mixed (1.09–1.19), cpp (1.03–1.05) and evex (1.01–1.02).

### Method

* Steps were paired against their parent with the ninth round's gate-pair protocol: `iced`, `yaxpeax` and `inst-next` through `VARCHA_BENCH_JOBS`, 11 rounds a run, 8 or 10 alternating pairs, each run's `inst-next` divided by its own iced ("norm" below). iced turned out to be bimodal on some streams: on mixed it ran at 4.44–4.54 or at 4.76–4.80 ns from run to run of the same binary at the same clock, while `inst-next` repeated within 0.5%. Each step therefore also gives the median ratio of the two trees' `inst-next` times ("raw"), which the 16/32-bit streams, whose code most steps did not change, hold at 0.99 to 1.01.
* Instructions, cycles and branch misses per record came from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u`, as before, but from the benchmark binary itself (5 and 25 rounds of one job and stream, the smallest of three runs each) as well as from `shapes`: the two binaries inline the same cursor into different loops, and their register assignments differed enough that a change could gain 4% in one and lose 2% in the other. Decisions used the benchmark binary. Records were stepped under gdb in both.
* A probe that advanced the cursor by a constant instead of the record's length showed what the chain from one start to the next cost: a repeated `ret` took 16.1 cycles per record without it and 23.3 with it. At the start of the round, a plain head waited on the first bytes, the REX test, the opcode read at the position that test gave, the cache entry and its tail, the ModRM table, a select by the layout, three additions and a truncation to a byte: 22 to 23 cycles, the whole record's time on mixed.

### 45. The opcode chosen by a select

The long-mode plain head of the record cursor, in a complete window (`recognize_full`), reads the window's first two words and chooses the opcode and ModRM between them by the REX test, instead of reading them at the position the test gives. Three details decided whether the select shortened the chain or lengthened the record: the 0F escape stays a branch, which a cold hint keeps the compiler from turning into selects; the REX byte comes from a 256-byte table by the first byte, since a select between that byte and zero became a branch on the REX test (28% of cpp's mispredictions in one build); and the SIB test reads its byte from the window, so that it stays the branch the fill's own SIB test follows. The record head's byte fields became words: with bytes beside the form ID, the compiler packed the fields of the new head into one word and took them apart again (164 instead of 131 instructions per record on mixed). A unit test compares the head with `recognize` for every opcode and ModRM byte after eight leads, both maps and three SIB bytes, under three profiles.

Ten gate pairs against `28e66ec`, load 2.5 to 3.1, `inst-next` per pair (norm, raw): mixed 0.931, 0.940; backend 0.943, 0.935; cpp 0.951, 0.941; holdout 0.933, 0.936; sse 0.960, 0.961; avx 1.011, 1.019; evex 1.020, 1.029; the 16/32-bit streams 0.970 to 1.019 normalized and 0.994 to 1.003 raw. C1 medians: mixed 1.167 → 1.086, cpp 1.017 → 0.965, evex 1.019 → 1.031. The avx and evex streams' records executed 7 instructions more on average: the compiler took the vector heads' bytes from the plain head's words and kept them on the stack across the vector readers (step 46).

### 46. VEX and EVEX leads leave the plain head first

The lead table now also marks 62, C4 and C5, which have no plain cache entry in long mode (a constant assertion checks it). The head leaves for them before it reads its words, so that a vector record skips the rest of the plain head and the vector heads read their own bytes. A repeated EVEX `vaddps` went from 271 to 248 instructions and 36.8 to 33.0 cycles per record, a VEX `vaddps` from 215 to 177 and 28.8 to 23.4.

Ten gate pairs against step 45, load 4.4 to 4.6, norm: evex 0.901, avx 0.912, mixed 0.982, cpp 0.993, sse 0.997, holdout 1.001, backend 1.011; the 16/32-bit streams 0.994 to 1.021. C1 medians: evex 1.028 → 0.935, avx 0.972 → 0.888, mixed 1.076 → 1.049, cpp 0.973 → 0.959.

### 47. A group head's length from the group's first entry

A group's first cache entry now holds the tails its members share under each operand size, or marks the group uneven where they differ (the TEST forms of F6 and F7); constant assertions check both. The head takes the length's tail and its ModRM from the first entry, so that the next start of a group head (16% of mixed: 83, FF, F7, C1, 80) no longer waits on the member's entry: a repeated `48 83 EC 08` went from 29.8 to 23.9 cycles per record in `shapes`, `48 FF C0` from 29.7 to 23.5. REX.W comes from a compare of the first byte rather than from the lead table, whose read had come before the width's on the chain.

Ten gate pairs against step 46, load 5.2 to 5.9: raw mixed 0.962, cpp 0.980, avx 0.975, evex 0.988, backend 0.997, holdout 1.001, sse 0.994; norm mixed 0.992, cpp 0.994, evex 1.010, backend 1.021. The group lengths alone, without the compare, measured raw mixed 0.986 in two sets of ten pairs, cpp 0.992 and backend 0.997 to 1.003.

### 48. One read for the length of a one-byte-opcode head

`SHORT_LENGTHS` (64 KB), built in a constant block from the plain cache and the ModRM table, gives the length of a plain long-mode head of one opcode byte by that byte and the next, as they lie in the word the REX test chooses, so that the next start waits on one read instead of the entry, its tail, the ModRM table and the select by the layout. Two cases add 4 behind a cold branch: a SIB without a base, and the imm64 of MOV to a register with REX.W, the only head whose length REX.W changes (a constant assertion over every one-byte opcode and group member checks it). The 0F escape takes a separate path with the previous computation, step 47's group tails included, and the cursor receives the length as a word rather than through the head's byte field. A repeated `ret` went from 23.3 to 20.0 cycles per record in `shapes`; mixed records in the benchmark binary from 134.9 instructions and 23.8 cycles to 145.3 and 22.8.

Ten gate pairs against step 47, load 2.1 to 2.3, raw: mixed 0.958, backend 0.973, cpp 0.976, holdout 0.973, sse 1.006, avx 1.008, evex 1.005; norm mixed 0.976, cpp 0.964; the 16/32-bit streams 0.999 to 1.015 raw. C1 medians: mixed 1.019 → 0.993, cpp 0.953 → 0.916.

### 49. The length's cold branch guards on the bytes alone

The compiler had combined the cold branch's tests (ModRM present, the SIB pattern, the SIB's base, REX.W and the MOV opcodes) into flags on every plain head's path. The guard now tests only the ModRM pattern of a SIB and the MOV opcodes, and the cold path the rest: 145.3 → 140.5 instructions and 22.8 → 21.8 cycles per record on mixed in the benchmark binary.

Ten gate pairs against step 48, load 1.9 to 4.7, raw: mixed 0.959, evex 0.982, avx 0.986, sse 0.988, cpp 0.996, holdout 1.009, backend 1.019. C1 medians: mixed 0.986 → 0.939 (0.857–0.955), cpp 0.922 → 0.930, evex 0.948 → 0.935.

### 50. Two prefixes of a legacy head without the prefix loop

compiler16 is 29% `67 66` heads, which the merged 16/32-bit reader took through the prefix loop of `selectors`. It now accumulates exactly two prefixes directly, as the loop would. compiler16 records went from 160.7 instructions and 26.5 cycles to 152.5 and 24.7.

Eight pairs of the gate jobs and `stream` against step 49, load 2.9 to 3.3, raw: compiler16 0.934, arithmetic16 0.930, arithmetic32 0.922, branch32 0.945, address16 0.975, branch16 0.984, compiler32 1.015, the long-mode streams 0.987 to 1.004. The facade's `stream` job gained on the 16-bit streams (compiler16 0.932, branch16 0.948) and lost on compiler32 (1.044) and branch32 (1.028).

### 51. The two-prefix path in the 16-bit reader only

The 32-bit copy of the merged reader drops step 50's path. compiler32, the 32-bit stream nearest C1, has no prefixed heads; with the path its records measured 1.5% slower and the facade's cursor 4.4%, while arithmetic32 and branch32 records gained 8 and 5.5% (their C1 stays at 0.87 to 0.94 without it). The 32-bit record loop is again the same code as at `28e66ec`, which a comparison of the disassembly confirmed. Eight pairs against step 50, load 8 to 11, raw: arithmetic32 1.089, branch32 1.076, compiler32 0.986, the other streams 0.996 to 1.017; `stream` compiler32 0.908, branch32 0.964, arithmetic32 0.970.

### Tried and rejected in the tenth round

| Change | Result |
|---|---|
| Step 45 with the escape and the SIB test left to the compiler, and byte fields in the record head | The escape and the SIB test became selects, and the head's fields were packed into one word and taken apart: mixed 131 → 164 instructions, 26.8 → 34.8 cycles per record (`shapes`) |
| The REX byte as a select between the first byte and zero | A branch on the REX test in some builds (one in the middle of the head that jumped to the next instruction): cpp 0.40 → 0.45 mispredictions per record |
| The words as `w0 >> 8`, as two 16-bit or two 32-bit reads | 16-bit: mixed +4 instructions; `w0 >> 8`: the REX select became a branch; 32-bit: within 1% and the vector heads still took bytes from the words |
| The VEX and EVEX test before the plain head in the cursor | evex 4% faster, but mixed +6 instructions per record; step 46 tests the same table entry inside the head |
| The form ID and header bits of the record from a table, by entry and REX.W (16 KB) or by entry (8 KB) | 5 to 10 more instructions per record: the index arithmetic and the form ID spilled across the layout dispatch; mixed 23.8 → 24.9 cycles |
| The group and plain paths of the head with their entry fields merged as values, the layout merged as a value, or the next address and the position after ModRM computed in each layout | Faster in `shapes` (mixed 24.2 cycles), but 7 to 9 more instructions and 0.5 to 1.6 cycles more per record than step 46 in the benchmark binary |
| REX.W by a compare before step 47's group lengths | +10 to +13 instructions per record from the register assignment; kept with step 47, where it measured faster |
| The width chosen by a select of both REX.W rows of the entry | The compiler turned it back into one read at the computed index |
| The opcode byte folded into the ModRM table, the tail widened before its mask | No change in cycles; the mask stayed a byte operation |
| `SHORT_LENGTHS` with the escape in the same path and the imm64 of REX.W from a second table on the chain | 140 to 154 instructions and 24.0 to 24.4 cycles on mixed, no gain; the escape flag was tested again after the paths met |
| The imm64 of REX.W added as data beside the table read | The addition joined the chain: mixed 22.8 → 24.3 cycles against step 48 |
| Step 50's two-prefix case inside `selectors` | compiler16 back at 161 instructions and 26.6 cycles |
| The cold path's ModRM test from the member's layout rather than the first entry's | mixed 141.4 → 139.1 instructions but 21.4 → 22.1 cycles per record |

### Instructions per record

Executed instructions, cycles and branch misses per record at the start of the round (`28e66ec`) and at its end (`5d93f9a`), whole streams, `perf stat` on core 4, the smallest of five runs at each of two pass counts (`shapes`). The 16/32-bit records' changes on address16, arithmetic16 and branch16 come from step 50's path in the 16-bit reader.

| Stream | inst-next instructions | inst-next cycles | inst-next branch misses | summary instructions | summary cycles |
|---|---:|---:|---:|---:|---:|
| mixed | 131.3 → 140.5 | 26.7 → 21.3 | 0.004 → 0.003 | 83.8 → 93.8 | 25.7 → 17.9 |
| backend | 136.0 → 144.3 | 57.7 → 52.5 | 1.102 → 1.056 | 85.9 → 95.8 | 39.6 → 33.8 |
| cpp | 133.7 → 142.2 | 38.4 → 33.7 | 0.432 → 0.411 | 83.9 → 94.4 | 30.9 → 24.8 |
| holdout | 136.1 → 144.6 | 56.9 → 51.6 | 1.073 → 1.029 | 85.2 → 95.2 | 38.1 → 32.9 |
| sse | 166.1 → 174.0 | 29.3 → 27.2 | 0.006 → 0.005 | 98.5 → 109.4 | 26.8 → 23.5 |
| avx | 192.9 → 188.5 | 30.3 → 26.9 | 0.007 → 0.006 | 109.5 → 108.1 | 23.8 → 19.5 |
| evex | 206.9 → 205.4 | 32.8 → 29.4 | 0.017 → 0.010 | 121.0 → 121.1 | 25.0 → 21.0 |
| address16 | 175.6 → 168.6 | 25.8 → 24.6 | 0.045 → 0.045 | 90.9 → 90.9 | 18.5 → 18.7 |
| arithmetic16 | 178.5 → 170.6 | 29.5 → 27.4 | 0.013 → 0.013 | 108.4 → 108.4 | 26.2 → 26.3 |
| branch16 | 156.6 → 146.6 | 24.6 → 24.4 | 0.007 → 0.007 | 92.3 → 92.3 | 21.2 → 21.0 |
| compiler16 | 162.8 → 154.5 | 26.5 → 24.7 | 0.004 → 0.010 | 98.7 → 98.7 | 21.5 → 21.4 |
| address32 | 163.9 → 163.9 | 23.2 → 23.2 | 0.046 → 0.046 | 77.3 → 77.3 | 15.9 → 15.9 |
| arithmetic32 | 192.8 → 192.8 | 30.0 → 30.0 | 0.017 → 0.017 | 116.6 → 116.5 | 27.0 → 26.9 |
| branch32 | 162.2 → 162.1 | 25.3 → 25.3 | 0.007 → 0.007 | 92.6 → 92.6 | 21.6 → 21.6 |
| compiler32 | 129.0 → 129.0 | 19.1 → 19.1 | 0.012 → 0.012 | 70.5 → 70.5 | 13.5 → 13.5 |

A long-mode plain record executes 8 to 10 instructions more in 9 to 20% fewer cycles: the loop issues 6.6 instructions per cycle on mixed against 4.9 at the start, 4.2 on cpp against 3.5. In the benchmark binary the counts agree within 1 to 4 instructions (mixed 130.6 → 140.4 instructions, 27.0 → 21.8 cycles; cpp 133.2 → 142.8 and 38.7 → 33.9; evex 203.2 → 205.0 and 32.0 → 29.5). The summary shares the plain head and gained with it: up to 11 instructions more and 12 to 30% fewer cycles per record on the long-mode streams.

### Standing after the tenth round

Three alternating pairs of `28e66ec` and `5d93f9a`, five rounds of every job, on core 3 with the one-minute load at 6.5 to 7.8. Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C3 `summary` or `lengths` over iced; the ranges are per run, start → end. The core ran faster than in the ninth round (iced on mixed 4.74 against 6.19 ns).

| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C3 summary | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.74 | 4.87 | 5.23 → 4.23 | 5.01 → 4.02 | 5.02 → 4.15 | 4.77 → 3.53 | 3.30 → 3.20 | 1.08–1.17 → 0.88–0.93 | 1.04–1.12 → 0.84–0.88 | 0.99–1.06 → 0.73–0.77 | 0.68–0.74 → 0.66–0.70 |
| backend | 11.49 | 13.07 | 11.15 → 10.28 | 11.03 → 10.69 | 11.27 → 10.86 | 7.26 → 6.86 | 4.54 → 4.54 | 0.97 → 0.89–0.90 | 0.96 → 0.93 | 0.63 → 0.60 | 0.40 → 0.40 |
| cpp | 7.27 | 8.17 | 7.51 → 6.65 | 7.44 → 6.88 | 7.60 → 7.01 | 5.77 → 5.04 | 4.04 → 4.03 | 1.04–1.05 → 0.90–0.92 | 1.03–1.04 → 0.93–0.95 | 0.80–0.81 → 0.68–0.70 | 0.56–0.57 → 0.55–0.56 |
| holdout | 11.64 | 13.07 | 11.01 → 10.14 | 10.89 → 10.55 | 11.15 → 10.70 | 7.03 → 6.68 | 4.10 → 4.11 | 0.95 → 0.87–0.88 | 0.94–0.95 → 0.90–0.91 | 0.61 → 0.57 | 0.35–0.36 → 0.35–0.36 |
| sse | 6.89 | 6.63 | 5.68 → 5.36 | 5.48 → 5.13 | 5.58 → 5.31 | 4.97 → 4.52 | 3.82 → 3.79 | 0.84–0.85 → 0.81–0.82 | 0.81–0.83 → 0.77–0.79 | 0.72–0.74 → 0.65–0.68 | 0.55–0.56 → 0.54–0.56 |
| avx | 6.07 | 7.40 | 5.72 → 5.13 | 5.65 → 4.99 | 5.77 → 5.14 | 4.39 → 3.70 | 3.96 → 3.90 | 0.94–0.98 → 0.84–0.86 | 0.94–0.98 → 0.82–0.83 | 0.73–0.75 → 0.60–0.61 | 0.66–0.68 → 0.64–0.65 |
| evex | 6.27 | 11.09 | 6.30 → 5.84 | 6.11 → 5.52 | 6.36 → 5.67 | 4.68 → 3.98 | 4.19 → 4.10 | 1.01–1.04 → 0.92–0.93 | 0.98–1.01 → 0.88 | 0.74–0.77 → 0.63 | 0.66–0.70 → 0.65–0.66 |
| address16 | 6.06 | 6.62 | 4.84 → 4.72 | 4.90 → 4.77 | 5.00 → 4.93 | 3.58 → 3.62 | 2.82 → 2.84 | 0.80–0.85 → 0.77–0.79 | 0.86–0.96 → 0.78–0.80 | 0.63–0.75 → 0.59–0.61 | 0.47–0.50 → 0.47 |
| arithmetic16 | 6.84 | 7.36 | 5.85 → 5.39 | 5.90 → 5.41 | 6.02 → 5.61 | 5.16 → 5.11 | 3.49 → 3.55 | 0.85–0.91 → 0.78–0.80 | 0.86–0.87 → 0.78–0.80 | 0.75–0.76 → 0.74–0.76 | 0.51–0.52 → 0.52 |
| branch16 | 5.53 | 6.67 | 4.86 → 4.66 | 4.88 → 4.48 | 4.80 → 4.64 | 4.06 → 4.06 | 3.31 → 3.36 | 0.85–0.87 → 0.83–0.85 | 0.87–0.90 → 0.80–0.82 | 0.72–0.75 → 0.72–0.74 | 0.58–0.60 → 0.59–0.61 |
| compiler16 | 5.22 | 5.65 | 5.14 → 4.80 | 5.27 → 4.84 | 5.30 → 5.01 | 4.22 → 4.14 | 3.17 → 3.22 | 0.98–1.04 → 0.91–0.94 | 0.99–1.05 → 0.90–0.95 | 0.80–0.82 → 0.78–0.82 | 0.60–0.62 → 0.61–0.63 |
| address32 | 5.59 | 5.52 | 4.53 → 4.55 | 4.57 → 4.40 | 4.61 → 4.51 | 3.24 → 3.22 | 2.23 → 2.26 | 0.88–0.89 → 0.82–0.85 | 0.89–0.92 → 0.79–0.80 | 0.62–0.63 → 0.57–0.58 | 0.40–0.44 → 0.40–0.41 |
| arithmetic32 | 6.78 | 6.78 | 6.01 → 5.90 | 6.09 → 5.78 | 6.15 → 6.01 | 5.27 → 5.24 | 3.75 → 3.75 | 0.88–0.90 → 0.87–0.88 | 0.89–0.91 → 0.85–0.86 | 0.77–0.81 → 0.77–0.78 | 0.54–0.57 → 0.55–0.56 |
| branch32 | 5.56 | 5.89 | 4.98 → 5.05 | 4.91 → 4.83 | 4.97 → 4.95 | 4.25 → 4.14 | 3.34 → 3.36 | 0.90–0.93 → 0.90–0.91 | 0.88–0.93 → 0.86–0.87 | 0.76–0.78 → 0.74 | 0.60–0.62 → 0.60–0.61 |
| compiler32 | 3.98 | 5.05 | 3.67 → 3.67 | 4.13 → 3.78 | 4.14 → 4.06 | 2.65 → 2.64 | 2.80 → 2.86 | 0.89–0.96 → 0.90–0.97 | 1.01–1.06 → 0.93–1.00 | 0.65–0.69 → 0.65–0.70 | 0.69–0.74 → 0.70–0.76 |

The 16/32-bit record loops of the two trees run the same code but for step 50's path in the 16-bit reader; the 32-bit streams' times, without that path, moved within ±2% (branch32 4.98 → 5.05 ns, arithmetic32 6.01 → 5.90). A second set of three pairs at a load of 30 to 33, while the full check ran on the efficiency cores and the core ran slower (iced on mixed 6.25 ns), agreed: C1 by `inst-next` at most 0.959 per run (mixed 0.91–0.96, compiler32 0.92–0.96, evex 0.93–0.94, branch32 0.90–0.94, cpp 0.92–0.93), and the facade's `stream` on compiler32 at 0.96–1.03.

Ten gate pairs of the same two binaries (11 rounds, load 8 to 19, rising during the runs) give C1 by `inst-next`, medians start → end with the end tree's per-run range: mixed 1.160 → 0.931 (0.878–0.958), backend 0.960 → 0.878 (0.851–0.917), cpp 1.021 → 0.896 (0.890–0.928), holdout 0.932 → 0.874 (0.836–0.879), sse 0.843 → 0.806 (0.798–0.814), avx 0.963 → 0.854 (0.834–0.887), evex 1.017 → 0.929 (0.918–0.952), address16 0.844 → 0.789, arithmetic16 0.845 → 0.799, branch16 0.867 → 0.847, compiler16 0.975 → 0.920 (0.902–0.936), address32 0.889 → 0.846, arithmetic32 0.890 → 0.889, branch32 0.909 → 0.922 (0.910–0.965) and compiler32 0.942 → 0.918 (0.901–0.965). `inst-next` per pair, raw: mixed 0.809, cpp 0.884, avx 0.902, backend 0.922, holdout 0.919, evex 0.923, sse 0.946, compiler16 0.936, arithmetic16 0.935, address16 0.969, branch16 0.981, and 0.997 to 1.014 on the 32-bit streams, whose code did not change.

Gate readings on rustbox:

* C1 with `inst-next` passes on all fifteen streams. Every per-run ratio of the standing's end tree is at most 0.97 (compiler32 0.90–0.97, compiler16 0.91–0.94, evex 0.92–0.93, mixed 0.88–0.93, cpp 0.90–0.92), and every median of the ten gate pairs is at most 0.931 (mixed), with single runs at most 0.965 (branch32, compiler32). At the start it missed on mixed (1.08–1.17 in this standing), cpp (1.04–1.05) and evex (1.01–1.04).
* C1 with the facade's `stream` passes on fourteen streams; compiler32 straddles the limit (0.93–1.00 in the standing, 0.96–1.03 in the second set, from 1.01–1.06), then compiler16 (0.90–0.95) and cpp (0.93–0.96); mixed 0.84–0.90 from 1.04–1.15.
* C2 passes on every stream, as C1 but for sse (0.77–0.80) and address32 (0.81–0.82), where yaxpeax is the faster reference.
* C3 with `lengths`, whose code did not change, passes on all fifteen streams at 0.76 at most (compiler32 0.70–0.76, mixed 0.66–0.70). With `summary`, which shares the long-mode plain head, mixed now passes (0.73–0.77, from 0.99–1.06) and cpp (0.68–0.70, from 0.80–0.81); compiler16 stays at 0.78–0.82, with the same code as at the start.
* The facade's `stream` job, the secondary goal: against `28e66ec` it is 8% faster on branch16 (4.88 → 4.48 ns), 5% on arithmetic32, 1.6% on branch32 and 8.5% on compiler32. Against the ninth round's start `6f9ed68`, before the slowdown that round recorded, six pairs of the gate jobs and `stream` (load 19 to 22) give `stream` per pair, norm and raw: branch16 0.928 and 0.924, arithmetic32 0.978 and 0.951, branch32 0.996 and 0.983, compiler32 0.890 and 0.892. The slowdown is recovered on all four.

Code size: the long-mode `inst-next` loop grows from 10,947 to 12,257 bytes, the long-mode `summary` loop from 4,458 to 5,148 and the facade's record loop from 24,283 to 25,639; the 16-bit `inst-next` loop shrinks from 8,005 to 7,898 bytes and the 32-bit one is unchanged at 8,448. The benchmark binary's `.rodata` grows by 131 KB, two copies of `SHORT_LENGTHS`, one in each crate whose code inlines the head (see the comment on `index::CACHE`). `x86::Inst` stays at 48 bytes.

### Checks

On `5d93f9a`, the round's last code commit (the next commit changes only this page), with `ROOT` set to this worktree: `tools/verify.py` (formatting, rustdoc and clippy with warnings denied, 1,892 tests passed by the count of test-result lines against 1,890 in the ninth round: the new unit test, and the freestanding consumers linked), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` (13,713,930 matching records and 5,804,182 matching errors, 0 mismatches), the 74 fuzz reproducers, and clippy with warnings denied for both Windows targets under 1.99.0 and 1.97.1. After each of steps 45 to 51: `cargo test -p varcha-x86` (432 tests, with the new `full_heads_match_recognize`), `check` with the same counts, and the length scan's `lengths` check (17,338,476 lengths and 370,920 errors in 1,325,386 streams, no mismatch). Every timing run checked its fifteen streams' boundaries and records against the full decoder before timing. The unit test failed when the SIB read was moved by one byte.

### Remaining work

* The margins rest on iced's variation as much as on Varcha's: iced is bimodal on mixed (4.44–4.54 or 4.76–4.80 ns at the same clock), where `inst-next` runs at 0.88 to 0.96 of it, and compiler32 and branch32, whose records are the code of `28e66ec`, reach 0.965 in single runs. The facade's `stream` on compiler32 straddles the limit (0.93–1.03), as it did above it at the start (1.01–1.06).
* A long-mode plain record executes 8 to 10 instructions more than at the start: the cold branch's guard, the window pointer and the position after ModRM kept or spilled across the layout dispatch, and the form ID's assembly. The loop now issues 6.4 to 6.6 instructions per cycle on mixed, so these count again; every attempt in this round to assemble the form ID and header from a table, or to merge the head's paths as values, came out slower in the benchmark binary (see the rejected attempts).
* `SHORT_LENGTHS` takes 64 KB, copied into each crate that inlines the head. A table by opcode and only the ModRM bits that change a length (mod, rm and, for F6 and F7, reg) would be smaller but needs a shift on the chain.
* The 16/32-bit record loops do not wait on their chain (`inst-widths` is no faster there) and issue 6 to 7 instructions per cycle; only their instruction counts would move them. compiler16's summary stays at 0.78–0.82 of iced.
* On a four-wide core the long-mode records' extra instructions would probably cost more than the chain saves; the i5-9600KF no longer decides the gates and was not measured.
