
## Ninth round, 15 December 2026

rustbox again, with the eighth round's compiler and inputs, on performance core 3, in a round of about two hours. The external CI runner and other owners' work kept the one-minute load between 7 and 62. Every timed build was non-incremental, and its binary was copied to a scratch name before timing. The eighth round left C1 on mixed, cpp and evex to the work per record; this round worked on the record fill and the plain head that feeds it.

### Method

* Instructions, cycles and branch misses per record come from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u` over `shapes` with `SHAPES_COUNT`, as before. On this host a run of the same binary sometimes executes 6 to 8 million user-mode instructions more than another, so a difference of two pass counts could move by up to 13 instructions per record on the small streams. The table below takes the smallest of five runs at each of two pass counts 19,000 passes apart (190 for the large streams); the counts given for single steps were single differences, which such a run can move by several instructions per record.
* Single records were stepped under gdb. Mispredicted branches came from the last-branch records (`perf record -b -e cpu_core/branch-misses/u`) and from `perf record -e cpu_core/branch-misses/upp`. At the start, about half of the record loop's mispredictions on cpp were at the layout dispatch, an indirect jump: RmReg and RegRm a quarter each of those, Relative a fifth, EmbeddedImm a tenth. The group test took 12%, the LEA test 6% and the 0F escape 5%.
* A `ret` record executed 104 instructions: 23 for the loop, the cursor and `black_box`, 55 for the plain head, 4 for its fill and 14 where the layouts meet, with 7 stores and loads of values spilled across the dispatch. The plain head is the same code for every record and for the summary scan, so a step there moves every long-mode stream.
* Steps were paired against their parent with the gate's jobs only (`iced`, `yaxpeax` and `inst-next`, given through `VARCHA_BENCH_JOBS` in the runner's command), 11 rounds a run, in 6 to 10 alternating pairs of about a second each. Each run's `inst-next` is divided by its own iced, so that the core's clock, which the runner read at 1.7 to 5.1 GHz at the start of runs, cancels; ratios are per pair. Two copies of one binary paired this way gave medians of 0.980 to 1.007 by stream, the floor for a step. The standing uses the earlier method, three alternating pairs of every job.

### 42. Fewer tests in the plain head, register IDs by fields in place

The long-mode plain head (`recognize`) tested a lead 66 first, 90 with REX.B before reading its cache entry and LEA with a register operand after it. A lead 66 now reads as an opcode byte, whose cache entry is a miss, and the other two sit behind one bit of their entries (`APART`); constant assertions check both. The record fill took each register ID from a row of `REG_IDS` by size tag and REX presence, then a field index with the REX extension bit. `REG_FIELDS` and `LOW_FIELDS`, built from `REG_IDS`, take the size tag and the ModRM reg field, or the low three bits of ModRM.rm or the opcode, with the REX presence and R or B bit where they lie in their bytes, so that no row address is formed: the two registers of `48 89 C3` took 23 instructions and take 19. The tables serve the 16/32-bit fill too.

Six pairs of every job against the start (`6f9ed68`), load 20 to 24, `inst-next` per pair: mixed 0.989 (0.934–1.152), backend 0.975 (0.968–0.992), cpp 0.976 (0.965–1.008), holdout 0.972 (0.964–0.978), sse 1.004, avx 0.971, evex 0.969 (0.932–0.986); the 16/32-bit streams 0.976 to 1.005. Per repeated shape, `48 89 C3` went from 142 to 130 instructions, `48 83 EC 08` from 137 to 129 and `48 8B 44 24 20` from 156 to 151; `C3` and `74 00` executed 2 to 5 more from register assignment. The register tables alone, without the head's change, measured 2 instructions per record more on mixed: the two parts are one step.

### 43. The long-mode header before the dispatch

`Packer::header` computes the record's length, opcode offset, flow, availability and mode bits, and `finish` is now `header` and `finish_header` together. The long-mode plain fill computes the header before its layout dispatch, so that one value instead of the length, offset and flow stays live across it, and its shifts run beside the head instead of after the fill: where the layouts meet, 9 instructions instead of 14. The 16/32-bit fill keeps `finish` at the end; its loop's code is unchanged, which a comparison of the disassembly confirmed.

Six gate pairs against step 42, load 14 to 19: mixed 0.965 (0.912–1.013), cpp 0.994 (0.981–1.069), evex 0.974 (0.947–1.002), backend 1.005, holdout 0.992, sse 0.999, avx 0.998; the 16/32-bit streams, with the same code, 0.960 to 1.031. A first form also computed the header early in the 16/32-bit fill, which changed that loop's register assignment: branch16 6.5%, compiler32 5.7%, arithmetic32 4.7% and the facade's `stream` job on the 16/32-bit streams 4 to 13% slower (rejected below).

### 44. The form ID in the header word

`Packer::finish_coded` takes the form ID and the header bits in one word, as they lie in the record, so that the long-mode fill keeps one value for both across the dispatch. Three sets of gate pairs against step 43 (8, 8 and 10 pairs, load 39 to 57): cpp 0.980, 0.983 and 0.970, mixed 0.989, 1.045 and 0.969, evex 0.995, 1.021 and 1.000, while the 16/32-bit streams, whose code is the same, read 0.971 to 1.036. It is kept for cpp, where every set gained.

### Tried and rejected in the ninth round

| Change | Result |
|---|---|
| The opcode, ModRM and SIB of a complete window chosen between two words by the REX and escape tests, as in the length scan's head, so that the chain does not wait on a read at the position the REX test gives | The record's head fields were packed into one word and taken apart again: mixed 132 → 148 instructions and 26.8 → 29.5 cycles per record. With ModRM read again for the fill, mixed 137.0 instructions and 28.7 cycles, cpp 140.7 and 40.9, evex 223.7 and 35.6, against 132.2 and 26.8, 135.2 and 38.2, 208.4 and 32.3: the two selects cost the chain as many cycles as the read they replace. With the fill inside the head's closure, 224 instructions on mixed |
| RmReg and RegRm at one target of the dispatch, the operand order and kinds chosen by selects | cpp 0.417 → 0.414 mispredictions per record; mixed 26.8 → 27.8 and evex 32.3 → 35.1 cycles per record |
| Step 43 in the 16/32-bit fill as well | branch16 6.5%, compiler32 5.7%, arithmetic32 4.7% slower; `stream` 4 to 13% slower on the 16/32-bit streams |
| The address length in the head from `ADDRESS_SIB`, without a branch on the SIB byte | 7 fewer instructions per record on mixed, but cpp 0.419 → 0.467 mispredictions and 38.1 → 40.0 cycles per record: the fill's own SIB test, which had followed the head's, now mispredicted alone. With the fill's SIB part also read without a branch: mixed 29.7, cpp 40.6, evex 34.3 cycles against 28.1, 38.1 and 33.4 |
| The REX.W width index computed in 32-bit arithmetic rather than by the compiler's byte operations | 5 fewer instructions per record on mixed, but in 8 gate pairs mixed 4.8%, holdout 4.0%, evex 2.3% and cpp 1.9% slower, the 16/32-bit streams 0.983 to 1.001 |
| The lead 66 test of the plain head restored on top of step 44 | 1 to 3 fewer instructions per record and the mispredictions of backend and holdout back at the start's (summary 0.471 and 0.440, records 1.065 and 1.048 per record), but in 10 gate pairs `inst-next` 0.986 to 1.014 and `summary` 0.997 to 1.023 on the long-mode streams |
| Not built: the VEX and EVEX leads tested before the plain head | Saves about 20 instructions per vector record, but costs 3 to 4 per plain record, 2 to 3% on mixed and cpp |
| Not built: one table by opcode and ModRM.reg for group and other heads | Removes the group test (12% of cpp's mispredictions) and a dependent read for group heads, but adds the ModRM shift to every head's chain |

### Instructions per record

Executed instructions, cycles and branch misses per record at the start of the round (`6f9ed68`) and at its end (`e9268d2`), whole streams, `perf stat` on core 3 as described above. Step 42's register tables changed the 16/32-bit fill as well.

| Stream | inst-next instructions | inst-next cycles | inst-next branch misses | summary instructions | summary branch misses |
|---|---:|---:|---:|---:|---:|
| mixed | 134.4 → 131.1 | 26.5 → 26.7 | 0.006 → 0.004 | 86.6 → 83.7 | 0.002 → 0.002 |
| backend | 138.2 → 136.0 | 57.8 → 57.5 | 1.064 → 1.094 | 87.8 → 85.9 | 0.461 → 0.507 |
| cpp | 136.6 → 133.7 | 38.3 → 38.5 | 0.428 → 0.435 | 86.5 → 83.9 | 0.229 → 0.213 |
| holdout | 138.8 → 136.1 | 56.5 → 56.8 | 1.038 → 1.075 | 87.5 → 85.2 | 0.434 → 0.462 |
| sse | 165.3 → 165.9 | 29.1 → 29.3 | 0.003 → 0.005 | 97.3 → 98.4 | 0.003 → 0.005 |
| avx | 189.7 → 192.8 | 29.9 → 30.2 | 0.007 → 0.007 | 109.7 → 109.5 | 0.005 → 0.006 |
| evex | 204.7 → 206.7 | 32.5 → 32.6 | 0.019 → 0.015 | 122.6 → 120.8 | 0.005 → 0.004 |
| address16 | 180.7 → 175.5 | 26.0 → 25.8 | 0.045 → 0.045 | 90.9 → 90.9 | 0.003 → 0.003 |
| arithmetic16 | 180.8 → 178.5 | 30.3 → 29.5 | 0.024 → 0.014 | 108.3 → 108.3 | 0.015 → 0.021 |
| branch16 | 156.3 → 156.3 | 25.5 → 24.6 | 0.007 → 0.007 | 92.1 → 92.1 | 0.007 → 0.007 |
| compiler16 | 164.3 → 162.2 | 27.0 → 26.4 | 0.007 → 0.004 | 98.3 → 99.8 | 0.003 → 0.003 |
| address32 | 164.3 → 163.3 | 23.5 → 23.1 | 0.047 → 0.046 | 77.2 → 77.3 | 0.003 → 0.003 |
| arithmetic32 | 192.8 → 192.7 | 30.2 → 30.1 | 0.019 → 0.017 | 116.5 → 116.5 | 0.024 → 0.020 |
| branch32 | 160.5 → 162.0 | 25.4 → 25.3 | 0.007 → 0.007 | 92.5 → 92.7 | 0.007 → 0.007 |
| compiler32 | 128.1 → 128.6 | 19.1 → 18.9 | 0.014 → 0.011 | 70.1 → 70.6 | 0.004 → 0.004 |

### Standing after the ninth round

Three alternating pairs of `6f9ed68` and `e9268d2`, five rounds of every job, on core 3 with the one-minute load at 23 to 28. Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C3 `summary` or `lengths` over iced; the ranges are per run, start → end.

| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C3 summary | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 6.19 | 6.44 | 7.01 → 6.79 | 6.69 → 6.52 | 6.83 → 6.53 | 6.25 → 6.20 | 4.25 | 1.12–1.21 → 1.09–1.19 | 1.04–1.12 | 1.00–1.08 → 0.99–1.08 | 0.68–0.74 |
| backend | 14.99 | 17.13 | 14.81 → 14.43 | 14.31 → 14.30 | 14.76 → 14.66 | 9.21 → 9.45 | 5.92 | 0.99–1.00 → 0.96–0.97 | 0.95–0.96 | 0.62 → 0.63 | 0.39 |
| cpp | 9.40 | 10.51 | 10.10 → 9.76 | 9.76 → 9.69 | 10.07 → 9.90 | 7.54 → 7.50 | 5.38 | 1.07–1.08 → 1.03–1.05 | 1.02–1.04 | 0.80–0.81 → 0.79–0.80 | 0.57 |
| holdout | 15.10 | 17.14 | 14.64 → 14.28 | 14.19 → 14.13 | 14.63 → 14.51 | 9.02 → 9.12 | 5.35 | 0.96–0.98 → 0.94–0.95 | 0.93–0.94 | 0.59–0.60 → 0.60 | 0.35–0.36 |
| sse | 8.99 | 8.63 | 7.53 → 7.34 | 7.24 → 7.12 | 7.39 → 7.25 | 6.43 → 6.47 | 5.01 | 0.86–0.88 → 0.85 | 0.82–0.83 | 0.71–0.74 → 0.72–0.73 | 0.56 |
| avx | 7.87 | 9.66 | 7.74 → 7.41 | 7.52 → 7.35 | 7.58 → 7.45 | 5.75 → 5.69 | 5.12 | 0.98–1.01 → 0.94–0.98 | 0.93–0.97 | 0.73–0.75 → 0.72–0.76 | 0.65–0.69 |
| evex | 8.12 | 14.26 | 8.63 → 8.28 | 8.09 → 7.97 | 8.33 → 8.28 | 6.20 → 6.07 | 5.39 | 1.07–1.08 → 1.01–1.02 | 0.97–0.99 | 0.76–0.78 → 0.74–0.75 | 0.65–0.67 |
| address16 | 7.87 | 8.63 | 6.40 → 6.30 | 6.40 → 6.36 | 6.68 → 6.46 | 4.64 → 4.64 | 3.68 | 0.84–0.86 → 0.79–0.85 | 0.80–0.85 | 0.60–0.63 → 0.59–0.62 | 0.46–0.49 |
| arithmetic16 | 8.96 | 9.44 | 7.65 → 7.56 | 7.70 → 7.65 | 7.74 → 7.78 | 6.59 → 6.69 | 4.56 | 0.85–0.87 → 0.84–0.86 | 0.85–0.87 | 0.74–0.76 → 0.74–0.76 | 0.51–0.52 |
| branch16 | 7.22 | 8.64 | 6.19 → 6.19 | 6.19 → 6.33 | 6.21 → 6.24 | 5.29 → 5.29 | 4.27 | 0.83–0.89 → 0.85–0.87 | 0.87–0.89 | 0.73–0.76 → 0.73–0.74 | 0.59–0.60 |
| compiler16 | 6.83 | 7.38 | 6.69 → 6.68 | 6.65 → 6.77 | 7.00 → 6.92 | 5.38 → 5.48 | 4.12 | 1.00–1.02 → 0.98–1.00 | 0.99–1.02 | 0.79–0.83 → 0.79–0.82 | 0.60–0.62 |
| address32 | 7.29 | 7.20 | 5.88 → 5.89 | 5.94 → 5.91 | 6.25 → 5.99 | 3.98 → 4.20 | 2.92 | 0.88–0.90 → 0.82–0.89 | 0.82–0.88 | 0.48–0.60 → 0.57–0.63 | 0.40–0.44 |
| arithmetic32 | 8.79 | 8.92 | 7.70 → 7.85 | 7.74 → 7.89 | 8.01 → 7.96 | 6.84 → 6.88 | 4.85 | 0.88–0.89 → 0.89–0.91 | 0.89–0.91 | 0.75–0.79 → 0.78–0.79 | 0.55–0.56 |
| branch32 | 7.10 | 7.61 | 6.50 → 6.48 | 6.22 → 6.38 | 6.48 → 6.44 | 5.42 → 5.39 | 4.37 | 0.83–0.90 → 0.90–0.93 | 0.89–0.91 | 0.69–0.75 → 0.75–0.77 | 0.60–0.64 |
| compiler32 | 5.22 | 6.55 | 4.87 → 4.78 | 5.11 → 5.41 | 5.65 → 5.36 | 3.39 → 3.43 | 3.65 | 0.91–0.99 → 0.91–0.92 | 1.02–1.05 | 0.63–0.69 → 0.66 | 0.69–0.71 |

Ten gate pairs of the same two binaries (11 rounds, load 37 to 62) give `inst-next` per pair, each run against its own iced: mixed 0.933 (0.918–0.985), backend 0.962, cpp 0.951 (0.936–0.976), holdout 0.956, sse 0.971, avx 0.946, evex 0.955 (0.939–0.978), and 0.959 to 0.998 on the 16/32-bit streams. C1 by `inst-next` in those runs, medians start → end: mixed 1.194 → 1.133, cpp 1.070 → 1.020 (1.002–1.041), evex 1.060 → 1.010 (1.004–1.036), avx 1.008 → 0.950, backend 1.000 → 0.961, holdout 0.980 → 0.936, compiler16 1.004 → 0.970.

Gate readings on rustbox:

* C1 with `inst-next` passes on twelve streams: backend (0.96–0.97), holdout (0.94–0.95), sse (0.85), avx (0.94–0.98, from 0.98–1.01) and the eight 16/32-bit streams (0.79 to 1.00; compiler16 0.98–1.00). It misses on mixed (1.09–1.19, from 1.12–1.21), cpp (1.03–1.05, from 1.07–1.08) and evex (1.01–1.02, from 1.07–1.08).
* C1 with the facade's `stream`: evex passes (0.97–0.99) and compiler16 straddles (0.99–1.02); mixed (1.04–1.12) and cpp (1.02–1.04) miss, and compiler32 (1.02–1.05) as in the eighth round.
* C2 passes on every stream; mixed (1.09–1.19) is the nearest.
* C3 with `lengths`, the length scan, passes on all fifteen streams at 0.74 at most (mixed 0.68–0.74, compiler32 0.69–0.71); the scan's code is unchanged and its times moved within the pairs' noise. With `summary`, which shares the plain head: mixed misses (0.99–1.08) and cpp sits at the limit (0.79–0.80, from 0.80–0.81). The summary executes 2 to 3 instructions fewer per record on the long-mode streams, but mispredicts 0.03 to 0.05 times more per record on backend and holdout, where a lead 66, which now reads as a missing opcode, meets the head's group test (restoring its test removed them, without a gain in time; see the rejected attempts); per pair it moved 0.93 (mixed) to 1.02 (backend) and 1.03 (branch32).
* The facade's `stream` job, one loop for every mode, is 1 to 9% faster on the long-mode streams, but 2 to 6% slower on branch16, arithmetic32, branch32 and compiler32 (per pair 1.02 to 1.06 above; 1.015 to 1.041, with compiler16 1.020, in eight further pairs of these jobs at a load of 21 to 25), from the register assignment of the shared loop, as in the seventh round's step 39.

On the i5-9600KF, where the record loops run near four instructions per cycle and follow the instruction count, step 42 should carry: it removes three tests from every plain long-mode head and a row computation from every register operand, 2 to 3 instructions per record on the long-mode streams and up to 5 on the 16/32-bit ones. Steps 43 and 44 move the header's operations before the dispatch rather than remove them; their gain here is in scheduling and in the register assignment around the dispatch, which a four-wide core with another build target may not see, so Windows must time them. The summary's extra mispredictions on backend and holdout would cost there too.

### Checks

On `e9268d2`, which merging main left unchanged (main was at the round's start, `6f9ed68`): `tools/verify.py` (formatting, rustdoc and clippy with warnings denied, 1,890 tests passed by the count of test-result lines, as in the eighth round, and the freestanding consumers linked), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` (13,713,930 matching records and 5,804,182 matching errors, 0 mismatches, also after each of steps 42 and 43) and the 74 fuzz reproducers. The length scan's `lengths` check compares 17,338,476 lengths and 370,920 errors in 1,325,386 streams with no mismatch, and every timing run checked its fifteen streams' boundaries and records against the full decoder before timing. The `varcha-x86` tests passed after step 43 as well.

### Remaining work

* mixed (1.09–1.19) is bound by the chain from one start to the next more than by issue: for a plain head, the first byte, the REX test, the opcode read at the position it gives, the cache entry, the width and the length add, about 25 cycles, while iced takes about 22 per instruction. The selects that would replace the dependent read cost as many cycles as they save (rejected above), as in the seventh round.
* cpp (1.03–1.05): about half of the record loop's mispredictions are at the layout dispatch, and giving the two most frequent layouts one target did not reduce them. A dispatch-free fill would need the immediate and the r/m operand of every layout computed without branches, about 13 more instructions per register record by this round's estimate.
* evex (1.01–1.02): a vector record passes through about 20 instructions of the plain head before the vector heads, and the EVEX head spills about eight values around its fill.
