
## Eighth round, 15 December 2026

rustbox again, with the seventh round's compiler and inputs, on performance core 3. The external CI runner and other owners' builds and tests kept the one-minute load between 4 and 60 during development; the final pairs ran at a one-minute load of 27 to 45. Every timed build was non-incremental, and its binary was copied to a scratch name before timing. The round asked whether lengths measured ahead of the current instruction, instead of after it, could break the chain from one start to the next that the seventh round left as the cause of the long-mode misses: about 23 cycles per plain head, which every attempt to shorten within one record lengthened in instructions.

### Method

[`shapes`](src/bin/shapes.rs) gained a `lengths` job for `SHAPES_COUNT`. Instructions, cycles and branch misses per record come from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u` on core 3 over two pass counts: 10 and 40 for the large streams, which are counted whole, and 1,000 and 5,000 for the small ones. Development also timed one and two bare chains of a head reader over a repeated `ret` (cycles per step from `perf stat`), read the top-down and dispatch counters (`topdown-be-bound`, `uops_dispatched.*`, `machine_clears.*`, `ld_blocks.*`) and the disassembly; `perf record` did not sample usefully on this shared host. The standing below comes from three alternating pairs (A B, B A, A B) of the round's start (`cb78719`) and its end (`a08fea4`), five rounds each; cells are the median of the three runs' medians in ns per instruction and the ratios are per run.

### 40. A length scan, `CompactDecoder::scan_lengths`

Gate C3 asks for a length scan, and `summary` stood in for one: `summary_at` also builds the form ID, flow and availability of each instruction, and the next start waits on its length. The new item `x86::CompactDecoder::scan_lengths(bytes, &mut position, final_input, &mut lengths)` writes one length per instruction from `position` into a caller buffer and returns their count. Each length and each error is that of `summary_at` at the same position. The scan stops before an instruction that fails and leaves `position` there; the next call reports the error, as a failed cursor read does. It is an additive item under the [freeze](../../API.md#freeze-15-december-2026), bound in all three languages (step 41).

The scan runs three chains of lengths together: one from the true start, and two from `ahead` and about twice `ahead` bytes later (`ahead` at most 288), whose first lengths are guesses. A length is a function of the position alone, so where the first chain lands on a start of another, that chain's later lengths are the ones the first would have measured: the first chain takes them up to the next head the other chain could not measure, and steps on alone from there. In a block's first phase the three chains step together until the first reaches the second's start, with no test of the room left and no call; the other two record each step (its length, its offset, and by offset its index) and step over a head they cannot measure by one byte. The first chain waits on each of its lengths and the others do not wait on it, so three heads are measured in the time of one.

The head readers:

* Long mode, a table without branches. `HEADS` (32 KB) gives, by map 0F or not, the opcode byte, REX.W and the top five bits of the next byte (ModRM.mod and ModRM.reg), the bytes of the opcode with its immediate and relative bytes, whether the head has ModRM, whether `recognize` accepts it, and whether REX.B makes it the general reader's (90). A `const` block builds it from the plain cache and its group members as `recognize` reads them, with assertions that every group member has ModRM and that a lead 66 finds no head. `ADDRESS_SIB` (2 KB) adds the ModRM, SIB and displacement bytes from `ADDRESS` and the SIB base. A test compares the table with `recognize` for every opcode below 200h under eight lead patterns, every ModRM byte and five SIB bytes (5.2 million windows), and for 300,000 random windows. After the table the reader tries the map 0F, 0F38 and 0F3A vector heads with the readers `summary_at` uses, out of line and in the same order.
* 16- and 32-bit modes: the plain legacy reader, inline in the chains' steps.

Every head a chain cannot measure goes to the summary reader. Where a run of 64 lengths of the summary reader finds more than one head in eight that no chain measures (prefixes other than mandatory selectors), or lengths averaging under 2.5 bytes, which keep the summary reader's own chain short, the scan stays with such runs; a call starts with a run of 16 to decide. Positions past the input's last complete window go to the summary reader, except that in long mode the table reads a zero-padded copy, and its length stands where the head lies within the input: `recognize` then reads the same bytes in a short window and finds no field missing.

What decided the design, in cycles per length from development builds:

* A chain's step costs about 30 cycles. A read whose address waits on an earlier read costs about 7 cycles on this core, and a step has three: the first bytes, the table entry, and before the final form the opcode at the position the REX and escape tests give. The first version read the opcode there and shifted its entry by variable amounts: 34 cycles and 146 instructions per length on cpp.
* Two chains in one loop at first did not overlap: a pair of steps took 41 to 47 cycles against 28 to 30 for one chain alone. The compiler set the REX and escape flags in byte registers (`sete sil`), and a write to part of a register waits on the register's old value, which the other chain's step had left. With the flags read from byte tables the chains overlapped (39.4 cycles per pair of steps against 38.5 for one) but each step waited on two more reads. Choosing the bytes after a REX byte, then after an escape, among bytes read at fixed positions with `select_unpredictable` gave 29.5 cycles per step for one chain and 30.8 per pair for two. The final head makes the same choices between two 8-byte words, with nine instructions fewer per step.
* A test between the first chain's step and the others' ends a block of code, so that the compiler does not interleave the steps and spill both positions to the stack, as it did when they shared a block.
* A head reader with branches, `recognize` itself, made the chains fast where its branches predict: 17.0 cycles per length on mixed, at 5.1 instructions per cycle. On cpp it mispredicted 0.47 times per length against 0.23 for the summary scan and took 30.5 cycles; the table mispredicts 0.10 times there.
* Three chains instead of two: mixed 19.1 to 17.0 cycles per length, cpp 22.0 to 20.7. The scan then runs at 4 to 7 instructions per cycle, bound by issue more than by the chain.

The benchmark's `lengths` job times `scan_lengths` into a buffer of 1024, reading each length back. Instructions, cycles and branch misses per record against `summary`, at the end of the round:

| Stream | instructions | cycles | per cycle | branch misses |
|---|---:|---:|---:|---:|
| mixed | 87.9 → 82.2 | 25.8 → 16.7 | 3.41 → 4.92 | 0.002 → 0.011 |
| backend | 87.8 → 91.8 | 37.4 → 22.8 | 2.35 → 4.03 | 0.467 → 0.174 |
| cpp | 88.4 → 89.7 | 31.3 → 20.3 | 2.83 → 4.41 | 0.234 → 0.118 |
| holdout | 87.5 → 88.5 | 36.8 → 20.7 | 2.38 → 4.27 | 0.437 → 0.128 |
| sse | 97.3 → 115.5 | 26.9 → 19.3 | 3.62 → 5.98 | 0.006 → 0.003 |
| avx | 109.7 → 135.0 | 23.9 → 20.3 | 4.59 → 6.64 | 0.005 → 0.006 |
| evex | 119.3 → 138.3 | 24.8 → 21.2 | 4.81 → 6.53 | 0.002 → 0.003 |
| address16 | 90.9 → 101.4 | 18.5 → 14.7 | 4.91 → 6.88 | 0.003 → 0.028 |
| arithmetic16 | 108.3 → 117.7 | 26.2 → 18.6 | 4.13 → 6.34 | 0.017 → 0.006 |
| branch16 | 92.1 → 107.7 | 21.1 → 16.7 | 4.37 → 6.44 | 0.007 → 0.011 |
| compiler16 | 107.6 → 106.1 | 22.9 → 16.4 | 4.70 → 6.47 | 0.000 → 0.003 |
| address32 | 75.2 → 85.0 | 16.4 → 11.5 | 4.59 → 7.36 | 0.004 → 0.020 |
| arithmetic32 | 113.7 → 128.9 | 26.5 → 19.9 | 4.30 → 6.47 | 0.020 → 0.004 |
| branch32 | 97.5 → 104.7 | 22.3 → 15.8 | 4.37 → 6.61 | 0.005 → 0.009 |
| compiler32 | 65.8 → 76.1 | 13.2 → 14.7 | 4.99 → 5.19 | 0.005 → 0.009 |

On the large streams the scan executes about as many instructions as the summary scan with 29 to 50% of its branch misses, on mixed fewer, and on the vector and 16/32-bit streams up to 23% more (compiler16 1% fewer), which it issues at 5 to 7 per cycle. `summary_at` itself did not change; its times and those of the record jobs moved within ±2% in the pairs below, except the address32 summary, 5 to 6% slower with the same code, from placement.

### 41. Bindings for the length scan

`va_x86_scan_lengths(profile, bytes, len, final_input, &cursor, lengths, capacity, &written, &needed)` writes one `uint8_t` length per instruction with the cursor, partial-result and status rules of `va_scan`: a failure after some lengths reports them and the error at once, and the first instruction whose end passes the largest position fails with `VA_OVERFLOW`. C++17 `decoder::scan_x86_lengths` fills a `std::vector<std::uint8_t>` and Python `Decoder.scan_x86_lengths(limit)` returns `bytes`. ABI 6 gains one export (303 functions, `check_rust_abi.py` and `check_native_abi.py` updated by their own parsing); the C and C++ clients check the argument and cursor rules and compare the lengths with `va_scan`, and a Python test does the same. [PARITY.md](../../bindings/PARITY.md) lists the row.

### C1: lookahead for the records

The same lookahead cannot bring the record cursor to C1 on mixed, cpp and evex. `inst-widths` decodes each record at a position taken from the saved widths, so no record waits on the one before: it is what any lookahead could reach if the lengths cost nothing. In the final pairs it is at 1.00–1.04 (mixed), 1.06–1.07 (cpp) and 1.02–1.06 (evex) of iced, the faster engine on these streams, against 1.16–1.21, 1.08–1.09 and 1.06–1.09 for `inst-next`: the records themselves, without the chain, execute about as much as iced's complete decode. `inst-scan` takes the positions from `scan_lengths` a buffer at a time and decodes the records there: 1.60–1.66 (mixed), 1.61–1.96 (cpp) and 1.66–2.04 (evex) of iced, the lengths' cost added to the records'. A reader with records instead of lengths on the speculative chains was not built: those chains' first records start inside other instructions and often need the general reader, and with lengths on the speculative chains it is `inst-scan` again. No change to the record readers was kept.

### Tried and rejected in the eighth round

| Change | Result |
|---|---|
| Two chains, the first version: offsets map, the opcode at the computed position, entry fields by variable shifts, validity by branches | 146 instructions and 34 cycles per length on cpp; mixed 6.84 ns against `summary` 6.29 |
| The head as above with the shifts' bytes read from one word (`shr` by the REX and escape tests) | 115 instructions, 29 cycles per length on cpp |
| Both chains' steps in one block of code | The compiler interleaved them and kept each chain's position on the stack: 47 cycles per pair of steps |
| REX and escape flags set by compares into byte registers | Each chain waited on the other's last value: 41.3 cycles per pair of steps against 30.1 for one chain |
| The flags from byte tables | Chains overlap, but one step 38.5 to 39.7 cycles |
| The bytes after REX chosen one by one with `select_unpredictable`, rather than as words | 9 more instructions per step; with three chains mixed 17.0 and cpp 20.7 cycles per length, against 15.8 and 19.6 |
| `recognize`, with its branches, as the long-mode head | mixed C3 0.75 and sse 0.64, but cpp 0.83 with 0.47 branch misses per length |
| Two chains instead of three | mixed 19.1, cpp 22.0 cycles per length, against 17.0 and 20.7 with three and the same head |
| Lengths at every offset of a block, then a walk over them | Not built: an offset's length costs as much as an instruction's, and there are 3 to 5 offsets per instruction |
| A short block of the chains instead of a run of 16 of the summary reader to start each call | compiler32 C3 0.79, from its 1-byte instructions; avx and evex paid a block of vector heads |
| `inst-scan`: records at the positions of the length scan (C1) | 1.60–1.66 (mixed), 1.61–1.96 (cpp) and 1.66–2.04 (evex) of iced on mixed, cpp and evex |

### Standing after the eighth round

Three alternating pairs of `cb78719` and `a08fea4`, five rounds each, on core 3 with the one-minute load at a one-minute load of 27 to 45. iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C3 `summary` or `lengths` over iced; the ranges are per run, start → end.

| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C3 summary | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 6.01 | 6.52 | 7.03 → 7.04 | 6.71 → 6.71 | 6.84 → 6.88 | 6.27 → 6.28 | 4.32 | 1.13–1.22 → 1.16–1.21 | 1.11–1.15 | 1.01–1.09 → 1.03–1.08 | 0.71–0.73 |
| backend | 14.92 | 17.24 | 14.83 → 14.83 | 14.21 → 14.35 | 14.55 → 14.79 | 9.23 → 9.23 | 5.89 | 0.99 → 0.99–1.00 | 0.95–0.97 | 0.61–0.62 → 0.61–0.62 | 0.39–0.40 |
| cpp | 9.32 | 10.54 | 10.15 → 10.12 | 9.74 → 9.78 | 9.97 → 10.13 | 7.57 → 7.58 | 5.37 | 1.08–1.09 → 1.08–1.09 | 1.05 | 0.80–0.82 → 0.81–0.82 | 0.56–0.58 |
| holdout | 14.92 | 17.15 | 14.71 → 14.67 | 14.07 → 14.21 | 14.44 → 14.64 | 9.03 → 9.01 | 5.34 | 0.97–0.98 → 0.98–0.99 | 0.95–0.96 | 0.60–0.66 → 0.60–0.61 | 0.36 |
| sse | 8.82 | 8.69 | 7.56 → 7.55 | 7.27 → 7.27 | 7.62 → 7.41 | 6.47 → 6.44 | 4.97 | 0.87–0.92 → 0.87 | 0.83–0.84 | 0.71–0.80 → 0.72–0.73 | 0.56–0.57 |
| avx | 7.86 | 9.69 | 7.63 → 7.76 | 7.52 → 7.51 | 7.75 → 7.62 | 5.75 → 5.76 | 5.10 | 0.96–1.00 → 0.98–1.01 | 0.95–0.98 | 0.73–0.76 → 0.73–0.76 | 0.64–0.66 |
| evex | 8.13 | 14.53 | 8.54 → 8.66 | 8.10 → 8.13 | 8.36 → 8.37 | 6.22 → 6.22 | 5.39 | 1.04–1.05 → 1.06–1.09 | 0.99–1.02 | 0.76–0.77 → 0.76–0.78 | 0.65–0.67 |
| address16 | 7.79 | 8.63 | 6.41 → 6.41 | 6.41 → 6.41 | 6.72 → 6.68 | 4.64 → 4.65 | 3.68 | 0.81–0.86 → 0.81–0.87 | 0.81–0.86 | 0.58–0.62 → 0.59–0.63 | 0.47–0.50 |
| arithmetic16 | 8.83 | 9.59 | 7.70 → 7.66 | 7.82 → 7.66 | 7.85 → 7.84 | 6.68 → 6.69 | 4.58 | 0.85–0.92 → 0.79–0.87 | 0.79–0.88 | 0.75–0.76 → 0.55–0.76 | 0.37–0.52 |
| branch16 | 7.10 | 8.69 | 6.21 → 6.19 | 6.21 → 6.20 | 6.35 → 6.23 | 5.29 → 5.29 | 4.28 | 0.85–0.89 → 0.85–0.88 | 0.85–1.35 | 0.73–0.75 → 0.73–0.75 | 0.58–0.60 |
| compiler16 | 6.80 | 7.42 | 6.88 → 6.83 | 6.76 → 6.76 | 7.21 → 7.06 | 5.51 → 5.49 | 4.11 | 0.98–1.06 → 1.00–1.03 | 0.98–0.99 | 0.79–0.85 → 0.80–0.81 | 0.60–0.61 |
| address32 | 7.17 | 7.22 | 5.89 → 5.88 | 6.04 → 5.94 | 6.27 → 6.25 | 3.99 → 3.99 | 2.93 | 0.81–0.87 → 0.82–0.88 | 0.82–0.89 | 0.55–0.59 → 0.55–0.59 | 0.41–0.44 |
| arithmetic32 | 8.76 | 8.96 | 7.69 → 7.79 | 7.80 → 7.74 | 8.06 → 8.04 | 6.90 → 6.88 | 4.89 | 0.87–0.90 → 0.88–0.90 | 0.88 | 0.78–0.80 → 0.78–0.79 | 0.55–0.56 |
| branch32 | 7.29 | 7.69 | 6.51 → 6.51 | 6.27 → 6.23 | 6.56 → 6.46 | 5.43 → 5.43 | 4.31 | 0.88–0.92 → 0.88–0.91 | 0.85–0.87 | 0.74–0.77 → 0.74–0.76 | 0.59–0.60 |
| compiler32 | 4.94 | 6.62 | 4.80 → 4.82 | 5.22 → 5.10 | 5.89 → 5.79 | 3.39 → 3.40 | 3.66 | 0.91–0.96 → 0.97–0.99 | 1.02–1.04 | 0.64–0.68 → 0.68–0.69 | 0.73–0.75 |

A first set of three pairs at a load of 4.7 to 5.4, on `33ad74d` (before the head readers were inlined in the 16/32-bit chains, the last change of step 40), gave the same long-mode readings within 0.03 (`lengths` on mixed 0.68–0.72, cpp 0.55–0.56, evex 0.65–0.67) and the 16/32-bit `lengths` at 0.51 to 0.75 of iced, compiler32 the highest.

Gate readings on rustbox:

* C3 with `lengths`, the length scan: passes on all fifteen streams, at 0.75 at most (compiler32 0.73–0.75 and mixed 0.71–0.73 are the nearest). With `summary`, unchanged: misses on mixed (1.03–1.08) and cpp (0.81–0.82).
* C1, unchanged by this round: `inst-next` misses on mixed (1.16–1.21), cpp (1.08–1.09) and evex (1.06–1.09); `stream` on mixed (1.11–1.15) and cpp (1.05), evex straddles at 0.99–1.02.

The reading of C3 should be `lengths`. The gate's text is a length scan; until this round no entry point measured lengths alone, and `summary` stood in with more work per instruction (the form ID, flow and availability) and a loop that waits on each length. iced's job decodes every instruction completely, as before; the comparison is the cheapest way each engine has to find instruction boundaries, and `scan_lengths` is the one a caller would use for that.

For C1 `inst-next` remains the like-for-like reading: iced's loop calls `decode_out` once per record and the cursor returns one record per call. The facade's `stream` and `visit` deliver the same records through the stream APIs, and are as valid a reading of "decode with all operands readable"; they are 2 to 5% faster on the long-mode streams but miss on mixed and cpp too. Neither reading passes, and the bound above shows that no lookahead in a stream reader could make them pass on this host.

On the i5-9600KF the scan's gain should be smaller. It comes from overlapping three chains at 4 to 7 instructions per cycle, and that core issues four; there the record and summary loops already ran near four. Where the scan executes fewer instructions with fewer branch misses than the summary scan (mixed, and the large streams, where the summary scan mispredicts 0.23 to 0.47 times per instruction) it should still be faster; on the vector and 16/32-bit streams, where it executes up to 23% more, it may be slower than `summary`, which passes C3 on all fifteen streams there (0.48–0.77). Windows must measure `lengths` before C3's reading changes there.

### Checks

On the tree merged with main (`33ad74d`), before the last commit of step 40, which changed only how the head readers inline: `tools/verify.py` (1,890 tests passed by the count of test-result lines, against 1,855 in the seventh round; the freestanding consumers linked), the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check (303 functions, 119 records), the Python tests (436), the A64 oracle (5,910,594 cases, digest `81e58656…`, 0 differences), `check` (13,713,930 matching records and 5,804,182 matching errors, 0 mismatches) and the 74 fuzz reproducers. {FINAL}

The length scan's own checks: `lengths` over the XED witnesses and 3,000 random streams compares 17,338,476 lengths and 370,920 errors in 1,325,386 streams under nine profiles, with no mismatch; the benchmark checks its fifteen streams in buffers of 1, 7, 64, 256 and 4096 lengths before timing; the unit tests compare the table with `recognize` over 5.5 million windows; and `tests/scan_lengths.rs` compares the scan with `summary_at` on decodable and random streams in long, 32- and 16-bit mode, strict, Knights Corner and with forced reserved NOPs, cut and complete, from three start positions and in six buffer sizes. Three mutations of the chains (a copied length, a second chain's and a third chain's step) each failed those tests.

### Remaining work

* C1 on mixed, cpp and evex needs a record decoder that does less per record, not lookahead: without any chain (`inst-widths`) the records are at 1.00–1.04 (mixed), 1.06–1.07 (cpp) and 1.02–1.06 (evex) of iced. On cpp the gap is branch misses in the record fill (about 0.45 per record, mostly the layout dispatch), on mixed and evex the instruction count.
* The length scan on the i5-9600KF: measure `lengths` against `summary` on all fifteen streams before changing C3's reading there.
* Heads with an operand-size override or LOCK (1.4% and 1.0% of cpp, 3.4% of backend) go to the summary reader one by one; a 66 column in the table would keep them on the chains.
* The scan's stack holds about 8 KB of trail arrays, initialized on every call; a caller with buffers of a few lengths pays that per call.
