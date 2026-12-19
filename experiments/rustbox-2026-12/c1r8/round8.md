
## Eighth round, 15 December 2026

rustbox again, with the seventh round's compiler and inputs, on performance core 3. The external CI runner and other owners' builds and tests kept the one-minute load between 4 and 60 during development; the final pairs ran at {LOADS}. Every timed build was non-incremental, and its binary was copied to a scratch name before timing. The round asked whether lengths measured ahead of the current instruction, instead of after it, could break the chain from one start to the next that the seventh round left as the cause of the long-mode misses: about 23 cycles per plain head, which every attempt to shorten within one record lengthened in instructions.

### Method

[`shapes`](src/bin/shapes.rs) gained a `lengths` job for `SHAPES_COUNT`. Instructions, cycles and branch misses per record come from `perf stat -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u` on core 3 over two pass counts: 10 and 40 for the large streams, which are counted whole, and 1,000 and 5,000 for the small ones. Development also timed one and two bare chains of a head reader over a repeated `ret` (cycles per step from `perf stat`), read the top-down and dispatch counters (`topdown-be-bound`, `uops_dispatched.*`, `machine_clears.*`, `ld_blocks.*`) and the disassembly; `perf record` did not sample usefully on this shared host. The standing below comes from three alternating pairs (A B, B A, A B) of the round's start (`cb78719`) and its end (`{END}`), five rounds each; cells are the median of the three runs' medians in ns per instruction and the ratios are per run.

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

{COUNTS}

On the large streams the scan executes about as many instructions as the summary scan with a third to a half of its branch misses, on mixed fewer, and on the vector and 16/32-bit streams 7 to 25% more, which it issues at 5 to 7 per cycle. `summary_at` itself did not change; its times and those of the record jobs moved within ±2% in the pairs below, except the address32 summary, 5 to 6% slower with the same code, from placement.

### 41. Bindings for the length scan

`va_x86_scan_lengths(profile, bytes, len, final_input, &cursor, lengths, capacity, &written, &needed)` writes one `uint8_t` length per instruction with the cursor, partial-result and status rules of `va_scan`: a failure after some lengths reports them and the error at once, and the first instruction whose end passes the largest position fails with `VA_OVERFLOW`. C++17 `decoder::scan_x86_lengths` fills a `std::vector<std::uint8_t>` and Python `Decoder.scan_x86_lengths(limit)` returns `bytes`. ABI 6 gains one export (303 functions, `check_rust_abi.py` and `check_native_abi.py` updated by their own parsing); the C and C++ clients check the argument and cursor rules and compare the lengths with `va_scan`, and a Python test does the same. [PARITY.md](../../bindings/PARITY.md) lists the row.

### C1: lookahead for the records

The same lookahead cannot bring the record cursor to C1 on mixed, cpp and evex. `inst-widths` decodes each record at a position taken from the saved widths, so no record waits on the one before: it is what any lookahead could reach if the lengths cost nothing. In the final pairs it is at {WIDTHS} of iced, the faster engine on these streams, against {NEXT} for `inst-next`: the records themselves, without the chain, execute about as much as iced's complete decode. `inst-scan` takes the positions from `scan_lengths` a buffer at a time and decodes the records there: {SCAN} of iced, the lengths' cost added to the records'. A reader with records instead of lengths on the speculative chains was not built: those chains' first records start inside other instructions and often need the general reader, and with lengths on the speculative chains it is `inst-scan` again. No change to the record readers was kept.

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
| `inst-scan`: records at the positions of the length scan (C1) | {SCAN} of iced on mixed, cpp and evex |

### Standing after the eighth round

Three alternating pairs of `cb78719` and `{END}`, five rounds each, on core 3 with the one-minute load at {LOADS}. iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C3 `summary` or `lengths` over iced; the ranges are per run, start → end.

{STANDING}

Gate readings on rustbox:

* C3 with `lengths`, the length scan: passes on all fifteen streams, at {C3MAX} at most ({C3WORST}). With `summary`, unchanged: misses on mixed ({C3SMIXED}) and cpp ({C3SCPP}).
* C1, unchanged by this round: `inst-next` misses on mixed ({C1MIXED}), cpp ({C1CPP}) and evex ({C1EVEX}); `stream` on mixed ({C1SMIXED}) and cpp ({C1SCPP}), evex {C1SEVEX}.

The reading of C3 should be `lengths`. The gate's text is a length scan; until this round no entry point measured lengths alone, and `summary` stood in with more work per instruction (the form ID, flow and availability) and a loop that waits on each length. iced's job decodes every instruction completely, as before; the comparison is the cheapest way each engine has to find instruction boundaries, and `scan_lengths` is the one a caller would use for that.

For C1 `inst-next` remains the like-for-like reading: iced's loop calls `decode_out` once per record and the cursor returns one record per call. The facade's `stream` and `visit` deliver the same records through the stream APIs, and are as valid a reading of "decode with all operands readable"; they are 2 to 5% faster on the long-mode streams but miss on mixed and cpp too. Neither reading passes, and the bound above shows that no lookahead in a stream reader could make them pass on this host.

On the i5-9600KF the scan's gain should be smaller. It comes from overlapping three chains at 4 to 7 instructions per cycle, and that core issues four; there the record and summary loops already ran near four. Where the scan executes fewer instructions with fewer branch misses than the summary scan (mixed, and the large streams, where the summary scan mispredicts 0.23 to 0.47 times per instruction) it should still be faster; on the vector and 16/32-bit streams, where it executes 7 to 25% more, it may be slower than `summary`, which passes C3 on all fifteen streams there (0.48–0.77). Windows must measure `lengths` before C3's reading changes there.

### Checks

{CHECKS}

### Remaining work

* C1 on mixed, cpp and evex needs a record decoder that does less per record, not lookahead: without any chain (`inst-widths`) the records are at {WIDTHS} of iced. On cpp the gap is branch misses in the record fill (about 0.45 per record, mostly the layout dispatch), on mixed and evex the instruction count.
* The length scan on the i5-9600KF: measure `lengths` against `summary` on all fifteen streams before changing C3's reading there.
* Heads with an operand-size override or LOCK (1.4% and 1.0% of cpp, 3.4% of backend) go to the summary reader one by one; a 66 column in the table would keep them on the chains.
* The scan's stack holds about 8 KB of trail arrays, initialized on every call; a caller with buffers of a few lengths pays that per call.
