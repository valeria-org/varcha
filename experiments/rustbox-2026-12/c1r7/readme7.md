
## Seventh round, 14 December 2026

rustbox again, with the sixth round's compiler, inputs and checks, on performance core 3 while another owner timed on core 5. The external CI runner and other owners' builds and tests kept the one-minute load between 13 and 47 and core 3 between 4.0 and 4.4 GHz instead of the sixth round's 5.1 GHz, so iced took 5.85 ns on mixed against 4.83. Each change was paired against its parent in three alternating pairs (A B, B A, A B) of five rounds; cells are the median of the runs' medians in ns per instruction and the ratios are per pair. Every timed build was non-incremental, and its binary was copied to a scratch name before timing.

### Method

Instructions per record come from `perf stat` over `shapes` with `SHAPES_COUNT`, as in the sixth round, branch misses from the performance core. Single records were stepped under gdb as before. Two observations decided the round:

* A vector record paid the failed plain probe, a call into `extended_inst` with six pushed registers, and a record and length returned through memory and copied: 267 instructions for a repeated VEX `vaddps` record against about 135 for a plain one, and a chain from one start to the next through two stores and their reloads.
* On this core a choice of the opcode, ModRM and SIB bytes by the REX test, the change the sixth round's notes proposed for the plain heads' chain, costs more instructions than it saves cycles: the formulations tried added 15 to 45 instructions per record from spills and register moves (see the rejected attempts). The vector heads, whose bytes sit at fixed positions, were the part of the chain that could be cut without more instructions.

### 35. Vector heads in the reader's frame

The record cursor (`decode_inst_len`) and the summary scan (`summary_at`) read the map 0F vector heads (VEX, EVEX and legacy SSE with one mandatory selector) inline after the plain probe, behind the same `vector_lead` test that `extended_inst` applied, so a vector record is packed in registers in the caller's frame and its length reaches the cursor without a store and a reload. The out-of-line readers drop their now unreachable map 0F stage. Without the lead test, 66-led plain heads, alignment padding and LOCK heads went through the inline vector reader before the out-of-line ones and cost 3 to 33 instructions more.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 139.8 → 135.4 | 87.2 → 87.6 | 7.00 → 6.94 | 6.20 → 6.22 |
| backend (6,000 bytes) | 149.8 → 144.5 | 92.6 → 91.0 | 14.64 → 14.64 | 9.39 → 9.27 |
| cpp (6,000 bytes) | 149.9 → 145.8 | 92.2 → 92.4 | 10.03 → 9.96 | 7.68 → 7.64 |
| holdout (6,000 bytes) | 142.0 → 137.9 | 88.1 → 88.3 | 14.51 → 14.57 | 9.13 → 9.00 |
| sse | 188.0 → 171.6 | 116.8 → 102.4 | 8.43 → 7.86 | 7.14 → 6.82 |
| avx | 226.3 → 198.4 | 146.8 → 117.2 | 9.06 → 7.83 | 7.20 → 6.44 |
| evex | 243.0 → 213.8 | 159.2 → 133.4 | 9.71 → 8.73 | 8.01 → 7.16 |

A repeated VEX `vaddps` went from 267 to 201 instructions per record and from 188 to 126 per summary, an EVEX one from 334 to 261 and 236 to 175, `F3 0F 58` from 246 to 186 and 172 to 107. The 16- and 32-bit streams moved by at most 0.3 instructions. On the i5-9600KF the second round's first version, which returned vector records from a function called in this branch, slowed the plain heads by 1.2 to 4.3 ns, and the fifth round records that inlining the vector heads slowed the scalar streams in rounds 2 and 3; here the scalar streams' records execute 4 to 5 instructions fewer and their times moved within ±1%.

### 36. Maps 0F38 and 0F3A inline as well

The same two readers also try the map 0F38 and 0F3A heads and the supplemental map 0F forms of `maps` inline. `extended_inst` had no stage left and is gone: `decode_inst_len` calls `other_inst` directly, and `long_summary` no longer retries any vector head. A repeated VEX `vbroadcastss` (map 0F38) went from 279 to 192 instructions per record, `66 41 0F 6E` from 312 to 224, and the slow paths lost the stage they retried: a LOCK head 366 → 333, `66 90` 227 → 196, `66 0F 1F 44 00 00` 204 → 173.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 135.3 → 134.5 | 87.4 → 85.7 | 6.94 → 6.99 | 6.21 → 6.20 |
| backend (6,000 bytes) | 144.5 → 142.0 | 91.0 → 89.1 | 14.70 → 14.72 | 9.27 → 9.35 |
| cpp (6,000 bytes) | 145.8 → 143.8 | 92.4 → 90.6 | 10.00 → 10.08 | 7.63 → 7.61 |
| holdout (6,000 bytes) | 137.9 → 136.8 | 88.3 → 86.6 | 14.60 → 14.55 | 9.02 → 9.06 |
| sse | 171.6 → 165.2 | 102.3 → 97.5 | 7.86 → 7.68 | 6.82 → 6.61 |
| avx | 198.5 → 193.8 | 117.1 → 109.1 | 7.84 → 7.85 | 6.45 → 6.27 |
| evex | 213.8 → 207.9 | 133.6 → 124.3 | 8.68 → 8.68 | 7.18 → 6.97 |

The scalar streams moved within ±1% with 0.8 to 2.5 fewer instructions.

### 37. The imm8 of a map 0F head from its opcode byte

A VEX or EVEX head's length waited on its descriptor, whose index takes the opcode byte, the group from pp or the EVEX rules, and the vector size, for one bit: whether the form has an imm8. That bit is the same in every descriptor of an opcode byte, which a constant table built from the descriptors asserts (`IMMEDIATES`), so the length now takes it from that table by the opcode byte, read at a fixed position. The descriptor is still read for the form and its validity, off the chain. A repeated EVEX `vaddps` went from 6.60 to 5.03 ns per summary and from 7.64 to 7.12 per record, a VEX one from 4.86 to 4.46 per summary.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| sse | 165.2 → 165.2 | 97.6 → 97.3 | 7.69 → 7.69 | 6.61 → 6.53 |
| avx | 193.8 → 192.5 | 109.1 → 108.4 | 7.83 → 7.77 | 6.27 → 5.94 |
| evex | 208.0 → 206.9 | 124.3 → 123.3 | 8.67 → 8.51 | 6.97 → 6.40 |

The other streams' counts moved by at most 0.1 and their times within ±1%.

### 38. The imm8 of a map 0F38, 0F3A or supplemental head early

The same for `maps`: there the descriptor takes two dependent loads. Constant assertions over the tables check that every map 0F3A form has an imm8 and no map 0F38 form has one, and that the supplemental forms share the bit per opcode byte, so the length takes it from the map or from a 256-byte table (`SUPPLEMENTAL_IMMEDIATES`). A repeated VEX `vmovd` went from 7.45 to 5.59 ns per record and 6.58 to 4.12 per summary, `vbroadcastss` from 7.03 to 5.05 and 6.28 to 4.53.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 134.4 → 134.5 | 85.7 → 86.7 | 6.99 → 7.01 | 6.24 → 6.24 |
| backend (6,000 bytes) | 142.0 → 141.9 | 89.1 → 89.9 | 14.53 → 14.76 | 9.26 → 9.25 |
| cpp (6,000 bytes) | 143.8 → 143.8 | 90.6 → 91.4 | 10.04 → 10.13 | 7.63 → 7.58 |
| holdout (6,000 bytes) | 136.8 → 136.7 | 86.6 → 87.5 | 14.42 → 14.63 | 9.05 → 9.06 |
| sse | 165.1 → 164.1 | 97.4 → 97.4 | 7.68 → 7.51 | 6.57 → 6.42 |
| avx | 192.6 → 188.6 | 108.5 → 109.8 | 7.79 → 7.53 | 5.96 → 5.74 |
| evex | 206.8 → 204.8 | 123.2 → 122.6 | 8.52 → 8.38 | 6.40 → 6.16 |

The scalar streams' summaries execute 0.8 to 1.3 instructions more, two stores and a reload in the scan loop's plain path from a different register assignment, with times within ±0.7%. Their records measured 0.9 to 1.6% slower in this pairing with the same instruction counts; two shorter runs before it gave 0.5 to 1% faster and 1 to 2% slower. The step is kept for the vector streams.

### The facade's record cursors

With the vector heads inline, `CompactStream::try_record` and `visit_records`, both `#[inline]`, outgrew the inliner's threshold: the facade's record loop called the cursor and received each record through memory (the `stream` job 6.6 → 14.2 ns on mixed and 3 to 8 ns slower on every stream) and the visitor lost its constant arguments (7 to 32% slower). Both are now `#[inline(always)]`, as `record_at` and `decode_inst_next` already were. `try_summary` still inlines. In the final pairing `stream` is 3% slower on backend, cpp and holdout, 5 to 10% slower on arithmetic16, branch16, compiler16, arithmetic32 and branch32, and 8 to 14% faster on compiler32 and the vector streams: that job keeps one loop for all modes, whose register assignment the long-mode vector code now shares.

### Tried and rejected in the seventh round

| Change | Result |
|---|---|
| The opcode, ModRM and SIB chosen by the REX test between bytes of one 8-byte word, with the length from a 512-entry table of tails and ModRM bits, the group member selected without a branch and one combined test for every case left to the other readers | Summaries 87 → 124 and records 140 → 185 instructions per record on mixed from spills; mixed records 2% and summaries 1% slower and the vector streams 2 to 11% slower, but backend summaries 10% and cpp 7.5% faster with 0.16 instead of 0.24 branch misses per summary on cpp |
| The same byte choice in the existing reader only, in registers | 80 → 95 instructions per summary of `48 89 C3`, 4.40 → 4.88 ns; LLVM kept the REX test in memory and computed the SIB test without a branch |
| The length tested against 15 before the other tests, so that it is computed before them | The length came first, but its table byte and the REX test were spilled and reloaded on the chain |
| The plain long-mode head out of line, returning its length and fields in two registers | Six pushed registers per call and the length's adds serialized; mixed `summary` 4.86 → 6.75 ns |
| A group head's length from its first entry, which holds the tails its members share (TEST of F6 and F7 from a separate table behind a cold branch), as a select, a branch or a separate path per kind of head | Group heads 6.06 → 4.77 ns per summary and 6.45 → 5.10 per record (`48 83 C4 08`), but 2 to 8 more instructions per record on the base tree and 11 to 12 more on top of step 36, from register moves around the group branch; plain heads 0.3 ns slower |

### Instructions per record

Executed instructions per record over one pass, `perf stat`, at the start of the round (`ce4c498`) and at its end. The large streams are counted whole and by their first 6,000 bytes, as before.

| Stream | inst-next | summary |
|---|---:|---:|
| mixed | 139.8 → 134.5 | 87.2 → 86.7 |
| backend | 144.0 → 138.2 | 88.7 → 87.8 |
| backend, 6,000 bytes | 149.8 → 141.9 | 92.6 → 89.9 |
| cpp | 142.3 → 136.6 | 87.4 → 86.5 |
| cpp, 6,000 bytes | 149.9 → 143.8 | 92.2 → 91.5 |
| holdout | 144.3 → 138.8 | 88.0 → 87.5 |
| holdout, 6,000 bytes | 142.0 → 136.7 | 88.2 → 87.5 |
| sse | 188.0 → 164.2 | 116.6 → 97.5 |
| avx | 226.3 → 188.5 | 146.9 → 109.8 |
| evex | 243.1 → 204.7 | 159.1 → 122.7 |

The 16- and 32-bit records execute 0.02 to 0.8 instructions fewer (their slow path no longer passes through `extended_inst`) and their summaries moved by at most 0.08. Branch misses per record on the whole streams, performance core: backend 1.061 → 1.064, cpp 0.452 → 0.449, holdout 1.048 → 1.054 for the records, and backend 0.486 → 0.485, cpp 0.248 → 0.266, holdout 0.466 → 0.454 for the summaries.

### Standing after the seventh round

Three alternating pairs of the round's starting tree (`ce4c498`) and the final tree (`08a3e7b`, merged with main at `416816f`; the later merge of the E1 renames left every count below within 0.4 instructions per record), five rounds each, on core 3 with the one-minute load between 32 and 37. Each cell is the median of the three runs' medians in ns per instruction. iced and yaxpeax are from the final binary. The gate columns give the range of the three per-run ratios before and after: C1 is `inst-next` over the faster of iced and yaxpeax, C2 `inst-next` over iced, C3 `summary` over iced.

| Stream | iced | yaxpeax | inst-next | summary | compact | inst | full | iced+ops | inst+access | inst+kinds | stream | C1 | C2 | C3 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 5.85 | 6.45 | 7.00 → 7.01 | 6.20 → 6.25 | 6.34 → 6.34 | 8.27 → 8.32 | 80.31 → 79.70 | 6.67 | 10.56 → 10.56 | 8.99 → 8.91 | 6.71 → 6.77 | 1.12–1.22 → 1.20–1.22 | 1.12–1.22 → 1.20–1.22 | 0.99–1.08 → 1.07–1.09 |
| backend | 14.98 | 16.90 | 14.63 → 14.79 | 9.37 → 9.21 | 10.38 → 10.34 | 15.47 → 15.42 | 88.12 → 87.31 | 15.77 | 19.36 → 19.63 | 17.13 → 16.77 | 14.40 → 14.82 | 0.98–0.99 → 0.98–0.99 | 0.98–0.99 → 0.98–0.99 | 0.63 → 0.61–0.62 |
| cpp | 9.33 | 10.46 | 10.02 → 10.10 | 7.66 → 7.57 | 8.35 → 8.32 | 11.03 → 11.03 | 83.56 → 82.82 | 10.37 | 14.17 → 14.44 | 12.29 → 12.09 | 9.77 → 10.04 | 1.07–1.08 → 1.08–1.09 | 1.07–1.08 → 1.08–1.09 | 0.82–0.83 → 0.81 |
| holdout | 15.25 | 16.96 | 14.47 → 14.65 | 9.14 → 9.01 | 9.58 → 9.46 | 15.34 → 15.29 | 87.51 → 86.82 | 15.92 | 19.28 → 19.47 | 16.99 → 16.69 | 14.26 → 14.71 | 0.93–0.97 → 0.93–0.98 | 0.93–0.97 → 0.93–0.98 | 0.59–0.61 → 0.57–0.60 |
| sse | 8.79 | 8.60 | 8.41 → 7.52 | 7.13 → 6.43 | 10.60 → 10.22 | 9.36 → 8.78 | 93.80 → 93.20 | 9.47 | 12.49 → 12.19 | 10.94 → 10.26 | 8.07 → 7.32 | 0.97 → 0.86–0.88 | 0.94–0.95 → 0.85–0.86 | 0.80–0.82 → 0.73 |
| avx | 7.66 | 9.59 | 9.06 → 7.62 | 7.21 → 5.75 | 11.74 → 11.64 | 9.49 → 8.76 | 105.19 → 104.42 | 9.38 | 13.71 → 13.05 | 11.53 → 10.57 | 8.80 → 7.54 | 1.15–1.20 → 0.99–1.00 | 1.15–1.20 → 0.99–1.00 | 0.91–0.97 → 0.75 |
| evex | 7.98 | 14.42 | 9.73 → 8.61 | 8.03 → 6.20 | 16.89 → 16.39 | 10.31 → 9.64 | 110.85 → 110.55 | 9.58 | 14.38 → 13.85 | 12.13 → 11.38 | 9.45 → 8.24 | 1.19–1.23 → 1.07–1.09 | 1.19–1.23 → 1.07–1.09 | 0.98–1.01 → 0.77–0.78 |
| address16 | 7.43 | 8.66 | 6.42 → 6.40 | 4.64 → 4.64 | 5.61 → 5.60 | 8.10 → 7.99 | 96.31 → 94.86 | 11.33 | 12.25 → 12.37 | 9.68 → 9.77 | 6.61 → 6.69 | 0.81–0.87 → 0.86–0.87 | 0.81–0.87 → 0.86–0.87 | 0.59–0.63 → 0.62–0.63 |
| arithmetic16 | 8.77 | 9.56 | 7.65 → 7.63 | 6.70 → 6.76 | 7.02 → 7.06 | 9.90 → 9.59 | 96.56 → 94.90 | 10.81 | 12.92 → 13.13 | 10.48 → 10.63 | 7.33 → 7.97 | 0.85–0.86 → 0.87 | 0.85–0.86 → 0.87 | 0.74–0.76 → 0.77 |
| branch16 | 7.14 | 8.56 | 6.20 → 6.20 | 5.29 → 5.28 | 6.29 → 5.98 | 8.46 → 8.06 | 91.54 → 90.29 | 7.25 | 9.02 → 9.40 | 7.74 → 7.86 | 6.19 → 6.66 | 0.85–0.88 → 0.86–0.90 | 0.85–0.88 → 0.86–0.90 | 0.73–0.75 → 0.74–0.77 |
| compiler16 | 6.76 | 7.54 | 6.73 → 6.73 | 5.45 → 5.39 | 6.34 → 6.10 | 9.19 → 8.76 | 93.07 → 91.37 | 8.17 | 11.33 → 11.46 | 9.47 → 9.52 | 6.55 → 7.18 | 0.98–1.01 → 0.98–1.03 | 0.98–1.01 → 0.98–1.03 | 0.79–0.82 → 0.79–0.82 |
| address32 | 6.72 | 7.14 | 5.89 → 5.87 | 4.20 → 3.98 | 5.51 → 5.27 | 8.21 → 7.55 | 96.65 → 94.86 | 10.60 | 11.68 → 11.70 | 9.10 → 9.07 | 6.21 → 6.15 | 0.83–0.88 → 0.87–0.88 | 0.81–0.88 → 0.87–0.88 | 0.58–0.63 → 0.59 |
| arithmetic32 | 8.65 | 8.92 | 7.71 → 7.71 | 6.91 → 6.88 | 6.95 → 6.96 | 10.00 → 9.65 | 95.89 → 94.28 | 10.86 | 13.12 → 13.50 | 10.71 → 10.83 | 7.62 → 7.98 | 0.87–0.90 → 0.89 | 0.87–0.90 → 0.89 | 0.79–0.81 → 0.79–0.80 |
| branch32 | 7.14 | 7.67 | 6.50 → 6.49 | 5.39 → 5.42 | 6.28 → 5.94 | 8.42 → 8.11 | 91.57 → 90.29 | 7.31 | 9.10 → 9.47 | 7.84 → 7.96 | 6.20 → 6.54 | 0.88–0.91 → 0.90–0.92 | 0.88–0.91 → 0.90–0.92 | 0.73–0.76 → 0.75–0.76 |
| compiler32 | 4.93 | 6.56 | 4.84 → 4.81 | 3.44 → 3.38 | 5.19 → 5.11 | 6.86 → 6.44 | 90.75 → 89.21 | 6.16 | 8.84 → 8.87 | 7.32 → 7.37 | 5.89 → 5.39 | 0.93–0.98 → 0.91–0.98 | 0.93–0.98 → 0.91–0.98 | 0.66–0.70 → 0.64–0.69 |

The host ran at 4.0 to 4.4 GHz against 5.1 in the sixth round, and every engine took 20 to 25% longer than then. In this pairing the starting tree measured C1 on mixed at 1.19 to 1.22 in two pairs (1.12 in a third whose iced run was 7% faster) and C3 at 1.07 to 1.08; the final tree's mixed records and summaries are within 0.8% of the starting tree's.

Gate readings on rustbox:

* C1 passes on eleven streams: backend (0.98–0.99), holdout (0.93–0.98), sse (0.86–0.88, from 0.97), avx (0.99–1.00, from 1.15–1.20) and seven of the eight 16- and 32-bit streams (0.86 to 0.98); compiler16 straddles at 0.98–1.03, as in the sixth round's second set. It misses on mixed (1.20–1.22, unchanged), cpp (1.08–1.09, from 1.07–1.08) and evex (1.07–1.09, from 1.19–1.23).
* C2 passes on every stream; mixed (1.20–1.22) is the nearest.
* C3 passes on thirteen streams: backend, holdout, sse (0.73, from 0.80–0.82), avx (0.75, from 0.91–0.97), evex (0.77–0.78, from 0.98–1.01) and the 16/32-bit streams, though compiler16 (0.79–0.82) and arithmetic32 (0.79–0.80) sit at the limit. It misses on mixed (1.07–1.09) and cpp (0.81, from 0.82–0.83).

On the i5-9600KF the record loops ran near four instructions per cycle, so they should follow the counts above: records 4% fewer instructions on mixed and the large streams and 13 to 17% on the vector streams, summaries about 1% fewer on the scalar streams and 16 to 25% on the vector streams. Steps 35 and 36 reverse the second and third rounds' placement of the vector heads out of the record loop, which on that host slowed the scalar streams; that host must re-measure them. The fifth round's misses there were mixed (1.06), cpp, avx and compiler32 (1.03), arithmetic32 (1.04) and evex (1.10).

Code size: the long-mode `inst-next` loop grows from 5,622 to 11,511 bytes and the long-mode `summary` loop from 893 to 4,425; the 16/32-bit loops are unchanged. `extended_inst` (7,529 bytes) is gone, `long_brief` shrinks from 5,550 to 1,232 bytes and `other_inst` stays at 17,721. The benchmark binary's `.rodata` grows by 36.7 KB, most likely the constant vector tables, which code inlined into another crate addresses as its own copy (see the comment on `index::CACHE`); the two imm8 tables add 512 bytes. `x86::Inst` stays at 48 bytes.

The checks all pass on the tree merged with main at `04a192a` (`23a8add`), with the E1 renames: `check` (13,713,930 matching records and 5,804,182 matching errors, 0 mismatches, as on `ce4c498`), `tools/verify.py` (1,855 tests passed, the freestanding consumers linked), the tests without default features for the five core crates (649), clippy and rustdoc with warnings denied, `cargo fmt --check`, the release walks `effects_ledger`, `form_identity` and `x86_assembly_ledger`, the C and C++ clients (507 parity rows, 512 profile bit positions), the ABI 6 layout check, the Python tests (434), the A64 oracle (5,910,594 cases, digest `81e58656…` after the E1 rename, 0 differences; before the merge `3630bebc…`, 0 differences) and the 74 fuzz reproducers.

### Remaining work

* mixed and cpp miss both gates. Their records and summaries are plain long-mode heads, which wait on the chain from one start to the next (about 23 cycles for `48 89 C3`) and execute about as many instructions as iced's complete decode; both the chain and the count have to fall, and every attempt in this round to shorten the chain of the plain heads added more instructions than it saved cycles. A group head (10 to 18% of these streams) waits on its member's entry, about 1.5 ns per record.
* evex misses C1 at 1.07–1.09: its EVEX records are now at iced's speed, and the remaining gap is the plain heads, as on mixed.
* The `stream` job, one loop for all modes, is up to 10% slower on the 16-bit streams since the vector heads share its register assignment.
* The vector tables are probably copied into each crate that inlines the cursor; a `static` would avoid the copy but, per the comment on `index::CACHE`, costs an import slot in other crates.
