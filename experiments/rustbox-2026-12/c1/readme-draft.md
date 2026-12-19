
## Sixth round

rustbox, the host of the [14 December baseline](#rustbox-14-december-2026): rustc 1.100.1, one codegen unit, `CARGO_INCREMENTAL=0`, the same inputs. Every timing ran at nice −20 pinned to performance core 5 while other owners timed on cores 6 and 7 and built and tested on the efficiency cores, and the external CI runner kept the one-minute load between 4 and 50. Each change was paired against its parent in three alternating pairs of five rounds; cells are the median of the runs' medians in ns per instruction. The host's clock moved with the load during the round: iced took 4.5 to 6.1 ns on mixed between sessions, so only figures from the same pairing are compared.

### Method

[`shapes`](src/bin/shapes.rs) takes `SHAPES_COUNT=JOB[:PASSES]`, which runs only `inst-next`, `summary` or `iced` on its arguments PASSES times. `perf stat -e instructions:u` over two pass counts, divided by the extra passes and the records, gives executed instructions per record, as `cdb wt` did on Windows:

```sh
SHAPES_COUNT=inst-next:40 perf stat -x, -e cpu_atom/instructions/u taskset -c 13 target/bench-ni/release/shapes 64 @target/inputs/mixed.bin
```

Retired instructions are architectural, so the counts ran on the efficiency cores while core 5 timed; they match the performance core's within 0.1 per record. Branch misses are the performance core's (`cpu_core/branch-misses/u`). The large streams are counted whole and, as in the fifth round, by their first 6,000 bytes. A path is single-stepped under gdb, the counterpart of `t` in `cdb`, and llvm-mca 21 with its Skylake and Arrow Lake models gives the traced path's critical sequence.

On this core the loops wait on the chain from one instruction's start to the next rather than on issue width. At the start of the round `summary-widths`, which advances by the saved widths, took 3.51 ns on mixed against 6.34 for `summary`, and `inst-widths` 5.89 against 6.97 for `inst-next`; on the i5-9600KF the width-driven jobs were within 0.7 ns of the cursor jobs (step 4). On mixed, `inst-next` executed 144 instructions per record at 4.6 per cycle, `summary` 88 at 3.1 and iced about 130 at 5.0. A repeated `ret` took 5.1 ns per summary, about 23 cycles. The chain of a plain long-mode head is the first byte, the REX test, the opcode read at the position that test gives, the cache entry, its layout and width, and the length. On this host a cycle off that chain is worth several instructions; on the i5-9600KF, where the record loops run near four instructions per cycle, the instruction count decides. Each kept change below removes instructions as well.

### 32. Alignment NOPs inline, 66 leads past the vector heads, lockable bits

An alignment NOP took 390 to 445 instructions per record and a LOCK head 464, against 140 to 175 for a plain record: the plain probe failed, `extended_inst` tried the map 0F and the 0F38/0F3A heads, `other_inst` tried the 66 reader, and `special_with` read the 66 head a second time before the alignment reader. NOPs are 1.5% of cpp and 3.6 to 3.9% of the vector streams, LOCK heads 1% of cpp.

* `0F 1F /0` joins the plain cache as a group of one form, so the unprefixed NOP takes the inline readers in every mode. It is the first group, so the test that finds a miss in the group branch also finds it, and only then reads the profile's reserved-NOP flag; the 16/32-bit reader leaves 0F under that flag to the general reader, as it does under `HISTORICAL`.
* A complete long-mode window that starts with 66 and cannot start a vector head (66 before neither 0F nor a REX byte and 0F, or 66 0F 1F) skips the vector heads. The out-of-line readers send 66 66, 66 2E, 66 0F and 2E leads to a window version of the alignment reader and other 66 leads to the 66 reader.
* LOCK heads test a lockable bit per opcode and group instead of building the recipe and comparing its name.

A test compares the lockable bits with the recipes, and the prefixed-heads test of step 15 gained REX, 66 REX, 66 2E and longer 66 runs before `0F 1F`.

| Shape | inst-next before → after | summary before → after |
|---|---:|---:|
| `0F 1F 44 00 00` | 402 → 167 | 353 → 101 |
| `66 0F 1F 44 00 00` | 444 → 198 | 394 → 135 |
| `66 66 2E 0F 1F 84 00 00 00 00 00` | 419 → 208 | 369 → 145 |
| `66 90` | 256 → 220 | 204 → 169 |
| `F0 FF 4F 08` | 464 → 416 | 428 → 375 |

Instructions per record and time, paired with the parent:

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 144.2 → 144.0 | 88.2 → 88.2 | 5.88 → 5.87 | 5.34 → 5.34 |
| backend (6,000 bytes) | 156.1 → 154.3 | 95.1 → 93.3 | 11.73 → 11.78 | 7.77 → 7.81 |
| cpp (6,000 bytes) | 157.7 → 156.0 | 94.9 → 93.1 | 8.37 → 8.24 | 6.64 → 6.53 |
| holdout (6,000 bytes) | 147.1 → 146.6 | 89.5 → 89.1 | 11.58 → 11.66 | 7.57 → 7.65 |
| sse | 198.4 → 190.9 | 125.2 → 117.1 | 7.11 → 6.88 | 6.07 → 5.80 |
| avx | 236.6 → 228.7 | 156.5 → 147.8 | 7.37 → 7.31 | 6.18 → 5.86 |
| evex | 253.0 → 245.6 | 168.1 → 160.1 | 7.91 → 7.81 | 6.94 → 6.55 |

The 16/32-bit streams moved by at most 0.15 instructions and 1.2% in time. A map 0F EVEX record executes 5 instructions more (330 → 335) from the 66 test ahead of the vector heads; a VEX record is unchanged.

### 33. The opcode position from the REX test itself

The plain long-mode reader placed the opcode after a REX byte by testing the selected REX value, `rex != 0`, which waits on the select: `cmovne`, `test`, `setne`. It now adds the result of the REX test, `sete` on the compare that selects the REX byte. That is two operations fewer on the chain and one instruction fewer, and the compiler spills less across the record fill.

| Stream | inst-next instructions | summary instructions | inst-next ns | summary ns |
|---|---:|---:|---:|---:|
| mixed | 144.1 → 139.9 | 88.2 → 87.3 | 5.88 → 5.50 | 5.36 → 4.86 |
| backend (6,000 bytes) | 154.3 → 149.8 | 93.3 → 92.6 | 11.81 → 11.42 | 7.80 → 7.28 |
| cpp (6,000 bytes) | 156.0 → 151.1 | 93.1 → 92.2 | 8.24 → 7.84 | 6.55 → 6.02 |
| holdout (6,000 bytes) | 146.6 → 141.9 | 89.1 → 88.1 | 11.67 → 11.30 | 7.66 → 7.10 |
| sse | 190.9 → 187.8 | 117.2 → 116.6 | 6.83 → 6.54 | 5.79 → 5.58 |
| avx | 228.6 → 226.3 | 147.8 → 146.9 | 7.22 → 7.18 | 5.86 → 5.62 |
| evex | 245.6 → 243.0 | 160.1 → 159.2 | 7.78 → 7.60 | 6.55 → 6.24 |

The 16/32-bit code is unchanged and its counts moved by at most 0.15. By llvm-mca the summary path of `48 89 c3` shortens from 29.7 to 26.6 cycles on Arrow Lake and from 28.0 to 27.0 on Skylake. On the i5-9600KF the record loops should gain about the instruction difference, 2 to 3%.

### 34. LOCK heads in the record reader's frame

With a complete window after F0, `other_inst` reads the LOCK head inline instead of calling `special_with`, which keeps its padded copy for shorter inputs and calls the same window reader. `F0 FF 4F 08` goes from 409 to 363 instructions and the whole cpp stream from 142.8 to 142.3; the other streams are unchanged. Paired with step 33 the streams moved within −0.1 to +0.8%, the summaries of backend and holdout, whose code did not change, by +0.8%.

### Tried and rejected in the sixth round

| Change | Result |
|---|---|
| The opcode, ModRM and SIB chosen between two bytes read at fixed positions (`select_unpredictable`), instead of read at the position the REX test gives | 101 instead of 88 instructions per summary and 153 instead of 144 per record on mixed. mixed `summary` 6.83 → 7.20 ns and `inst-next` 7.50 → 7.29, backend `inst-next` 6% faster, avx 3% slower. Without `select_unpredictable` the compiler turned the choice into a branch on REX (next row) |
| A branch on REX: the compiler's conversion of the same choices | mixed `inst-next` 7.54 → 6.73 and `summary` 6.87 → 6.06 ns, but backend `summary` 9.92 → 11.05: on the large streams the REX branch mispredicts. 10 more instructions per summary |
| One copy of the long-mode reader per REX state, with constant positions | Summaries 1.5 to 2.9 instructions fewer, records 11 more from spills where the copies meet before the fill. mixed `summary` −8%, backend and holdout `summary` +6 to +10% and their records +10% |
| The four bytes from the opcode as one word chosen by the REX test | The compiler chose the address instead and loaded from it: 94 instructions per summary of `48 89 c3` against 81 |
| The address length computed before the group lookup | 1.2 to 5 more instructions per record on the long-mode and vector streams; the ModRM byte was still spilled |
| The operand-size variant computed before the opcode read | Instruction counts within 0.2, times within ±0.6% |
| The length from the group's first entry, which holds the tails its members share (F6 and F7 /2 to /7 drop the TEST immediate), so that the next instruction does not wait on the member's entry | 6.4 more instructions per record and 2.2 per summary on mixed from spills |
| The 66 skip of step 32 in the inline cursor rather than in `extended_inst` | 66 heads 30 instructions cheaper, but mixed +1.3 and holdout +0.8 instructions per record: the inline loop's registers were allocated differently |
| One call site that selects `other_inst` or `extended_inst` by function | 66 heads 27 instructions cheaper, streams within ±1.4 instructions; cpp +0.8%, sse +1.1%, avx −0.8%, evex −0.5%, summaries +0.8 to +1.3% from placement |
| The 66 skip after the map 0F vector heads | VEX records 10 and EVEX records 5 instructions cheaper, 66 heads 19 to 42 dearer; vector streams −0.7 to −1.6 and large streams +0.2 to +0.5 instructions per record; times within ±0.7% |
