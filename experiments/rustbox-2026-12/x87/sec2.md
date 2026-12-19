
## Long mode, WAIT and the compact view

A second round, the same evening, from `main` at `75f4f76`, which carries the first round and the tenth decode round's long-mode head (the opcode chosen by a select between two words, the VEX and EVEX leads leaving first, `SHORT_LENGTHS`, group lengths). Same host, compiler and method as above; timing on core 6, counting on core 7, load 1.9 to 4.3. The tenth round's owner measured the merged tree on cores 3 and 4 at the same time. Raw figures are the `long-*` files in [x87/](x87/).

### A 64-bit x87 stream

`floating64` is the same `vector.c` compiled by clang for x86-64 with `-mno-sse`, so that every float and double operation is an x87 escape: 779 bytes, 260 instructions, 119 of them x87 (59 D9, 24 D8, 12 each of DC, DD and DE), none with a REX prefix, beside 14 heads with an operand-size override from the 16-bit integer function and the alignment padding. [`benchmarks/x86-legacy/run.py`](../x86-legacy/run.py) writes it with the paired 16- and 32-bit streams, so `run.py --legacy-tests` of the Zydis comparison generates it too. [streams.csv](../zydis/streams.csv) pins its count and digest (`57b8638a…`), the Zydis runner takes it from the generated folder, and its gate passed on it (checks in `long-c6-zydis-checks.csv`). The packed-record benchmark lists it after `evex`, with iced's boundaries, which Varcha and yaxpeax reproduce. It joins the C1, C2 and C3 streams.

At `75f4f76` an x87 record took 41.5 ns, 1,141 instructions and 221 cycles (iced 4.70 ns, 130 instructions, 23 cycles): in long mode the plain head misses, the vector readers miss, and `other_inst` falls through the map 0F packed reader to the general reader. The summary and the length scan, 35.3 ns, took the general reader as well: the long-mode summary tries only the map 0F reader before replaying, and the long length table has no x87 entries.

### 52. x87 in the compact view and the general reader's plain path

`plain_name`, `plain_parts` and `fields` read an x87 head's form (`x87::form` of its form ID) for its name and operands, and its ModRM where its layout has none; ST(i) is a new operand slot of `plain_parts`. With them, the 16- and 32-bit x87 heads of the first round also serve the compact view (`decode`) and the general reader's plain path, and the const parameter that kept them from those readers is gone. On the x87 streams `compact` went from 10.61 to 4.45 ns (`floating16`) and 9.21 to 3.78 ns (`floating32`) in the standing; in the Zydis stage comparison, compact view plus operands now takes 27.44 and 24.76 ns against Zydis's 37.68 and 33.29 ns with visible operands (45.12 and 39.42 at the first round's end). The record, summary and length loops are byte-identical to `75f4f76` once addresses are normalized.

### 53. Long-mode x87 heads and WAIT, apart from the inline heads

`x87_record` reads an x87 escape in a complete long-mode window without an operand-size override from the first round's table, with REX: the x87 rows of `REG_FIELDS` and `LOW_FIELDS` ignore REX, as the general reader does, and FNSTSW AX with REX.B, whose fill would read R8W, misses. WAIT has a head without operands in every mode. Both are taken by the readers off the inline path: the record cursor's `other_inst`, the summary's and the compact view's `extended` readers, and the general reader's `extended` paths. The long-mode length table (`HEADS`) measures the x87 groups valid for every ModRM.rm and WAIT's byte; constant assertions check that their cache entries are misses. A test compares the record, the summary, the scanned length, the compact view (name, operands, fields, expansion, record) and the general reader's plain path with the general reader for every x87 escape and WAIT with every ModRM byte and three SIB bytes, after sixteen prefix sets including REX bytes, in all three modes under five profiles. The tests of the long-mode head and the length table compare the table with the x87 heads for the escapes.

Every inline loop of the benchmark (the record, summary and length loops of each mode and the facade's record loop) is byte-identical to `75f4f76`. As repeated 64-bit shapes, FLD m32 went from 81.9 to 6.98 ns per record and from 70.0 to 7.18 per summary (iced 4.62, `mov eax, [rbp-0x10]` 3.92), WAIT from 60.7 to 6.14 and 53.2 to 4.80, and in 16-bit mode WAIT to 5.53 and 3.74. On `floating64`, `inst-next` went from 41.46 to 5.95 ns, the summary from 35.28 to 5.36, the length scan from 35.34 to 3.97 and `compact` from 34.02 to 5.83. That still misses C1 (1.26–1.30) and C3 (0.83–0.87): each long-mode x87 record costs about 7 ns through `other_inst`, and the length scan leaves 17 of the stream's 260 heads to the summary reader, the 14 with an operand-size override, which its table does not measure in any stream, and 3 FLDZ, whose group D9 /5 has a reserved member.

### Tried and rejected in the second round

Pairs of the gate jobs (`iced`, `yaxpeax`, `inst-next`, and `stream`, `summary` and `lengths` where named), 6 pairs of 11 rounds against `75f4f76`, relative to each run's iced. Every placement of a long-mode x87 head in the inline readers passed or nearly passed C1 on `floating64` and slowed the tenth round's long-mode records:

| Change | Result |
|---|---|
| An x87 head in `recognize_full`'s exit for a cache miss, for every reader (load 2.2 to 2.3) | `floating64` C1 9.24 → 0.971 (0.933–0.987), summary 0.115, lengths 0.107. Summary 1.03 to 1.08 times as slow on the seven long-mode streams (mixed 1.077, avx 1.068, evex 1.063, backend 1.055, cpp 1.052, sse 1.049, holdout 1.032); `inst-next` backend 1.051, cpp 1.033, holdout 1.025; the facade's `stream` on compiler32 1.072, floating32 1.060, floating16 1.046 |
| The same exit for the record cursor only, behind a const parameter (load 2.0 to 2.3) | The summary loop byte-identical, but `inst-next` backend 1.030, cpp 1.042, holdout 1.036, mixed 1.014; `floating64` C1 0.993 (0.931–1.009); `stream` compiler32 1.060, floating32 1.066 |
| A test of the escape's byte beside the 0F escape's, for the record cursor only (load 2.3 to 2.5) | `inst-next` mixed 1.054, holdout 1.044, backend 1.042, cpp 1.034, avx 1.028; `floating64` C1 1.008 (0.979–1.045) |
| The x87 head in the cursor after the plain head, sharing its fill (load 1.9 to 2.2) | `inst-next` 1.05 to 1.14 on the long-mode streams (mixed 1.143, avx 1.072, cpp 1.070, sse 1.070); `floating64` C1 1.178 |
| Either exit with the head out of line, taking the cursor's closure | mixed records 140 → 174 instructions, summaries 17.9 → 27.9 cycles (`shapes`) |

The first round's two WAIT heads in the 16- and 32-bit reader were rejected for the same reason; WAIT now costs about 6 ns per record and 4 to 5 per summary from the out-of-line readers, with no change to any inline loop.

### Instructions per record

`floating64`, whole stream, `shapes`, `75f4f76` → end; iced 130.4 instructions and 23.2 cycles in both:

| Job | Instructions | Cycles | Branch misses |
|---|---:|---:|---:|
| inst-next | 1140.9 → 203.0 | 220.5 → 29.3 | 0.482 → 0.008 |
| stream | 1149.0 → 211.0 | 222.8 → 29.4 | 0.505 → 0.014 |
| summary | 962.2 → 171.4 | 185.0 → 28.2 | 0.561 → 0.036 |
| lengths | 960.8 → 113.7 | 188.6 → 20.2 | 0.550 → 0.002 |

mixed at the end, for comparison: `inst-next` 140.5 instructions and 21.4 cycles, summary 93.5 and 17.9, lengths 82.1 and 16.5, as at `75f4f76`.

### Standing

Three alternating pairs of `75f4f76` and the round's end (`86488ed`), five rounds of every job on all 18 streams, on core 6 at a load of 2.9 to 3.2. Cells as in the first standing; iced and yaxpeax from the end's binary.

| Stream | iced | yaxpeax | inst-next | stream | summary | lengths | compact | C1 inst-next | C1 stream | C2 | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.53 | 4.94 | 4.28 → 4.15 | 4.09 → 4.03 | 3.58 → 3.44 | 3.24 → 3.14 | 4.68 → 4.39 | 0.87–0.94 → 0.88–0.93 | 0.84–0.89 → 0.85–0.91 | 0.87–0.94 → 0.88–0.93 | 0.66–0.71 → 0.67–0.71 |
| backend | 11.31 | 12.83 | 10.42 → 10.10 | 10.36 → 10.12 | 6.89 → 6.67 | 4.59 → 4.44 | 8.32 → 8.15 | 0.89 → 0.88–0.89 | 0.88–0.89 → 0.89–0.90 | 0.89 → 0.88–0.89 | 0.39 → 0.39–0.40 |
| cpp | 7.14 | 8.03 | 6.59 → 6.57 | 6.64 → 6.66 | 4.95 → 4.91 | 3.95 → 3.97 | 6.14 → 6.21 | 0.92–0.93 → 0.91–0.92 | 0.93–0.94 → 0.93–0.95 | 0.92–0.93 → 0.91–0.92 | 0.55–0.56 → 0.55–0.57 |
| holdout | 11.47 | 12.99 | 9.97 → 10.06 | 10.00 → 10.14 | 6.51 → 6.51 | 4.04 → 4.04 | 7.71 → 7.67 | 0.87 → 0.88 | 0.87–0.88 → 0.88–0.89 | 0.87 → 0.88 | 0.35 → 0.35 |
| sse | 6.75 | 6.59 | 5.27 → 5.29 | 5.13 → 5.20 | 4.48 → 4.45 | 3.75 → 3.79 | 8.03 → 8.07 | 0.79 → 0.80–0.82 | 0.76–0.78 → 0.78–0.79 | 0.77–0.78 → 0.78–0.80 | 0.54–0.57 → 0.55–0.57 |
| avx | 5.94 | 7.39 | 5.09 → 5.08 | 4.93 → 4.97 | 3.66 → 3.65 | 3.86 → 3.84 | 8.79 → 8.50 | 0.84–0.88 → 0.85–0.86 | 0.82–0.85 → 0.83–0.84 | 0.84–0.88 → 0.85–0.86 | 0.64–0.67 → 0.64–0.66 |
| evex | 6.17 | 10.98 | 5.76 → 5.68 | 5.53 → 5.54 | 3.92 → 3.92 | 4.12 → 4.04 | 12.45 → 12.36 | 0.92–0.94 → 0.92 | 0.89–0.91 → 0.89–0.90 | 0.92–0.94 → 0.92 | 0.66–0.68 → 0.65–0.66 |
| floating64 | 4.70 | 5.75 | 41.46 → 5.95 | 41.66 → 5.69 | 35.28 → 5.36 | 35.34 → 3.97 | 34.02 → 5.83 | 8.76–9.34 → 1.26–1.30 | 8.82–9.46 → 1.21–1.24 | 8.76–9.34 → 1.26–1.30 | 7.47–7.98 → 0.83–0.87 |
| address16 | 5.95 | 6.60 | 4.58 → 4.63 | 4.64 → 4.67 | 3.62 → 3.64 | 2.75 → 2.71 | 4.30 → 4.29 | 0.76–0.82 → 0.77–0.78 | 0.77–0.83 → 0.78–0.79 | 0.76–0.82 → 0.77–0.78 | 0.46–0.48 → 0.45–0.46 |
| arithmetic16 | 6.75 | 7.22 | 5.34 → 5.36 | 5.30 → 5.34 | 5.05 → 5.07 | 3.54 → 3.50 | 5.15 → 5.29 | 0.79–0.80 → 0.79–0.80 | 0.78–0.80 → 0.79 | 0.79–0.80 → 0.79–0.80 | 0.52–0.53 → 0.51–0.52 |
| branch16 | 5.49 | 6.56 | 4.53 → 4.49 | 4.44 → 4.43 | 4.08 → 4.07 | 3.13 → 3.13 | 4.47 → 4.56 | 0.82 → 0.81–0.83 | 0.80 → 0.79–0.82 | 0.82 → 0.81–0.83 | 0.56–0.57 → 0.56–0.58 |
| compiler16 | 5.15 | 5.61 | 4.64 → 4.67 | 4.73 → 4.79 | 4.25 → 4.27 | 3.12 → 3.13 | 4.50 → 4.65 | 0.88–0.91 → 0.90–0.92 | 0.90–0.92 → 0.91–0.93 | 0.88–0.91 → 0.90–0.92 | 0.59–0.61 → 0.60–0.63 |
| floating16 | 4.99 | 6.16 | 4.36 → 4.38 | 4.43 → 4.49 | 3.65 → 3.64 | 2.90 → 2.88 | 10.61 → 4.45 | 0.86–0.89 → 0.88–0.90 | 0.87–0.91 → 0.90–0.91 | 0.86–0.89 → 0.88–0.90 | 0.57–0.59 → 0.58–0.60 |
| address32 | 5.49 | 5.44 | 4.34 → 4.35 | 4.25 → 4.26 | 3.06 → 3.04 | 2.17 → 2.16 | 3.96 → 4.10 | 0.80–0.87 → 0.80–0.81 | 0.78–0.85 → 0.78–0.80 | 0.79–0.87 → 0.79–0.81 | 0.39–0.43 → 0.39–0.40 |
| arithmetic32 | 6.71 | 6.61 | 5.80 → 5.78 | 5.75 → 5.73 | 5.17 → 5.16 | 3.64 → 3.68 | 5.26 → 5.32 | 0.86–0.87 → 0.87–0.88 | 0.86–0.87 → 0.86–0.87 | 0.85–0.87 → 0.86–0.87 | 0.54–0.55 → 0.55 |
| branch32 | 5.33 | 5.73 | 4.95 → 4.92 | 4.80 → 4.80 | 4.20 → 4.16 | 3.11 → 3.13 | 4.40 → 4.55 | 0.91–0.94 → 0.90–0.97 | 0.88–0.92 → 0.87–0.95 | 0.91–0.94 → 0.90–0.97 | 0.57–0.60 → 0.56–0.62 |
| compiler32 | 3.85 | 4.88 | 3.53 → 3.52 | 3.81 → 3.68 | 2.57 → 2.55 | 2.34 → 2.37 | 3.87 → 3.66 | 0.88–0.94 → 0.89–0.95 | 0.95–1.00 → 0.93–1.01 | 0.88–0.94 → 0.89–0.95 | 0.59–0.63 → 0.60–0.64 |
| floating32 | 3.87 | 5.29 | 3.56 → 3.58 | 3.90 → 4.03 | 2.58 → 2.56 | 2.50 → 2.47 | 9.21 → 3.78 | 0.90–0.95 → 0.90–0.96 | 0.98–1.05 → 1.02–1.08 | 0.90–0.95 → 0.90–0.96 | 0.63–0.67 → 0.62–0.67 |

### Gate readings on rustbox

* **C1** with `inst-next` passes on 17 of the 18 streams, every run at most 0.97 (branch32 0.90–0.97, compiler32 0.89–0.95, floating32 0.90–0.96, mixed 0.88–0.93), and misses on `floating64` (8.76–9.34 → 1.26–1.30). With the facade's `stream`: `floating32` straddles at 1.02–1.08 and `compiler32` at 0.93–1.01, as before, and `floating64` misses (1.21–1.24).
* **C2** passes on 17 streams and misses on `floating64` (1.26–1.30).
* **C3** with `lengths` passes on 17 streams at 0.71 at most (mixed 0.67–0.71, compiler32 0.60–0.64) and misses on `floating64` (7.47–7.98 → 0.83–0.87).
* **C6** on the four x87 and compiler 16/32-bit streams and `floating64`, three rotations at a load of 2.2 to 2.4 against a fresh Zydis run built by run.py from the end ([C batch](x87/long-c6-c-batch.csv), [Zydis medians](x87/long-c6-zydis-medians-1.csv)): C decoding with header and operands takes 17.52 ns on `floating64` (53.76 at `75f4f76`), 0.40–0.42 times Zydis's visible operands (41.77) and 0.33 times its full decoding (52.73), from 1.23–1.29 and 1.01–1.02; the C batch is 1.07–1.11 times the Rust packed loop (0.99–1.01 at `75f4f76`, when both took the general reader). On `floating16` and `floating32` the C rows are 0.40–0.44 and 0.32–0.34 and the batch 0.92–0.97 times the Rust loop, unchanged.
* **The other streams.** Their loops are the code of `75f4f76`; in the standing their times moved by at most 4% either way (mixed's summary 3.58 to 3.44, `floating32`'s `stream` 3.90 to 4.03), as placement alone moves them, `compact` on the x87 streams aside, and C1, C2 and C3 keep their readings.

### Checks

After step 53: `cargo test -p varcha-x86` (433 tests passed), `check` (`ok 13713930 matching-errors 5804182 mismatches 0`), the length scan's `lengths` check (`lengths 17338476 errors 370920 streams 1325386 mismatches 0`), clippy with warnings denied and `rustfmt`.

### Remaining work

* `floating64` misses C1, C2 and C3. The x87 records cost about 7 ns through `other_inst`, and in the inline heads every placement measured 3 to 5% on the long-mode records (above). The next attempt would make the escapes ordinary cache entries: their memory forms are groups by ModRM.reg whose sizes and widths `Entry` already holds (the 66 variant of the environment and state records included), so that they would take the plain head's path, `SHORT_LENGTHS` and the fill unchanged; the register forms would be told apart behind the existing test of the 90 and LEA entries (`APART`), which is off the plain path. Stack-register forms need no ModRM.rm in the form ID; the fixed forms (FLDZ, FCHS and the like) carry it, which `Entry.key` has no room for.
* The length scan's 14 operand-size heads of `floating64` go to the summary reader, as in every long-mode stream; a long-mode stream of 16-bit integer code would show the same.
* The facade's `stream` on `floating32` and `compiler32` straddles C1, as in the first round.
