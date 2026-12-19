
## A lead 66 at the vector exit, and the tables' copies

A fourth round from `main` at `9e19e18`, time-boxed to two hours, with the same host, compiler and method; timing on core 6, counting on core 7, load 0.7 to 3.4. Every timed binary was built inside `varcha-ws` by rustc 1.100.1. Raw figures are the `lead-*` files in [x87/](x87/). The round tried to take `floating64`'s 14 heads with a lead 66 off the out-of-line path without a new test, and checked which of the tables these rounds touched are copied into each crate that inlines them.

### 7. A lead 66 leaves at the vector exit

`LEADS` maps 66 to `VECTOR`, the value of the VEX and EVEX leads, so that a lead 66 leaves the long-mode plain head at the exit those leads already take, before the head reads its words, instead of reading as an opcode whose cache entry is a miss. The exit's body is unchanged and so are the readers after it: a 66 head still goes to `other_inst` or the vector heads. No loop's code changes; the record, summary and length loops are byte-identical to `9e19e18`. As repeated shapes, `66 89 0c 47` takes 7.84 instead of 8.20 ns per record, `66 45 03 14 4f` 7.24 instead of 7.88, the alignment padding `66 2e 0f 1f 84 ..` 6.23 instead of 6.46 and the SSE record `66 0f 58 c1` 5.38 instead of 5.93. Per record on the large streams, `inst-next` executes slightly fewer instructions and mispredicts less: backend 145.3 → 144.5 instructions, 52.6 → 52.1 cycles and 1.054 → 1.038 mispredictions, cpp 143.1 → 142.8, 33.8 → 33.6 and 0.409 → 0.403, holdout 145.4 → 144.9, 51.9 → 51.4 and 1.031 → 1.015.

Eight pairs against `9e19e18` (load 2.3 to 2.4). Relative to each run's iced, which ran in its slow mode in more of the A runs: `inst-next` mixed 1.006, backend 1.019, cpp 1.007, holdout 1.005, sse 0.985, avx 0.996, evex 0.995, `floating64` 0.978 and C1 1.015 → 0.997 (0.956–1.027). In time, B against A, per pair: `inst-next` mixed 0.999, backend 0.993, cpp 0.998, holdout 0.994, sse 0.986, avx 0.992, evex 0.996, `floating64` 0.990, the 16/32-bit streams 0.993 to 1.002; summaries 0.980 to 1.002.

### Tried and rejected: the operand-size head behind the exit

Behind the exit, a second test (`b0 == 0x66` and no vector lead) sent the head to an out-of-line operand-size head (`plain66` or `alignment_full`), whose result the plain head then passed to its caller's closure like a plain head, so that the record fill took it. A repeated `66 89 0c 47` took 6.30 ns per record instead of 8.20, `66 45 03 14 4f` 6.09 instead of 7.88, alignment padding 4.95 instead of 6.46. But the second call of the closure in the head changed every long-mode loop: mixed records executed 150.3 instead of 140.6 instructions, cpp 154.3 instead of 143.1, at about the same cycles in `shapes`, and in eight pairs against `9e19e18` (load 3.3 to 3.4), relative to iced, `inst-next` mixed 1.147, cpp 1.096, sse 1.079, evex 1.077, holdout 1.059, backend 1.051, avx 1.049 and `floating64` 1.072; summaries 1.06 to 1.22. Rejected, as were the earlier rounds' inline placements: in this head a second exit with its own call of the closure costs the plain path, wherever it sits.

The fixed-register x87 forms (FLDZ and the like) by a ModRM.rm term from the entry, the optional idea, were not built: the 66 path did not hold, and at three FLDZ in 260 records the term would gain `floating64` about 0.8% against two to four operations and a validity test on every plain record.

### The tables' copies

A `const` table is promoted into each crate whose code inlines a reader of it, as `SHORT_LENGTHS` was. Of the tables these rounds touched, the plain cache `CACHE` (16 KB since the third round), the legacy readers' widths `WIDTHS` (4 KB), the x87 heads `X87_HEADS` (8 KB) and the ninth round's `REG_FIELDS` and `LOW_FIELDS` (4 KB each) are copied; the long-mode length table `HEADS` and `ADDRESS_SIB` are read only by the out-of-line length scan and have one copy. Three variants made statics of them, each measured with `tools/footprint.py`, the freestanding consumer (`cargo build --release --target … --manifest-path consumers/freestanding/Cargo.toml`, without `verify.py`'s environment, so its sizes differ from that report's) and eight pairs against step 7:

| Statics | x86 decode probe | x86 with format | x86, every feature | Both families | Freestanding x86_64 | Freestanding aarch64 | Speed against step 7 |
|---|---:|---:|---:|---:|---:|---:|---|
| none (step 7) | 691,688 | 964,968 | 1,283,888 | 1,861,248 | 1,910,424 | 2,037,912 | |
| all seven | −37,032 | −37,520 | −74,544 | −74,560 | −89,744 | −90,048 | address32 summary 16.1 → 18.9 cycles per record, 1.194 (1.057–1.273) in pairs; `CACHE` alone 19.6 cycles |
| all but `CACHE` and `WIDTHS` | −16,552 | −17,072 | −33,600 | −33,616 | −16,296 | −16,344 | sse records 1.017 (1.011–1.021) in time; compiler32 and floating32 summaries 1.028 and 1.019 |
| `X87_HEADS`, `HEADS`, `ADDRESS_SIB` | −8,224 | −8,224 | −16,448 | −16,432 | −16,296 | −16,344 | records 0.986 to 1.007; compiler32 and floating32 summaries 1.023 (1.019–1.040) and 1.025 (1.012–1.031) |

A static in another crate is reached through its address in the global offset table rather than a `lea` of a local copy. In the long-mode loops that is a hoisted load; in the 16- and 32-bit summary loops the addresses of `CACHE` and `WIDTHS` were spilled and reloaded, at the same instruction count (address32 75.8 against 75.6 per record). No variant is speed-neutral, so none is kept: the round's end keeps every table a constant. The third row's 8 KB per probe (16 KB in the freestanding links) costs only the 32-bit summary job, which no gate reads; the first row's 37 to 75 KB per probe and 90 KB per freestanding link cost the 32-bit summaries 17 to 22%. Each variant changes only the named tables from `const NAME: &[T; N] = &{` to `static NAME: [T; N] = {`, so the choice is the coordinator's to make in a line per table.

### Standing

Three alternating pairs of `9e19e18` and the round's end (`7c1674a`), five rounds of every job on all 18 streams, on core 6. Cells as in the earlier standings; iced and yaxpeax from the end's binary.

| Stream | iced | yaxpeax | inst-next | stream | summary | lengths | compact | C1 inst-next | C1 stream | C2 | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.44 | 4.88 | 4.14 → 4.13 | 3.97 → 3.97 | 3.45 → 3.44 | 3.13 → 3.14 | 4.48 → 4.46 | 0.88–0.95 → 0.89–0.96 | 0.85–0.91 → 0.86–0.92 | 0.88–0.95 → 0.89–0.96 | 0.67–0.72 → 0.67–0.72 |
| backend | 11.24 | 12.62 | 10.07 → 9.99 | 10.15 → 10.08 | 6.68 → 6.55 | 3.66 → 3.66 | 8.10 → 8.06 | 0.90 → 0.88–0.89 | 0.90–0.91 → 0.89–0.90 | 0.90 → 0.88–0.89 | 0.32–0.33 → 0.32–0.33 |
| cpp | 7.04 | 7.91 | 6.53 → 6.51 | 6.67 → 6.58 | 4.91 → 4.89 | 3.64 → 3.66 | 6.18 → 6.00 | 0.93 → 0.91–0.93 | 0.94–0.95 → 0.92–0.94 | 0.93 → 0.91–0.93 | 0.52 → 0.51–0.52 |
| holdout | 11.35 | 12.68 | 9.94 → 9.87 | 10.16 → 10.03 | 6.48 → 6.37 | 3.50 → 3.49 | 7.66 → 7.51 | 0.86–0.88 → 0.87–0.88 | 0.88–0.90 → 0.88–0.89 | 0.86–0.88 → 0.87–0.88 | 0.30–0.31 → 0.31 |
| sse | 6.65 | 6.52 | 5.26 → 5.20 | 5.03 → 5.00 | 4.40 → 4.36 | 3.37 → 3.40 | 8.03 → 7.91 | 0.80–0.81 → 0.80 | 0.76–0.77 → 0.76–0.77 | 0.78–0.79 → 0.77–0.78 | 0.50–0.52 → 0.50–0.51 |
| avx | 5.83 | 7.29 | 5.07 → 5.04 | 4.88 → 4.86 | 3.61 → 3.62 | 3.52 → 3.55 | 8.48 → 8.33 | 0.86–0.88 → 0.85–0.88 | 0.83–0.85 → 0.82–0.85 | 0.86–0.88 → 0.85–0.88 | 0.60–0.62 → 0.60–0.62 |
| evex | 6.13 | 10.93 | 5.67 → 5.62 | 5.44 → 5.45 | 3.87 → 3.86 | 3.74 → 3.75 | 11.99 → 11.90 | 0.92–0.95 → 0.91–0.93 | 0.88–0.92 → 0.89–0.90 | 0.92–0.95 → 0.91–0.93 | 0.61–0.63 → 0.61–0.62 |
| floating64 | 4.62 | 5.63 | 4.65 → 4.57 | 4.38 → 4.34 | 3.72 → 3.68 | 3.06 → 3.08 | 4.83 → 4.78 | 1.00–1.05 → 0.96–1.03 | 0.93–1.00 → 0.91–0.97 | 1.00–1.05 → 0.96–1.03 | 0.65–0.69 → 0.64–0.69 |
| address16 | 5.86 | 6.43 | 4.58 → 4.58 | 4.65 → 4.64 | 3.60 → 3.60 | 2.70 → 2.71 | 4.19 → 4.13 | 0.77–0.82 → 0.77–0.82 | 0.79–0.83 → 0.78–0.83 | 0.77–0.82 → 0.77–0.82 | 0.46–0.48 → 0.46–0.49 |
| arithmetic16 | 6.70 | 7.14 | 5.32 → 5.34 | 5.30 → 5.30 | 5.03 → 5.03 | 3.49 → 3.47 | 5.12 → 5.28 | 0.78–0.80 → 0.79–0.82 | 0.78–0.80 → 0.78–0.81 | 0.78–0.80 → 0.79–0.82 | 0.51–0.52 → 0.51–0.53 |
| branch16 | 5.47 | 6.52 | 4.45 → 4.45 | 4.40 → 4.37 | 4.04 → 4.04 | 3.09 → 3.07 | 4.32 → 4.40 | 0.81–0.85 → 0.81–0.82 | 0.80–0.85 → 0.80–0.81 | 0.81–0.85 → 0.81–0.82 | 0.56–0.60 → 0.56–0.57 |
| compiler16 | 5.07 | 5.58 | 4.62 → 4.58 | 4.71 → 4.72 | 4.18 → 4.19 | 3.13 → 3.10 | 4.75 → 4.63 | 0.89–0.91 → 0.88–0.91 | 0.92 → 0.91–0.94 | 0.89–0.91 → 0.88–0.91 | 0.60–0.62 → 0.60–0.62 |
| floating16 | 4.90 | 6.16 | 4.36 → 4.35 | 4.43 → 4.45 | 3.62 → 3.62 | 2.92 → 2.89 | 4.50 → 4.29 | 0.88–0.91 → 0.87–0.92 | 0.89–0.93 → 0.88–0.94 | 0.88–0.91 → 0.87–0.92 | 0.59–0.60 → 0.58–0.61 |
| address32 | 5.42 | 5.40 | 4.34 → 4.31 | 4.26 → 4.25 | 3.04 → 3.04 | 2.15 → 2.14 | 3.85 → 3.87 | 0.81–0.87 → 0.79–0.87 | 0.79–0.85 → 0.78–0.86 | 0.79–0.87 → 0.79–0.87 | 0.39–0.43 → 0.39–0.43 |
| arithmetic32 | 6.62 | 6.63 | 5.75 → 5.76 | 5.73 → 5.72 | 5.16 → 5.15 | 3.62 → 3.65 | 5.17 → 5.16 | 0.87–0.88 → 0.87–0.88 | 0.86–0.88 → 0.86–0.88 | 0.87–0.88 → 0.86–0.88 | 0.55–0.56 → 0.54–0.56 |
| branch32 | 5.27 | 5.67 | 4.92 → 4.92 | 4.80 → 4.79 | 4.15 → 4.15 | 3.12 → 3.11 | 4.34 → 4.40 | 0.91–0.94 → 0.91–0.95 | 0.89–0.91 → 0.88–0.92 | 0.91–0.94 → 0.91–0.95 | 0.58–0.59 → 0.57–0.60 |
| compiler32 | 3.91 | 4.89 | 3.51 → 3.53 | 3.76 → 3.77 | 2.54 → 2.54 | 2.35 → 2.33 | 3.66 → 3.67 | 0.90–0.95 → 0.90–0.94 | 0.96–1.01 → 0.96–0.99 | 0.90–0.95 → 0.90–0.94 | 0.60–0.63 → 0.59–0.62 |
| floating32 | 3.89 | 5.29 | 3.56 → 3.55 | 3.96 → 3.95 | 2.57 → 2.56 | 2.46 → 2.50 | 3.72 → 3.74 | 0.90–0.97 → 0.91–0.95 | 1.01–1.08 → 1.01–1.03 | 0.90–0.97 → 0.91–0.95 | 0.62–0.67 → 0.63–0.68 |

### Gate readings on rustbox

* **C1** with `inst-next` passes on the 17 other streams, every run at most 0.96 (mixed 0.89–0.96, branch32 0.91–0.95, floating32 0.91–0.95, compiler32 0.90–0.94), and straddles on `floating64`: 1.00–1.05 → 0.96–1.03 in the standing, 0.997 (0.956–1.027) in step 7's pairs. With the facade's `stream`, `floating64` passes at 0.91–0.97, `compiler32` at 0.96–0.99, and `floating32` stays at 1.01–1.03.
* **C2** passes on every stream, `floating64` at 0.96–1.03 times iced.
* **C3** with `lengths` passes on all 18 streams at 0.72 at most (mixed 0.67–0.72); `floating64` 0.64–0.69.
* **The tenth round's long-mode records** run at their times of `9e19e18` or faster: backend 10.07 → 9.99, holdout 9.94 → 9.87, sse 5.26 → 5.20, evex 5.67 → 5.62, mixed 4.14 → 4.13 ns.
* **C6** reads what it read at `9e19e18`: no C row was re-run.

### Checks

After step 7: `cargo test -p varcha-x86` (434 tests passed), `check` (`ok 13713930 matching-errors 5804182 mismatches 0`) and the length scan's `lengths` check (`lengths 17338476 errors 370920 streams 1325386 mismatches 0`). FULLCHECK4

### The limit

`floating64`'s C1 sits at the limit: in step 7's pairs 0.997 (0.956–1.027), against iced at 4.4 to 4.8 ns, which is bimodal on this stream as on mixed. Its records cost what integer records cost, but for 14 heads with a lead 66, which take about 7.8 ns each through `other_inst` against about 4.7 for their unprefixed forms, and 3 FLDZ at about 7.8 ns. Every reader of the lead 66 placed in or after the long-mode head, inline or out of line, cost the tenth round's records 1.4 to 15% (this round's exit, and the third round's cursor reader); every placement of the fixed x87 forms needs ModRM.rm in the form ID on the plain path. Closing the remaining 1 to 3% on `floating64` without that cost would need a cheaper `other_inst` for these heads, whose remaining cost is the call, the record returned through memory and the next start read back from it, or iced's slow mode.
