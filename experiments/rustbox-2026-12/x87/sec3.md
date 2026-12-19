
## The x87 escapes in the long-mode plain cache

A third round from `main` at `46f289b`, which carries the second, with the same host, compiler and method; timing on core 6, counting on core 7, load 0.7 to 5.5. Every timed binary was built inside `varcha-ws`, where rustup pins rustc 1.100.1, and its `.comment` section names 1.100.1. Raw figures are the `cache-*` files in [x87/](x87/).

### A correction to the earlier C6 rows

The C libraries of the first and second rounds' starting trees (`c019428` and `75f4f76`) were built in the scratch directory, outside `varcha-ws`, where rustup's directory override does not reach: rustc 1.98.0 compiled them. Every packed-record binary and every end tree's library came from 1.100.1. Both starting libraries were built again with 1.100.1 and timed in three rotations at a load of 0.9 against a fresh Zydis run ([C batch](x87/cache-c6-c-batch.csv)); the `main` rows of the first C6 table and the `75f4f76` figures of the second section's C6 reading now come from those runs. The conclusions stand: at `c019428` C decoding with header and operands took 1.46–1.47 and 1.43 times Zydis's visible operands on `floating16` and `floating32` (1.42–1.46 and 1.40–1.67 with the 1.98.0 library), and at `75f4f76` 1.31–1.32 times on `floating64` (1.23–1.29).

### 5. Groups by ModRM.mod and ModRM.reg

The long-mode plain cache's groups now hold 32 members, by the top five bits of ModRM rather than by ModRM.reg alone, and the cache 2,048 entries instead of 1,024 (16 KB). An integer group repeats its eight members under each ModRM.mod. The x87 escapes, whose register forms differ from their memory forms, are groups like the others: a memory form is an `Rm` member of its memory size, with the 66 variant of the environment and state records in its widths, and a register group whose every ModRM.rm names a form of stack registers alone is an `Rm`, `RegRm` or `RmReg` member of the size tag of ST(i) (`X87_REGISTERS`, built in a `const` block from `x87::form`). Groups with reserved, historical or fixed-register members (FLDZ, FCHS, FNSTSW AX and the like), whose form ID needs ModRM.rm, are misses that the x87 heads apart read as before. `SHORT_LENGTHS` follows the members, and a plain head's availability under `NO_X87`, `NO_SSE3` or `NO_CMOV` comes from an out-of-line test behind the existing test for `NO_CMOV`, whose mask now names the three options. The legacy reader, which reads the x87 escapes in its own heads, never reaches the x87 members.

The plain heads take the x87 groups on their own path: the long-mode record and summary loops differ from `46f289b` only in two mask constants, `and $0x7` to `and $0x1f` for the member index and `and $0x3ff` to `and $0x7ff` for the doubled cache. A new test compares cut x87 escapes in every mode, with and without 66 and REX, with the general reader; the earlier test, now with the long-mode cache heads, passes unchanged, and so does the test of the full-window head against `recognize`, which reads the same members.

Eight gate pairs against `46f289b` (load 3.2 to 3.3), relative to each run's iced: `inst-next` mixed 0.998, backend 0.985, cpp 1.000, holdout 1.000, sse 1.001, avx 0.996, evex 0.999; summary 0.988 to 1.007 and lengths 0.981 to 1.002 on those seven; the 16/32-bit streams 0.979 to 0.999. On `floating64`, `inst-next` 0.768 and C1 1.318 → 1.015 (0.971–1.040), summary 0.673, C3 0.832 (0.802–0.856). A repeated FLD m32 takes 4.16 ns per record (iced 4.43), FADDP 4.31 (4.11); FLDZ, read apart, 7.84.

The length scan's exact length, out of line, reads alignment padding, the operand-size heads and the x87 heads apart directly before the summary reader, without a change to the scan's loop: `floating64` lengths 112.4 → 104.0 instructions and 20.0 → 19.0 cycles. Eight pairs of both parts together against `46f289b` (load 0.7 to 1.2): `inst-next` 0.993 to 1.007 on the seven long-mode streams, `floating64` C1 1.009 (0.789–1.043; one pair ran at a changed clock), C3 0.808 (0.360–0.832).

### 6. The length chains measure the heads apart

The long-mode length scan's head reader called the vector readers for a head its table leaves, and returned nothing for a lead 66 that starts no vector head, which then stopped the true chain at the summary reader. It now calls one out-of-line reader for every such head: the vector heads, alignment padding, plain heads with an operand-size override and the x87 heads apart, as `summary_at` reads them. The record and summary loops are unchanged. Per length, `floating64` 104.0 → 85.0 instructions and 19.1 → 15.9 cycles, cpp 18.8 → 17.3 cycles, sse 18.7 → 17.6, mixed 16.3 → 16.5.

Eight pairs against step 5 (load 0.9 to 1.1), `lengths` relative to iced: `floating64` 0.831, C3 0.672 (0.645–0.697); backend 0.846, holdout 0.896, cpp 0.930, sse 0.933, evex 0.951, avx 0.964, mixed 1.018 (0.988–1.083); `inst-next` and summary 0.992 to 1.014, the same code.

### Tried and rejected in the third round

| Change | Result |
|---|---|
| The x87 members marked with the 90 and LEA entries' bit (`APART`): the register forms switch to `X87_REGISTERS` behind that test, a reserved memory form leaves | No new test on the plain path, but the member and layout became values merged after it: in six pairs against `46f289b` (load 5.0 to 5.5) cpp's records 1.035 (1.009–1.050) slower, the other long-mode streams 0.976 to 1.009; `floating64` C1 1.039 (0.981–1.061). The 32-member groups give the same heads with the code unchanged |
| The heads with a lead 66 that starts no vector head read by a small out-of-line reader in the cursor, before `other_inst` | A repeated `66 89 0c 47` 7.99 → 6.99 ns, but the cursor's loop changed: in eight pairs against step 5 (load 1.2), `inst-next` holdout 1.031, cpp 1.017, avx 1.015, backend 1.014; `floating64` 1.006 |

### Standing

Three alternating pairs of `46f289b` and the round's end (`985fb06`), five rounds of every job on all 18 streams, on core 6 at a load of 0.9 to 3.4. Cells as in the earlier standings; iced and yaxpeax from the end's binary.

| Stream | iced | yaxpeax | inst-next | stream | summary | lengths | compact | C1 inst-next | C1 stream | C2 | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.37 | 4.81 | 4.17 → 4.13 | 3.99 → 4.02 | 3.46 → 3.44 | 3.15 → 3.18 | 4.41 → 4.49 | 0.90–0.95 → 0.87–0.95 | 0.85–0.92 → 0.85–0.93 | 0.90–0.95 → 0.87–0.95 | 0.67–0.72 → 0.67–0.73 |
| backend | 11.35 | 12.78 | 10.11 → 10.10 | 10.10 → 10.11 | 6.65 → 6.62 | 4.43 → 3.67 | 8.12 → 8.25 | 0.89–0.90 → 0.89–0.90 | 0.89–0.90 → 0.89–0.90 | 0.89–0.90 → 0.89–0.90 | 0.39 → 0.32–0.33 |
| cpp | 7.05 | 7.97 | 6.53 → 6.56 | 6.66 → 6.61 | 4.90 → 4.89 | 3.96 → 3.66 | 6.09 → 6.11 | 0.91–0.93 → 0.93 | 0.92–0.95 → 0.94 | 0.91–0.93 → 0.93 | 0.54–0.57 → 0.52 |
| holdout | 11.32 | 12.79 | 9.96 → 9.98 | 10.09 → 10.05 | 6.45 → 6.42 | 4.01 → 3.51 | 7.71 → 7.72 | 0.87–0.88 → 0.88–0.89 | 0.88–0.89 → 0.89 | 0.87–0.88 → 0.88–0.89 | 0.35 → 0.31 |
| sse | 6.64 | 6.49 | 5.27 → 5.26 | 5.08 → 5.07 | 4.43 → 4.44 | 3.77 → 3.38 | 7.83 → 7.97 | 0.80–0.81 → 0.81 | 0.77–0.79 → 0.78 | 0.77–0.80 → 0.77–0.79 | 0.56–0.57 → 0.50–0.52 |
| avx | 5.76 | 7.32 | 5.07 → 5.04 | 4.89 → 4.96 | 3.63 → 3.63 | 3.77 → 3.61 | 8.66 → 8.42 | 0.86–0.88 → 0.85–0.89 | 0.83–0.85 → 0.83–0.88 | 0.86–0.88 → 0.85–0.89 | 0.63–0.66 → 0.61–0.64 |
| evex | 6.02 | 10.94 | 5.69 → 5.69 | 5.46 → 5.54 | 3.88 → 3.88 | 4.00 → 3.78 | 12.05 → 12.06 | 0.92–0.96 → 0.93–0.96 | 0.89–0.92 → 0.91–0.94 | 0.92–0.96 → 0.93–0.96 | 0.65–0.67 → 0.62–0.64 |
| floating64 | 4.55 | 5.66 | 5.90 → 4.60 | 5.55 → 4.38 | 5.38 → 3.70 | 3.84 → 3.05 | 5.38 → 4.83 | 1.24–1.32 → 0.97–1.03 | 1.16–1.28 → 0.92–0.98 | 1.24–1.32 → 0.97–1.03 | 0.80–0.87 → 0.64–0.68 |
| address16 | 5.60 | 6.49 | 4.59 → 4.58 | 4.64 → 4.66 | 3.60 → 3.58 | 2.69 → 2.68 | 4.29 → 4.14 | 0.77–0.82 → 0.78–0.82 | 0.78–0.83 → 0.79–0.83 | 0.77–0.82 → 0.78–0.82 | 0.45–0.48 → 0.45–0.48 |
| arithmetic16 | 6.62 | 7.20 | 5.31 → 5.37 | 5.30 → 5.33 | 5.04 → 5.05 | 3.47 → 3.44 | 5.26 → 5.17 | 0.78–0.81 → 0.79–0.82 | 0.78–0.80 → 0.79–0.81 | 0.78–0.81 → 0.79–0.82 | 0.51–0.52 → 0.51–0.52 |
| branch16 | 5.28 | 6.53 | 4.46 → 4.48 | 4.38 → 4.38 | 4.04 → 4.08 | 3.11 → 3.06 | 4.70 → 4.60 | 0.81–0.83 → 0.81–0.86 | 0.81–0.82 → 0.79–0.84 | 0.81–0.83 → 0.81–0.86 | 0.56–0.58 → 0.56–0.59 |
| compiler16 | 5.16 | 5.46 | 4.67 → 4.58 | 4.73 → 4.67 | 4.23 → 4.17 | 3.08 → 3.11 | 5.02 → 4.95 | 0.89–0.93 → 0.88–0.92 | 0.90–0.94 → 0.90–0.93 | 0.89–0.93 → 0.88–0.92 | 0.56–0.61 → 0.60–0.62 |
| floating16 | 4.91 | 6.17 | 4.37 → 4.32 | 4.47 → 4.45 | 3.66 → 3.62 | 2.87 → 2.83 | 4.30 → 4.34 | 0.87–0.91 → 0.87–0.92 | 0.89–0.94 → 0.90–0.95 | 0.87–0.91 → 0.87–0.92 | 0.58–0.60 → 0.57–0.59 |
| address32 | 5.08 | 5.41 | 4.36 → 4.34 | 4.27 → 4.26 | 3.04 → 3.02 | 2.15 → 2.15 | 3.97 → 3.92 | 0.81–0.87 → 0.80–0.86 | 0.80–0.86 → 0.79–0.85 | 0.79–0.87 → 0.79–0.86 | 0.39–0.43 → 0.39–0.43 |
| arithmetic32 | 6.58 | 6.62 | 5.78 → 5.81 | 5.75 → 5.73 | 5.16 → 5.13 | 3.63 → 3.68 | 5.34 → 5.21 | 0.87–0.89 → 0.86–0.90 | 0.86–0.89 → 0.86–0.89 | 0.87–0.89 → 0.86–0.90 | 0.55–0.56 → 0.55–0.57 |
| branch32 | 5.42 | 5.74 | 4.92 → 4.93 | 4.78 → 4.81 | 4.16 → 4.16 | 3.09 → 3.13 | 4.61 → 4.35 | 0.91–0.94 → 0.90–0.95 | 0.88–0.91 → 0.87–0.93 | 0.91–0.94 → 0.90–0.95 | 0.57–0.59 → 0.57–0.61 |
| compiler32 | 3.93 | 4.93 | 3.52 → 3.54 | 3.73 → 3.63 | 2.54 → 2.61 | 2.33 → 2.36 | 3.68 → 3.66 | 0.89–0.91 → 0.89–0.95 | 0.94–0.96 → 0.92–0.98 | 0.89–0.91 → 0.89–0.95 | 0.59–0.60 → 0.60–0.63 |
| floating32 | 3.92 | 5.30 | 3.57 → 3.52 | 3.99 → 3.80 | 2.56 → 2.65 | 2.47 → 2.49 | 3.73 → 3.74 | 0.90–0.93 → 0.90–0.95 | 1.01–1.03 → 0.96–1.03 | 0.90–0.93 → 0.90–0.95 | 0.62–0.63 → 0.63–0.67 |

### Gate readings on rustbox

* **C1** with `inst-next` passes on the 17 other streams, every run at most 0.96 (evex 0.93–0.96, mixed 0.87–0.95, compiler32 and floating32 0.89–0.95 and 0.90–0.95). On `floating64` it went from 1.24–1.32 to 0.97–1.03 in the standing and 1.016 (0.967–1.034) in step 6's pairs: it straddles the limit. With the facade's `stream`, `floating64` passes at 0.92–0.98, and `floating32` straddles at 0.96–1.03, as before.
* **C2** passes on every stream, `floating64` at 0.97–1.03 times iced.
* **C3** with `lengths` passes on all 18 streams, at 0.73 at most (mixed 0.67–0.73); `floating64` 0.80–0.87 → 0.64–0.68.
* **C6.** Three rotations at a load of 0.9 against a fresh Zydis run, every library built by 1.100.1 ([C batch](x87/cache-c6-c-batch.csv), [Zydis medians](x87/cache-c6-zydis-medians-1.csv)): on `floating64` C decoding with header and operands takes 15.54 ns (52.75 at `75f4f76`), 0.38–0.39 times Zydis's visible operands (40.28) and 0.30–0.31 times its full decoding (51.01), and the C batch 0.89–0.95 times the Rust packed loop. On `floating16` and `floating32` the C rows are 0.43 and 0.45 times Zydis's visible operands and 0.33–0.35 times its full decoding, and the batch 0.97–1.02 times the Rust loop.
* **The tenth round's long-mode records.** Their loop is the code of `46f289b` but for two mask constants; in the standing `inst-next` moved by at most 1% on the seven long-mode streams (mixed 4.17 → 4.13, cpp 6.53 → 6.56), and their length scans gained up to 17% (backend 4.43 → 3.67).

### Instructions per record

`floating64`, whole stream, `shapes`, `46f289b` → end; iced 130.4 instructions and 23.4 cycles: `inst-next` 203.0 → 158.3 instructions and 29.3 → 23.8 cycles, `lengths` 113.7 → 85.0 and 20.2 → 15.9, summary 171.4 → 106.2 and 28.2 → 19.4. mixed: `inst-next` 140.5 → 140.6 instructions and 21.4 → 21.5 cycles, cpp 143.0 → 143.1 and 33.5 → 33.8.

### Checks

After steps 5 and 6: `cargo test -p varcha-x86` (434 tests passed), `check` (`ok 13713930 matching-errors 5804182 mismatches 0`), the length scan's `lengths` check (`lengths 17338476 errors 370920 streams 1325386 mismatches 0`), clippy with warnings denied and `rustfmt`. FULLCHECK3

### Remaining work

* `floating64`'s C1 straddles 1.0. What it still takes out of line: 14 heads with a lead 66, about 8 ns each through `other_inst` against 4.7 for their unprefixed forms, and 3 FLDZ, 7.8 ns. A reader for the former in the cursor cost the long-mode records 1.4 to 3.1% (rejected above), and the form ID of a fixed-register form needs ModRM.rm, which `Entry.key` and the 32-member groups do not hold; a member by the whole ModRM byte would.
