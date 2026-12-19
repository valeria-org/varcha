
### After the merge with `main`

`main` at `75f4f76` merged this round on top of `250c3f9`, which had added the x87 round (x87 heads in the 16- and 32-bit plain reader and the streams `floating16` and `floating32`, see [X87.md](X87.md)) and the A3 SHLD/SHRD fix. The branch merged `main` back (`5f71d7f`, the same tree as `75f4f76`). Timing ran on core 3 as before, with all 17 streams: the ten 16- and 32-bit streams from `target/inputs-x87`, which `benchmarks/x86-legacy/run.py` regenerated from the pinned iced tests as [X87.md](X87.md#streams) describes (all ten SHA-256 digests match [streams.csv](../zydis/streams.csv)). Raw figures are in [c1final/](c1final/): every run's medians (`medians.csv`), each run's load and clock (`runs.csv`) and the C6 runs (`c6-*`).

#### 52. One copy of the length table

The benchmark binary held `SHORT_LENGTHS` twice: two identical 64 KB copies in `.rodata`, at different addresses, one addressed by `varcha-x86`'s own functions and one by the loops the benchmark inlines, since a constant is promoted into each crate whose code uses it (the comment on `index::CACHE`). As a `static` it has one copy, which code in other crates reaches through one address read from the global offset table; that read does not depend on the instruction's position, so the next start does not wait on it, and it replaces the `lea` of the table's address. The benchmark binary's `.rodata` shrank by 65,536 bytes (731,396 to 665,860). Two sets of ten gate pairs against the merged tree, load 2.7 to 3.8: `inst-next` 0.990 to 1.007 per pair in time on every stream; relative to each run's iced 0.989 to 1.007 in the second set (all 17 streams) and 0.957 to 1.005 in the first (15 streams), where iced's own times moved (address32 0.957, address16 0.968, mixed 0.969, each 1.000 or less in time).

#### Standing on the merged tree

Three alternating pairs of `250c3f9` (the x87 round's end, before this round) and `f0b2211`, five rounds of every job on all 17 streams, core 3, one-minute load 4.1 to 4.4. Each cell is the median of the three runs' medians in ns per instruction; iced and yaxpeax are from the final binary. C1 is `inst-next` (or the facade's `stream`) over the faster of iced and yaxpeax, C2 `inst-next` over iced, C3 `summary` or `lengths` over iced; the ranges are per run, start → end.

| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C2 | C3 summary | C3 lengths |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 4.47 | 4.94 | 5.24 → 4.21 | 4.95 → 4.02 | 5.13 → 4.19 | 4.80 → 3.52 | 3.28 → 3.19 | 1.12–1.17 → 0.87–0.96 | 1.06–1.11 → 0.83–0.92 | 1.12–1.17 → 0.87–0.96 | 1.03–1.08 → 0.73–0.79 | 0.70–0.73 → 0.66–0.72 |
| backend | 11.51 | 13.16 | 11.18 → 10.27 | 10.99 → 10.38 | 11.19 → 10.99 | 7.50 → 6.80 | 4.56 → 4.54 | 0.96–0.97 → 0.89–0.91 | 0.94–0.95 → 0.90–0.91 | 0.96–0.97 → 0.89–0.91 | 0.65 → 0.59–0.60 | 0.39 → 0.39–0.40 |
| cpp | 7.26 | 8.13 | 7.54 → 6.69 | 7.41 → 6.79 | 7.53 → 7.05 | 5.93 → 5.02 | 4.07 → 4.07 | 1.04–1.05 → 0.91–0.93 | 1.02–1.03 → 0.92–0.95 | 1.04–1.05 → 0.91–0.93 | 0.82 → 0.68–0.71 | 0.56–0.57 → 0.55–0.57 |
| holdout | 11.59 | 13.17 | 11.03 → 10.15 | 10.85 → 10.40 | 11.05 → 10.83 | 7.27 → 6.65 | 4.13 → 4.12 | 0.95 → 0.87–0.88 | 0.94 → 0.89–0.90 | 0.95 → 0.87–0.88 | 0.63 → 0.57 | 0.36 → 0.35–0.36 |
| sse | 6.87 | 6.73 | 5.66 → 5.37 | 5.46 → 5.17 | 5.66 → 5.32 | 4.98 → 4.49 | 3.78 → 3.75 | 0.84–0.86 → 0.80–0.81 | 0.81–0.83 → 0.75–0.77 | 0.84 → 0.78–0.79 | 0.74 → 0.65–0.66 | 0.56–0.57 → 0.54–0.57 |
| avx | 5.85 | 7.44 | 5.71 → 5.15 | 5.56 → 5.05 | 5.77 → 5.19 | 4.40 → 3.73 | 3.93 → 3.93 | 0.96–0.99 → 0.85–0.88 | 0.93–0.96 → 0.83–0.87 | 0.96–0.99 → 0.85–0.88 | 0.73–0.76 → 0.61–0.64 | 0.65–0.69 → 0.65–0.67 |
| evex | 6.18 | 11.18 | 6.33 → 5.77 | 6.15 → 5.60 | 6.36 → 5.83 | 4.68 → 3.96 | 4.17 → 4.09 | 1.01–1.04 → 0.93 | 0.98–1.01 → 0.88–0.91 | 1.01–1.04 → 0.93 | 0.75–0.77 → 0.63–0.64 | 0.67–0.69 → 0.65–0.68 |
| address16 | 5.69 | 6.84 | 4.79 → 4.68 | 4.80 → 4.74 | 4.91 → 4.89 | 3.68 → 3.69 | 2.76 → 2.74 | 0.80–0.84 → 0.77–0.83 | 0.81–0.85 → 0.78–0.84 | 0.80–0.84 → 0.77–0.83 | 0.62–0.65 → 0.61–0.65 | 0.46–0.48 → 0.46–0.48 |
| arithmetic16 | 6.81 | 7.35 | 5.89 → 5.41 | 5.69 → 5.42 | 5.89 → 5.72 | 5.15 → 5.14 | 3.55 → 3.52 | 0.85–0.88 → 0.79–0.80 | 0.83–0.85 → 0.79–0.80 | 0.85–0.88 → 0.79–0.80 | 0.75–0.77 → 0.75–0.76 | 0.52–0.53 → 0.51–0.53 |
| branch16 | 5.55 | 6.67 | 4.78 → 4.56 | 4.65 → 4.50 | 4.82 → 5.05 | 4.13 → 4.14 | 3.14 → 3.19 | 0.84–0.86 → 0.82–0.83 | 0.82–0.83 → 0.81–0.82 | 0.84–0.86 → 0.82–0.83 | 0.73–0.74 → 0.74–0.75 | 0.55–0.57 → 0.57–0.58 |
| compiler16 | 5.25 | 5.63 | 5.06 → 4.76 | 5.10 → 4.81 | 5.22 → 5.13 | 4.29 → 4.30 | 3.13 → 3.20 | 0.97–0.99 → 0.89–0.93 | 0.98–0.99 → 0.91–0.94 | 0.97–0.99 → 0.89–0.93 | 0.82–0.84 → 0.82–0.84 | 0.60–0.61 → 0.60–0.62 |
| floating16 | 4.97 | 6.24 | 4.54 → 4.45 | 4.64 → 4.49 | 4.75 → 4.84 | 3.71 → 3.70 | 2.92 → 2.95 | 0.91–0.93 → 0.86–0.90 | 0.93–0.95 → 0.87–0.91 | 0.91–0.93 → 0.86–0.90 | 0.75–0.76 → 0.72–0.75 | 0.59 → 0.57–0.60 |
| address32 | 5.18 | 5.55 | 4.43 → 4.45 | 4.35 → 4.36 | 4.50 → 4.66 | 3.11 → 3.10 | 2.19 → 2.18 | 0.80–0.86 → 0.80–0.86 | 0.79–0.84 → 0.79–0.85 | 0.80–0.86 → 0.79–0.86 | 0.56–0.60 → 0.55–0.61 | 0.40–0.43 → 0.39–0.43 |
| arithmetic32 | 6.75 | 6.80 | 5.88 → 5.89 | 5.86 → 5.84 | 6.06 → 6.23 | 5.26 → 5.27 | 3.74 → 3.73 | 0.87–0.88 → 0.86–0.88 | 0.87–0.88 → 0.86–0.87 | 0.86–0.88 → 0.86–0.88 | 0.77–0.79 → 0.77–0.78 | 0.55–0.56 → 0.55 |
| branch32 | 5.51 | 5.88 | 5.04 → 5.04 | 4.77 → 4.91 | 5.02 → 5.18 | 4.24 → 4.24 | 3.20 → 3.13 | 0.90–0.93 → 0.90–0.93 | 0.85–0.88 → 0.87–0.91 | 0.90–0.93 → 0.90–0.93 | 0.76–0.78 → 0.76–0.78 | 0.57–0.60 → 0.56–0.58 |
| compiler32 | 3.96 | 5.00 | 3.57 → 3.58 | 3.80 → 3.81 | 4.36 → 3.99 | 2.60 → 2.59 | 2.38 → 2.42 | 0.89–0.95 → 0.89–0.94 | 0.97–1.01 → 0.94–1.02 | 0.89–0.95 → 0.89–0.94 | 0.65–0.69 → 0.64–0.68 | 0.59–0.63 → 0.60–0.65 |
| floating32 | 4.03 | 5.39 | 3.61 → 3.64 | 4.05 → 4.00 | 4.40 → 4.20 | 2.62 → 2.61 | 2.54 → 2.53 | 0.90–0.95 → 0.88–0.97 | 1.00–1.07 → 0.95–1.06 | 0.90–0.95 → 0.88–0.97 | 0.65–0.69 → 0.62–0.70 | 0.63–0.67 → 0.60–0.68 |

Ten gate pairs of the same two binaries (11 rounds, load 1.6 to 2.2) give C1 by `inst-next`, medians start → end with the end tree's per-run range: mixed 1.113 → 0.935 (0.879–0.945), backend 0.933 → 0.888 (0.848–0.894), cpp 1.023 → 0.893 (0.886–0.925), holdout 0.948 → 0.842 (0.829–0.880), sse 0.848 → 0.798 (0.790–0.802), avx 0.946 → 0.876 (0.840–0.890), evex 1.006 → 0.928 (0.909–0.954), address16 0.799 → 0.819 (0.769–0.893), arithmetic16 0.853 → 0.794 (0.779–0.809), branch16 0.860 → 0.821 (0.809–0.839), compiler16 0.962 → 0.892 (0.880–0.910), floating16 0.898 → 0.879 (0.852–0.898), address32 0.812 → 0.869 (0.809–0.964), arithmetic32 0.865 → 0.871 (0.860–0.889), branch32 0.909 → 0.912 (0.896–0.970), compiler32 0.891 → 0.906 (0.885–0.944) and floating32 0.890 → 0.912 (0.856–0.963). C2 medians equal C1's but for sse (0.790) and address32 (0.869). `inst-next` per pair in time: mixed 0.807, cpp 0.887, avx 0.907, evex 0.918, holdout 0.918, backend 0.923, compiler16 0.928, arithmetic16 0.931, sse 0.944, branch16 0.953, floating16 0.968, address16 0.975, and 1.000 to 1.011 on the five 32-bit streams, whose record loop is the same code in both trees (step 51): their C1 readings moved with iced alone.

Gate readings on rustbox, all 17 streams:

* **C1** with `inst-next` passes on all 17: every per-run ratio of the standing's end tree is at most 0.97 (floating32 0.88–0.97, mixed 0.87–0.96, compiler32 0.89–0.94, evex 0.93, branch32 0.90–0.93, cpp 0.91–0.93, compiler16 0.89–0.93), and every median of the ten gate pairs at most 0.935 (mixed), single runs at most 0.970 (branch32). At `250c3f9` it missed on mixed (1.12–1.17), cpp (1.04–1.05) and evex (1.01–1.04).
* **C1** with the facade's `stream` misses on compiler32 (0.94–1.02, 0.97–1.01 at `250c3f9`) and floating32 (0.95–1.06, 1.00–1.07), whose 32-bit reader is the same code in both trees, and passes on the other fifteen, cpp (0.92–0.95) and compiler16 (0.91–0.94) the nearest.
* **C2** passes on all 17, as C1 but for sse (0.78–0.79) and address32 (0.79–0.86).
* **C3** with `lengths` passes on all 17 at 0.72 at most (mixed 0.66–0.72, floating32 0.60–0.68, evex 0.65–0.68). With `summary`: passes on sixteen; compiler16 stays at 0.82–0.84, with the same code and reading as at `250c3f9`, and mixed reaches 0.79 in one run.

#### C6 on the merged tree

`libvarcha.so` was built from `f0b2211` with `CARGO_INCREMENTAL=0` (`cargo build --release -p varcha-c`), and [c_bench.c](c_bench.c) was compiled against it with clang 21.1.8 at `-O2`, with its mode argument for the 16- and 32-bit streams. [run.py](../zydis/run.py) built a fresh Zydis comparison from `f0b2211` into `target/zydis-c1final`, with the unmodified Zydis `b4ebc9a` and Zycore-C `75a36c4` checkouts of the earlier runs (read-only), the 64-bit streams of `target/inputs` and `target/inputs-vector`, and the ten 16- and 32-bit streams regenerated from the pinned iced tests; all 17 streams passed its gate before timing ([checks](c1final/c6-zydis-checks.csv), [build](c1final/c6-zydis-build.csv)). Six rotations on core 3 at a load of 3.2 to 3.8 then each ran `c_bench` on the 17 streams (seven rounds of at least 300,000 instructions), the packed-record benchmark's `inst` job on all streams (five rounds), and Zydis (`run.py --rerun --rounds 16`), in alternating order. Medians of the six rotations in ns per instruction; ratios pair runs of the same rotation:

| Stream | Rust `inst` | C batch | C batch with header and operands | Zydis visible | Zydis full | C batch / Rust `inst` | C / visible | C / full |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| mixed | 5.66 | 4.99 | 15.00 | 41.08 | 51.25 | 0.86–0.91 | 0.36–0.37 | 0.29–0.30 |
| backend | 11.09 | 11.84 | 25.57 | 51.71 | 59.15 | 1.06–1.07 | 0.49–0.50 | 0.43 |
| cpp | 7.75 | 8.23 | 20.65 | 44.92 | 54.11 | 1.06–1.07 | 0.45–0.46 | 0.38 |
| holdout | 10.96 | 11.68 | 25.55 | 52.03 | 59.26 | 1.06–1.07 | 0.49 | 0.43 |
| sse | 6.54 | 6.32 | 16.80 | 47.15 | 54.17 | 0.94–1.01 | 0.35–0.36 | 0.30–0.32 |
| avx | 6.19 | 6.25 | 17.07 | 48.44 | 55.02 | 0.98–1.05 | 0.35–0.36 | 0.31–0.32 |
| evex | 6.79 | 6.87 | 17.98 | 53.74 | 60.28 | 1.01–1.02 | 0.33–0.34 | 0.30 |
| address16 | 5.94 | 5.84 | 16.52 | 42.97 | 51.00 | 0.97–1.00 | 0.37–0.39 | 0.32–0.33 |
| arithmetic16 | 6.69 | 6.67 | 17.07 | 39.30 | 48.63 | 0.99–1.01 | 0.42–0.45 | 0.35–0.36 |
| branch16 | 5.80 | 5.80 | 15.07 | 32.95 | 47.52 | 0.99–1.05 | 0.45–0.46 | 0.31–0.32 |
| compiler16 | 5.99 | 5.95 | 16.02 | 39.39 | 48.63 | 0.98–1.03 | 0.40–0.42 | 0.33–0.34 |
| floating16 | 6.09 | 5.66 | 15.64 | 37.19 | 48.16 | 0.92–0.95 | 0.41–0.43 | 0.32–0.33 |
| address32 | 5.87 | 5.31 | 16.16 | 42.90 | 50.86 | 0.90–0.92 | 0.37–0.38 | 0.31–0.32 |
| arithmetic32 | 7.26 | 7.11 | 17.82 | 40.06 | 49.35 | 0.97–1.01 | 0.44–0.45 | 0.35–0.36 |
| branch32 | 6.38 | 6.15 | 15.50 | 33.19 | 47.67 | 0.95–0.98 | 0.45–0.48 | 0.32–0.33 |
| compiler32 | 4.83 | 5.06 | 14.50 | 33.52 | 41.28 | 1.04–1.08 | 0.43–0.44 | 0.35 |
| floating32 | 5.21 | 5.08 | 14.45 | 32.45 | 42.09 | 0.97–1.00 | 0.44–0.45 | 0.34–0.35 |

C6 passes on all 17 streams: the C batch is 0.86–1.08 times the Rust packed loop (backend, cpp and holdout 1.06–1.07, compiler32 1.04–1.08; the gate allows 15%), and C decoding with header and operands takes 0.33–0.50 times Zydis's decoding with visible operands and 0.29–0.43 times its full decoding in every rotation, the x87 streams included (0.41–0.45 and 0.32–0.35).

#### Footprint

[benchmarks/footprint](../footprint/README.md#rustbox-after-the-tenth-decode-round-15-december-2026) ran again on `f0b2211`. Record sizes are unchanged (`x86::Inst` 48 bytes). Peak stack per call is unchanged but for `x86::CompactDecoder::decode` and `x86::decode`, 16 bytes deeper than on the frozen tree (1,840 and 3,008 bytes); `decode_inst` stays at 2,624. The x86 decode probe takes 289,776 bytes of code and 365,928 of read-only data, against 288,080 and 275,624 on the frozen tree: `SHORT_LENGTHS` is 65,536 of the 90,304 bytes of read-only growth, the ninth round's register tables 16,384 and the x87 heads 8,192. Before step 52 the probes with format and with every feature held two and three copies of the table (131,520 and 197,248 bytes); the freestanding links held four. The freestanding links now take 1,973,008 bytes (`aarch64-unknown-none`) and 1,838,536 (`x86_64-unknown-none`), 68 KB more than before this round.
