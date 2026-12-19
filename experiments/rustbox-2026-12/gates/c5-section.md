## rustbox, current main, 15 December 2026

On 15 December 2026 the user decided that rustbox alone decides the performance gates; the Windows figures stay as history. The [printing round's standing](#rustbox-standing) and its confirmation run measured `5ef5964`. Since then the E1 renames, the second B2/B3 round (A64 streaming legality and FP status, literal expansion beyond 1 MiB, every form by name) and the seventh to ninth x86 decode rounds have changed product code. This section repeats the rustbox measurement on `28e66ec`, current `main`, and adds a Capstone row. Nothing in the product changed for it.

### Method on current main

`c5` was built with `CARGO_INCREMENTAL=0` and rustc 1.100.1 from `28e66ec` (B), with this branch's Capstone path (below), which no other job reaches. A is the binary of `5ef5964` from the printing round's confirmation run. LLVM-C is the distribution's 21.1.8, and fARM64 is `../fARM64` at `5f70b24` with `full`. Three pairs alternated as A B, B A, A B on performance core 6 at nice −20, through the host's runner, with seven rounds of at least 300,000 words. They used the printing round's jobs, `VARCHA_C5_JOBS=compact,record,print,record+print,farm,farm+print,llvm`, at a one-minute load of 3.1–4.6. The check lines are identical to those of the `5ef5964` confirmation run. The six fixed streams reproduced their digests, and the four inventory streams kept the same words: LLVM rejects 122, 48, 261 and 57 candidates, fARM64 30 and 22, and Varcha none. Varcha's text equals LLVM's on the same counts. Cells are the medians of the three B runs' medians in ns per word, and ratios are the per-run ranges against the same run's reference ([raw output](results/main-28e66ec/); `base-N` is `5ef5964`, `new-N` is `28e66ec`, paths shortened):

| Stream | `compact` | `record` | `print` | `record+print` | `farm` | `farm+print` | `llvm` | `compact` / `farm` | `record` / `farm` | `record+print` / `farm+print` | `record+print` / `llvm` | `print` / `farm+print` | `print` / `llvm` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| backend | 7.28 | 7.22 | 46.98 | 28.24 | 11.37 | 50.13 | 181.92 | 0.64 | 0.63–0.64 | 0.56 | 0.16 | 0.94 | 0.26 |
| isolated | 7.06 | 7.00 | 46.73 | 27.89 | 11.14 | 49.52 | 181.74 | 0.63–0.64 | 0.63 | 0.56 | 0.15 | 0.94 | 0.26 |
| mixed | 2.75 | 2.76 | 43.98 | 23.15 | 5.68 | 49.19 | 185.86 | 0.48 | 0.48–0.49 | 0.47 | 0.12–0.13 | 0.88–0.90 | 0.24 |
| simd | 3.26 | 3.20 | 44.81 | 25.55 | 5.85 | 45.18 | 187.11 | 0.54–0.56 | 0.54–0.55 | 0.55–0.57 | 0.14 | 0.97–1.00 | 0.24 |
| sve | 4.22 | 4.09 | 61.26 | 31.83 | 6.09 | 53.59 | 193.28 | 0.68–0.69 | 0.66–0.67 | 0.59 | 0.16–0.17 | 1.14–1.15 | 0.32 |
| sme | 6.88 | 6.75 | 76.20 | 39.43 | 7.35 | 45.76 | 203.18 | 0.92–0.94 | 0.90–0.93 | 0.86–0.88 | 0.19–0.20 | 1.66–1.67 | 0.37–0.38 |
| inv-base | 18.79 | 18.66 | 85.38 | 75.92 | 24.50 | 94.96 | 270.48 | 0.76–0.77 | 0.76–0.77 | 0.80 | 0.28 | 0.89–0.90 | 0.31–0.32 |
| inv-simd | 21.36 | 21.51 | 71.49 | 60.19 | 26.32 | 83.93 | 251.89 | 0.81 | 0.81–0.82 | 0.72 | 0.24 | 0.85–0.86 | 0.28 |
| inv-sve | 27.55 | 27.44 | 150.84 | 83.18 | 31.49 | 124.77 | 328.30 | 0.87–0.88 | 0.87–0.88 | 0.66–0.67 | 0.25–0.26 | 1.20–1.22 | 0.46–0.47 |
| inv-sme | 32.97 | 32.82 | 163.84 | 98.50 | 36.13 | 152.14 | 415.93 | 0.91 | 0.91 | 0.65 | 0.24 | 1.07–1.08 | 0.39–0.40 |

Varcha's medians against `5ef5964` (B/A), and the references' medians between the two binaries' runs:

| Job | backend | isolated | mixed | simd | sve | sme | inv-base | inv-simd | inv-sve | inv-sme |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `compact` | 0.98 | 0.97 | 0.94 | 0.96 | 0.98 | 1.00 | 1.00 | 0.98 | 1.01 | 1.00 |
| `record` | 0.99 | 0.99 | 1.00 | 0.96 | 0.98 | 0.99 | 1.00 | 0.99 | 1.01 | 0.99 |
| `print` | 1.02 | 1.02 | 1.02 | 1.02 | 1.01 | 1.01 | 1.01 | 1.00 | 1.00 | 1.00 |
| `record+print` | 1.00 | 1.00 | 1.01 | 1.00 | 0.99 | 1.01 | 1.00 | 0.99 | 1.00 | 1.00 |
| `farm` | 1.00 | 1.00 | 1.00 | 1.01 | 1.00 | 1.00 | 0.99 | 1.00 | 1.00 | 1.00 |
| `farm+print` | 1.00 | 1.00 | 1.01 | 1.01 | 0.99 | 0.99 | 1.01 | 1.00 | 0.99 | 0.99 |
| `llvm` | 1.00 | 1.00 | 1.00 | 1.00 | 1.01 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |

* **Decoding** is below fARM64 on all ten streams: the compact view at 0.48–0.94× and the owned record at 0.48–0.93×. The SME stream is closest, at 0.92–0.94 and 0.90–0.93.
* **Formatting**, read from `record+print` as the user decided, is 0.47–0.88× fARM64's `farm+print` and 0.12–0.28× LLVM on all ten streams. The Clang SME2 stream is closest to fARM64, at 0.86–0.88 (0.84–0.86 in the same session's `5ef5964` runs, 0.84 in the printing round).
* **`print`**, which also builds the 304-byte record with effects, stays reported. It is 0.85–0.94× `farm+print` on five streams and 0.97–1.00× on the simd stream, where one run measured 1.004. It is 1.07–1.67× on the Clang SVE2 and SME2 streams and the SVE and SME inventories, as after the printing round.
* Varcha's medians moved by 0.94–1.02× against `5ef5964`. `print` was 0–2% slower, and the compact view up to 6% faster on the small compiler streams. The references moved by at most 1%.

### Capstone on rustbox

The requirement names Capstone. Its only earlier figure is Capstone 5.0.9 on Windows, in the first round: 700–1,004 ns per word. Capstone 5 is not on rustbox. The local mishegos tree has a Capstone 6.0.0-Alpha11 checkout, `b2bf632` (`src/worker/capstone/capstone`). It builds out of tree with CMake in a few seconds, with no download, into `target/capstone-build`: clang 21.1.8, Release (`-O3`), AArch64 only, the `capstone_shared` target. The mishegos tree's `git status --ignored` and file times were unchanged afterwards.

```sh
CS=../../mishegos/src/worker/capstone/capstone
CC=clang cmake -S $CS -B target/capstone-build -DCMAKE_BUILD_TYPE=Release -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF \
    -DCAPSTONE_AARCH64_SUPPORT=ON -DCAPSTONE_BUILD_SHARED_LIBS=ON -DCAPSTONE_BUILD_STATIC_LIBS=OFF \
    -DCAPSTONE_BUILD_CSTOOL=OFF -DCAPSTONE_BUILD_LEGACY_TESTS=OFF -DCAPSTONE_INSTALL=OFF
cmake --build target/capstone-build --target capstone_shared
target/bench-ni/release/c5 target/a64-oracle/a64 7 300000 --capstone target/capstone-build/libcapstone.so.6
```

Capstone 6 adds an alias ID after `id` and three flags before `detail` in `cs_insn`, and changes `CS_OPT_ON` from 3 to 1. [capstone.rs](src/capstone.rs) now reads `cs_version` and takes the layout and option value of the loaded version. Capstone 5 keeps its own. The `capstone` job reads the ID and the first mnemonic byte of each instruction, as before.

Three runs of `28e66ec` with `VARCHA_C5_JOBS=record,record+print,farm+print,llvm,capstone,capstone+detail` on core 6, at a one-minute load of 2.6–3.1. Capstone accepts every word of the six fixed streams. It rejects 19.6% of the base inventory, 6.9% of the SIMD, 7.7% of the SVE and 19.9% of the SME inventory. Its loop skips a rejected word, so its times on those four streams cover fewer words than the other engines'. Medians of the three runs in ns per word, and per-run ratio ranges:

| Stream | Capstone rejects | `record+print` | `llvm` | `capstone` | `capstone+detail` | `record+print` / `capstone` | `record+print` / `capstone+detail` | `record` / `capstone` | `llvm` / `capstone` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| backend | 0 | 28.10 | 181.23 | 344.50 | 409.80 | 0.08 | 0.07 | 0.02 | 0.52–0.53 |
| isolated | 0 | 27.86 | 180.66 | 343.07 | 410.67 | 0.08 | 0.07 | 0.02 | 0.52–0.53 |
| mixed | 0 | 23.05 | 184.82 | 371.38 | 436.65 | 0.06 | 0.05 | 0.01 | 0.50–0.51 |
| simd | 0 | 25.62 | 187.88 | 336.89 | 413.19 | 0.07–0.08 | 0.06 | 0.01 | 0.55–0.57 |
| sve | 0 | 31.89 | 192.62 | 371.76 | 441.53 | 0.08–0.09 | 0.07 | 0.01 | 0.51–0.53 |
| sme | 0 | 39.45 | 203.16 | 419.81 | 486.57 | 0.09–0.10 | 0.08 | 0.02 | 0.48–0.50 |
| inv-base | 2,568 | 76.29 | 271.41 | 394.81 | 523.48 | 0.19 | 0.14–0.15 | 0.05 | 0.69 |
| inv-simd | 600 | 60.50 | 252.64 | 366.72 | 459.97 | 0.16 | 0.13 | 0.06 | 0.69–0.70 |
| inv-sve | 1,120 | 83.54 | 327.74 | 460.05 | 620.74 | 0.16–0.18 | 0.13 | 0.05–0.06 | 0.71–0.75 |
| inv-sme | 1,915 | 98.64 | 419.93 | 499.11 | 729.29 | 0.20 | 0.13–0.14 | 0.07 | 0.83–0.84 |

Capstone 6.0.0-Alpha11 decodes and prints at 337–499 ns per word, and at 410–729 ns with operand details. That is 1.2–2.1 times LLVM's time and about half of Capstone 5.0.9's on Windows. `record+print` is 0.06–0.20× Capstone without details, so Capstone is the slowest of the three references.

**C5 holds on rustbox at `28e66ec`** on all ten streams. Decoding is below fARM64, the fastest reference, and formatting (`record+print`) is below fARM64, LLVM and Capstone.

