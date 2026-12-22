# Gate C5: A64 decoding and printing

This standalone crate times Varcha's A64 readers against fARM64 and LLVM-C on ten streams. The reference engines live only in this workspace. LLVM-C is loaded at run time with `LoadLibraryW`, and fARM64 is the sibling checkout at `../fARM64`. Before timing, every engine must accept every word with the same boundaries. Varcha's owned record must equal its compact view, the view must expand to the general decoder's record, and the scan must match the view's summary.

## Current standing on rustbox

Confirmed after promoting MIPS and Power (ABI 10, 22 December 2026, Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, 3 runs × 7 rounds × 300k on P-core 3 at `4.0 GHz`, `nice -20`, load `82.28`): **Gate C5 Pass** — highest median **`0.875`** (`inv-sve compact / farm` `[0.875–0.877]`), highest single run **`0.877`** (limit `1.00`); `compact / farm` `0.502–0.875`, `record / farm` `0.489–0.861`, `record+print / farm+print` `0.532–0.830`, `compact / llvm` `0.015–0.087`, `record+print / llvm` `0.140–0.281`.

Per-stream medians in ns per word from [`main` at `a7875e3`](#standing-on-main-at-a7875e3) (3 confirmation runs, P-core 3, load `1.35–1.54`) with Capstone 6.0.0-Alpha11 from [`28e66ec`](#capstone-on-rustbox) (3 runs on core 6, `0.06–0.20×` `record+print / capstone`):

| Stream | `compact` | `record` | `record+print` | `farm` | `farm+print` | `llvm` | Capstone 6 | `compact` / `farm` | `record+print` / `farm+print` | `record+print` / `llvm` | `record+print` / Capstone 6 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `backend` | 7.32 | 7.23 | 28.67 | 11.47 | 50.72 | 183.74 | 344.50 | 0.64 | 0.56–0.57 | 0.16 | 0.08 |
| `isolated` | 7.16 | 7.06 | 28.40 | 11.28 | 50.24 | 183.29 | 343.07 | 0.63–0.64 | 0.56–0.57 | 0.15–0.16 | 0.08 |
| `mixed` | 2.80 | 2.80 | 23.48 | 5.75 | 49.43 | 187.98 | 371.38 | 0.48–0.49 | 0.47–0.48 | 0.12 | 0.06 |
| `simd` | 3.30 | 3.32 | 25.75 | 5.92 | 45.53 | 189.48 | 336.89 | 0.55–0.56 | 0.56–0.57 | 0.13–0.14 | 0.07–0.08 |
| `sve` | 4.29 | 4.26 | 32.45 | 6.21 | 54.60 | 195.93 | 371.76 | 0.68–0.70 | 0.59–0.60 | 0.17 | 0.08–0.09 |
| `sme` | 5.13 | 5.14 | 37.24 | 7.40 | 46.51 | 205.67 | 419.81 | 0.68–0.70 | 0.79–0.80 | 0.18 | 0.09–0.10 |
| `inv-base` | 18.91 | 18.84 | 76.45 | 24.91 | 96.40 | 274.15 | 394.81 | 0.76 | 0.79–0.80 | 0.28 | 0.19 |
| `inv-simd` | 21.79 | 21.88 | 59.95 | 26.79 | 85.21 | 255.77 | 366.72 | 0.81 | 0.70–0.71 | 0.23–0.24 | 0.16 |
| `inv-sve` | 28.09 | 28.01 | 83.51 | 32.03 | 127.36 | 332.66 | 460.05 | 0.88 | 0.66 | 0.25 | 0.16–0.18 |
| `inv-sme` | 26.07 | 26.14 | 82.55 | 36.57 | 154.44 | 420.27 | 499.11 | 0.71 | 0.53–0.54 | 0.20 | 0.20 |

For Arm A32 and T32 (`yaxpeax-arm`, Capstone 6, LLVM 21), see [../../isa/README.md](../../isa/README.md#pinned-p-core-results-rustbox-22-december-2026). The equality oracle reproduces `81e58656…` over `5,910,594` cases with `0` differences.

## Streams

[prepare.py](prepare.py) writes the stream set. It copies the four pinned compiler streams after checking the hashes in [streams.csv](../word/streams.csv), compiles two new C workloads with Clang 21.1.0, and splits the 46,379 A64 inventory inputs by the Arm top-level encoding groups. The inventory streams are shuffled with a fixed seed so that neighbouring words rarely share a form.

| Stream | Words | Source |
|---|---:|---|
| backend | 147,934 | Pinned Rust backend, LLVM-checked |
| isolated | 90,536 | Pinned A64-only Rust backend |
| mixed | 454 | Pinned Rust data processing |
| simd | 290 | Pinned Clang Advanced SIMD loops |
| sve | 888 | [sve.c](sve.c), Clang `-O3 -march=armv9-a+sve2`: 207 SVE words among scalar and Advanced SIMD code |
| sme | 260 | [sme.c](sme.c), Clang `-O3 -march=armv9.4-a+sme2p1+...`: 37 SME and 67 SVE words, streaming entry and exit |
| inv-base | 13,098 of 13,248 | Inventory loads and stores, branches, system and integer data processing |
| inv-simd | 8,647 of 8,695 | Inventory scalar FP and Advanced SIMD |
| inv-sve | 14,485 of 14,746 | Inventory SVE |
| inv-sme | 9,611 of 9,690 | Inventory SME |

The inventory candidates that some engine rejects are dropped at load time. Varcha rejects none. fARM64 rejects 30 base and 22 SME candidates, and LLVM 21.1.0 rejects 488 that need LLVM 23 or are constrained. The check prints the SHA-256 of each stream as timed.

```powershell
$out = "target/a64"
python -I -B benchmarks/arm/c5/prepare.py $corpus $inventory $out --clang C:/LLVM21/bin/clang.exe
cargo build --offline --release --manifest-path benchmarks/arm/c5/Cargo.toml
cmd /c start "" /b /wait /high /affinity 0x02 target\release\c5.exe $out 7 300000 --capstone $capstone --samples samples.csv
```

`$corpus` holds the archived `backend`, `isolated`, `mixed` and `simd` streams. `$inventory` lists the inventory inputs as `word canonical-word record` lines in inventory order, as written by the [inventory reproduction](../../../backends/arm/tests/a64_inventory/inventory.py). The script checks its pinned order digest. `$capstone` names an optional Capstone 5 or 6 library built with AArch64 (see [Capstone on rustbox](#capstone-on-rustbox)). Omit the flag without one.

## Jobs

The timing arguments are rounds and the minimum words per sample. Each round rotates the job order and reverses it on odd rounds. Each sample covers whole passes over a stream from IP `0x100000`, constructs the decoder once per pass and accumulates a checksum of positions and IDs or text. The output gives the median, minimum and maximum ns per word. `VARCHA_C5_STREAMS` and `VARCHA_C5_JOBS` select comma-separated subsets.

| Job | Work per word |
|---|---|
| `compact` | `CompactDecoder::read`, the borrowed view |
| `record` | `CompactDecoder::decode_inst`, the owned 32-byte `arm::Inst` |
| `compact+ops` | View, then all five operand slots |
| `record+ops` | Owned record, then all five operand slots |
| `expand` | View, then the 304-byte editable `Instruction` with effects |
| `print` | View, expansion, then `format` into a reused `String` |
| `record+print` | `CompactDecoder::decode_inst`, then `format_inst` of the owned record into a reused `String`, without the expansion |
| `farm` | fARM64 `decode_into` a reused 104-byte record with operands |
| `farm+print` | fARM64 decoding, then its default formatter into a reused `String` |
| `llvm` | `LLVMDisasmInstruction` into a reused buffer, `+all` features |
| `capstone`, `capstone+detail` | With `--capstone DLL`: `cs_disasm_iter` into a reused instruction, without and with operand details |

Before timing, the check also asserts that `format_inst` of each owned record writes the same text as `print`. LLVM's C interface only offers decoding and printing together, and so does Capstone's. The check counts the words Capstone rejects. Its loop skips a rejected word, so its times on a stream with rejections cover a different workload. [summarize.py](summarize.py) tabulates the medians of several `--samples` files per build. The [profile](src/bin/profile.rs) tool times each word of a stream repeatedly with warm branch history and groups the cost by mnemonic or by internal layout kind. The `sample` tool (no longer in-tree) reads a stream in a loop on one core while a second thread suspends it about every 40 µs and records its instruction pointer. `llvm-symbolizer` maps the addresses to functions, inlined frames and lines. A mispredicted branch shows up as samples at the first instructions of its target.

The texts follow different conventions: LLVM prints branch targets relative to the instruction and separates the mnemonic with a tab. The check counts how many Varcha texts equal LLVM's after replacing the tab.

## Equality oracle

[oracle](src/bin/oracle.rs) records every public decoding and printing result for 5,910,594 cases and compares them with a saved baseline. Each optimization must leave all of them unchanged.

* The 46,379 inventory inputs at two addresses, one near the top of the address space, on four profiles: every non-Apple feature, base A64, base without FP, and the broad profile with both Apple bits.
* Every word of every stream at its stream address on the broad and base profiles.
* Every upper halfword with four lower halves, and 1,000,000 seeded random words, on the broad, base and no-FP profiles.
* In the SVE and SME encoding spaces, every upper halfword with all 64 values of bits 15:10 and seeded low bits, on the same three profiles.

For each case it records the general decoder's result, the compact view's public fields, operands, mnemonic, expansion, summary and scan, the owned record's accessors, operands and general record, the `from_bits` round trip, all eight truncated reads and a nonempty-state read. For each decoded case it records the text in all six syntaxes, with no aliases, upper case, decimal and hexadecimal radices, and with a resolver and token observer, including every reported reference and span. Internal layout kinds are not recorded.

```powershell
target\release\oracle.exe target/a64 $inventory target/base.bin              # before
target\release\oracle.exe target/a64 $inventory target/new.bin --against target/base.bin
target\release\oracle.exe --show 04000420                                       # one word on every profile
```

The baseline digest at commit `29d5e53` is `3630bebc501d34e581c7dd4029dd972e0f5a900445dc0a38fe6bc0788eedb82b`. Every later step reproduces it up to the E1 renames. From `04a192a`, the merge of the [E1 naming decisions](../../../API.md#naming-decisions-14-december-2026), the digest is `81e58656ba14ead87603d8bfe7210c4a374f3e689f947c4b397b3a8ebbb62497`: the oracle hashes `Debug` text, which now names `Profile::extensions_1` where it named `extensions_hi`. On rustbox at `04a192a`, a copy of the oracle that replaces `extensions_1` with `extensions_hi` before hashing reproduces `3630bebc…` against the old baseline with 0 differences, and the unchanged oracle differs from it in 3,130,870 of 5,910,594 cases, so the field name is the only change. The baseline was re-recorded from `04a192a`. Outside the digest, each decoded case also checks that `format_inst` of the owned record writes the same text and result as `format` of the general record and of `Inst::to_instruction`; the run fails on any difference.

The oracle compares public results against a saved baseline. The [sweep](src/bin/sweep.rs) needs none: for every word in a chosen part of the encoding space, by default all 2^32 words, on the oracle's four profiles, the compact view's form ID, modifiers, flow and availability, or its error, must equal the general decoder's. With `--deep` it also compares the mnemonic, operands and expansion. This covers the register-field combinations that decide availability, which the oracle's sweep samples with four lower halves. All 17,179,869,184 cases take about ten minutes on three threads.

```powershell
target\release\sweep.exe --threads 3                                         # every word, four profiles
target\release\sweep.exe --mask 0a000000 --value 08000000 --profiles full    # loads and stores
```

## rustbox, 14 December 2026

The second host: Intel Core Ultra 7 265 under Linux 7.0.0, rustc 1.100.1, commit `a43b44a`, built with `CARGO_INCREMENTAL=0` (see the [packed-record benchmark](../../inst/README.md#rustbox-14-december-2026) for the host and why). LLVM-C is the distribution's 21.1.8 (`/usr/lib/llvm-21/lib/libLLVM.so.21.1`, the default on Linux since `a43b44a`), fARM64 is `../fARM64` with `full`. Capstone was not run. Pinned to performance core 3 at nice −20, seven rounds of at least 300,000 words, three runs alternated with the other suites while another user's CI builds kept the one-minute load average at 40–55. Cells are medians of the three runs' medians in ns per word; ratios are the per-run ranges.

```sh
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=target/bench-ni cargo build --release --offline --manifest-path benchmarks/arm/c5/Cargo.toml
sudo nice -n -20 sudo -u "$USER" taskset -c 3 target/bench-ni/release/c5 target/a64-oracle/a64 7 300000
```

| Stream | compact | record | farm | print | farm+print | llvm | compact/farm | record/farm | print/llvm | print/farm+print |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| backend | 9.66 | 9.63 | 14.93 | 103.26 | 65.67 | 238.79 | 0.64–0.65 | 0.63–0.65 | 0.43–0.44 | 1.51–1.58 |
| isolated | 9.45 | 9.35 | 14.75 | 103.37 | 65.69 | 238.72 | 0.64–0.64 | 0.63–0.64 | 0.43–0.43 | 1.57–1.58 |
| mixed | 3.61 | 3.59 | 7.53 | 104.31 | 65.04 | 244.73 | 0.48–0.48 | 0.47–0.48 | 0.42–0.43 | 1.60–1.61 |
| simd | 4.29 | 4.25 | 7.76 | 113.21 | 60.15 | 245.85 | 0.55–0.56 | 0.55–0.55 | 0.46–0.46 | 1.88–1.89 |
| sve | 5.45 | 5.45 | 8.10 | 132.90 | 71.03 | 254.51 | 0.66–0.69 | 0.66–0.69 | 0.52–0.53 | 1.86–1.91 |
| sme | 8.98 | 9.05 | 9.65 | 150.97 | 61.15 | 267.46 | 0.92–0.93 | 0.92–1.04 | 0.56–0.58 | 2.46–2.54 |
| inv-base | 24.50 | 24.43 | 32.64 | 201.83 | 126.40 | 357.68 | 0.75–0.75 | 0.75–0.75 | 0.56–0.57 | 1.60–1.60 |
| inv-simd | 28.41 | 28.41 | 34.71 | 175.65 | 111.67 | 333.95 | 0.82–0.82 | 0.82–0.82 | 0.52–0.53 | 1.52–1.58 |
| inv-sve | 36.46 | 36.46 | 41.54 | 297.75 | 165.47 | 433.57 | 0.87–0.88 | 0.88–0.88 | 0.68–0.70 | 1.79–1.83 |
| inv-sme | 43.27 | 43.35 | 47.80 | 334.70 | 204.53 | 548.08 | 0.90–0.91 | 0.90–0.91 | 0.61–0.62 | 1.63–1.66 |

The six fixed streams reproduced their manifest digests. The four inventory streams kept the same words: LLVM 21.1.8 rejects the same 488 candidates as 21.1.0 (122, 48, 261 and 57), fARM64 the same 30 and 22, and Varcha none. The [oracle](#equality-oracle) reproduced `3630bebc…` over 5,910,594 cases with 0 differences on this host. Compact decoding stays below fARM64 on all ten streams (0.47–0.93); the SME stream has the smallest margin. The owned record measured 0.94, 1.04 and 0.92 times fARM64 on that stream. Six further runs of the SME and the two scalable inventory streams (`VARCHA_C5_STREAMS=sme,inv-sme,inv-sve`, `VARCHA_C5_JOBS=compact,record,farm`) put it at 0.905–0.934 on SME, 0.902–0.915 on the SME inventory and 0.872–0.877 on the SVE inventory, so the 1.04 was a disturbed run. Printing stays below LLVM on all ten (0.42–0.70).

fARM64's own decoding and printing (`farm+print`) is faster than Varcha's `print` on every stream: 1.51–2.54 times here, and 1.56–2.18 times in the Windows printing table below. The gate asks for formatting at or below LLVM, Capstone and fARM64; its reading so far compared printing with LLVM only. The two jobs differ: `print` also expands the 304-byte `Instruction` with effects, and the texts follow different conventions.

**Decision, 14 December 2026.** The user ruled that fARM64's formatter counts as a reference. (Since 15 December 2026 rustbox alone decides the performance gates, by the user's decision; the requirement on both hosts below no longer applies, and C5 passes on [current main](#rustbox-current-main-15-december-2026).) C5 therefore stays Partial until Varcha's printing is at or below fARM64's decoding and printing on every stream, on both hosts. The [printing round](#printing-round-14-december-2026) compares the two texts and adds `record+print`, which is below fARM64 on all ten streams here.

## SME decode round, 19 December 2026

On `e0316b6` (after the twelfth x86 decode round), Gate C5 had its thinnest margin on the Clang SME2 stream (`sme`, 0.94–0.97× fARM64 across five runs, with a disturbed single-run spike to 1.142) and on the SME inventory (`inv-sme`, 0.922×). Two changes merged at `a7875e3` widen those margins without adding code or data:

1. **In-place SME recipe and precomputed index flag** (`48ecc5b`). `sme::Form` now records `indexed: bool` at construction so `Form::modifiers` skips its five-element runtime scan. `sme::recipe` returns each lookup's `Option<Form>` directly in place (the SVE2.1-shared `Alternative::Sve2p1` flag is set inside `vector::memory` and `matrix::extra`), splits `0xc1` on the disjoint mask `w & 0x20_8000 == 0x20_8000` instead of `Option::or_else`, splits `0xc0` lookup tables on their disjoint encoding condition, and replaces the runtime division in `Product::build` with a power-of-two shift.
2. **Single-test scalable/SME selector and direct `SMSTART`/`SMSTOP`** (`103a726`). Primary SME words (`bit 31 = 1, bits 28:25 = 0000`) and SVE words (`bits 28:25 = 0010`) both satisfy `w & 0x1a00_0000 == 0`. `CompactDecoder::recognize` now selects `base::scalable` with that single `test` (one instruction fewer than `sve::matches(w)`), and `base::scalable` routes SVE-space SME words (`sme::claims_scalable`) and primary SME words directly to `sme::brief` without bouncing through `CompactDecoder::extended` and `CompactDecoder::scalable`, while the remaining `op0 = 0, op1 = 0000` words (`UDF`) go to `integer::brief`. `CompactDecoder::extended` handles `SMSTART`/`SMSTOP` (`w & !0x700 == 0xd503_407f`) directly when the mask is nonzero and drops the now-dead `CompactDecoder::scalable` helper.

Verification: the [equality oracle](#equality-oracle) reproduced `81e58656ba14ead87603d8bfe7210c4a374f3e689f947c4b397b3a8ebbb62497` over all 5,910,594 cases with 0 differences (`format_inst: 0 texts differ`), and the exhaustive [sweep](#equality-oracle) checked 2,214,592,512 words across all four affected encoding subspaces (`9e000000/80000000`, `9e000000/00000000`, `1e000000/04000000`, `ff000000/d5000000`) with 0 differences. On performance core 7 (`perf stat`), every stream executes fewer instructions (−0.49% to −2.03% on the non-SME streams, −14.1% on `sme`, −20.3% on `inv-sme`), with cycle counts down 18.2–19.8% on `sme` decode, 7.3% on `sme record+print`, 18.4–19.0% on `inv-sme` decode and 17.8% on `inv-sme record+print`. A64 code and read-only data shrank by 1,312–1,344 bytes across the [footprint](../../footprint/README.md#rustbox-after-the-sme-decode-round-19-december-2026) probes.

### Standing on main at `a7875e3`

Five alternating pairs against `e0316b6` on performance core 3 at nice −20 (seven rounds of 300,000 words, one-minute load 1.22–1.52) gave `B/A` medians of 0.735 (`compact`), 0.747 (`record`), 0.923 (`print`) and 0.928 (`record+print`) on `sme`, and 0.780 (`compact`), 0.791 (`record`), 0.818 (`print`) and 0.815 (`record+print`) on `inv-sme`, with the other eight streams at 0.987–1.011× (0.992–1.013× for the references) and a five-run gate reading of `pass` (highest run 0.868, highest median 0.866).

Three confirmation runs of the fresh `a7875e3` build after full verification (`benchmarks/gates/measure.sh ... c5`, core 3, nice −20, seven rounds of 300,000 words, load 1.35–1.54). Cells are medians of the three runs in ns per word, and ratios are per-run ranges against the same run's reference:

| Stream | `compact` | `record` | `print` | `record+print` | `farm` | `farm+print` | `llvm` | `compact` / `farm` | `record` / `farm` | `record+print` / `farm+print` | `record+print` / `llvm` | `print` / `farm+print` | `print` / `llvm` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| backend | 7.32 | 7.23 | 46.32 | 28.67 | 11.47 | 50.72 | 183.74 | 0.64 | 0.62–0.64 | 0.56–0.57 | 0.16 | 0.90–0.92 | 0.25 |
| isolated | 7.16 | 7.06 | 46.12 | 28.40 | 11.28 | 50.24 | 183.29 | 0.63–0.64 | 0.62–0.63 | 0.56–0.57 | 0.15–0.16 | 0.90–0.92 | 0.25 |
| mixed | 2.80 | 2.80 | 43.22 | 23.48 | 5.75 | 49.43 | 187.98 | 0.48–0.49 | 0.48–0.49 | 0.47–0.48 | 0.12 | 0.86–0.88 | 0.23 |
| simd | 3.30 | 3.32 | 44.10 | 25.75 | 5.92 | 45.53 | 189.48 | 0.55–0.56 | 0.54–0.56 | 0.56–0.57 | 0.13–0.14 | 0.96–0.97 | 0.23 |
| sve | 4.29 | 4.26 | 60.87 | 32.45 | 6.21 | 54.60 | 195.93 | 0.68–0.70 | 0.68–0.69 | 0.59–0.60 | 0.17 | 1.11–1.12 | 0.31 |
| sme | 5.13 | 5.14 | 69.82 | 37.24 | 7.40 | 46.51 | 205.67 | 0.68–0.70 | 0.69–0.70 | 0.79–0.80 | 0.18 | 1.49–1.50 | 0.34 |
| inv-base | 18.91 | 18.84 | 85.07 | 76.45 | 24.91 | 96.40 | 274.15 | 0.76 | 0.76 | 0.79–0.80 | 0.28 | 0.88–0.89 | 0.31 |
| inv-simd | 21.79 | 21.88 | 71.99 | 59.95 | 26.79 | 85.21 | 255.77 | 0.81 | 0.81–0.82 | 0.70–0.71 | 0.23–0.24 | 0.84–0.85 | 0.28 |
| inv-sve | 28.09 | 28.01 | 153.66 | 83.51 | 32.03 | 127.36 | 332.66 | 0.88 | 0.87–0.88 | 0.66 | 0.25 | 1.20–1.22 | 0.46 |
| inv-sme | 26.07 | 26.14 | 136.50 | 82.55 | 36.57 | 154.44 | 420.27 | 0.71 | 0.71–0.72 | 0.53–0.54 | 0.20 | 0.88–0.89 | 0.32–0.33 |

**C5 passes on main at `a7875e3`** with a highest single run of 0.880 and highest median of 0.877 (`inv-sve`, limit 1.00): `sme` drops to 0.68–0.70× fARM64 (`record+print` 0.79–0.80×) and `inv-sme` to 0.71–0.72× (`record+print` 0.53–0.54×, and even the 304-byte expansion `print` drops below `farm+print` at 0.88–0.89×).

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

Three runs of `28e66ec` with `VARCHA_C5_JOBS=record,record+print,farm+print,llvm,capstone,capstone+detail` on core 6, at a one-minute load of 2.6–3.1. Capstone accepts every word of the six fixed streams. It rejects 19.6% of the base inventory, 6.9% of the SIMD, 7.7% of the SVE and 19.9% of the SME inventory. Its loop moves past a rejected word after the failed call, so on those four streams its times mix printed and rejected words. Medians of the three runs in ns per word, and per-run ratio ranges:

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

## Printing round, 14 December 2026

This round compares the two printing jobs like for like, then makes Varcha's A64 printing faster. Every commit reproduces the [oracle](#equality-oracle) digest `3630bebc…` over 5,910,594 cases with 0 differences, so no printed text changed, and from `f2a682b` on the oracle also checks that `format_inst` matches `format` in every decoded case.

### Like-for-like check

[compare](src/bin/compare.rs) prints every word of every stream with Varcha's `format` (the text of `print` and `record+print`) and with fARM64's default formatter (the text of `farm+print`), and counts the texts that are equal as printed, after collapsing runs of spaces, after also writing every `0x` number in decimal, and after also removing the spaces inside braces. The words that still differ are grouped by mnemonic; `--diff` adds LLVM 21.1.8's text as a third opinion.

```sh
target/bench-ni/release/compare target/a64-oracle/a64 --diff diff.tsv --top 70
```

| Stream | Words | Equal as printed | + spaces | + radix | + braces | Differ |
|---|---:|---:|---:|---:|---:|---:|
| backend | 147,934 | 2,725 | 65,036 | 147,929 | 147,929 | 5 |
| isolated | 90,536 | 1,939 | 38,737 | 90,530 | 90,530 | 6 |
| mixed | 454 | 23 | 222 | 454 | 454 | 0 |
| simd | 290 | 6 | 184 | 290 | 290 | 0 |
| sve | 888 | 29 | 654 | 887 | 887 | 1 |
| sme | 260 | 16 | 151 | 218 | 240 | 20 |
| inv-base | 13,098 | 3,495 | 8,997 | 13,081 | 13,081 | 17 |
| inv-simd | 8,647 | 861 | 7,739 | 8,647 | 8,647 | 0 |
| inv-sve | 14,485 | 1,683 | 10,041 | 13,604 | 13,837 | 648 |
| inv-sme | 9,611 | 36 | 545 | 545 | 7,175 | 2,436 |
| All | 286,203 | 10,813 | 132,306 | 276,185 | 283,070 | 3,133 |

The conventions are the same apart from three spellings. fARM64 pads the mnemonic to eight columns (`ldp     x29, x30, [sp], #0x10`). It writes every immediate, offset, shift amount, lane offset and SVE multiplier in hexadecimal with `0x`, including `#0x0`; Varcha writes them in decimal and keeps hexadecimal for logical and MOVI masks, as LLVM does, and for addresses. It writes SME2 vector groups as `{ z0.s, z1.s }`. Branch and literal targets are absolute in both (`b 0x147e90`), register names, arrangements, element indices, predicate qualifiers, extends and shifts are spelled alike, and both choose the same preferred aliases: MOV for ORR and ADD to or from SP, MOV for MOVZ and MOVN, CMP, CMN, TST, NEG and MVN for the zero-register forms, LSL, LSR, ASR, the SXT and UXT extends and the BFI/UBFX family for bitfield moves, ROR for EXTR, CSET, CSETM, CINC, CINV and CNEG, MUL and MNEG, and MOV for SVE DUP. After the three normalizations 283,070 of 286,203 texts (98.9%) are equal, every word of the mixed, simd and inv-simd streams and all but 1 to 20 words of the other compiler streams.

The 3,133 words that still differ fall into the groups below. LLVM 21.1.8 agrees with Varcha (ignoring case) on 3,106 of them and with fARM64 on 27.

| Group | Words | Example: Varcha · fARM64 · LLVM |
|---|---:|---|
| SME tile written as a Z register | 2,118 | `fmopa za0.s, p0/m, p1/m, z0.s, z1.s` · `fmopa z0.s, …` · as Varcha |
| SVE structure list of three or four registers | 420 | `st3w {z26.s - z28.s}, …` · `st3w {z26.s, z27.s, z28.s}, …` · as Varcha |
| SME tile slice: tile number dropped, index with `#`, no braces, `xzr` index printed | 185 | `st1w {za0h.s[w14, 0]}, p1, [x15]` · `st1w z0h.s[w14, #0x0], p1, [x15, xzr, lsl #0x2]` · as Varcha |
| The same with MOVA for the MOV alias | 124 | `mov z0.s, p0/m, za3v.s[w12, 0]` · `mova z0.s, p0/m, z3v.s[w12, #0x0]` · as Varcha |
| SVE zero index register printed | 70 | `ldff1sb {z23.h}, p7/z, [x23]` · `…, [x23, xzr]` · as Varcha |
| Predicate arrangement omitted in INCP, DECP and the saturating forms | 54 | `sqdecp z4.s, p9.s` · `sqdecp z4.s, p9` · as Varcha |
| LD1RO offset not scaled | 44 | `ld1row {z21.s}, p1/z, [x10, #-192]` · `…, [x10, #-0x6]` · as Varcha |
| ZA array vector offset with `#` | 24 | `ldr za[w15, 6], [x13, #6, mul vl]` · `ldr za[w15, #0x6], …` · as Varcha |
| SVE FMOV immediate digits | 21 | `fmov z0.s, #1.00000000` · `fmov z0.s, #1.0` · as Varcha |
| LSUI store alias | 12 | `sttset xzr, [sp]` · `ldtset xzr, xzr, [sp]` · as fARM64 |
| COMPACT arrangement | 12 | `compact z17.h, p4, z21.h` · `compact z17.d, p4, z21.d` · as Varcha |
| EXT with an extra operand | 12 | `ext z12.b, {z13.b, z14.b}, #42` · `ext z12.b, {z13.b, z14.b}, z0.b, #0x2a` · as Varcha |
| MOV of a logical immediate | 11 | `mov x9, #0x8000000180000001` · `mov x9, #-0x7ffffffe7fffffff` · `mov x9, #-9223372030412324863` |
| PSEL index with `#` | 9 | `psel p5, p9, p10.h[w14, 4]` · `…[w14, #0x4]` · as Varcha |
| FDOT index | 5 | `fdot z31.h, z31.b, z7.b[7]` · `…z7.b[3]` · as Varcha |
| ADR extend omitted | 4 | `adr z17.d, [z21.d, z22.d, uxtw]` · `adr z17.d, [z21.d, z22.d]` · as Varcha |
| System register or PSTATE field as an encoding | 3 | `mrs x8, tpidr2_el0` · `mrs x8, s3_3_c13_c0_5` · `mrs x8, TPIDR2_EL0` |
| DCPS without `#0` | 3 | `dcps3 #0` · `dcps3` · as fARM64 |
| SVE DUPM without the MOV alias | 1 | `mov z0.s, #0xff` · `dupm z0.s, #0xff` · `mov z0.s, #255` |
| CMPP alias | 1 | `cmpp sp, sp` · `subps xzr, sp, sp` · as fARM64 |

fARM64 therefore prints less in a few places: it names neither system registers nor PSTATE fields (the encoding instead), drops the ZA tile number from tile names and tile slices, omits the predicate arrangement of INCP and DECP, the extend of a vector ADR and the `#0` of DCPS, and leaves the LD1RO offset unscaled. It prints more in others: all registers of a three- or four-register SVE list and the zero index register of first-fault and non-temporal loads. Some of its texts are wrong (the tile names and slices, COMPACT, FDOT, EXT, LD1RO and ADR); those words are in the SVE and SME inventories and in the SME stream. The six compiler streams and the base and SIMD inventories print the same information. Varcha's texts are not changed by this round, and fARM64 counts as a reference as the user ruled.

### Method

The round adds `record+print` to the [jobs](#jobs): `CompactDecoder::decode_inst`, then the new `format_inst` of the 32-byte owned record into a reused `String`. It is the counterpart of `farm+print`, which decodes into fARM64's 104-byte record and formats it. `print` stays as it was: view, 304-byte expansion with effects, `format`.

Windows cannot be measured from rustbox, so each change was checked by the user-mode instructions it executes and its branch misses, counted on a P-core with the `cpu_core` PMU, as in the [C4 rounds](../../c4/README.md). `perf stat -e cpu_core/instructions/u,cpu_core/branch-misses/u` runs one job on one stream pinned to performance core 7, once with one round and once with four; the difference, divided by the words of three rounds, is the count per word. Store-forwarding failures (`cpu_core/ld_blocks.store_forward/u`) were counted the same way and located with `perf record -e cpu_core/ld_blocks.store_forward/upp`; instructions were located with `cpu_core/instructions/upp`. Timings are paired: two builds alternate as A B, B A, A B on performance core 5 at nice −20 through a pinning script that waits for a one-minute load below 80, with five rounds of at least 200,000 words. Ratios are B/A of the medians and the three per-pair ratios. The external CI runner kept the load at 50–76 during the pairs of steps 1 to 5 and at 5–7 later; ratios agreed across those conditions within a few percent. The [profile](src/bin/profile.rs) tool gained an `inst` job, `format_inst` of each word's owned record.

### Changes

Instructions are per word for `record+print`, or for `print` before `format_inst` existed. All builds use `CARGO_INCREMENTAL=0`. Each kept step executes fewer instructions on the streams it targets; step 4 also removes store-forwarding failures, and steps 6, 11 and 12 also remove branch misses, all of which cost at least as much on Skylake. Where a step measured slower on a stream it does not touch, its instructions there did not change (step 10 on the base inventory is the exception, explained there), and the ratio is a code-placement effect of the kind the [third round](#results-14-december-2026-third-round) describes.

1. **Generic output, plain lines buffered** (`dadd2c6`). Every A64 token went through `Printer::write_str`, its counting sink and the caller's `dyn Write`, which for a `String` checked the capacity and called libc `memmove` for a few bytes; digits went through `str::from_utf8`. The printing functions are now generic over an `Out` trait. `Printer` implements it with the spans, case conversion and resolution it had: a group's text is collected and written as one printer group. `format` renders into `Text`, a 128-byte aligned line with the default options that copies short pieces with two fixed-size moves, writes digits from a two-digit table and calls the destination once; text written before an error is still written. `print` instructions: backend 2,026 → 1,465 (line) → 1,320 (digits), mixed 2,176 → 1,378, SME stream 2,686 → 1,868, base inventory 2,918 → 1,725, SIMD inventory 2,951 → 1,731, SVE inventory 4,435 → 2,840, SME inventory 4,908 → 2,619. Paired `print`, line then digits: backend 0.81 then 0.89, mixed 0.74 then 0.90, simd 0.73 then 0.86, sve 0.78 then 0.92, sme 0.79 then 0.95, base inventory 0.80 then 0.89, SIMD inventory 0.84 then 0.86, SVE inventory 0.83 then 0.91, SME inventory 0.75 then 0.89. Skylake: 30–47% fewer instructions, and the per-token indirect calls and library copies are gone on any x86.
2. **`format_inst`** (`f2a682b`). The new entry point lists an owned record under a profile, which names system registers as for `Inst::to_instruction`. Common layouts fill a record in the caller's frame without returning it; SVE and SME words take the recipe once and render from the form, where the expansion and the text each took it again and the expansion also computed effects. The same commit passes the line to its flush by reference (it moved 150 bytes) and checks short lines in a 32-byte window. `record+print` against `print` of the same build: backend 1,222 against 1,279, Clang SVE2 1,538 against 1,696, Clang SME2 1,600 against 1,836, SVE inventory 2,320 against 2,827, SME inventory 2,012 against 2,582. Paired `print`: 0.94–0.96 on the compiler streams, 0.97–0.98 on the base and SIMD inventories, 1.00 on the SVE and SME inventories.
3. **Common layouts printed from the word** (`42fc558`). [layout.rs](../../../backends/arm/src/print/layout.rs) prints the integer, branch and transfer layouts that the compact reader selects directly (branches, compares and tests, ADR, add and subtract, logical, bitfield, extract, move wide, two- and three-source, conditional select and compare, multiply-add, and the integer and FP loads, stores, pairs and literals) from the word, its address and modifiers, with the same aliases and omitted operands; the logical, bitfield and register-offset printers are shared with the general printer. The general printer reached their text after dozens of mnemonic comparisons for other forms. Backend 1,222 → 708, mixed 1,281 → 753, simd 1,404 → 914, sve 1,538 → 1,124, sme 1,600 → 1,264, base inventory 1,680 → 1,550. Paired: backend and isolated 0.65, mixed 0.57, simd 0.67, sve 0.76, sme 0.82, base inventory 0.93, the other inventories 0.99–1.00. Skylake: 21–42% fewer instructions on the six compiler streams.
4. **SVE and SME text without store-forwarding stalls** (`84928ed`). The fused listings moved the 112-byte recipe form out of its option and collected the operands through `Arg::get` into an array that the text then copied. Each copy read 16-byte pieces of fields that had just been stored in smaller pieces, so the loads waited for the stores to retire. The listings now read the form in place, write each operand through `Arg::write` into its slot and read the operands by reference; the SVE text takes the form ID and operands instead of a record, and its FP immediate comes from the form. Sve 1,124 → 1,061, sme 1,264 → 1,187, SVE inventory 2,328 → 2,050, SME inventory 2,020 → 1,950. Paired: sve 0.86, sme 0.79, SVE inventory 0.84, SME inventory 0.83, the others within 1.5%. Skylake forwards no store to a wider load either, with a similar penalty.
5. **Mnemonic rules gated by encoding group** (`c2006b0`). Each mnemonic-dependent rule of the general printer (hints, barriers, system operations, moves, conditional selects, multiply-adds, table lookups, lane copies, conditional tails, shift and NOT aliases, zero-register and store aliases, prefetch and FP immediates, and the MOPS test of every load and store) applies to one or two top-level encoding groups, which the printer now tests first. `print`: backend 1,278 → 1,245, simd 1,460 → 1,405, SIMD inventory 1,690 → 1,633; `record+print`: SIMD inventory 1,650 → 1,593, base inventory 1,551 → 1,532. Paired: `print` 0.97 on backend, simd, base and SIMD inventories; `record+print` 0.99 backend, 0.98 simd and base inventory, 0.94 SIMD inventory.
6. **FP and SIMD register names as bytes** (`7b64159`). A plain line writes the bank letter, number and arrangement of an FP or SIMD register from a table by view, where five pieces were written after computing the element letter and lane count; a unit test checks the table against the computed spelling. SIMD inventory 1,593 → 1,554, simd 896 → 877, base inventory 1,532 → 1,516; branch misses on the SIMD inventory 4.54 → 3.50. Paired: SIMD inventory 0.86, simd 0.96, base inventory 0.98, SVE and SME inventories 1.01.
7. **Fewer SVE and SME operand calls** (`4689ed9`). Absent arguments no longer call `Arg::write`, SVE vector, predicate and general registers are computed inline, and the SVE text dispatches once on the argument for the operands that print no separator. Sve 1,043 → 969, sme 1,179 → 1,100, SVE inventory 2,044 → 1,729, SME inventory 1,946 → 1,906; branch misses on the SVE inventory 6.69 → 5.62. Paired: sve 0.94, sme 0.95, SVE inventory 0.85; backend +1%, SIMD inventory +2.5%, with unchanged instructions.
8. **Extension records built in place, no dotted split** (`77d65f8`). `format_inst` decoded an extension form through the view's expansion, which returned the 304-byte record through two functions; it now decodes into a record in its own frame. The general printer split every mnemonic at a dot, which only A32 and T32 mnemonics carry. Base inventory 1,517 → 1,395, SIMD inventory 1,555 → 1,465; `print` backend 1,237 → 1,187. Paired: base inventory 0.91 (`print` 0.95), SIMD inventory 0.95, backend 0.98 (`print` 0.97).
9. **Operands read by reference** (`863fdec`). The general printer copied the five operands into locals right after the decoder stored them. Base inventory 1,395 → 1,380, SIMD inventory 1,465 → 1,451; store-forwarding failures on the SIMD inventory 5.35 → 4.89 per word. Paired: base and SIMD inventories 0.98, the others within 0.7%.
10. **Plain Advanced SIMD and scalar FP forms** (`daba17d`). Forms whose text is the mnemonic with register and immediate operands print from the record; the classes and mnemonics the general printer spells otherwise (SXTL and vector MOV aliases, by-element forms, modified immediates, the 64-bit MOVI mask, table lookups, lane copies and FMOV, NOT, conditional selects and compares, compares with zero, trailing shifts) still go to it. SIMD inventory 1,451 → 1,246, simd 850 → 810, sve 947 → 931; base inventory 1,380 → 1,394. Paired: simd 0.95, SIMD inventory 0.94; base and SME inventories 1.02, the base inventory because its Advanced SIMD structure transfers were tested and refused (step 13).
11. **Register names from a table** (`ba69449`). A plain line copies a register name from a table of the 672 A64 register IDs, built in a `const` block from the printer's spellings: general registers, SP, WSP, Z, P and every FP and SIMD view. A unit test compares the table with the printer for every ID below 800. Backend 686 → 670, base inventory 1,394 → 1,352, SIMD inventory 1,246 → 1,149, simd 810 → 754, sve 931 → 893, SVE inventory 1,715 → 1,687; branch misses backend 1.69 → 1.26, base inventory 4.88 → 3.77. Paired: backend 0.89 (`print` 0.91), base inventory 0.87 (`print` 0.88), simd and SIMD inventory 0.93–0.94, sve 0.95, SVE inventory 0.96, sme and SME inventory 0.97.
12. **SVE and SME predicate registers from the table** (`6263001`). SVE Z and P registers with an element size and SME P registers with a suffix are the table name and the suffix. SVE inventory 1,687 → 1,668, SME inventory 1,887 → 1,877; branch misses on the SVE inventory 5.44 → 4.65. Paired: SVE inventory 0.94 (`print` 0.96), the others within 1% except simd `print` and the SIMD inventory, 1.02.
13. **Structure transfers skip the plain vector test** (`26f5754`) and 14. **layout kind tested before the operand array** (`10b5a9c`). Base inventory 1,352 → 1,333, backend 670 → 662, sme 1,056 → 1,048, SVE inventory 1,668 → 1,661. Paired together: 0.96–0.98 on the compiler streams, base and SVE inventories 0.98–0.99, SIMD and SME inventories 1.00.

Equality: `compare` (`6f68fa5`) and the C bindings (`ed2836c`) change no timed code. The deep self-consistency [sweep](src/bin/sweep.rs) of the whole SVE space (bits 28:25 `0010`, 1,073,741,824 cases on the four profiles) and of the SME space (`w & 0x9e000000 == 0x80000000`, 536,870,912 cases) found no difference between the compact and general readers after the `Arg` changes of steps 4 and 7.

### Rejected attempts

* Buffering `format`'s text in a stack line under the shared `Printer`. `print` took 5–14% longer (backend 81.1 → 92.6 ns): the per-token calls stayed and each piece became a copy into the line. The first round rejected the same idea; step 1 bypasses the printer for plain lines instead.
* A `(char, &str)` table for FP register names inside the printer's register function. SIMD inventory 1,593 → 1,606 instructions, simd 896 → 906, base inventory 1,532 → 1,543. Step 6 writes bytes instead.
* The register table for the Z registers of SME vector lists. SME inventory 1,877 → 1,901 instructions. Step 12 keeps it for the predicate registers only.
* SVE and SME operands collected through `Arg::get` with the form read in place and the operands read by reference. About the same instructions as step 4 (sve 1,049 against 1,061, SVE inventory 1,995 against 2,050) but slower: the kept version measured 0.95 on sve, 0.91 on sme, 0.98 on the SVE inventory and 0.89 on the SME inventory against it. Each result came back through a temporary that was read in wide pieces.

### Bindings

`format_inst` is additive and documented. The C ABI mirrors it as `va_x86_inst_format_with` mirrors the x86 packed formatter: `va_arm_inst_format(profile, inst, out, cap, needed)` with the output protocol of `va_format`, C++17 `arm::format` and Python `ArmInst.format(profile)`. Its text equals `va_format` on the record that `va_arm_inst_expand` gives under the same profile. The ABI stays 5 for a pure addition; `check_rust_abi.py` and `check_native_abi.py` (with Clang 21 layouts) agree on 302 functions, 119 records and 919 fields. The C client compares the text with `va_format` of the expansion and checks the capacity, profile and argument errors, the C++17 client lists a record, and a Python test covers a system register, an SVE word and the profile check; both clients pass the 507 parity rows and 512 profile bits, and all 434 Python tests pass. [PARITY.md](../../../bindings/PARITY.md) gains the row.

### Static costs

`varcha-arm` with `format`, release, one codegen unit, Linux ELF object measured with `llvm-size`: code 346,403 → 430,252 bytes, read-only data 87,549 → 95,496. The general printer is now instantiated for the plain line (24,730 bytes) and for `Printer` (31,259; it was 27,575 as `render`). The SVE and SME texts for the line take 9,842 and 6,445 bytes, `format_inst` with the inlined layouts 10,899. Most of the new read-only data is the 672-entry register table.

### rustbox standing

A final paired run of `6d43f0f` (A) against `10b5a9c` (B), pinned to performance core 5 at nice −20, seven rounds of at least 300,000 words, three pairs alternated A B, B A, A B at a load of 5–8. Cells are the median of the three runs' medians in ns per word; ratios are the per-run ranges against the same run's fARM64 or LLVM. [Raw output](results/printing/).

| Stream | `print` `6d43f0f` | `print` | `record+print` | `farm+print` | `llvm` | `print` / `farm+print`, `6d43f0f` | `print` / `farm+print` | `record+print` / `farm+print` | `record+print` / `llvm` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| backend | 80.95 | 47.27 | 28.90 | 51.62 | 186.83 | 1.56–1.58 | 0.91–0.92 | 0.56–0.56 | 0.15–0.16 |
| isolated | 80.64 | 46.97 | 28.77 | 51.18 | 186.38 | 1.57–1.59 | 0.92–0.92 | 0.56–0.56 | 0.15–0.15 |
| mixed | 88.23 | 44.41 | 24.04 | 50.64 | 190.72 | 1.60–1.62 | 0.87–0.88 | 0.47–0.48 | 0.12–0.13 |
| simd | 96.64 | 45.29 | 26.54 | 47.40 | 192.76 | 1.84–1.89 | 0.95–0.99 | 0.56–0.57 | 0.14–0.14 |
| sve | 112.08 | 62.02 | 32.80 | 56.00 | 199.28 | 1.87–1.89 | 1.11–1.12 | 0.59–0.59 | 0.16–0.17 |
| sme | 122.65 | 77.42 | 40.59 | 48.44 | 209.64 | 2.45–2.51 | 1.60–1.62 | 0.84–0.84 | 0.19–0.19 |
| inv-base | 163.17 | 86.97 | 78.19 | 98.47 | 279.48 | 1.59–1.61 | 0.88–0.89 | 0.79–0.80 | 0.28–0.28 |
| inv-simd | 137.63 | 73.47 | 62.51 | 87.04 | 261.09 | 1.57–1.58 | 0.84–0.85 | 0.72–0.72 | 0.24–0.24 |
| inv-sve | 234.01 | 154.83 | 85.33 | 129.72 | 339.22 | 1.78–1.82 | 1.19–1.20 | 0.66–0.66 | 0.25–0.25 |
| inv-sme | 261.31 | 170.11 | 102.61 | 157.72 | 428.89 | 1.64–1.70 | 1.06–1.08 | 0.65–0.65 | 0.24–0.24 |

A single confirmation run of the merged build `5ef5964` on the same core, seven rounds of at least 300,000 words at a load of 3.4 ([raw output](results/printing/merged-5ef5964.txt)), agrees: `record+print` is 0.47–0.83× `farm+print` and 0.12–0.28× LLVM on all ten streams, and `print` is 0.85–0.98× `farm+print` on six streams and 1.07–1.59× on Clang SVE2 and SME2 and the SVE and SME inventories.

The fARM64 medians of the two builds differed by up to 9% on the mixed, simd and Clang SVE2 streams (the reference code moves between builds), and by at most 3% elsewhere; each ratio uses its own run. Decoding did not change: the compact view is 0.47–0.95 of `farm` and the owned record 0.47–0.92, as before this round.

| Instructions per word (branch misses) | backend | isolated | mixed | simd | sve | sme | inv-base | inv-simd | inv-sve | inv-sme |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `print`, `6d43f0f` | 2,026 (2.0) | 2,032 (2.0) | 2,176 (1.0) | 2,470 (0.9) | 2,567 (1.3) | 2,686 (0.9) | 2,918 (6.5) | 2,951 (5.0) | 4,435 (8.6) | 4,908 (6.7) |
| `print`, `10b5a9c` | 1,153 (1.3) | 1,154 (1.3) | 1,193 (0.5) | 1,258 (0.4) | 1,487 (0.7) | 1,663 (0.4) | 1,517 (4.0) | 1,421 (3.3) | 2,475 (7.1) | 2,545 (5.7) |
| `record+print`, `10b5a9c` | 662 (1.3) | 664 (1.2) | 681 (0.2) | 747 (0.3) | 881 (0.4) | 1,048 (0.2) | 1,333 (3.8) | 1,147 (3.3) | 1,661 (4.6) | 1,871 (4.9) |
| `farm+print` | 992 (2.7) | 995 (2.6) | 1,009 (2.2) | 1,050 (1.4) | 1,005 (2.6) | 1,106 (1.1) | 1,210 (7.5) | 1,093 (7.2) | 1,536 (10.4) | 2,571 (10.1) |

### Gate C5

The gate row for formatting is now `record+print`, as C4 times the x86 packed-record formatter: like `farm+print` it decodes each word into an owned record and lists that record. `print` stays reported; it also builds the 304-byte record with effects, which fARM64 does not compute.

* **rustbox**: decoding is below fARM64 on all ten streams (0.47–0.95) and `record+print` is below fARM64's decoding and printing on all ten, 0.47–0.84, with the Clang SME2 stream closest; it is 0.12–0.28 of LLVM. Capstone, not rerun, printed at 700–1,004 ns in the first round. C5 passes on this host. `print` is below fARM64 on six streams (0.84–0.99) and above it on the Clang SVE2 and SME2 streams and the SVE and SME inventories (1.06–1.62).
* **Windows** (i5-9600KF): not measured; it needs a run with `record+print`. Varcha executes fewer instructions than fARM64 on seven streams (0.67–0.95 of its count), and 5–10% more on the base, SIMD and SVE inventories, where it mispredicts about half as many branches (3.3–4.6 against 7.2–10.4 per word). Skylake retires fewer instructions per cycle than Lion Cove, so those three streams carry the smallest margin there.

C5 stays Partial in [STATUS.md](../../../STATUS.md) until Windows is measured.

## Results, 14 December 2026, third round

Intel Core i5-9600KF, Windows x64, rustc 1.100.1, release profile with one codegen unit. Each run ran at high priority, pinned to core 1 (`start /high /affinity 0x02`). Other owners' builds kept the other cores busy, and a 2^32 sweep ran at below-normal priority on cores 0, 4 and 5. Six runs alternated the builds as base, new, new, base, base, new. Each run had seven rotating rounds and at least 300,000 words per sample. Cells are medians of the 21 samples of each build, in ns per word. [Raw samples](results/round-3/) · [second round](results/round-2/) · [first round](results/) · [summary script](summarize.py)

* **Base**: commit `7f9105e`, the merged second round.
* **New**: commit `a92dd0e`.
* **References**: fARM64 at `../fARM64` with `full`, and LLVM-C 21.1.0 with `+all`. Capstone was not rerun, as in the second round.

The fARM64 medians of the base and new runs agreed within 1.6% on eight streams, 3.0% on the mixed stream and 5.6% on the Clang SVE2 stream. LLVM's agreed within 7%. Ratios use each build's own reference figures. Code placement alone moved single streams by up to 10%. Two builds with the same instructions in the compact read loop, differing only in functions that loop does not reach, timed the backend stream at 9.1 and 10.2 ns.

### Decoding

fARM64 builds a 104-byte record with operands. It is the fastest reference on every stream.

| Stream | Compact view | Owned record | fARM64 | LLVM | Compact / fARM64 |
|---|---:|---:|---:|---:|---:|
| backend | 10.42 → 10.04 | 10.67 → 10.29 | 18.94 | 394.00 | 0.557 → 0.530 |
| isolated | 10.33 → 9.94 | 10.48 → 10.25 | 18.72 | 404.12 | 0.551 → 0.531 |
| mixed | 7.60 → 7.23 | 8.34 → 7.36 | 17.64 | 417.13 | 0.444 → 0.410 |
| simd | 9.54 → 8.64 | 10.11 → 8.81 | 16.69 | 407.59 | 0.564 → 0.518 |
| sve | 13.65 → 11.76 | 13.99 → 12.17 | 17.84 | 428.54 | 0.723 → 0.659 |
| sme | 18.63 → 16.75 | 19.02 → 17.16 | 20.97 | 450.76 | 0.875 → 0.799 |
| inv-base | 33.36 → 28.50 | 33.70 → 28.55 | 33.64 | 565.72 | 0.999 → **0.847** |
| inv-simd | 37.21 → 31.42 | 37.49 → 31.44 | 37.10 | 517.96 | 1.018 → **0.847** |
| inv-sve | 47.32 → 40.65 | 47.29 → 41.15 | 43.49 | 662.70 | 1.106 → **0.935** |
| inv-sme | 55.21 → 54.01 | 54.38 → 54.21 | 69.94 | 827.64 | 0.778 → 0.772 |

Reading operands and the editable record:

| Stream | Compact and operands | Record and operands | Expansion | fARM64 |
|---|---:|---:|---:|---:|
| backend | 24.11 → 25.01 | 35.95 → 36.25 | 30.98 → 30.20 | 18.94 |
| isolated | 24.40 → 24.87 | 36.32 → 36.59 | 30.79 → 30.73 | 18.72 |
| mixed | 25.21 → 25.14 | 37.59 → 36.97 | 31.38 → 30.69 | 17.64 |
| simd | 28.88 → 28.66 | 41.13 → 40.44 | 36.14 → 34.32 | 16.69 |
| sve | 45.57 → 44.01 | 59.52 → 56.20 | 55.38 → 52.27 | 17.84 |
| sme | 59.44 → 57.58 | 72.39 → 71.72 | 70.96 → 67.34 | 20.97 |
| inv-base | 87.05 → 82.60 | 97.32 → 89.63 | 89.72 → 82.37 | 33.64 |
| inv-simd | 78.44 → 69.17 | 89.05 → 79.96 | 83.88 → 71.91 | 37.10 |
| inv-sve | 132.80 → 124.38 | 146.88 → 139.47 | 148.74 → 136.71 | 43.49 |
| inv-sme | 128.87 → 128.23 | 145.98 → 145.50 | 139.10 → 139.60 | 69.94 |

### Printing

Varcha's column includes decoding and expansion, as LLVM's does.

| Stream | Varcha | fARM64 | LLVM | Varcha / LLVM |
|---|---:|---:|---:|---:|
| backend | 166.56 → 165.11 | 90.90 | 394.00 | 0.419 |
| isolated | 166.24 → 166.01 | 92.53 | 404.12 | 0.411 |
| mixed | 183.85 → 177.04 | 95.74 | 417.13 | 0.424 |
| simd | 197.85 → 193.90 | 96.70 | 407.59 | 0.476 |
| sve | 229.26 → 223.18 | 102.22 | 428.54 | 0.521 |
| sme | 256.32 → 237.13 | 112.59 | 450.76 | 0.526 |
| inv-base | 319.83 → 295.42 | 166.32 | 565.72 | 0.522 |
| inv-simd | 293.17 → 277.03 | 141.31 | 517.96 | 0.535 |
| inv-sve | 458.71 → 434.78 | 212.99 | 662.70 | 0.656 |
| inv-sme | 451.11 → 440.21 | 281.37 | 827.64 | 0.532 |

### Gate C5

Decoding is below fARM64 on all ten streams, at most 0.935 of fARM64: 0.41–0.53 on the four compiler streams, 0.66 on Clang SVE2, 0.80 on Clang SME2, 0.85 on the base and SIMD inventories, 0.94 on the SVE inventory and 0.77 on the SME inventory. The owned record is at most 0.95 of fARM64 on every stream (0.946 on the SVE inventory). Printing is below LLVM on all ten (0.41–0.66). In the comparisons of individual steps, builds of the same code put the SVE inventory between 0.92 and 0.95. Its margin is the smallest. Capstone, which prints with every decode and was 700–1,004 ns per word in the first round, was not rerun; the gate holds against fARM64 and LLVM, the faster references.

Two measurements located the remaining cost. In a stream sorted by word, where neighbouring words share a form, Varcha's SVE reads cost 27.7 ns against fARM64's 20.8. In the SVE inventory restricted to one top byte, in shuffled order, Varcha was 1.04 to 1.36 times fARM64 in every group, most in the floating-point and 0x04 integer groups. fARM64 loses more than Varcha to the dispatch between groups. Varcha's deficit was work per word. The sampling profile showed that work spread thinly over the recipe and its lookups.

## Changes

Each step passed the equality oracle with no difference in 5,910,594 cases, the self-consistency sweep over all 2^32 words on the four oracle profiles, and the workspace tests, clippy, rustfmt and rustdoc. Figures are compact reads in ns per word from paired pinned runs at each step, against the previous step. The third round's step figures come from three or four alternating runs of five rounds on the named streams.

### Third round

9. **Necessary conditions before compare trees** (`60971cf`). The Advanced SIMD selection called the crypto lookup and the mixed-precision selector, and tried the optional three-same extensions, before its main classes. The load and store chain tried RCW, the 64-byte and GCS stores and the atomic classes. Every SVE memory word passed the replicating loads, the prefetches and the SVE2.1 quadword forms of the transfer extras first. Each ended in a compare tree over sparse constants. Its branches depend on the word even when nothing matches, so shuffled streams mispredicted them for most words. Each family now starts with a branchless necessary condition: mask compares, a bit test over opcode bits 15:10, or for the quadword forms a bit table built in a `const` block from their codes. SVE words that SME might claim used to build the SME form to find out. A predicate now decides from the encodings. Unit tests check every condition against the selection it guards, exhaustively over the bits that selection reads. Advanced SIMD inventory 35.96 → 31.12, then base inventory 31.79 → 30.41, SVE inventory ratio 1.088 → 1.063 (SME claim) and 41.91 → 40.77 (transfer extras).
10. **SVE words skip the common selector** (`3484105`). Every compact read called the common selector. SVE words, which it never claims, then entered the extension reader, whose prologue saves eight registers, and only then reached the SVE selection. The reader now picks the common selector or a new SVE selector with a conditional move and calls through the pointer, so the inlined read loop keeps one call site and gains no branch. Words that SME claims still go to the extension reader. SVE inventory 44.61 → 39.93, Clang SVE2 12.24 → 11.63, Clang SME2 17.43 → 16.45, backend 10.05 → 9.87, mixed 7.26 → 7.06. Variants with a branch in the reader are among the rejected attempts. The extension reader lost its SVE test.
11. **Atomic form IDs from the word** (`a92dd0e`). A compact read of an atomic parsed the word into an operation, order and size, then re-encoded them into the form ID through a second set of matches and a search of the operation table. The single-register LSE class, the exclusive, ordered and compare-and-swap class and the RCPC unscaled class now take the form ID, availability and Should-Be-One state from the word with masks. The general decoder still parses and re-encodes. Sweeps of the three classes on the four profiles (2^23, 2^23 and 2^26 words), then of all 2^32 words, found no difference between the two. Base inventory 31.61 → 28.08, other streams unchanged.

### Second round

5. **Compact selection of the extension families** (`ebd2ce1`). Compact reads of acquire, release and unprivileged transfers, the LSE, LSFE and RCW atomics, memory tagging, MOPS, compare-and-branch, hints, system and pointer-authentication words, CRC32, cryptography and the mixed-precision Advanced SIMD forms built and discarded the 304-byte record. Each family now reports the general decoder's form ID, modifiers, flow and availability, or its error, from a head function, which the family's decoder shares where the computation depends only on the word. The compact reader tries only the families of the word's encoding group, in the general reader's order, and keeps the record for words no family claims. These views keep the `Extended` layout kind, so stored record bits and expansion are unchanged. The layout head now packs the form ID, flow, kind and availability into one word: field-wise stores read back as whole words did not forward from the store buffer, which stalled every compact read, and the common layouts' warm reads fell from 7.2 to 4.2 ns. The A64 extension path no longer copies the stream state through its result. Base inventory 52.31 → 34.77, Advanced SIMD inventory 43.06 → 38.88, backend 10.54 → 9.77, mixed 8.98 → 7.16.
6. **SVE and SME first, recipes read in place** (`4e72700`). The extension reader tests the SVE and SME groups before the Advanced SIMD selector, which never claims them. The SVE and SME briefs read the recipe's fields where the recipe wrote them: moving the 112-byte form out of its option copied it in vector-sized pieces that did not forward from the field stores. SVE availability first tests the form's primary gate against the stated profile, since the feature implications only add options and extensions; the full implication chain had cost about 5 ns per SVE word. SVE inventory 54.38 → 48.19, Clang SVE2 15.25 → 13.47, Clang SME2 21.16 → 18.30, SME inventory 55.68 → 53.79.
7. **Trimmed Advanced SIMD and SVE selections** (`1a97a1d`). The Advanced SIMD selector records the name and access counts only for the readers that use them, so the compact selection skips the name tables. SVE words that SME does not claim go from the extension reader straight to the SVE selection, inlined there. The SVE recipe's permutation and unary membership tests combine without branches, its fallbacks write the result in place instead of through `Option::or_else`, the floating-point lookup sets the streaming gate in place, and the SVE2.2 zeroing helpers inline. Advanced SIMD inventory 37.71 → 34.58, SVE inventory 47.15 → 43.61, Clang SVE2 13.18 → 11.96, base inventory 33.17 → 32.60.
8. **Integer tests by top byte** (`8fa49f6`). The base selector's remaining integer forms, which every branch, system and data-processing word without a common layout reaches, were a chain of 15 tests. They are now arms of one match on the top byte, in their old order, so a word meets only the tests of its byte; an exhaustive comparison of the old and new selections over all 2^32 words found no difference. The extension reader returns the dispatcher's result directly, which removed a vector-sized copy of the head. Base inventory 32.57 → 31.77, Clang SME2 17.41 → 16.75, SME inventory 52.66 → 51.01; the Advanced SIMD inventory measured 34.55 → 35.45, a layout effect of the kind described above.

### First round

1. **Compact SVE and SME selection** (`9f51ab1`). Compact reads of SVE and SME words built and discarded the 304-byte editable record. Two new layout kinds, appended so that stored record bits keep their meaning, take the recipe's code, modifiers and availability directly, read the name and operands from the recipe and expand through the family decoder. SVE forms compute their field mask where the arguments are built, so constant arguments fold, and skip the permutation and unary lookups outside their encodings. Indexed name tables in the SVE and SME lookups moved to static storage: as inline array literals they were materialized on the stack at every call. SVE inventory compact reads 143 → 61 ns, Clang SVE2 36.3 → 17.9 ns.
2. **SME masks, SVE index flag, inlined constructor** (`d244a1c`, `ec1477f`). SME forms precompute their field mask. SVE forms record whether an address is indexed, and the shared constructor inlines. SME matching first checks the encodings in which an SME form can occur among SVE and system words. A first version computed the index flag with an iterator, which kept every inlined constructor from folding and grew the code from 342 to 415 KB. The second commit fixed it. SME inventory 62 → 54 ns, Clang SME2 26.4 → 22.6 ns.
3. **Printing without `core::fmt`** (`19293a4`). A64 text always uses the default dialect, so numbers follow only the radix option. New helpers write the same bytes and spans as the `Printer` methods and formatting macros they replace for registers, mnemonics, keywords and immediates. Printing took 10–18% less time.
4. **Separate SVE and SME routing** (`b0f84a0`). The selection moved out of the compact reader's extension function, whose frame had grown from 168 to 424 bytes for every extension word.

In the first round's own paired runs (base `29d5e53`, new `b0f84a0`), printing fell below LLVM on every stream, compact reads of the Clang SVE2 stream fell from 37.2 to 17.2 ns and of the SVE inventory from 150.6 to 58.9 ns, and the base and Advanced SIMD inventories measured 6.9% and 2.4% slower. Those samples are in [results](results/).

### Rejected attempts

Third round. Times are compact reads from paired runs against the state the attempt was tried on. Code size was measured only for the head layout; none of the others reached a measurable gain.

* A dense four-bit dispatch for the SVE recipe on bits 31:29 and 24, with the permutation and unary tests inside the arms. SVE inventory 45.47 → 45.99 alone, 43.35 → 42.46 together with a branchless SME claim test, and 38.89 → 38.67 on the final tree, within noise.
* Branchless forms of the SVE unary group test (a bit test over a six-bit key) and of the integer-extension group test (a four-entry table). SVE inventory 42.13 → 43.81 and 43.06. The branches they replace sit before the recipe's top-byte dispatch and train its prediction.
* Routing SVE words in the reader with a branch. Ahead of the selector: SVE inventory 41.36 → 39.00, but backend 10.17 → 10.43, mixed 7.22 → 7.82 and Advanced SIMD 8.94 → 9.29. Skipping only the selector: backend 10.05 → 10.72, mixed 7.22 → 8.26. Into the selector's result slot: SVE inventory 41.15 → 39.13, backend 9.99 → 10.35. After the selector returns nothing: backend 10.28 → 12.72, mixed 7.29 → 11.69.
* An SVE arm in the selector's jump table. SVE inventory 41.36 → 41.26. With a second copy of the selector for the general decoder, the base inventory sorted by word slowed from 18.24 to 20.13.
* Splitting the extension reader into a light dispatcher and the families. SVE inventory 42.16 → 42.33, Advanced SIMD inventory 35.33 → 36.49.
* A three-entry selector table, indexed by the SVE test and a test for the load and store extension classes, which would send those classes straight to their families. Base inventory 30.39 → 32.26, backend 9.87 → 10.83: the indirect call's target alternates in the shuffled base inventory.
* The selected head's word in the layout of the view's last word, so that a read stores it whole. Without extra inlining hints the owned record lost the inlining of the view's kind accessor: backend record 10.39 → 13.44, mixed 7.39 → 13.43. With the hints every stream measured slower than without the change (backend 9.96 → 10.20, base inventory 30.76 → 31.02, SVE inventory 38.84 → 39.25). The read loop's instructions were identical to those of an earlier build that had timed the backend at 9.12. Code size +1,604 bytes with the MTE and PAuth tests below.
* Top-byte bit tests before the MTE and PAuth selections. Base inventory 31.32 → 31.06, within noise.
* Branchless class tests before the LSUI and ordered selections. Base inventory 30.67 → 31.06.

Second round. Code and read-only data are for the attempt applied to the final tree, against 350,333 and 113,701 bytes. Times are compact reads from paired runs against the state the attempt was tried on, except where marked warm.

* Routing SVE and SME words in the read function ahead of the common selector. SVE inventory 54.25 → 46.15 and Clang SME2 21.33 → 16.60, but backend 9.75 → 11.59, isolated 9.54 → 11.77 and mixed 7.02 → 8.90: the inlined read loop held more values across the call. Code +18 bytes, scalable frame 248 → 264.
* Routing them after the common selector instead. Backend 9.82 → 10.10, mixed 7.17 → 7.85, Advanced SIMD 9.31 → 9.84, SVE inventory 56.91 → 48.64. Code +18 bytes. Step 6 tests them first inside the extension reader instead.
* Keeping the extension dispatcher out of line. Base inventory 33.41 → 34.62, backend 9.46 → 9.70, SVE inventory 47.61 → 46.88. Code −487 bytes; the extension reader 9,140 → 5,694 bytes and 312 → 232 frame bytes, plus a 3,955-byte dispatcher with 168 frame bytes.
* Testing the SME claim on SVE words without branches. SVE inventory 44.88 → 43.58, but the Advanced SIMD inventory 34.87 → 36.38 (repeated: 34.64 → 36.28) and Clang SME2 17.67 → 18.14. A variant limited to SVE words gave 44.34 → 43.13 against 34.66 → 35.81. Code −277 bytes, read-only data −744.
* A separate function for SVE words with the branchless claim test. Every stream slower, for example SVE inventory 44.20 → 44.93 and base inventory 32.70 → 33.35. Code −424 bytes.
* One top-byte dispatch for the whole SVE recipe, merging the permutation and unary tests into its arms. SVE inventory 46.0 → 46.5 in group timing. Code +744 bytes, although the recipe itself shrank from 14,063 to 9,664 bytes.
* Dispatching the load and store families on bits 29:24. Base inventory 32.73 → 32.76, Advanced SIMD inventory 34.68 → 35.96. Code +1,973 bytes on the tree it was tried on.
* A 16-byte aligned head. Warm reads moved both ways, for example ordered pairs 17.6 → 20.6 ns and hints 29.7 → 27.2 ns. Code +681 bytes, extension reader frame 312 → 424.
* Inlining only the fast path of SVE availability. SVE inventory 43.84 → 44.25, Clang SME2 16.75 → 17.15. Code +2 bytes.
* Inlining the atomic form parsing and replacing its operation search with a direct mapping. Warm LSE reads 28.8 → 27.2 ns, within noise. Code +227 bytes.
* Folding the Advanced SIMD selection into the group dispatcher. The dispatcher no longer inlined: Advanced SIMD inventory 35.83 → 37.95, base inventory 32.33 → 33.11. Code +43 bytes, extension reader 9,140 → 2,486 bytes.

First round:

* Static name tables in the base, Advanced SIMD, atomic and system decoders. Operand reads on the backend stream took 24.4 → 28.9 ns, so the change was limited to SVE and SME.
* Inlining every SVE lookup into the recipe. Recipe time rose from 35 to 38.5 ns in the stream, with more code.
* Composing plain text in a local buffer and writing it once. Printing took 13% longer.

## Static costs

Windows COFF object of `varcha-arm` with `format`, one codegen unit. Frames include pushed registers and exclude callees.

| | Round 1 start | Round 2 start | 5 | 6 | 7 | 8 |
|---|---:|---:|---:|---:|---:|---:|
| Code bytes | 341,654 | 338,480 | 346,932 | 346,994 | 349,750 | 350,333 |
| Read-only data bytes | 96,502 | 111,655 | 111,995 | 112,259 | 112,949 | 113,701 |

`arm::Inst`, the compact view, the decoder and the editable record stay 32, 40, 40 and 304 bytes. The second round added 11,853 code bytes, mostly the family heads and the dispatcher inlined into the extension reader, and 2,046 bytes of read-only data, mostly jump tables.

Third round, measured from all `.text` and `.rdata` sections of the same object with `llvm-size`. That count gives 2,250 more read-only bytes than the figure above for step 8, so compare read-only data within this table only.

| | Round 3 start | 9 | 10 | 11 |
|---|---:|---:|---:|---:|
| Code bytes | 350,333 | 349,909 | 349,969 | 350,953 |
| Read-only data bytes | 115,951 | 116,071 | 116,071 | 115,999 |

| Function | Code bytes before → after | Frame bytes before → after |
|---|---:|---:|
| `CompactDecoder::extended`, now also with the atomic briefs inlined | 9,142 → 9,761 | 312 → 296 |
| `a64::base::scalable` (new), with the SVE brief inlined | 493 | 184 |
| `sve::transfer::lookup`, with the extras inlined | 6,120 → 5,943 | 264 → 360 |
| `simd::mixed::forms::vector_form` (was `vector`) | 1,429 → 1,429 | 32 → 32 |
| `sve::recipe` | 13,764 → 13,764 | 312 → 312 |
| `a64::base::select` | 2,389 → 2,389 | 56 → 56 |

A compact SVE read stacked the extension reader and the recipe: 624 bytes. It now stacks the SVE selector and the recipe: 496 bytes. An SVE memory word adds the transfer lookup, so 888 bytes become 856.

| Function | Code bytes before → after | Frame bytes before → after |
|---|---:|---:|
| `CompactDecoder::extended`, with the dispatcher, Advanced SIMD and SVE briefs inlined | 384 → 9,140 | 168 → 312 |
| `CompactDecoder::scalable` | 1,206 → 1,048 | 408 → 248 |
| `CompactDecoder::remainder` | 352 → 351 | 344 → 344 |
| `a64::control_brief` (new) | 993 | 88 |
| `ordered::Form::head` (new), as for the other family heads | 333 | 24 |
| `a64::base::select` | 2,217 → 2,384 | 56 → 56 |
| `sve::recipe` | 10,945 → 13,762 | 344 → 312 |
| `sme::recipe` | 14,689 → 14,689 | 680 → 680 |
| `print::render` | 26,676 → 26,676 | 840 → 840 |

A compact SVE read previously stacked the extension reader, the scalable selector and the recipe: 920 bytes. It now stacks the extension reader and the recipe: 624 bytes. A compact read of an extension family previously stacked the extension reader, the general fallback with its 304-byte record, the general dispatcher and the family decoder, for example 168 + 344 + 200 + 248 = 960 bytes for an LSE atomic. It now stacks the extension reader and the family's head functions: 312 to 488 bytes, the most for pointer authentication under the control dispatcher. No dynamic peak-stack or hardware counter measurement was taken.

## Remaining work

* Windows needs a run with `record+print` before C5 can pass there. The base, SIMD and SVE inventories are the streams where Varcha still executes more instructions than fARM64 (5–10%). Their extension forms go through the general printer, the Advanced SIMD selection runs twice (in the read and again in `format_inst`), and the SVE text interprets the form's arguments and rebuilds the recipe that the read already built. A per-form cache, as `InstFormatter` keeps for x86, would avoid the second recipe.
* `print` stays above fARM64 on the Clang SVE2 and SME2 streams and the SVE and SME inventories (1.06–1.62): it builds the 304-byte record with effects.
* The SVE inventory (0.935) has the smallest margin. Within each top byte Varcha still does more work per word than fARM64: the recipe builds the full 112-byte form, including the name and operand recipe, for a compact read that needs only its field mask, gates and index flag.
* Code placement moves single streams by up to 10%. Two builds with an identical read loop differed by that much on the backend stream, so step figures of a few percent are uncertain.
* Operand reads and expansion stay above fARM64's complete decode on every stream. The 48-byte `Operand` and the 304-byte record are shared with x86.
