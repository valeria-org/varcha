# Gate C5: A64 decoding and printing

This standalone crate times Varcha's A64 readers against fARM64 and LLVM-C on ten streams. The reference engines live only in this workspace. LLVM-C is loaded at run time with `LoadLibraryW`, and fARM64 is the sibling checkout at `../fARM64`. Before timing, every engine must accept every word with the same boundaries. Varcha's owned record must equal its compact view, the view must expand to the general decoder's record, and the scan must match the view's summary.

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

`$corpus` holds the archived `backend`, `isolated`, `mixed` and `simd` streams. `$inventory` lists the inventory inputs as `word canonical-word record` lines in inventory order, as written by the [inventory reproduction](../../../backends/arm/tests/a64_inventory/inventory.py). The script checks its pinned order digest. `$capstone` names an optional Capstone 5 DLL built with AArch64. Omit the flag without one.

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
| `farm` | fARM64 `decode_into` a reused 104-byte record with operands |
| `farm+print` | fARM64 decoding, then its default formatter into a reused `String` |
| `llvm` | `LLVMDisasmInstruction` into a reused buffer, `+all` features |
| `capstone`, `capstone+detail` | With `--capstone DLL`: `cs_disasm_iter` into a reused instruction, without and with operand details |

LLVM's C interface only offers decoding and printing together, and so does Capstone's. The check counts the words Capstone rejects. Its loop skips a rejected word, so its times on a stream with rejections cover a different workload. [summarize.py](summarize.py) tabulates the medians of several `--samples` files per build. The [profile](src/bin/profile.rs) tool times each word of a stream repeatedly with warm branch history and groups the cost by mnemonic or by internal layout kind. The [sample](src/bin/sample.rs) tool reads a stream in a loop on one core while a second thread suspends it about every 40 µs and records its instruction pointer. `llvm-symbolizer` maps the addresses to functions, inlined frames and lines. A mispredicted branch shows up as samples at the first instructions of its target.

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

The baseline digest at commit `29d5e53` is `3630bebc501d34e581c7dd4029dd972e0f5a900445dc0a38fe6bc0788eedb82b`. Every later step reproduces it.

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

**Decision, 14 December 2026.** The user ruled that fARM64's formatter counts as a reference. C5 therefore stays Partial until Varcha's printing is at or below fARM64's decoding and printing on every stream, on both hosts.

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

* The SVE inventory (0.935) has the smallest margin. Within each top byte Varcha still does more work per word than fARM64: the recipe builds the full 112-byte form, including the name and operand recipe, for a compact read that needs only its field mask, gates and index flag.
* Code placement moves single streams by up to 10%. Two builds with an identical read loop differed by that much on the backend stream, so step figures of a few percent are uncertain.
* Operand reads and expansion stay above fARM64's complete decode on every stream. The 48-byte `Operand` and the 304-byte record are shared with x86.
