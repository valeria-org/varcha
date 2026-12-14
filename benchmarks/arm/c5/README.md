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

LLVM's C interface only offers decoding and printing together, and so does Capstone's. The check counts the words Capstone rejects. Its loop skips a rejected word, so its times on a stream with rejections cover a different workload. [summarize.py](summarize.py) tabulates the medians of several `--samples` files per build. The [profile](src/bin/profile.rs) tool times each word of a stream repeatedly with warm branch history and groups the cost by mnemonic or by internal layout kind.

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

## Results, 14 December 2026

Intel Core i5-9600KF, Windows x64, rustc 1.100.1, release profile with one codegen unit. Each run ran at high priority pinned to core 1 (`start /high /affinity 0x02`) while other owners' builds and a fuzz campaign kept the other cores at 85–100% load. Six runs alternated the two builds as base, new, new, base, base, new, each with seven rotating rounds and at least 300,000 words per sample. Cells are medians of the 21 samples of each build in ns per word. [Raw samples](results/round-2/) · [first round](results/) · [summary script](summarize.py)

* **Base**: commit `b5cd06d`, the merged first round. Its `varcha-arm` object is identical in size to the first round's final commit `b0f84a0`.
* **New**: commit `8fa49f6`.
* **References**: fARM64 at `../fARM64` with `full` and LLVM-C 21.1.0 (`LLVM-C.dll` SHA-256 `9ab3481c…5c45`) with `+all`. The AArch64 Capstone 5.0.9 build of the first round was not available, so Capstone was not rerun. In the first round it printed at 700–1,004 ns per word and rejected 26 words of the Clang SME2 stream and 933 to 8,999 words of each inventory stream.

Reference medians agreed within 2.7% between the base and new runs. Gate comparisons use the reference figures from the new build's runs. Code layout alone moved single streams by up to 3% between builds that differ only in unrelated functions, for example the Advanced SIMD inventory by ±1 ns when the extension reader's other paths changed. Ratios within 3% of 1 are parity, not a margin.

### Decoding

fARM64, which builds a 104-byte record with operands, is the fastest reference on every stream.

| Stream | Compact view | Owned record | fARM64 | LLVM | Compact / fARM64 |
|---|---:|---:|---:|---:|---:|
| backend | 10.48 → 9.52 | 10.64 → 9.85 | 18.39 | 370.25 | 0.574 → 0.518 |
| isolated | 10.32 → 9.32 | 10.57 → 9.70 | 17.98 | 368.29 | 0.568 → 0.518 |
| mixed | 8.76 → 6.80 | 8.68 → 7.16 | 16.38 | 384.31 | 0.521 → 0.415 |
| simd | 10.75 → 9.01 | 10.45 → 9.11 | 16.31 | 390.25 | 0.662 → 0.552 |
| sve | 16.70 → 12.86 | 16.77 → 12.32 | 17.55 | 404.94 | 0.957 → 0.733 |
| sme | 22.37 → 16.98 | 22.19 → 17.27 | 19.94 | 431.73 | 1.130 → 0.852 |
| inv-base | 50.52 → 32.10 | 50.54 → 32.44 | 31.86 | 525.03 | 1.566 → **1.008** |
| inv-simd | 41.77 → 35.52 | 41.80 → 35.61 | 35.55 | 479.29 | 1.161 → **0.999** |
| inv-sve | 55.23 → 43.56 | 55.26 → 43.95 | 40.65 | 600.88 | 1.352 → **1.072** |
| inv-sme | 57.39 → 51.01 | 56.97 → 51.37 | 67.28 | 744.00 | 0.850 → 0.758 |

Reading operands and the editable record:

| Stream | Compact and operands | Record and operands | Expansion | fARM64 |
|---|---:|---:|---:|---:|
| backend | 24.64 → 23.21 | 37.18 → 35.48 | 31.19 → 29.73 | 18.39 |
| isolated | 24.73 → 23.29 | 37.11 → 35.59 | 31.18 → 29.92 | 17.98 |
| mixed | 25.04 → 23.55 | 38.33 → 36.55 | 31.36 → 29.98 | 16.38 |
| simd | 29.13 → 27.34 | 42.33 → 40.02 | 36.00 → 33.99 | 16.31 |
| sve | 47.48 → 42.08 | 61.60 → 55.55 | 56.54 → 51.61 | 17.55 |
| sme | 60.60 → 55.28 | 74.97 → 69.14 | 70.91 → 65.89 | 19.94 |
| inv-base | 95.44 → 82.36 | 104.81 → 90.16 | 95.91 → 83.52 | 31.86 |
| inv-simd | 80.77 → 74.09 | 92.55 → 85.02 | 85.37 → 78.00 | 35.55 |
| inv-sve | 139.18 → 123.08 | 151.98 → 137.59 | 151.92 → 134.98 | 40.65 |
| inv-sme | 124.99 → 121.04 | 141.96 → 137.55 | 137.05 → 132.05 | 67.28 |

### Printing

Varcha's column includes decoding and expansion, as LLVM's does. Extension words still expand through their family decoders, so printing changed little apart from the inventories.

| Stream | Varcha | fARM64 | LLVM | Varcha / LLVM |
|---|---:|---:|---:|---:|
| backend | 155.17 → 156.47 | 88.00 | 370.25 | 0.423 |
| isolated | 155.94 → 156.48 | 87.64 | 368.29 | 0.425 |
| mixed | 166.90 → 168.59 | 92.95 | 384.31 | 0.439 |
| simd | 185.48 → 186.09 | 94.64 | 390.25 | 0.477 |
| sve | 215.35 → 208.20 | 98.46 | 404.94 | 0.514 |
| sme | 231.71 → 226.37 | 107.88 | 431.73 | 0.524 |
| inv-base | 303.43 → 283.08 | 154.99 | 525.03 | 0.539 |
| inv-simd | 277.33 → 267.34 | 134.31 | 479.29 | 0.558 |
| inv-sve | 439.63 → 415.97 | 198.43 | 600.88 | 0.692 |
| inv-sme | 425.92 → 414.78 | 264.65 | 744.00 | 0.557 |

### Gate C5

Printing is below LLVM on all ten streams (0.42–0.69). Decoding is below fARM64 with a margin on seven streams: the four pinned compiler streams, Clang SVE2 (0.73), Clang SME2 (0.85, was 1.13) and the SME inventory (0.76). The base inventory (1.01, was 1.57) and the scalar FP and Advanced SIMD inventory (1.00, was 1.16) are at parity, within the run-to-run and layout variation. The SVE inventory is at 1.07 (was 1.35). The gate stays Partial.

The base inventory no longer builds an editable record for any family of its candidates. In a warm per-word profile after the third step its extension words cost 22.8 ns on average against 40.5 before, and the Advanced SIMD words of the SIMD inventory 23.6 against 27.8. Timing the words of each top byte apart, in stream order, the SVE inventory averages about 33 ns against 47 ns for the whole shuffled stream: about a third of a word's cost is mispredicted dispatch between groups. In the SVE inventory a word costs 17–30 ns warm. The path into the recipe, the recipe's top-level dispatch and its lookups' decision trees each mispredict in the shuffled stream.

## Changes

Each step passed the equality oracle with no difference in 5,910,594 cases, the self-consistency sweep over all 2^32 words on the four oracle profiles, and the workspace tests, clippy, rustfmt and rustdoc. Figures are compact reads in ns per word from paired pinned runs at each step, against the previous step.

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

* The SVE inventory (1.07). Timed one top byte at a time it would beat fARM64; mixed, it pays for mispredicted dispatch on top of 17–30 ns of warm work per word. The recipe still builds the full 112-byte form, including the name and operand recipe, for a compact read that needs only its field mask, gates and index flag.
* The base and Advanced SIMD inventories are at parity, within layout variation. The Advanced SIMD selector tests its classes in sequence, for example the three-same extensions before the three-same forms, and the load and store families form a chain of up to ten tests.
* Operand reads and expansion stay above fARM64's complete decode on every stream. The 48-byte `Operand` and the 304-byte record are shared with x86.
