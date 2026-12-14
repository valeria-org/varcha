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

The baseline digest at commit `29d5e53` is `3630bebc501d34e581c7dd4029dd972e0f5a900445dc0a38fe6bc0788eedb82b`.

## Results, 14 December 2026

Intel Core i5-9600KF, Windows x64, rustc 1.100.1, release profile with one codegen unit. Each run ran at high priority pinned to core 1 (`start /high /affinity 0x02`) while other owners' jobs used other cores. Six runs alternated the two builds as base, new, new, base, base, new, each with seven rotating rounds and at least 300,000 words per sample. Cells are medians of the 21 samples of each build in ns per word. [Raw samples](results/) · [summary script](summarize.py)

* **Base**: commit `29d5e53` with this benchmark, built from an archive of that commit.
* **New**: commit `b0f84a0`.
* **References**: fARM64 at `../fARM64` with `full`, LLVM-C 21.1.0 (`LLVM-C.dll` SHA-256 `9ab3481c…5c45`) with `+all`, and Capstone 5.0.9 built locally with only AArch64 (`capstone.dll` SHA-256 `93f2f6a1…5d42`, clang-cl Release) from the source archive of an earlier x86 benchmark under the main checkout's `target/`. Capstone is not part of the repository.

LLVM and Capstone are the same libraries in both builds, yet they measured 2–6% slower in the new runs than in the base runs. Machine load drifted between runs: per-run LLVM medians on the backend stream ranged from 370 to 395 ns. Gate comparisons below therefore use the reference figures from the same runs as the new build.

### Decoding

Capstone and LLVM print as they decode, so fARM64, which builds a 104-byte record with operands, is the fastest reference on every stream. Capstone 5.0.9 rejects 26 SME2 words of the Clang SME2 stream and 933 to 8,999 words of the inventory streams, so its times there are not comparable.

| Stream | Compact view | Owned record | fARM64 | LLVM | Capstone | Compact / fARM64 |
|---|---:|---:|---:|---:|---:|---:|
| backend | 10.66 → 10.58 | 10.91 → 10.89 | 18.58 | 386.37 | 848.91 | 0.569 |
| isolated | 10.57 → 10.51 | 10.86 → 10.77 | 18.45 | 389.49 | 820.07 | 0.570 |
| mixed | 9.10 → 8.86 | 8.76 → 8.73 | 17.30 | 403.26 | 1,003.92 | 0.512 |
| simd | 10.84 → 11.14 | 10.72 → 10.66 | 16.55 | 400.68 | 700.18 | 0.673 |
| sve | 37.20 → 17.19 | 37.17 → 17.12 | 18.36 | 426.94 | 909.56 | 0.936 |
| sme | 53.37 → 23.15 | 53.37 → 23.17 | 20.57 | 458.78 | 26 rejected | **1.125** |
| inv-base | 48.88 → 52.26 | 48.66 → 51.94 | 33.13 | 557.21 | 4,083 rejected | **1.577** |
| inv-simd | 42.07 → 43.09 | 41.88 → 42.82 | 36.87 | 519.26 | 933 rejected | **1.169** |
| inv-sve | 150.61 → 58.86 | 150.62 → 58.42 | 43.14 | 667.93 | 2,841 rejected | **1.364** |
| inv-sme | 103.20 → 59.86 | 103.13 → 59.26 | 70.15 | 815.95 | 8,999 rejected | 0.853 |

Reading operands and the editable record:

| Stream | Compact and operands | Record and operands | Expansion | fARM64 |
|---|---:|---:|---:|---:|
| backend | 24.54 → 24.66 | 38.09 → 37.90 | 31.59 → 31.80 | 18.58 |
| isolated | 24.71 → 24.59 | 38.38 → 38.39 | 31.63 → 31.94 | 18.45 |
| mixed | 25.16 → 25.54 | 39.37 → 39.32 | 32.01 → 32.05 | 17.30 |
| simd | 29.48 → 29.84 | 43.35 → 43.06 | 36.37 → 37.03 | 16.55 |
| sve | 80.52 → 49.22 | 94.05 → 63.73 | 84.49 → 58.65 | 18.36 |
| sme | 111.87 → 64.33 | 126.63 → 78.74 | 112.80 → 75.05 | 20.57 |
| inv-base | 92.15 → 97.86 | 103.64 → 107.62 | 93.94 → 98.69 | 33.13 |
| inv-simd | 82.14 → 84.98 | 94.15 → 96.65 | 87.08 → 87.98 | 36.87 |
| inv-sve | 289.07 → 148.76 | 313.32 → 160.56 | 279.87 → 159.88 | 43.14 |
| inv-sme | 195.41 → 129.86 | 214.00 → 146.66 | 189.07 → 141.54 | 70.15 |

### Printing

Varcha's column includes decoding and expansion, as LLVM's and Capstone's do.

| Stream | Varcha | fARM64 | LLVM | Capstone | Varcha / LLVM |
|---|---:|---:|---:|---:|---:|
| backend | 176.03 → 160.25 | 90.87 | 386.37 | 848.91 | 0.415 |
| isolated | 177.78 → 161.04 | 91.36 | 389.49 | 820.07 | 0.413 |
| mixed | 191.65 → 172.62 | 96.12 | 403.26 | 1,003.92 | 0.428 |
| simd | 212.36 → 188.33 | 96.92 | 400.68 | 700.18 | 0.470 |
| sve | 280.75 → 222.39 | 102.43 | 426.94 | 909.56 | 0.521 |
| sme | 327.82 → 243.90 | 113.47 | 458.78 | 26 rejected | 0.532 |
| inv-base | 324.43 → 314.05 | 165.01 | 557.21 | 4,083 rejected | 0.564 |
| inv-simd | 317.29 → 288.30 | 142.21 | 519.26 | 933 rejected | 0.555 |
| inv-sve | 686.51 → 469.46 | 217.47 | 667.93 | 2,841 rejected | 0.703 |
| inv-sme | 596.37 → 443.94 | 282.59 | 815.95 | 8,999 rejected | 0.544 |

Before this work Varcha printed the SVE inventory more slowly than LLVM (686.5 against 628.4 in the base runs). Earlier reports that LLVM led on the Advanced SIMD stream came from the [C interface comparison](../native/README.md), which adds `va_step`, `va_format` and record conversion at the ABI boundary. In this Rust comparison Varcha prints that stream in less than half of LLVM's time.

### Gate C5

Printing is at or below LLVM on all ten streams. Decoding is at or below the fastest reference, fARM64, on six: the four pinned compiler streams, the Clang SVE2 stream (0.94) and the SME inventory (0.85). It is not on the Clang SME2 stream (1.13), the base inventory (1.58), the scalar FP and Advanced SIMD inventory (1.17) and the SVE inventory (1.36). The gate stays Partial.

Subtracting the other words at the compact rate of the pinned streams, the SVE and SME words of the Clang streams cost about 39 ns each in the SVE2 stream and 42 ns in the SME2 stream, against fARM64's averages of 18.4 and 20.6 ns over all words. The inventory streams spread over every form with a fixed shuffle, so most branches mispredict, and they reach families that still take the general reader: 7,768 of the 13,248 base candidates and 778 of the 8,695 SIMD candidates build and discard the 304-byte editable record. In a warm per-word profile those cost 40 ns each.

On the base and SIMD inventories the new build measured 6.9% and 2.4% slower than the base build, while fARM64 in the same runs measured 3.3% and 2.1% slower. The warm profile attributes about 1.5 ns per general-path word to the added SVE and SME routing.

## Changes

Each step passed the equality oracle with no difference in 5,910,594 cases, and the workspace tests, clippy, rustfmt and rustdoc. Figures are from paired pinned runs at each step.

1. **Compact SVE and SME selection** (`9f51ab1`). Compact reads of SVE and SME words built and discarded the 304-byte editable record. Two new layout kinds, appended so that stored record bits keep their meaning, take the recipe's code, modifiers and availability directly, read the name and operands from the recipe and expand through the family decoder. SVE forms compute their field mask where the arguments are built, so constant arguments fold, and skip the permutation and unary lookups outside their encodings. Indexed name tables in the SVE and SME lookups moved to static storage: as inline array literals they were materialized on the stack at every call. SVE inventory compact reads 143 → 61 ns, Clang SVE2 36.3 → 17.9 ns.
2. **SME masks, SVE index flag, inlined constructor** (`d244a1c`, `ec1477f`). SME forms precompute their field mask. SVE forms record whether an address is indexed, and the shared constructor inlines. SME matching first checks the encodings in which an SME form can occur among SVE and system words. A first version computed the index flag with an iterator, which kept every inlined constructor from folding and grew the code from 342 to 415 KB. The second commit fixed it. SME inventory 62 → 54 ns, Clang SME2 26.4 → 22.6 ns.
3. **Printing without `core::fmt`** (`19293a4`). A64 text always uses the default dialect, so numbers follow only the radix option. New helpers write the same bytes and spans as the `Printer` methods and formatting macros they replace for registers, mnemonics, keywords and immediates. Printing took 10–18% less time.
4. **Separate SVE and SME routing** (`b0f84a0`). The selection moved out of the compact reader's extension function, whose frame had grown from 168 to 424 bytes for every extension word.

### Rejected attempts

* Static name tables in the base, Advanced SIMD, atomic and system decoders. Operand reads on the backend stream took 24.4 → 28.9 ns, so the change was limited to SVE and SME.
* Inlining every SVE lookup into the recipe. Recipe time rose from 35 to 38.5 ns in the stream, with more code.
* Composing plain text in a local buffer and writing it once. Printing took 13% longer.

## Static costs

Windows COFF object of `varcha-arm` with `format`, one codegen unit. Frames include pushed registers and exclude callees.

| | Before | After |
|---|---:|---:|
| Code bytes | 341,654 | 338,480 |
| Read-only data bytes | 96,502 | 111,655 |
| `arm::Inst`, view, decoder, editable record | 32, 40, 40, 304 | unchanged |

The read-only data grew by 15,153 bytes, mostly the static name tables.

| Function | Code bytes before → after | Frame bytes before → after |
|---|---:|---:|
| `CompactDecoder::extended` | 310 → 386 | 168 → 168 |
| `CompactDecoder::scalable` (new) | 1,207 | 408 |
| `CompactInstruction::replay` | 353 → 397 | 376 → 376 |
| `sve::recipe` | 9,599 → 10,947 | 632 → 344 |
| `sve::decode` | 4,577 → 1,512 | 712 → 552 |
| `sme::recipe` | 14,645 → 14,691 | 472 → 680 |
| `print::render` | 29,667 → 26,678 | 1,176 → 840 |
| `print::reg` | 676 → 669 | 120 → 104 |

A compact SVE read previously stacked the frames of the extension function, the general fallback, the general extension dispatcher, `sve::decode` and the recipe: 2,056 bytes before any lookup. It now stacks the extension function, the scalable selector and the recipe: 920 bytes. The SVE lookups' own frames fell as well, for example integer 456 → 72, transfers 648 → 264 and predicates 328 → 88 bytes. No dynamic peak-stack or hardware counter measurement was taken.

## Remaining work

* The general extension path. Loads and stores with acquire, release and unprivileged forms, the LSE, LSFE and RCW atomics, memory tagging, compare-and-branch, hints and system transfers still decode a full record for a compact read. Compact selectors for these families, as for SVE, or a dispatcher that skips families by encoding group, are the next step for the base inventory.
* The SVE recipe. In the shuffled inventory a recipe takes about 35 ns, half of it branch mispredictions, and copies its 112-byte form between lookups. Fewer levels or a smaller form would help the SVE inventory and the Clang SME2 stream.
* The Advanced SIMD selector takes 27 ns per inventory word against 12 for scalar FP.
* Operand reads and expansion stay above fARM64's complete decode on every stream. The 48-byte `Operand` and the 304-byte record are shared with x86.
