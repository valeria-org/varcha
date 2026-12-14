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
cmd /c start "" /b /wait /high /affinity 0x02 target\release\c5.exe $out 7 300000 --samples samples.csv
```

`$corpus` holds the archived `backend`, `isolated`, `mixed` and `simd` streams. `$inventory` lists the inventory inputs as `word canonical-word record` lines in inventory order, as written by the [inventory reproduction](../../../backends/arm/tests/a64_inventory/inventory.py). The script checks its pinned order digest.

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

LLVM's C interface only offers decoding and printing together. The texts follow different conventions: LLVM prints branch targets relative to the instruction and separates the mnemonic with a tab. The check counts how many Varcha texts equal LLVM's after replacing the tab.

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
