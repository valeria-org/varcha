# Gate C4 comparisons with iced

This standalone crate times formatting, encoding, instruction information and block relocation for Varcha and iced on the same pre-decoded compiler streams. Before timing, both engines must decode the same instruction boundaries. iced lives only in this workspace.

```powershell
cargo build --offline --release --manifest-path benchmarks/c4/Cargo.toml
cmd /c start "" /b /wait /high /affinity 0x20 target\c4-bench\release\varcha-c4.exe target\inputs 5 200000
```

Prepare `target\inputs` as described in [the packed-record benchmark](../inst/README.md). The arguments are the input folder, rounds, the minimum instructions per sample and an optional operation prefix such as `format`. The output gives the median ns per instruction for each engine and their ratio.

| Operation | Varcha | iced |
|---|---|---|
| `format-*` | `x86::format` of the general record into a reused `String` | The matching formatter into a reused `String` |
| `format-*-inst` | `InstFormatter::format` of the packed `x86::Inst` with its source bytes into a reused `String` | as above |
| `encode` | `x86::encode` at the original IP | `Encoder::encode` at the original IP, reusing the buffer |
| `info` | `x86::analyze` plus a full `x86::usage` visit | `InstructionInfoFactory::info`, both use lists, and the read and written flags |
| `relocate` | `relocate` of the whole stream to IP + 16 MiB, caller storage preallocated | `BlockEncoder::encode` of the whole stream to the same address |

Each formatter, Varcha's `InstFormatter` and iced's, is created once per stream and reused across rounds. The two engines report different information. Varcha's usage also covers implicit stack and segment uses, and its effects keep conditional and undefined flags apart. Treat these figures as costs of the respective public APIs.

## 14 December 2026

Pinned on one core, five rounds, ns per instruction. Varcha relocation in this table predates the layout fix below.

| Stream | Intel | MASM | NASM | GAS | fast | encode | info | relocate |
|---|---|---|---|---|---|---|---|---|
| Mixed Rust | 175 / 62 | 177 / 64 | 180 / 63 | 207 / 65 | 164 / 18 | 225 / 26 | 131 / 23 | 961 / 139 |
| Rust backend | 186 / 80 | 191 / 84 | 192 / 81 | 210 / 80 | 173 / 25 | 244 / 36 | 145 / 25 | 451,878 / 256 |
| C++ client | 186 / 73 | 187 / 77 | 187 / 72 | 202 / 71 | 169 / 23 | 238 / 30 | 141 / 25 | 264,618 / 221 |
| Held-out Rust | 192 / 81 | 195 / 86 | 196 / 84 | 216 / 83 | 178 / 26 | 246 / 37 | 146 / 26 | 554,395 / 260 |

Each cell gives Varcha / iced.

### Linear-time layout

Relocation was quadratic in the statement count. The layout engine compared each source span with every earlier one, checked cross-block overlap for every pair of entries, and searched the whole map for every moved branch target on each pass. Now it tracks whether source spans arrive in increasing, disjoint order. When they do, the per-source check is constant time and target resolution uses a binary search. Cross-block overlap is checked on the block spans, which are contiguous, and the exact statement is located only when a block overlap exists.

[`relocate_digest`](src/bin/relocate_digest.rs) relocates each stream 16 MiB forward, 8 MiB back and in place. It hashes the output bytes and every mapping field. All 12 digests matched between the previous and the new engine. Elapsed time per relocation:

| Stream | Instructions | Before | After |
|---|---:|---:|---:|
| Rust backend | 103,117 | 36.1–73.0 s | 138–151 ms |
| C++ client | 79,790 | 23.0–24.9 s | 101–122 ms |
| Held-out Rust | 120,891 | 69.7–98.7 s | 124–144 ms |

That is about 1.1–1.4 µs per instruction, against about 0.22–0.26 µs for iced's BlockEncoder. Relocation re-decodes into the general record and re-encodes every instruction, so the remaining cost tracks the decode and encode rows above.

## Formatting

### Second round: packed records and a minimal Fast path

Median ns per instruction of two paired runs, five rounds of at least 200,000 instructions each, pinned to core 4 at high priority, i5-9600KF, rustc 1.100.1. "Record" formats the general `Instruction`, "packed" the 48-byte `x86::Inst` through a reused `InstFormatter`. Each cell gives Varcha / iced and the ratio, with iced paired separately for each row.

| Stream | Syntax | Record | Packed |
|---|---|---:|---:|
| mixed | Intel | 50.6 / 60.2, 0.84 | 60.3 / 60.1, 1.00 |
| mixed | MASM | 50.8 / 63.6, 0.80 | 60.7 / 62.8, 0.97 |
| mixed | NASM | 51.2 / 61.1, 0.84 | 60.4 / 60.0, 1.01 |
| mixed | GAS | 63.6 / 61.5, 1.03 | 70.6 / 61.2, 1.15 |
| mixed | Fast | 17.5 / 20.9, 0.84 | 21.9 / 20.8, 1.05 |
| backend | Intel | 68.8 / 77.5, 0.89 | 70.7 / 78.1, 0.91 |
| backend | MASM | 69.6 / 81.6, 0.85 | 70.8 / 81.3, 0.87 |
| backend | NASM | 69.5 / 78.6, 0.88 | 70.8 / 78.3, 0.90 |
| backend | GAS | 79.6 / 77.9, 1.02 | 79.2 / 78.9, 1.00 |
| backend | Fast | 41.0 / 27.3, 1.50 | 34.8 / 27.3, 1.28 |
| cpp | Intel | 66.8 / 72.0, 0.93 | 68.1 / 72.2, 0.94 |
| cpp | MASM | 67.2 / 76.3, 0.88 | 67.9 / 76.4, 0.89 |
| cpp | NASM | 67.1 / 72.4, 0.93 | 68.5 / 71.8, 0.95 |
| cpp | GAS | 75.5 / 71.3, 1.06 | 75.1 / 71.2, 1.05 |
| cpp | Fast | 39.6 / 24.9, 1.59 | 32.4 / 25.1, 1.29 |
| holdout | Intel | 69.3 / 77.0, 0.90 | 72.0 / 77.2, 0.93 |
| holdout | MASM | 70.1 / 81.1, 0.87 | 72.0 / 81.8, 0.88 |
| holdout | NASM | 69.9 / 77.9, 0.90 | 72.5 / 78.2, 0.93 |
| holdout | GAS | 79.6 / 77.6, 1.03 | 81.2 / 78.8, 1.03 |
| holdout | Fast | 41.2 / 28.0, 1.47 | 35.4 / 28.0, 1.26 |

Intel, MASM and NASM stay below iced from general records on every stream, and from packed records within 1% on the mixed stream and below iced on the others. Fast from general records moved from 48.6 to 17.5 ns on the mixed stream, below iced. Fast from packed records is 1.05× iced on the mixed stream and 1.26 to 1.29× on the others. GAS is 1.02 to 1.06× iced from general records and 1.00 to 1.15× from packed records. Gate C4 formatting does not pass.

Fast during development, from the C4 harness and, for the third row, an equivalent loop over the same records:

| Step | Record mixed | Record backend | Packed mixed | Packed backend |
|---|---:|---:|---:|---:|
| Start of round (`051c23f`) | 48.6 | 72.9 | | |
| Packed entry point through the plain path, with a line buffer for Fast | 29.1 | 50.6 | 49.0 | 60.3 |
| Per-form cache of mnemonic and plain-path facts, operands read singly with constant indices | 27.0 | 47.0 | 30.0 | 38.1 |
| Fast writes compile-time validated pieces to a generic writer, no line buffer | 19.0 | 45.9 | 22.7 | 37.5 |
| Fast's width rule cached per form, GAS name rules gated on the first letter (final) | 17.5 | 41.0 | 21.9 | 34.8 |

Rejected variants: pieces written with `write_str` called `memcpy` per piece (1 to 2 ns slower), length-dispatched copies of constant size were slower still, and a line buffer with a fixed UTF-8 window lost 7 ns on the mixed stream while gaining nothing on the backend stream. A 4,096-entry form table was 1.3 ns faster than 512 entries on the backend stream. The final 1,024 entries keep the formatter at about 40 KiB.

Costs found in this round, measured in isolation:

* `Inst::mnemonic` rebuilds the name through the form table, 23 ns per call on the mixed stream and 28 on the backend stream. `Inst::operands` materializes five operands in 17 to 20 ns. Reading them one at a time with constant indices takes 6 to 11 ns. `InstFormatter` caches the mnemonic, the plain-path decision and Fast's width rule per form. The streams contain 74 (mixed) to 285 (backend) distinct forms.
* `core::str::from_utf8` costs about 6 ns on an 11-byte line and about 4 ns on an aligned 16- to 64-byte window. Fast therefore writes validated `&'static str` pieces, such as `,rax` or `,qword ptr [`, a character at a time. The other syntaxes keep their line buffer and check a fixed aligned 64-byte window, whose trailing bytes are zero.
* The format functions now take any `fmt::Write` writer, so a `String` is written without a trait-object call. Callers passing `&mut dyn Write` are unchanged.
* Sorting the backend stream by form brings Fast from packed records to 28.1 ns and iced to 23.5. Branch mispredictions therefore cost Varcha about 7 ns and iced about 5 ns on the large streams. Varcha writes pieces of varying length character by character, because safe Rust cannot store a fixed-size block into a `String` and truncate it as iced does through raw pointers. The remaining 5 ns is the per-form lookup and the operand reads through `Inst`'s public accessors.
* From general records, Fast on the three large streams reads 304-byte records, which costs about 20 ns per instruction before any formatting.

[`format_equal`](src/bin/format_equal.rs) also lists all 494,838 packable records through `format_inst`, a reused `InstFormatter` and two option sets with byte-dependent and optional rules, and compares each text with the general record's. No listing differs. The AT&T vector-length fix for narrowing conversions changed 407 XED witness listings, and the baseline was regenerated after it.

### First round

Medians in ns per instruction, five rounds of at least 200,000 instructions, i5-9600KF, rustc 1.100.1. The development runs used core 4 (`/affinity 0x10`) because other benchmarks occupied core 5 at high priority. The final build pinned to core 5 gave the same figures within 3%.

| Stream | Syntax | Before | After | iced | After / iced |
|---|---|---:|---:|---:|---:|
| mixed | Intel | 172.4 | 51.5 | 63.5 | 0.81 |
| mixed | MASM | 172.5 | 51.9 | 65.8 | 0.79 |
| mixed | NASM | 168.4 | 52.5 | 64.6 | 0.81 |
| mixed | GAS | 197.3 | 62.8 | 68.9 | 0.91 |
| mixed | Fast | 162.0 | 48.6 | 19.4 | 2.51 |
| backend | Intel | 185.8 | 73.1 | 80.5 | 0.91 |
| backend | MASM | 186.7 | 70.9 | 81.5 | 0.87 |
| backend | NASM | 187.9 | 71.9 | 78.9 | 0.91 |
| backend | GAS | 204.5 | 79.7 | 80.5 | 0.99 |
| backend | Fast | 168.4 | 71.5 | 25.3 | 2.83 |
| cpp | Intel | 184.3 | 67.8 | 72.0 | 0.94 |
| cpp | MASM | 186.7 | 68.3 | 77.9 | 0.88 |
| cpp | NASM | 187.6 | 68.6 | 71.7 | 0.96 |
| cpp | GAS | 198.8 | 75.9 | 77.0 | 0.99 |
| cpp | Fast | 168.1 | 68.0 | 23.9 | 2.84 |
| holdout | Intel | 186.3 | 72.0 | 79.1 | 0.91 |
| holdout | MASM | 189.6 | 73.5 | 80.8 | 0.91 |
| holdout | NASM | 190.3 | 73.1 | 77.2 | 0.95 |
| holdout | GAS | 207.3 | 80.3 | 81.5 | 0.99 |
| holdout | Fast | 172.4 | 69.5 | 25.8 | 2.69 |

"Before" is commit `b7ce4e1` and "After" commit `93ecd94`, measured back to back. Intel, MASM and NASM are below iced on every stream. GAS is below iced on the mixed stream and within 1% on the others, which is inside the run-to-run spread of about 3%. Fast remains 2.5 to 2.8 times slower than iced's specialized fast formatter.

Each kept step on the mixed stream, measured in the same session:

| Step | Intel | MASM | NASM | GAS | Fast |
|---|---:|---:|---:|---:|---:|
| Baseline: `core::fmt` through a `Printer` and `dyn Write` per token | 172.4 | 172.5 | 168.4 | 197.3 | 162.0 |
| One generic body writing into a 128-byte buffer, register names from a compile-time table, handwritten number writer | 160.8 | 162.2 | 158.7 | 172.5 | 151.2 |
| Default options as statics, a plain path for unprefixed instructions without form-specific rules, and a key bitmap gating the size-keyword rules | 60.4 | 61.9 | 61.7 | 77.0 | 59.7 |
| Short writes as two fixed-size copies, hex digits written in place, byte-string patterns for mnemonic lists | 52.5 | 53.2 | 53.2 | 65.9 | 52.2 |
| Lean memory operand path for unprefixed instructions | 49.1 | 48.9 | 48.4 | 60.7 | 46.1 |
| GAS width-suffix list selected by first letter (final) | 51.5 | 51.9 | 52.5 | 62.8 | 48.6 |

Two experiments were dropped because they were slower: forcing inlining of the operand helpers (Fast 46 to 55 ns), and replacing the mnemonic lists with compile-time sorted or hashed sets (GAS 62 to 71 and 85 ns). Slice comparisons of constant length compile to integer compares, while a set needs a runtime-length comparison or packing.

### Where the time goes

* A `format` call that writes one byte costs 14.5 ns on the mixed stream. The harness itself, a direct `write_str` of the mnemonic into the `String`, costs 6.3 ns. The rest is the buffer, UTF-8 validation and the function frames.
* On the three large streams the 304-byte `Instruction` records do not fit in the cache. A loop that only reads the code, mnemonic, modifiers and operand count of each record takes 20 ns per instruction there and 0.2 ns on the mixed stream. iced's 40-byte records stay in the L3 cache. The second round added a formatting entry point on the packed 48-byte `x86::Inst` for this reason.
* With a single repeated instruction (no branch misprediction), Fast takes 34 ns for `mov rax, rbx`, 46 ns for `add rax, 0x10` and 50 ns for `mov rax, [rax]`, against 14, 16 and 21 ns for iced. The remaining gap is instruction count in Varcha's general rule checks, not misprediction.

### Output equality

[`format_equal`](src/bin/format_equal.rs) decodes every instruction of the four streams in 64-bit mode and all 73,294 XED witness inputs in 16-, 32- and 64-bit mode, 523,962 decodes in all. For each it writes the `format` text and four `render` variants (token spans, decimal radix with upper case, hexadecimal radix without aliases, and a resolver naming every offered address) in all six syntaxes. Every kept step reproduced the baseline files byte for byte.

```powershell
target\c4-bench\release\format_equal.exe target\inputs target\xed-inventory\inputs.tsv target\fmt-base
target\c4-bench\release\format_equal.exe target\inputs target\xed-inventory\inputs.tsv target\fmt-new target\fmt-base
```

[`format_reassemble`](src/bin/format_reassemble.rs) assembles option listings with LLVM MC and ML64. See [the x86 formatting guide](../../backends/x86/FORMAT.md#options). [`fmt_probe`](src/bin/fmt_probe.rs) prints every style for hexadecimal inputs.

## Instruction information

`c4-info` runs the `info` row alone with the same streams, rounds and medians. `--parts` adds `analyze` and `usage` on their own and `touch`, a loop that reads only the code, modifiers and operand count of each record. `--stream NAME` selects one stream.

```powershell
cmd /c start "" /b /wait /high /affinity 0x20 target\c4-bench\release\c4-info.exe target\inputs 5 200000
```

Pinned runs on the i5-9600KF, 14 December 2026, ns per instruction:

| Stream | Varcha before | Varcha after | iced | Ratio after |
|---|---:|---:|---:|---:|
| mixed | 122.2 | 46.5 | 23.9 | 1.94 |
| backend | 137.4 | 59.3 | 26.3 | 2.26 |
| cpp | 140.7 | 61.0 | 26.5 | 2.30 |
| holdout | 140.2 | 57.6 | 27.0 | 2.14 |

The change dispatches the common integer and legacy SSE move forms directly in `analyze` and `usage` (see [USAGE.md](../../backends/x86/USAGE.md#cost)). Results are unchanged: the [effects digest](../../backends/x86/examples/effects_digest.rs) matched the previous build on all 15,957,076 records. On the backend stream `touch` alone takes 11–14 ns, because each 304-byte `Instruction` is streamed from memory, against iced's 40-byte record. `analyze` takes about 31 ns and `usage` about 52 ns when run alone. Only 1.5% of the instructions in the three large streams still take the general rules.
