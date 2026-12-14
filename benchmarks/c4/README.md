# Gate C4 comparisons with iced

This standalone crate times formatting, encoding, instruction information and block relocation for Varcha and iced on the same pre-decoded compiler streams. Before timing, both engines must decode the same instruction boundaries. iced lives only in this workspace.

```powershell
cargo build --offline --release --manifest-path benchmarks/c4/Cargo.toml
cmd /c start "" /b /wait /high /affinity 0x20 target\c4-bench\release\varcha-c4.exe target\inputs 5 200000
```

Prepare `target\inputs` as described in [the packed-record benchmark](../inst/README.md). The arguments are the input folder, rounds, the minimum instructions per sample and an optional operation prefix such as `format`. `VARCHA_C4_ONLY=encode,relocate` restricts a run to the named operations. The output gives the median ns per instruction for each engine and their ratio.

| Operation | Varcha | iced |
|---|---|---|
| `format-*` | `x86::format` of the general record into a reused `String` | The matching formatter into a reused `String` |
| `format-*-inst` | `InstFormatter::format` of the packed `x86::Inst` with its source bytes into a reused `String` | as above |
| `encode` | `x86::encode` at the original IP | `Encoder::encode` at the original IP, reusing the buffer |
| `info` | `x86::analyze` plus a full `x86::usage` visit | `InstructionInfoFactory::info`, both use lists, and the read and written flags |
| `info-inst` | A full `x86::usage_inst` visit on pre-decoded `x86::Inst` records, flags from its summary | As `info` |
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

### Packed records

`info-inst` runs the same query on a pre-decoded `Vec<x86::Inst>` of the same instructions, packed with `Inst::from_instruction`. `x86::usage_inst` visits every use like `usage` and returns a `UsageSummary` whose `effects` equal `analyze_inst(i, profile, None)`, so one call gives the flags and both use lists, as iced's `info` with `rflags_read` and `rflags_written` does. `c4-info --parts` adds `analyze+usage-inst`, both queries as in the record row, `analyze-inst` and `usage-inst` alone, and `touch-inst`. The main `varcha-c4` binary has the same `info-inst` row.

Three pinned runs on core 1 (`/affinity 0x02`), 14 December 2026, ns per instruction (medians of five rounds each, range over the runs):

| Stream | Record `info` | `info-inst` | `analyze+usage-inst` | iced | `info-inst` / iced |
|---|---:|---:|---:|---:|---:|
| mixed | 48.7–50.1 | 18.7–19.3 | 25.2 | 24.3–25.1 | 0.75–0.77 |
| backend | 59.2–61.2 | 25.3–25.5 | 33.5 | 25.9–26.5 | 0.96–0.98 |
| cpp | 60.1–60.8 | 24.5–25.1 | 31.1 | 26.4–27.7 | 0.90–0.93 |
| holdout | 58.7–60.7 | 24.1–24.7 | 30.7 | 26.6–28.0 | 0.88–0.91 |

`info-inst` is below iced on all four streams. Calling `analyze_inst` and `usage_inst` separately, as the record row does with `analyze` and `usage`, computes the effects twice and stays 1.05–1.25× iced. The record row is unchanged by this work (46.6, 59.8, 60.7 and 59.8 ns for the previous build in the same session).

How the packed path got there, `usage-inst` on the mixed and backend streams from `c4-info --parts`:

* **Rule templates.** A compile-time index maps the opcode key and group of each fast form to a rule and to the conditions of the fast visit. Each rule holds the flag masks, the explicit read and write masks for zero to three operands (product forms resolved), the stack and implicit uses and one operand-dependent fix. Zero idioms and scalar register moves select the next rule. The table replaces the dispatch on the form's kind.
* **No operand array.** The first version read `Inst::operands`, which is not inlined into a large caller and builds five 48-byte operands: 44 and 49 ns. Reading only the present operands with `Inst::operand`: 37 and 42 ns.
* **No patched aggregates.** Building an `Effects` from a template and then storing single fields, and keeping the visit state in a struct passed to an out-of-line helper, made later wide copies wait for store forwarding. Building the effects and the summary once from scalars: 25 and 30 ns.
* **Scalar accessors.** `Inst::op_kind`, `op_register` and the memory accessors replace the remaining `operand` calls, and the out-of-line fallbacks take the profile by reference: `info-inst` 20 and 25 ns.

Tried and not kept: building the memory operand once before the visit, for every instruction, was 5–10% slower; reading all operands through one inlined `operands()` call depends on that call being the only one in its codegen unit, and was up to 2.5× slower otherwise.

`touch-inst` takes 0.9–3 ns per record against 10–12 ns for the 304-byte record. The [effects digest](../../backends/x86/examples/effects_digest.rs) compares the packed queries with the record queries on every record it decodes: 15,630,990 packed records, no difference.

## Encoding and relocation, 14 December 2026

Same host and pinning as above, two alternating runs of the previous build (`a0e6ad8`) and this one, both with the current harness. The harness now allocates relocation storage once per stream, as the table above describes. Before this change it allocated and filled the statement slots inside every timed call, which added 100–150 ns per instruction to Varcha. Cells give Varcha / iced in ns per instruction from the second run. The first run is within 3%.

| Stream | encode before | encode after | relocate before | relocate after |
|---|---:|---:|---:|---:|
| Mixed Rust | 220 / 26 | 36 / 26 | 689 / 130 | 221 / 127 |
| Rust backend | 234 / 35 | 51 / 35 | 1,133 / 248 | 361 / 235 |
| C++ client | 236 / 30 | 47 / 30 | 1,109 / 202 | 320 / 198 |
| Held-out Rust | 235 / 36 | 51 / 36 | 803 / 231 | 303 / 245 |

Encoding is 4.6–6.0 times faster and relocation 2.6–3.5 times. Both still trail iced: encoding by 1.4–1.6×, relocation by 1.2–1.7×. Gate C4 is not met for these rows.

### What changed

* **Direct encoding of common forms** ([write/plain.rs](../../backends/x86/src/write/plain.rs)). The checked encoder rebuilt the form, validated it and walked the generic slot and prefix rules on every call: about 85 ns for the form and its checks, 50 for the operand slots and 58 for the prefixes. A table evaluated at compile time from the handwritten recipes now covers the plain integer forms of the primary and 0F maps, the wide NOP and the legacy SSE forms with XMM operands. Each entry holds the recipe name and operand layout, the LOCK policy, the operand size that 66h or REX.W selects in each mode and the SSE memory width. The path accepts only records the checked encoder accepts, with the same bytes. Any other record, every error included, goes to the general encoder, which keeps validation and error precedence. On the pinned streams 99.6–99.9% of instructions take the direct path. The rest are mostly UD2, CDQE, TZCNT, MOVD and MOVQ.
* **Smaller per-call costs.** Register field checks use a table derived from the `Register` predicates. Compressed displacements divide by a power of two with a shift. Decoded mnemonics are separate copies of the recipe names, so pointer equality never holds; names are compared with word loads instead of a `memcmp` call. The general encoder and the direct path stay out of line.
* **Layout passes** ([layout](../../crates/layout/src/lib.rs)). Passes borrow statements instead of copying the 320-byte statement and instruction values, and copy an instruction only when the pass edits it. After a pass in which every statement encoded, an instruction without relative or IP-relative operands keeps its size without being encoded again until emission. The x86 driver reports this through the new `Engine::position_independent` hook. Moved targets are searched outward from the referring statement before the binary search: the full binary search took about 90 ns per target, 15–19 ns per instruction per pass. Placement skips reading statements when none aligns, the wrap check is skipped when no instruction has a narrow address space, and group queries are skipped for x86 through `Engine::implicit_groups`.
* **Relocation** ([relocate.rs](../../crates/disasm/src/relocate.rs)) runs the assembler's profile check on each instruction while decoding it instead of in a separate pass.

Approximate effect of each step on the development runs, with the old per-call allocation still in the harness for the first three: direct integer path, encode 225–244 to 47–84 and relocate 720–1,245 to 356–777. Layout borrowing and reuse, held-out assembly 373 to 253. SSE entries, C++ encode 84 to 57. Trims, encode about 57 to 48. Target search and the fused check, relocate 15–60 lower. Alignment-free placement, 10–20 lower. Wide NOP, C++ encode about 3 lower.

### Equality checks

```powershell
cargo run --offline --release --manifest-path benchmarks/c4/Cargo.toml --bin encode_digest -- D:\binsnake\disassemblers\varcha\target\inputs D:\binsnake\disassemblers\varcha\target\xed-inventory\inputs.tsv target\encode_lines.txt
```

[`encode_digest`](src/bin/encode_digest.rs) decodes every instruction of the four pinned streams and every XED witness input under 26 profiles: the three modes, Knights Corner, early 16-bit, strict, MPX, historical, Cyrix and AMD branch dialects and the processor table. Each record is encoded as decoded and in edited variants: six other addresses, every output size from 0 to 15, a cleared source span, three mnemonics, availability, every modifier and form-ID bit with and without the span, 5 to 23 edits per operand and 17 profile changes. It hashes each result with its exact error and the full contents of a canary-filled buffer. About 171 million encodes of 1.7 million decoded records produce one digest line per record. The lines and the per-section summary are identical to the previous build. So is the output of `relocate_digest` for all 12 placements. The encoder comparison with iced, the per-form round trip and all workspace tests pass. Unit tests check the table against `forms::form`, `profile_size`, `invalid_mode` and the memory rules for every entry, compare the public and general encoders on about 158,000 randomized records shaped after the entries, compare the inline memory and name rules with the general ones and the hinted search with a linear search from every hint, and compare relocation with decoding followed by the checked assembler.

### Cost, code size and stack

`relocate_digest.exe` grows by 12.8 KB of code (381,864 to 394,616 bytes of `.text`) and 18.7 KB of read-only data (161,376 to 180,096), mostly the entry, slot and register tables. `x86::encode` used a 712-byte frame. It now uses 128 bytes and calls the direct path (296) or the general encoder (744). A record that falls back therefore needs about 160 bytes more stack than before. The layout passes no longer hold copies of statements or instructions on the stack except for edited instructions.

### Where the time goes

Encoding reads the 304-byte record: on these streams that alone costs 15–18 ns per instruction, against 2–5 ns when the records fit in cache. On a cache-resident subset the direct path takes 36–41 ns, spread over the profile and form checks (about 16), operands (9), prefixes and opcode (5) and fields.

For the held-out stream, relocation spends about 95 ns decoding into statements, 23 on the source map, 5 on group fields, 12 per pass placing statements, 84 in its single sizing pass and 90 emitting. The Rust backend and C++ client streams need a second sizing pass, which re-encodes only the 16–25% of instructions with relative operands but still reads every statement. Of the decoding, 30–40 ns is the eager effects analysis of the general record, and the stream decoder with its 320-byte statement writes adds about 15 over a plain `x86::decode` loop.

### Relocation through packed records

Measured after the merge, on core 2 (`/affinity 0x04`), with five rounds of at least 200,000 instructions. `relocate`, `relocate_with`, `relocate_with_pairs` and `relocate_owned` now decode x86 input with `CompactDecoder::decode_inst` and expand each record with `Inst::to_instruction`, which computes no effects. Layout never reads effects. `CodeBlock::decode_in` still returns complete records, and the `relocate` documentation states that its scratch statements carry no x86 effects. `Inst::mnemonic` now takes the name of plain primary and 0F forms straight from the recipe, at about 1 ns instead of 17. Forms named by address size (LOOP and JCXZ, opcodes E0–E3), address-size overrides, PPX and ZU still rebuild the form.

| Stream | relocate before | relocate after | iced | after / iced | encode | iced |
|---|---:|---:|---:|---:|---:|---:|
| Mixed Rust | 221 | 182 | 130 | 1.40 | 39.8 | 26.7 |
| Rust backend | 361 | 326 | 228 | 1.43 | 54.8 | 36.6 |
| C++ client | 320 | 283 | 199 | 1.42 | 46.9 | 30.9 |
| Held-out Rust | 303 | 262 | 250 | 1.05 | 51.2 | 36.6 |

Decoding one instruction into the general record took 74–80 ns through `x86::decode` with effects. Through `decode_inst` and `to_instruction` it took 61–65 ns before the mnemonic change and 44–48 ns after.

Checks:

* `relocate_digest` output is identical for all 12 placements.
* The packed-record check matches all 24,598,228 decodes, including the rebuilt mnemonic.
* [`relocate_records`](../../crates/disasm/tests/relocate_records.rs) generates 24 random x86 streams in each mode and relocates each one, plus two truncated copies of it, to one of three kinds of destination. `relocate` and `relocate_owned` must give the same bytes, mappings and failures as `decode_in` followed by `assemble`. The scratch statements must equal `decode_in`'s apart from their effects, and `decode_in`'s effects must equal `x86::decode`'s. 51 of the 216 cases relocate successfully, and the rest fail with `Range` or `Truncated`. Two mutations fail the test: `decode_in` without effects, and a shifted failure index.

Merging this branch with the second decode round exposed a bug: round 2 had added opcode E3 to the plain recipes under the single name `jrcxz`, and the direct encoding table assumes a recipe name holds in every address size. The direct path then encoded `jrcxz` in 32-bit mode, where the general encoder refuses it. The unit tests of the direct table caught it after the merge. E3 now takes the general path (`b93e1e0`). `encode_digest` gives identical lines and summaries before the encoder change (`364c24f`) and after it with this fix.

### Absolute relocation kinds

The layout now binds labels to absolute memory addresses, address immediates and far pointer offsets, reduces labels and moved targets past a 16- or 32-bit IP wrap, and redirects absolute data addresses in moved code (see [BLOCKS.md](../../backends/x86/BLOCKS.md#data-addresses-in-moved-code)). None of the four streams has a flat absolute data address: the C++ stream's one displacement-only operand uses FS or GS. The passes therefore keep their previous shape. While layout reads the statements to build the source map, it notes whether any moved statement has a memory operand without base, index or IP-relative target, and asks the engine about that statement only. Only a layout that has one checks moved statements for redirection in every pass and re-encodes them after the sizes settle.

Pinned to core 4 (`/affinity 0x10`) at high priority, `VARCHA_C4_ONLY=relocate,encode`, five rounds of at least 200,000 instructions, three alternating runs each of `main` (`b5cd06d`) and this change merged into it. Medians in ns per instruction, Varcha / iced. Other builds shared the machine, so single runs vary by up to 15%.

| Stream | relocate before | relocate after | encode before | encode after |
|---|---:|---:|---:|---:|
| Mixed Rust | 188.3 / 145.2 | 187.8 / 139.9 | 39.5 / 27.4 | 39.0 / 27.0 |
| Rust backend | 339.4 / 254.7 | 341.7 / 252.8 | 53.1 / 35.8 | 52.3 / 35.9 |
| C++ client | 293.0 / 217.7 | 291.8 / 217.4 | 47.9 / 31.0 | 48.1 / 30.7 |
| Held-out Rust | 269.2 / 250.9 | 261.6 / 243.9 | 51.7 / 36.6 | 52.6 / 36.9 |

A layout-only loop, which lays out the decoded statements of each stream again and again and keeps the fastest run, resolves smaller differences. On the cache-resident mixed stream layout costs 127.3 ns per statement on `main` and 129–131 ns for this change before the merge, 134 ns after it with the same layout code. The larger streams stay within 1–4%: 277.6 against 279.3 ns (backend), 229.9 against 234.5 (C++) and 206.1 against 214.4 (held-out). Function sizes did not change with the merge, so the remaining spread on the mixed stream follows code placement.

Checks: `relocate_digest` gives the same 12 digests as `main` (`b5cd06d`) and as the commit before the change, and `encode_digest` gives identical lines and summaries.

### RIP-relative targets follow moved code

A RIP- or EIP-relative target in moved code that starts a moved instruction now follows that instruction, and any other target keeps its address, as iced's block encoder does (see [BLOCKS.md](../../backends/x86/BLOCKS.md#data-addresses-in-moved-code)). Before, every such target kept its old address. The four streams have 9,857 RIP-relative operands whose targets lie in their own address range: 9,428 at an instruction start, which now follow, and 429 inside an instruction, which stay. A moved instruction with an IP-relative operand therefore goes through the editing path of a branch in each pass.

`relocate_digest` changes for 10 of the 12 placements. Output lengths and instruction counts are unchanged. The in-place placements of the mixed and held-out streams keep their digests, because every followed target lands at its old address there. In place, the backend and C++ streams shift where a re-encoding changes an instruction's length.

| Stream | Placement | Before | After |
|---|---|---|---|
| mixed | `0x141001000` | `eae1a52498128277` | `e19b8c91c6a91a57` |
| mixed | `0x13f801000` | `3361936e266e7de5` | `97552a023c6fd95d` |
| mixed | `0x140001000` | `28253234731dd9ee` | `28253234731dd9ee` |
| backend | `0x141001000` | `4d1fdb09d192a142` | `9a65db5a76a5c97b` |
| backend | `0x13f801000` | `1d77dc6cb5895694` | `7199552c513c6deb` |
| backend | `0x140001000` | `f26715390589281a` | `9b4dea5033c09012` |
| cpp | `0x141001000` | `e60b2815a11b39f0` | `ecdddc411a539910` |
| cpp | `0x13f801000` | `677eb9effc91a0bc` | `2372cc92ecf063e2` |
| cpp | `0x140001000` | `7449bbc92df7bb9e` | `394beaf13c9931cc` |
| holdout | `0x141001000` | `711631fcabf32de0` | `7f8d222f814573df` |
| holdout | `0x13f801000` | `ad3ec5569ffbe643` | `71e261401f715061` |
| holdout | `0x140001000` | `609ec08ad43f919e` | `609ec08ad43f919e` |

[`relocate_compare`](src/bin/relocate_compare.rs) relocates each stream to the same placements with iced's `BlockEncoder` and checks every branch and IP-relative target of the decoded outputs. Both engines follow or keep the same targets at all 12 placements, with no other difference class. Instructions byte-identical to iced's: 282 of 282 (mixed), 98,827 of 103,117 (backend), 77,927 of 79,790 (C++) and 119,277 of 120,891 (held-out). `encode_digest` lines and summaries are unchanged.

Pinned to core 4 at high priority, `VARCHA_C4_ONLY=relocate,encode`, three alternating runs each of the previous commit (`26049ce`) and this change. Medians in ns per instruction, Varcha / iced:

| Stream | relocate before | relocate after | encode before | encode after |
|---|---:|---:|---:|---:|
| Mixed Rust | 173.3 / 136.6 | 184.7 / 138.0 | 37.6 / 27.2 | 38.1 / 26.2 |
| Rust backend | 320.4 / 250.5 | 331.8 / 243.7 | 52.6 / 35.6 | 55.0 / 35.8 |
| C++ client | 277.9 / 209.7 | 282.3 / 208.2 | 48.8 / 31.3 | 50.4 / 31.0 |
| Held-out Rust | 247.5 / 239.6 | 263.4 / 247.6 | 51.8 / 36.7 | 54.4 / 36.5 |

Relocation is 2–7% slower, and its ratio to iced moves from 1.01–1.33 to 1.06–1.36. The encoder did not change; its rows move within the spread of earlier runs. On the layout-only loop the mixed stream takes 136–137 ns per statement against 131–134 before, and the backend stream 284–287 against 272–286. Most of the backend cost is the editing path of its 3,551 RIP-relative instructions, which now resolve their targets in every pass as branches do.

### Tried and not kept

* **Exact replay of unchanged instructions.** Re-encoding is canonical and changes 211 instructions of the backend stream and 931 of the C++ stream, some at equal length, for example by reordering prefixes. Replay would need the sizing pass's comparison to reach emission, and the public `Mapping` has no field for it.
* **Writing output during the final sizing pass** to skip the emission encode. A later check can still fail, and layout promises no bytes before all checks pass.
* **Decoding relocation input into `x86::Inst`.** The caller's slots must hold the decoded statements afterwards, for example for `visit_layout`, and a packed record converts back without effects, so it saves nothing while slots keep the general record. The [follow-up](#relocation-through-packed-records) keeps this path for `relocate`, whose slots are scratch storage, and keeps complete records for `decode_in`: skipping the effects is itself the saving.
* **Decoding with one copy per record** in relocation: no measurable change.
* **Pointer comparison of mnemonics:** never true, as noted above.
* **Inlining the direct path into `encode`:** the same speed and a 360-byte frame under every fallback.
* **A runtime cache of recipes or mnemonic pointers:** it would add mutable global state to the encoder.
* **Absolute relocation kinds, measured on a layout-only loop over the mixed stream** (base 127–128 ns per statement): checking every moved statement for an absolute operand in `prepared`, 139; a single fused operand scan, 139; returning a map index from the target search instead of the address, 138; forcing the hinted search inline into both of its callers, 137; specializing the whole layout on a constant redirect flag, 136; a runtime flag tested inside `prepared`, 133. The kept version tests the flag before calling `prepared`, which stays as it was, at 129–131. A second pass over all statements to confirm candidates cost 20 ns per statement on the C++ stream and was replaced by asking the engine only about the candidate statement.
* **IP-relative targets, same loop** (before 131–132 ns on the mixed stream, 271–286 on the backend stream): accumulating a target flag and a data flag over all five operands in `prepared`, 141 and 294–298. One early-exit scan for either kind followed by the engine's two answers, 136–137 and 284–287, is kept. The backend stream's remaining cost is the editing path that its 3,551 RIP-relative instructions now take in every pass.
