# Gate C4 comparisons with iced

This standalone crate times formatting, encoding, instruction information and block relocation for Varcha and iced on the same pre-decoded compiler streams. Before timing, both engines must decode the same instruction boundaries. iced lives only in this workspace.

```powershell
cargo build --offline --release --manifest-path benchmarks/c4/Cargo.toml
cmd /c start "" /b /wait /high /affinity 0x20 target\c4-bench\release\varcha-c4.exe target\inputs 5 200000
```

Prepare `target\inputs` as described in [the packed-record benchmark](../inst/README.md). The arguments are the input folder, rounds and the minimum instructions per sample. The output gives the median ns per instruction for each engine and their ratio. `VARCHA_C4_ONLY=encode,relocate` restricts a run to the named operations.

| Operation | Varcha | iced |
|---|---|---|
| `format-*` | `x86::format` into a reused `String` | The matching formatter into a reused `String` |
| `encode` | `x86::encode` at the original IP | `Encoder::encode` at the original IP, reusing the buffer |
| `info` | `x86::analyze` plus a full `x86::usage` visit | `InstructionInfoFactory::info`, both use lists, and the read and written flags |
| `relocate` | `relocate` of the whole stream to IP + 16 MiB, caller storage preallocated | `BlockEncoder::encode` of the whole stream to the same address |

The two engines report different information. Varcha's usage also covers implicit stack and segment uses, and its effects keep conditional and undefined flags apart. Treat these figures as costs of the respective public APIs.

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

### Tried and not kept

* **Exact replay of unchanged instructions.** Re-encoding is canonical and changes 211 instructions of the backend stream and 931 of the C++ stream, some at equal length, for example by reordering prefixes. Replay would need the sizing pass's comparison to reach emission, and the public `Mapping` has no field for it.
* **Writing output during the final sizing pass** to skip the emission encode. A later check can still fail, and layout promises no bytes before all checks pass.
* **Decoding relocation input into `x86::Inst`.** The caller's slots must hold the decoded statements afterwards, for example for `visit_layout`, and a packed record converts back without effects, so it saves nothing while slots keep the general record.
* **Decoding with one copy per record** in relocation: no measurable change.
* **Pointer comparison of mnemonics:** never true, as noted above.
* **Inlining the direct path into `encode`:** the same speed and a 360-byte frame under every fallback.
* **A runtime cache of recipes or mnemonic pointers:** it would add mutable global state to the encoder.
