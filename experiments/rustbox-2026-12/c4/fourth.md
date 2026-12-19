## Fourth round, 14 December 2026

This round changes Varcha only; Zydis rows are added separately. At its start the open misses on rustbox were Fast from packed records on the three large streams (1.15–1.25× iced), GAS (1.02–1.06×) and encoding (1.06–1.11×) on the mixed stream, and relocation from bytes on all four streams (1.11–1.75×). On Windows (third round) they were Fast on the large streams (1.09–1.15×), encoding on the C++ and mixed streams (1.07–1.19×) and relocation (1.11–1.27×, except the held-out stream).

### Method

Windows could not be measured from rustbox. Each change was therefore checked by the user-mode instructions it executes, as the Windows rounds were, and by its branch misses. A scratch counter, not part of the repository, opens the instruction, branch-miss and cycle counters of the P-core PMU (`cpu_core`) with `perf_event_open`, counts repeated passes of one job over one stream pinned to performance core 7, and reports the median of three repeats per listed, encoded or relocated instruction. The jobs are those of the harness: a reused `InstFormatter`, an `InstEncoder` and `relocate`, and iced's formatters, its encoder, and its decoder followed by `BlockEncoder`. Costs were located with `perf record -e cpu_core/instructions/upp` and, for single records, with `gdb` instruction traces. Counts depend on what the caller inlines: the counter's Varcha counts for Fast are about 10% higher than in the counter's first build, so every comparison below uses one counter build.

Timings come from `varcha-c4` pinned to core 7 at nice −20, five rounds of at least 200,000 instructions, with the two builds alternated for three pairs, all built with `CARGO_INCREMENTAL=0`. The one-minute load average was 7–10, so the times are lower than in [the rustbox baseline](#rustbox-14-december-2026); compare the ratios.

### Changes

Kept, in order. Instructions and branch misses are per instruction from the counter, iced's for comparison. The timings are paired runs of each commit against the one before it; "Varcha" is the ratio of Varcha's median times.

* **Encoder direct path for packed records** (`a11b838`; [write/plain.rs](../../backends/x86/src/write/plain.rs), [write.rs](../../backends/x86/src/write.rs)).
  * SSE entries no longer rebuild a packed record's mnemonic to compare it with the entry's name. A `NAMED` flag marks the entries whose packed records the entry always names, as the plain recipes already were, and a test checks every SSE entry in every mode with every modifier the direct path accepts. MOVAPS from memory: 744 to 456 instructions.
  * UD2 takes the direct path. The system family gives it the plain recipe's name, layout and size, which the table tests confirm. The three UD2 records of the mixed stream had cost 28 instructions per record of that stream.
  * The operand size selector is precomputed per entry and mode, two bits per size, instead of comparing three sizes. Committing one to three bytes no longer calls `memcpy`. Address registers skip the byte-register flags. `delta` and `Inst::memory_displacement` are inlined into the direct path, and the test for further operands reads one kind field.

  `encode-inst` instructions, mixed 435 to 367 (iced 345), backend 432 to 381 (372), C++ 451 to 378 (383), held-out 428 to 377 (380); branch misses unchanged. Paired: Varcha 0.78× on the mixed, 0.92× on the backend, 0.85× on the C++ and 0.92× on the held-out stream; `encode-inst` against iced 1.03–1.07 to 0.81–0.84, 0.91–0.92 to 0.82–0.84, 0.98–0.99 to 0.83–0.84 and 0.90 to 0.83. The general record's `encode` shares the path: 0.88× on the mixed stream, 0.96–0.98× on the others. Why it should carry to Skylake: it removes 12–16% of the instructions of every record without adding a data-dependent branch or a call.
* **Relocation copies** (`746a58e`; [relocate.rs](../../crates/disasm/src/relocate.rs), [layout](../../crates/layout/src/lib.rs)). A fifth of the cycles of relocating the backend stream went to `memmove`. Each decoded record was expanded on the stack and copied into its 320-byte slot, and every pass moved each edited instruction (branches and RIP-relative operands) through `prepare_in`'s result, the `Prepared` enum and `map_err`. Now `decode_x86` hands each packed record to its caller, and the scratch path builds the statement in its slot field by field, as `Inst::to_instruction` does. The passes edit a copy of the stored instruction in one scratch `Option<Instruction>` through `prepare_edit`, and `prepared` returns a reference to the stored or the edited instruction. `prepare` and `emit_group` keep `prepare_in`. `relocate-bytes` instructions, from the previous commit: mixed 2178 to 1905, backend 2782 to 2401, C++ 2517 to 2199, held-out 2304 to 2006. Paired against the previous commit: Varcha 0.84×, 0.89×, 0.87× and 0.89×; `relocate-bytes` against iced 1.25–1.26 to 1.04–1.07, 1.43–1.46 to 1.28–1.30, 1.47–1.52 to 1.30–1.31 and 1.12–1.14 to 1.01–1.02. Why it should carry to Skylake: each avoided copy is about 300 bytes of loads and stores, 12–14% of the instructions.
* **Default profile first** (`5df217f`). The general record carries its profile, so `x86::encode` ran `check_profile` and the dialect masks on every call, about 50 instructions, and layout encodes each relocated instruction two to three times. `serves` now accepts a profile equal to `DEFAULT` first; a test checks that the full rule serves `DEFAULT`. `relocate-bytes` instructions: mixed 1905 to 1868, backend 2401 to 2361, C++ 2199 to 2161, held-out 2006 to 1970. Paired: Varcha 0.96× on the mixed stream, unchanged within 0.5% on the others; the general `encode` 0.96× on the mixed stream.
* **AT&T and alias facts per form** (`a93952b`; [plain.rs](../../backends/x86/src/print/plain.rs), [view.rs](../../backends/x86/src/print/view.rs)). The plain path compared each mnemonic with the AT&T suffix lists of `gas_suffix` (about 45 instructions), with JMP/CALL and MOVSX/MOVZX/MOVSXD, and, for each 64-bit register operand, with the dword-alias list. These depend on the form alone, except for the `gas_suffix` rules that read operands, the address width or the forced-suffix option, which `simple` excludes from the plain path. The form cache of `InstFormatter` now holds a facts byte: whether those rules apply, otherwise the number of data-width suffixes, and the branch, extension and alias facts. A general record still runs every rule. `format-gas-inst` instructions: mixed 801 to 721 (iced 785), backend 860 to 787, C++ 864 to 785, held-out 871 to 796; branch misses 0.56 to 0.23 on the mixed and 1.39 to 1.26 on the backend stream. Intel, MASM and NASM from packed records execute 1.6–2.4% fewer instructions. Paired: GAS from packed records 0.83× on the mixed, 0.91× on the backend, 0.89× on the C++ and 0.91× on the held-out stream, against iced 1.07–1.08 to 0.73–0.87 on the mixed stream; the other rows within 1.2%. Why it should carry to Skylake: 9–10% fewer instructions and fewer branch misses.
* **Equal mnemonic strings** (`9fc83c7`). A relocated record is expanded from a packed one, whose plain forms are named by the recipe's own string, so the general record's name check often compared a string with itself. `same_name` now accepts equal pointers and lengths first. `relocate-bytes` 8–14 instructions fewer. Paired: Varcha 0.97× on the mixed and 0.98–1.00× on the other streams; the general `encode` 0.96× on the mixed stream.

Instructions per instruction, 2ac3209 → this round / iced:

| Row | mixed | backend | cpp | holdout |
|---|---:|---:|---:|---:|
| format-fast-inst | 327 → 324 / 297 | 376 → 370 / 344 | 409 → 400 / 351 | 382 → 375 / 349 |
| format-gas-inst | 801 → 721 / 785 | 860 → 787 / 954 | 864 → 785 / 939 | 871 → 796 / 961 |
| format-intel-inst | 691 → 674 / 747 | 768 → 755 / 936 | 784 → 767 / 935 | 782 → 768 / 941 |
| format-masm-inst | 695 → 678 / 766 | 778 → 766 / 992 | 801 → 784 / 993 | 795 → 781 / 997 |
| format-nasm-inst | 693 → 676 / 740 | 774 → 761 / 931 | 785 → 768 / 920 | 790 → 776 / 937 |
| encode-inst | 435 → 367 / 345 | 432 → 381 / 372 | 451 → 378 / 383 | 428 → 377 / 380 |
| relocate-bytes | 2267 → 1860 / 1524 | 2841 → 2353 / 1725 | 2577 → 2147 / 1628 | 2352 → 1963 / 1728 |

Branch misses per instruction, same runs:

| Row | mixed | backend | cpp | holdout |
|---|---:|---:|---:|---:|
| format-fast-inst | 0.02 → 0.03 / 0.07 | 1.44 → 1.45 / 1.06 | 0.59 → 0.60 / 0.55 | 1.41 → 1.43 / 1.11 |
| format-gas-inst | 0.56 → 0.23 / 0.29 | 1.39 → 1.26 / 1.96 | 0.72 → 0.64 / 1.23 | 1.42 → 1.31 / 1.96 |
| encode-inst | 0.04 → 0.04 / 0.07 | 1.26 → 1.30 / 1.42 | 0.55 → 0.54 / 0.60 | 1.27 → 1.30 / 1.45 |
| relocate-bytes | 0.87 → 0.80 / 0.97 | 7.13 → 7.01 / 5.69 | 3.31 → 3.08 / 2.54 | 5.47 → 5.37 / 5.51 |

Encoding and relocation execute 12–18% fewer instructions with the same branch misses, and GAS 9–10% fewer with fewer misses. Fast is unchanged.

### Standing on rustbox

A final paired run of `2ac3209` against `9fc83c7`, three pairs as above. Cells give Varcha / iced in ns per instruction (medians of the three runs) and the range of the per-run ratios. The gate rows, on packed records:

GATE_TABLE

The rows on general records and against iced's block encoder alone, same runs:

GENERAL_TABLE

On rustbox the packed rows now pass for Intel, MASM, NASM and GAS formatting, encoding and instruction information on all four streams, Fast on the mixed stream, and relocation from bytes on the held-out stream (0.98–1.00×, without margin). They miss for Fast on the three large streams (1.14–1.25×) and for relocation from bytes on the mixed (1.01–1.03×), backend (1.26–1.32×) and C++ streams (1.28–1.29×). Gate C4 does not pass on rustbox.

On Windows the third round's misses were Fast on the large streams, encoding on the mixed and C++ streams and relocation. This round's commits have not been measured there yet and need a Windows run. By instruction count, encoding from packed records now executes 6% more instructions than iced on the mixed stream and fewer than iced on the others, against 26% and 18% more on the mixed and C++ streams before. Relocation executes 13–15% fewer instructions than before and Fast the same.

### Tried and not kept

* **Fast through a line window.** Pieces copied as 16-byte blocks into a 64-byte window at a position taken modulo the window, hexadecimal digits computed for all positions at once, then one UTF-8 check of the window and one `write_str`. Branch misses on the backend stream fell from 1.51 to 0.83 per instruction and cycles from 96 to 83 (iced 82.5), but the check took 55–70 instructions, and its loads waited for the overlapping block stores to commit (3.9 blocked store forwards per instruction, from none). The mixed stream went from 298 to 314 instructions and from 41.7 to 53.8 cycles (iced 45.3), and the C++ stream gained nothing (73.9 to 75.8 cycles). Checking 32 bytes for lines that fit (99.5% do): 307 instructions and 51 cycles on the mixed stream. Without the check, measured once with an unchecked conversion that cannot be kept: 236 instructions and 39 cycles on the mixed stream, 287 and 71 on the backend stream. The check is the cost, and safe Rust has no cheaper way to hand bytes to a `fmt::Write`.
* **Fast with the window assembled in a register**, eight bytes at a time, so that the check's loads read whole stored words: 391 instructions and 69 cycles on the mixed stream, as every piece became a dependent shift and merge.
* **Fast pieces as constant-length `write_str` calls** selected by a `match` on the length: with arms for 1–8 bytes, 298 to 281 instructions on the mixed and 343 to 321 on the backend stream, the same cycles (41.7 and 96–100) and branch misses (1.51 to 1.45). With 16 arms and the size keyword through the same `match`, `<String as Write>::write_str` was no longer inlined: 352 and 397 instructions.
* **Skipping the legacy prefix stores** of the encoder's direct path when no prefix is present: 2.8 instructions fewer on the mixed stream for one more data-dependent branch.
* **Layout statement loops without the flattened iterator.** Nested loops over blocks and statements saved 17–21 instructions per relocated instruction (1%) for a reindented 300-line diff of the layout passes, and a small inlined iterator 7–10; neither was kept.

### Checks

`encode_digest` gives the same lines and summaries as `2ac3209` and, with `VARCHA_ENCODE_INST=1`, no packed difference in any section. `relocate_digest` gives the same 12 digests, and `relocate_compare` reports 0 unexplained differences from iced's block encoder. `format_equal` reproduces every listing of `2ac3209`, all 494,838 packed listings included. FORMAT_REASSEMBLE VERIFY_RESULTS

### What remains

* **Fast on the large streams.** Varcha executes about as many instructions as iced (370 against 344 on the backend stream) but mispredicts 1.45 times per instruction against iced's 1.06. Writing pieces of data-dependent length through `fmt::Write` takes a branch on each length: the mnemonic loop alone took 22% of the misses and the register-name loops 21%. iced copies fixed-size blocks into the string and truncates through raw pointers. The safe alternatives above trade those misses for a UTF-8 check that costs more on the cache-resident stream.
* **Relocation.** On the backend stream encoding takes 37% of Varcha's instructions, two to three encodes per instruction (sizing passes and emission). The layout passes take 16%, decoding with the expansion 11% and the moved-target search 9%. Encoding each instruction once, or keeping a compact per-statement record, needs storage that the public `Mapping` and slots do not have.
