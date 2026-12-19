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
* **AT&T and alias facts per form** (`a93952b`; [plain.rs](../../backends/x86/src/print/plain.rs), [view.rs](../../backends/x86/src/print/view.rs)). The plain path compared each mnemonic with the AT&T suffix lists of `gas_suffix` (about 45 instructions), with JMP/CALL and MOVSX/MOVZX/MOVSXD, and, for each 64-bit register operand, with the dword-alias list. These depend on the form alone, except for the `gas_suffix` rules that read operands, the address width or the forced-suffix option, which `simple` excludes from the plain path. The form cache of `InstFormatter` now holds a facts byte: whether those rules apply, otherwise the number of data-width suffixes, and the branch, extension and alias facts. A general record still runs every rule. `format-gas-inst` instructions: mixed 801 to 721 (iced 785), backend 860 to 787, C++ 864 to 785, held-out 871 to 796; branch misses 0.56 to 0.23 on the mixed and 1.39 to 1.26 on the backend stream. Intel, MASM and NASM from packed records execute 1.6–2.5% fewer instructions. Paired: GAS from packed records 0.83× on the mixed, 0.91× on the backend, 0.89× on the C++ and 0.91× on the held-out stream, against iced 1.07–1.08 to 0.73–0.87 on the mixed stream; the other rows within 1.2%. Why it should carry to Skylake: 8.5–10% fewer instructions and fewer branch misses.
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

Encoding and relocation execute 12–18% fewer instructions with the same or fewer branch misses, and GAS 8.5–10% fewer with fewer misses. Fast is unchanged.

### Standing on rustbox

A final paired run of `2ac3209` against `9fc83c7`, three pairs as above. Cells give Varcha / iced in ns per instruction (medians of the three runs) and the range of the per-run ratios. The gate rows, on packed records:

| Stream | Row | Before | After |
|---|---|---:|---:|
| mixed | format-intel-inst | 20.9 / 25.7, 0.81–0.83 | 20.9 / 25.1, 0.83–0.87 |
| mixed | format-masm-inst | 20.9 / 26.4, 0.79–0.80 | 20.7 / 27.1, 0.76–0.79 |
| mixed | format-nasm-inst | 20.7 / 25.4, 0.81–0.82 | 20.9 / 25.2, 0.82–0.91 |
| mixed | format-gas-inst | 26.7 / 25.3, 1.06–1.07 | 22.2 / 25.3, 0.86–0.94 |
| mixed | format-fast-inst | 8.1 / 8.6, 0.91–0.96 | 8.1 / 8.6, 0.93–0.95 |
| mixed | encode-inst | 12.4 / 11.4, 1.05–1.09 | 9.2 / 11.4, 0.79–0.82 |
| mixed | info-inst | 8.1 / 8.7, 0.93–0.94 | 8.0 / 8.6, 0.89–0.99 |
| mixed | relocate-bytes | 82.5 / 61.5, 1.30–1.36 | 62.1 / 60.7, 1.01–1.03 |
| backend | format-intel-inst | 32.1 / 40.4, 0.76–0.80 | 32.0 / 40.2, 0.79–0.81 |
| backend | format-masm-inst | 32.4 / 43.4, 0.73–0.75 | 32.5 / 43.6, 0.74–0.75 |
| backend | format-nasm-inst | 32.0 / 41.2, 0.78–0.79 | 32.0 / 40.8, 0.78–0.79 |
| backend | format-gas-inst | 35.5 / 43.1, 0.82–0.83 | 32.8 / 42.2, 0.78–0.80 |
| backend | format-fast-inst | 18.9 / 15.2, 1.24–1.27 | 18.9 / 15.2, 1.24–1.25 |
| backend | encode-inst | 20.3 / 22.0, 0.91–0.93 | 18.4 / 22.1, 0.83–0.84 |
| backend | info-inst | 14.4 / 14.6, 0.98–1.02 | 14.0 / 14.4, 0.97–0.98 |
| backend | relocate-bytes | 193.6 / 130.4, 1.48–1.68 | 164.2 / 130.0, 1.26–1.32 |
| cpp | format-intel-inst | 28.2 / 36.3, 0.78–0.79 | 28.2 / 35.9, 0.78–0.80 |
| cpp | format-masm-inst | 28.2 / 39.2, 0.72–0.73 | 28.3 / 39.2, 0.72–0.74 |
| cpp | format-nasm-inst | 28.2 / 36.8, 0.76–0.77 | 28.0 / 36.3, 0.77–0.78 |
| cpp | format-gas-inst | 31.1 / 37.5, 0.83–0.84 | 27.9 / 36.6, 0.76–0.79 |
| cpp | format-fast-inst | 14.2 / 12.5, 1.14–1.15 | 14.2 / 12.5, 1.14–1.17 |
| cpp | encode-inst | 16.2 / 16.4, 0.98–1.03 | 13.6 / 16.4, 0.83 |
| cpp | info-inst | 11.4 / 12.5, 0.90–0.93 | 11.3 / 12.5, 0.90–0.97 |
| cpp | relocate-bytes | 151.4 / 101.0, 1.48–1.52 | 130.3 / 101.1, 1.28–1.29 |
| holdout | format-intel-inst | 33.1 / 40.3, 0.82 | 33.1 / 40.4, 0.81–0.82 |
| holdout | format-masm-inst | 33.4 / 43.3, 0.77 | 33.6 / 43.8, 0.76–0.77 |
| holdout | format-nasm-inst | 33.2 / 41.0, 0.80–0.81 | 33.2 / 41.1, 0.80–0.81 |
| holdout | format-gas-inst | 36.2 / 43.0, 0.84 | 33.8 / 42.2, 0.79–0.81 |
| holdout | format-fast-inst | 19.0 / 15.5, 1.22–1.23 | 19.0 / 15.6, 1.21–1.23 |
| holdout | encode-inst | 20.2 / 22.4, 0.90–0.91 | 18.4 / 22.3, 0.82–0.83 |
| holdout | info-inst | 13.9 / 14.9, 0.91–0.94 | 13.5 / 14.8, 0.91–0.92 |
| holdout | relocate-bytes | 149.8 / 130.6, 1.13–1.15 | 129.7 / 129.9, 0.98–1.00 |

The rows on general records and against iced's block encoder alone, same runs:

| Stream | Row | Before | After |
|---|---|---:|---:|
| mixed | format-intel | 21.0 / 25.9, 0.81–0.83 | 21.0 / 25.0, 0.82–0.85 |
| mixed | format-masm | 21.0 / 26.5, 0.79 | 21.0 / 27.2, 0.75–0.78 |
| mixed | format-nasm | 21.1 / 25.4, 0.82–0.84 | 21.1 / 25.6, 0.82–0.85 |
| mixed | format-gas | 27.7 / 25.5, 1.08–1.09 | 27.0 / 25.3, 1.06–1.09 |
| mixed | format-fast | 7.3 / 8.6, 0.83–0.86 | 7.3 / 8.5, 0.85–0.89 |
| mixed | encode | 14.6 / 11.3, 1.26–1.30 | 11.7 / 11.3, 1.03–1.09 |
| mixed | info | 24.4 / 8.7, 2.68–2.80 | 24.2 / 8.7, 2.69–2.82 |
| mixed | relocate | 82.3 / 50.4, 1.57–1.65 | 61.6 / 50.0, 1.22–1.26 |
| backend | format-intel | 34.3 / 40.4, 0.84–0.99 | 33.9 / 40.5, 0.84 |
| backend | format-masm | 34.0 / 43.1, 0.78–0.92 | 34.1 / 43.9, 0.77–0.78 |
| backend | format-nasm | 33.8 / 41.0, 0.83–0.96 | 34.1 / 41.2, 0.82–0.83 |
| backend | format-gas | 38.5 / 42.9, 0.89–0.98 | 38.0 / 42.3, 0.89–0.90 |
| backend | format-fast | 23.9 / 15.2, 1.51–1.96 | 23.3 / 15.2, 1.52–1.56 |
| backend | encode | 27.0 / 22.1, 1.21–2.12 | 25.6 / 22.0, 1.15–1.24 |
| backend | info | 30.0 / 14.6, 2.05–2.31 | 30.1 / 14.4, 2.06–2.11 |
| backend | relocate | 195.6 / 114.1, 1.67–1.73 | 164.7 / 113.9, 1.45–1.46 |
| cpp | format-intel | 29.0 / 36.0, 0.80–0.88 | 29.3 / 36.1, 0.80–0.81 |
| cpp | format-masm | 29.5 / 39.0, 0.74–0.87 | 29.3 / 39.3, 0.73–0.75 |
| cpp | format-nasm | 29.1 / 36.8, 0.79–0.96 | 28.9 / 36.5, 0.79–0.80 |
| cpp | format-gas | 33.4 / 37.5, 0.88–0.96 | 32.4 / 36.8, 0.87–0.89 |
| cpp | format-fast | 17.3 / 12.5, 1.38–2.10 | 17.2 / 12.5, 1.35–1.41 |
| cpp | encode | 21.6 / 16.4, 1.29–1.32 | 19.6 / 16.4, 1.20–1.31 |
| cpp | info | 29.2 / 12.5, 2.30–2.35 | 29.0 / 12.4, 2.30–2.38 |
| cpp | relocate | 151.4 / 88.7, 1.69–1.72 | 130.0 / 88.1, 1.45–1.48 |
| holdout | format-intel | 34.1 / 40.5, 0.84 | 34.0 / 40.3, 0.84–0.85 |
| holdout | format-masm | 34.0 / 43.2, 0.77–0.79 | 34.1 / 43.9, 0.77–0.79 |
| holdout | format-nasm | 34.2 / 41.0, 0.82–0.83 | 34.0 / 41.0, 0.82–0.83 |
| holdout | format-gas | 38.4 / 42.9, 0.89–0.90 | 38.0 / 42.4, 0.89–0.90 |
| holdout | format-fast | 23.6 / 15.5, 1.51–1.57 | 23.5 / 15.6, 1.49–1.53 |
| holdout | encode | 27.0 / 22.4, 1.20–1.21 | 25.9 / 22.3, 1.16–1.21 |
| holdout | info | 29.8 / 14.9, 1.96–2.01 | 29.9 / 14.9, 1.99–2.02 |
| holdout | relocate | 148.3 / 115.3, 1.28–1.29 | 130.3 / 115.0, 1.12–1.14 |

On rustbox the packed rows now pass for Intel, MASM, NASM and GAS formatting, encoding and instruction information on all four streams, Fast on the mixed stream, and relocation from bytes on the held-out stream (0.98–1.00×, without margin). They miss for Fast on the three large streams (1.14–1.25×) and for relocation from bytes on the mixed (1.01–1.03×), backend (1.26–1.32×) and C++ streams (1.28–1.29×). Gate C4 does not pass on rustbox.

On Windows the third round's misses were Fast on the large streams, encoding on the mixed and C++ streams and relocation. This round's commits have not been measured there yet and need a Windows run. By instruction count, encoding from packed records now executes 6% more instructions than iced on the mixed stream, 2% more on the backend stream and 1% fewer on the C++ and held-out streams, against 26% and 18% more on the mixed and C++ streams before. GAS executes 8–18% fewer instructions than iced, relocation 17–18% fewer than before, and Fast as many as before.

### Tried and not kept

* **Fast through a line window.** Pieces copied as 16-byte blocks into a 64-byte window at a position taken modulo the window, hexadecimal digits computed for all positions at once, then one UTF-8 check of the window and one `write_str`. Branch misses on the backend stream fell from 1.51 to 0.83 per instruction and cycles from 96 to 83 (iced 82.5), but the check took 55–70 instructions, and its loads waited for the overlapping block stores to commit (3.9 blocked store forwards per instruction, from none). The mixed stream went from 298 to 314 instructions and from 41.7 to 53.8 cycles (iced 45.3), and the C++ stream gained nothing (73.9 to 75.8 cycles). Checking 32 bytes for lines that fit (99.5% do): 307 instructions and 51 cycles on the mixed stream. Without the check, measured once with an unchecked conversion that cannot be kept: 236 instructions and 39 cycles on the mixed stream, 287 and 71 on the backend stream. The check is the cost, and safe Rust has no cheaper way to hand bytes to a `fmt::Write`.
* **Fast with the window assembled in a register**, eight bytes at a time, so that the check's loads read whole stored words: 391 instructions and 69 cycles on the mixed stream, as every piece became a dependent shift and merge.
* **Fast pieces as constant-length `write_str` calls** selected by a `match` on the length: with arms for 1–8 bytes, 298 to 281 instructions on the mixed and 343 to 321 on the backend stream, the same cycles (41.7 and 96–100) and branch misses (1.51 to 1.45). With 16 arms and the size keyword through the same `match`, `<String as Write>::write_str` was no longer inlined: 352 and 397 instructions.
* **Skipping the legacy prefix stores** of the encoder's direct path when no prefix is present: 2.8 instructions fewer on the mixed stream for one more data-dependent branch.
* **Layout statement loops without the flattened iterator.** Nested loops over blocks and statements saved 17–21 instructions per relocated instruction (1%) for a reindented 300-line diff of the layout passes, and a small inlined iterator 7–10; neither was kept.

### Checks

`encode_digest` gives the same lines and summaries as `2ac3209` and, with `VARCHA_ENCODE_INST=1`, no packed difference in any section. `relocate_digest` gives the same 12 digests, and `relocate_compare` reports 0 unexplained differences from iced's block encoder. `format_equal` reproduces every listing of `2ac3209`, all 494,838 packed listings included. FORMAT_REASSEMBLE VERIFY_RESULTS

### What remains

* **Fast on the large streams.** Varcha executes about as many instructions as iced (343 each on the backend stream in the counter's first build) but mispredicts 1.45–1.51 times per instruction against iced's 1.06. Writing pieces of data-dependent length through `fmt::Write` takes a branch on each length: the mnemonic loop alone took 22% of the misses and the register-name loops 21%. iced copies fixed-size blocks into the string and truncates through raw pointers. The safe alternatives above trade those misses for a UTF-8 check that costs more on the cache-resident stream.
* **Relocation.** On the backend stream encoding takes about 40% of Varcha's instructions, two to three encodes per instruction (sizing passes and emission). The layout passes take 28%, decoding with the expansion 15% and the moved-target search 9%. Encoding each instruction once, or keeping a compact per-statement record, needs storage that the public `Mapping` and slots do not have.
