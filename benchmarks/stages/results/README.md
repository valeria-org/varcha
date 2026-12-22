# Compact x86 measurements, iteration 39

> **Historical snapshot (13 December 2026, Windows x64, iteration 39).** For current `rustbox` x86 timings (Gates C1–C4 and C6 Pass), see [benchmarks/inst/README.md](../../inst/README.md#current-standing-on-rustbox), [benchmarks/c4/README.md](../../c4/README.md#current-standing-on-rustbox) and [benchmarks/README.md](../../README.md).

On the frozen compiler workloads, the candidate cut the median time per generic Rust stream scan to **18.38 ns** on compiled Rust and **17.89 ns** on compiled C++. It retained the full record interface at higher cost. The two large inputs took **20.78 ns** and **19.55 ns** respectively to produce the borrowed compact record. Uncommon extensions, malformed slices and structurally unavailable instructions cost more than before. These results leave performance work open.

[Direct samples](samples.csv) · [Medians](summary.csv) · [Run metadata](run.csv) · [Reproduction and field definitions](../README.md)

## Direct comparison

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, clang++ and LLVM-C 21.1.0. The source reference is the pre-redesign preview, whose `SHA256SUMS` has SHA-256 `f3b2cfa49119b25a0fe5e190b681300aa14244fa01fa7b0bab39212cc24efad8`. The measured candidate is snapshot C. The source digests in [builds.csv](builds.csv) identify each tested revision. Use `--rounds 3 --target 30000 --native <clang++.exe>`. These numbers come from one paired baseline → C comparison. We built and checked the executables in advance to reserve a quiet timing window. The runner then reused those builds.

Compiled Rust contributes 436,877 bytes and 103,117 instructions across 489 executable sections. The C++ SDK client contributes 334,190 bytes and 79,790 instructions across 488 sections. In this input LLVM-C returned 775 solitary LOCK tokens which were joined to the following instructions. The small mixed Rust fixture has 857 bytes and 282 instructions. LLVM-C lengths after joining match independent iced boundaries on all three. Every revision consumed the complete streams. Matching checksums agreed, including through the C interface.

Values are medians in ns per instruction on the default x86-64 profile. An arrow compares the same call before and after the change. The compact API is new.

| Stage | Small mixed | Rust backend | C++ client |
| --- | ---: | ---: | ---: |
| Raw full x86 | 191.95 → 92.89 | 206.61 → 108.41 | 207.89 → 101.51 |
| Generic immutable record | 229.42 → 109.22 | 232.43 → 126.57 | 225.32 → 115.68 |
| Reused editable record | 209.67 → 104.08 | 226.92 → 112.13 | 222.45 → 111.98 |
| Per-instruction summary | 154.65 → 16.03 | 173.51 → 20.46 | 169.65 → 20.22 |
| Stream scan | 167.64 → 12.25 | 173.85 → 18.38 | 167.14 → 17.89 |
| Compact decode | 13.92 | 20.78 | 19.55 |
| Compact summary | 14.33 | 19.27 | 19.25 |
| Materialize compact operands | 32.00 | 37.99 | 35.94 |
| Expand compact record | 79.09 | 82.16 | 81.45 |
| Read full operand slice | 0.83 → 0.81 | 9.45 → 9.38 | 9.59 → 9.02 |
| C step | 293.91 → 170.02 | 307.40 → 176.07 | 298.56 → 177.44 |
| C full batch of 64 | 270.57 → 146.47 | 297.44 → 157.88 | 283.13 → 155.06 |
| C scan, capacity 1 | 181.76 → 33.41 | 204.06 → 36.82 | 192.11 → 37.41 |
| C scan, capacity 64 | 167.72 → 15.28 | 182.09 → 21.61 | 175.30 → 22.65 |

On compiled Rust, the stream scan used 633 → 68 median Windows thread cycles per instruction. The C scan with capacity 64 used 669 → 80. The C scan still spends roughly 15 ns more per instruction with single-record calls than with 64-record batches. The relative difference includes cursor handling, validation, loop structure and the cost of crossing the DLL boundary. Neither scanner produces a full instruction. Comparison with another decoder must preserve the output contract.

On the mixed input, enabling the named Intel and AMD profiles produced 14.11 and 13.98 ns per compact instruction. On the extension sample those processors accepted 5/9 and 6/9 instructions respectively. The default profile accepted 9/9. All nine lengths and structural records were included under every profile.

Warm per-buffer initialization took 10.02 ns through the façade and 5.40 ns for the compact decoder. Initialization plus decoding a short load took 105.51 and 17.03 ns respectively. The small layout fixture took 1,136.03 → 1,189.13 ns per instruction to assemble and 1,353.50 → 1,286.26 ns per instruction to relocate. The [full stage table](summary.csv) includes effects, usage, flag observations, formatting, exact replay, canonical encoding and typed selection.

## Costs that remain

* Truncated raw decoding cost 69.51 → 88.00 ns per slice. Streaming partial input cost 70.19 → 87.91 ns and strict invalid input cost 89.74 → 112.95 ns. Failed specialization falls through to the general parser. Preserve the validation and error semantics while investigating repeated work.
* Extension full decoding cost 253.87 → 271.52 ns. The structurally unavailable full records cost 226.58 → 249.85 ns. These and the malformed cases are small repeated fixtures. They are useful regression indicators and have no weighting in the compiler results.
* Compact operands are materialized on demand. Repeated reads can favor expanding once. Derived operations also need attention. On compiled Rust, usage rose from 116.06 to 157.93 ns and canonical encoding from 230.89 to 239.09 ns. Usage ranged from 121.6 to 211.4 ns in the candidate. Further runs are needed to separate variation from repeatable changes.
* The large Rust and C++ streams were used for profiling. Both influenced optimization choices. A fresh held-out workload and equivalent external decoder comparisons remain necessary before drawing broader conclusions.

## Changes between snapshots

[Raw paired trials](transitions.csv) · [Transition medians](transition-summary.csv) · [General-reader routes](fallbacks.csv) · [Symbol sizes and frames](resources.csv)

A introduced a borrowed record and a common long-mode path, with general decoding for other forms. B cached form recipes and wrote scalar operands directly. C stored operand layout in the compact record, packed widths and broadened the cached subset to cover more size overrides and unprefixed packed SSE forms. The pairs below were run separately. Each uses the identical harness for both sides of that comparison.

| Pair, generic scan | Mixed | Rust | C++ |
| --- | ---: | ---: | ---: |
| Original → A | 170.19 → 28.16 | 174.43 → 39.93 | 172.48 → 53.16 |
| A → B | 27.34 → 15.54 | 44.69 → 25.63 | 56.27 → 39.97 |
| B → C | 15.99 → 13.72 | 27.76 → 18.83 | 40.38 → 17.90 |

An untimed pass counted the compact record's debug tag at every independent boundary. A and B used `scalar: false` for the general reader. C used `layout: None`. The Rust stream sent 5,236 records to that reader in A and B, including 3,556 beginning with 66h. The C++ stream sent 8,866, including 4,159 MOVAPS and 1,727 MOVUPS instructions. C reduced those counts to 1,209 and 2,021 respectively. Of the latter, 931 were wide NOPs and 775 were LOCK INC/DEC forms. The small mixed stream changed from six to three general cases. The CSV groups these counts by first byte, normalized form key and mnemonic.

### Storage, code and local stack

The 48-byte compact view borrows its profile from a 40-byte decoder and its bytes from the input. One million live views need 48 MB of contiguous record storage, plus those shared lifetimes. The editable and provenance-carrying Rust records remain 304 and 336 bytes. The Rust summary is 40 bytes. A native full record is 448 bytes and a native summary is 48 bytes. Batching 64 entries requires 28,672 or 3,072 bytes of caller-provided output space respectively.

| Object or function, bytes | Original | A | B | C |
| --- | ---: | ---: | ---: | ---: |
| x86 backend executable sections | 436,877 | 444,335 | 440,437 | 440,747 |
| Backend `.rdata` sections | 135,130 | 143,670 | 141,705 | 141,329 |
| Public caller probe executable sections | 336 | 5,037 | 2,309 | 2,434 |
| Caller common helper code | — | 3,600 | 657 | 671 |
| Caller common helper local stack | — | 248 | 104 | 104 |
| `decode_fields` code | 227 | 4,475 | 879 | 961 |
| `decode_fields` local stack | 440 | 296 | 184 | 184 |
| Common operand helper local stack | — | 744 | 472 | 472 |
| Common field helper local stack | — | 872 | 728 | 728 |
| `CompactInstruction::operands` local stack | — | 600 | 456 | 424 |

The baseline caller object only contains raw and scan wrappers. The later ones add compact decode, compact summary and expansion probes. A's common recognition helper had 167 static jump sites and five call sites. B had 24 and one. C had 28 and one. These counts describe the selected compiler output. They cannot establish a branch misprediction rate. The selected resource rows include both reserved local space and pushed registers, in separate columns. The frame figures above sum those columns and exclude callees.

## Variation and checks

Each stage has six samples across two processes per revision, with no discarded measurements. We alternated process order, rotated and reversed stage order, avoided concurrent team builds during the timing windows and retained both wall time and thread cycles. The OS scheduler remained active and no core was pinned. The candidate's direct stream scan ranged from 12.03 to 18.50 ns on the small workload, 18.25 to 19.28 on compiled Rust and 17.83 to 19.99 on C++. One extension compact sample reached 556.57 ns against a median of 202.51 ns. Treat small differences as provisional.

The original → A and A → B trials preceded the addition of setup, replay and extra preflight checks. The B → C and original → C comparisons used the updated harness, recorded as `b2` and `base2` for the rebuilt engines. The direct original → C run also includes the DLL client. Do not combine medians across these windows into a speedup chain. The checked-in data can be revalidated without a compiler using `python -B benchmarks/stages/verify.py`.
