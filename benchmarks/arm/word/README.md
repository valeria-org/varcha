# Retaining A64 words

A64 instructions occupy four bytes. Keeping the [checked word](../../../backends/arm/src/lib.rs) as `&[u8; 4]` in a [compact view](../../../backends/arm/src/compact.rs) saves the redundant length. The view occupies 40 bytes on x64, down from 48. One million retained views save 8,000,000 bytes. The decoder still occupies 40 bytes, the expanded record 304 and the fARM64 reference record 104. No alignment stronger than that of a byte is needed for the input buffer. IP alignment and all partial-input checks still apply.

## Measurements

On a Core i5-9600KF running Windows x64, rustc 1.100.1, `-O -C codegen-units=1`, 13 December 2026. Both revisions use the same core, A64 features and [four pre-existing compiler streams](streams.csv). The [comparison harness](../compare.rs) alternates ID and record consumers and rotates nine engines across positions. Each of the 27 samples per cell covers at least 131,072 instructions. The record consumer makes the whole result visible to a compiler barrier. fARM64 supplies its own instruction with operands. Varcha's compact and scan APIs defer work, including some operand extraction.

| Median ns per instruction, record consumer | Compact before → after | Scan | Editable | Expand after compact read | fARM64 |
|---|---:|---:|---:|---:|---:|
| Historical Rust backend | 12.17 → 12.12 | 11.35 → 11.14 | 41.81 → 42.40 | 33.22 → 33.31 | 20.77 |
| Mixed Rust | 11.08 → 11.09 | 10.53 → 10.65 | 43.31 → 43.46 | 35.72 → 35.43 | 19.46 |
| Clang SIMD | 18.61 → 18.60 | 18.07 → 18.30 | 51.02 → 51.64 | 50.65 → 50.66 | 19.96 |
| A64-only Rust backend | 12.01 → 12.14 | 11.16 → 11.07 | 41.81 → 42.18 | 32.52 → 32.90 | 20.78 |

[1,944 decode samples](samples.csv) · [Ranges and medians](medians.csv) · [Changes from unrounded medians](paired.csv)

The [retention harness](retained.rs) preallocates each buffer once, reuses it and then visits each view's IP, form code, availability and modifiers. It measures two stages separately, alternating order for 32 rounds after one warm-up. Both versions must yield identical checksums. The payload column excludes the input, decoder, allocator bookkeeping and vector header.

| Stream | Records | Payload bytes before → after | Fill ns per instruction | Visit ns per instruction |
|---|---:|---:|---:|---:|
| Historical Rust backend | 147,934 | 7,100,832 → 5,917,360 | 12.300 → 12.271 | 2.867 → 2.590 |
| Mixed Rust | 454 | 21,792 → 18,160 | 11.143 → 10.996 | 0.907 → 0.915 |
| Clang SIMD | 290 | 13,920 → 11,600 | 18.253 → 18.525 | 0.903 → 0.914 |
| A64-only Rust backend | 90,536 | 4,345,728 → 3,621,440 | 12.549 → 12.658 | 3.140 → 2.935 |

The storage saving is 16.7%. [Visits](retained.csv) took less time on the two large streams. The short streams saw small regressions. ID-only compact decoding took 3.2% and 3.3% longer on the two large streams. Direct editable record construction regressed by 0.3–1.4% across these four streams. Timing ranges overlap. The storage saving and large-buffer visit times motivate this choice. These results concern an x64 host with unrestricted affinity. Hardware counters and native Arm host results are unavailable.

## Validation and static cost

Full and minimal configurations each passed 14,788,574 comparisons, including 6,026,422 successes and 608,226 unavailable forms. These include the [FP transfer checks](../fp-transfer/README.md), state and profile errors, unaligned host buffers, wrapped addresses, malformed words and both finality policies at stream cuts. All 239,214 corpus instructions passed fARM64 acceptance and boundary checks. Both full-build encoders reproduced the original bytes with no LLVM mnemonic discrepancies after alias resolution. The [view tests](../../../backends/arm/tests/compact.rs) also check the source pointer and every truncation at four host byte offsets.

The Windows COFF objects lost 294 bytes of executable sections in each configuration. Full-build code fell from 380,359 to 380,065 bytes and read-only data from 97,114 to 96,829. Minimal code fell from 253,996 to 253,702 bytes and read-only data from 88,228 to 87,983. The [read probe](../probe.rs) fell from 374 to 366 code bytes. Scan remained at 359. Both reserve 96 stack bytes plus 56 in saved registers. The full expansion routine fell from 413 to 363 code bytes and its local frame including pushes fell from 392 to 376 bytes. These are individual function frames.

## Reproduction

Use the [FP transfer input recipe](../fp-transfer/README.md) with its four archived streams, checking the hashes in [streams.csv](streams.csv). Use the A64 source immediately before the fixed-width change as `$base`. The aged corpus and comparison baseline are separate inputs. To compare newer revisions, use the same shared core on both sides. `--retained` runs the retention harness after the comparison and stores its samples in the named file.

```powershell
$checks = @($base, "--compact-baseline", "--streams", $out, "--extra-stream", "simd",
            "--extra-stream", "isolated", "--farm", "../fARM64", "--transfers",
            "--fp-transfers", "--decode-only", "--raw")
python -I -B benchmarks/arm/compare.py @checks --resources target/word-min
python -I -B benchmarks/arm/compare.py @checks --full --cycles 3 --resources target/word-full --retained target/retained.csv
python -I -B benchmarks/arm/word/verify.py
```

The [verifier](verify.py) checks the stored samples. The original source SHA-256 digests use [the same normalized path and content rule](../fp-transfer/README.md). These digests predate the SIMD arithmetic query.

| Input | SHA-256 |
|---|---|
| Before | `c0490c2befdc67b2cb9097ad13bb8cfe982e7ff1692b8aab7e8b9d8ed695861e` |
| After | `0bbe13e7766c6f6bb11d1235fb92f96e8832fb418448a2f63719e9bf8e1856ac` |
| Comparison executable | `49436a97ef479f28bff83a139dece83d905a2296dc86ea9de2d578b3f9e3008b` |
| Retention executable | `92a45df2428895c9e48165b17ff641ac847acd510b9346379200bd4ded7e54fd` |
