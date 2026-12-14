# Compact A64 floating-point transfers

On a Clang Advanced SIMD loop workload, compact reads fell from **26.66 to 18.06 ns per instruction**. The two large Rust streams improved by 2.2% and 2.5% for compact reads and by 7.8% and 8.2% for scans. These are paired A64-only builds with the same structural decoding rules. All tests read A64 code as data on Windows x64.

## What changed

Previously even a simple `ldr q0, [x1]` required constructing a 304-byte instruction, running the extension dispatcher and then discarding the operands. [Transfer selection](../../../backends/arm/src/a64/transfer.rs) now validates literal, pair, immediate and register-offset forms once for both readers. A compact view retains the form key and reconstructs the address from the word and IP on demand. Pair destination overlap, writeback flags, disabled FP and reserved fields use the same decisions as an editable read. Structure, lane, LSUI and floating-point atomic encodings retain their extension-specific checks. [Input validation](../../../backends/arm/src/lib.rs) no longer tests dormant modes in A64-only builds. Profile rejection, IP alignment, input state and finality checks retain their original ordering.

An untimed census counted the compact layout tags before and after the change. The larger historical backend stream is useful for comparison across releases. The isolated backend stream was compiled from the pre-change A64-only tree. The [SIMD C source](../../comparison/vector.c) is shared with the x86 vector workloads. [Stream hashes and instruction counts](streams.csv)

| Stream | Instructions | Previous extension dispatches | New FP transfer selections | Remaining extension dispatches |
| --- | ---: | ---: | ---: | ---: |
| Historical Rust backend | 147,934 | 2,253 | 1,401 | 852 |
| Rust mixed | 454 | 31 | 4 | 27 |
| Clang SIMD | 290 | 111 | 55 | 56 |
| Isolated Rust backend | 90,536 | 1,596 | 954 | 642 |

## Checks

The full and minimal configurations each passed **14,788,574 comparisons**, with 6,026,422 successful reads, including 608,226 unavailable. The [FP selector comparison](../fp_transfers.rs) contributes 2,097,152 cases. It covers every assignment of bits 31 through 10 in the four dispatch groups, with varied register fields, IP wraparound and four profiles. These select baseline, FP disabled, Advanced SIMD disabled, and LSUI with LSFE and LRCPC3. The [handwritten cases](../../../backends/arm/tests/compact.rs) check eight LLVM MC words, signed and scaled offsets, SP, pair accesses, pair overlap, reserved fields and disabled FP.

The [revision runner](../compare.rs) also checks invalid state and profiles, random words, existing integer transfer controls, and both input finalities at every byte cut in the four streams. All 239,214 stream words have matching boundaries, a valid fARM64 decode, a matching LLVM spelling in the full build and exact byte reproduction from both encoders. Minimal builds lack the formatter and report mnemonic aliases. fARM64 verifies acceptance and boundaries here. It uses its own ID space, operand model and semantics.

## Measurements

Intel Core i5-9600KF, Windows x64, rustc 1.100.1, optimization level 3, one codegen unit, full A64 features, unrestricted affinity, 13 December 2026. Three cycles rotate nine engines through each position, alternating ID and record order. Each cell gives the median of 27 samples in ns per instruction. Each sample visits at least 131,072 words in whole-stream passes starting with an empty state and IP zero. Every pass includes reader construction where needed. Each consumer uses the same unpadded slice boundaries and checks an accumulated checksum over offsets and native IDs. Record mode additionally exposes each native result to a compiler barrier.

| Stream, record consumer | Compact before → after | Scan before → after | Full before → after | Expand before → after | fARM64 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Historical Rust backend | 12.40 → 12.12 | 11.86 → 10.94 | 42.70 → 41.60 | 34.50 → 33.29 | 20.76 |
| Rust mixed | 11.90 → 11.15 | 11.17 → 10.51 | 44.46 → 43.95 | 37.17 → 35.43 | 19.31 |
| Clang SIMD | 26.66 → 18.06 | 25.42 → 17.51 | 56.53 → 50.57 | 62.91 → 49.38 | 18.95 |
| Isolated Rust backend | 12.42 → 12.11 | 11.95 → 10.98 | 42.83 → 41.90 | 34.43 → 33.52 | 20.68 |

The compact and scan APIs defer operand and effects work. fARM64 produces a 104-byte record. Varcha's editable record still costs more on all four streams. In ID mode the Clang SIMD median was 17.06 ns for compact Varcha and 16.56 ns for fARM64. Full Varcha ID consumption on the historical Rust backend went from 36.04 to 36.09 ns, a 0.1% regression. Many ranges overlap and the short, repeatedly visited workloads are sensitive to code placement. These measurements do not establish native A64 host speed.

[1,944 samples covering 287,367,912 instructions](samples.csv) · [Ranges and medians](medians.csv) · [Paired changes from unrounded medians](paired.csv)

## Static resources

| A64 backend, Windows COFF | Code before → after | Read-only data before → after | Combined delta |
| --- | ---: | ---: | ---: |
| Minimal | 249,443 → 248,968 | 86,853 → 87,527 | +199 bytes |
| Full | 375,864 → 374,789 | 95,729 → 96,363 | −441 bytes |

The full-build base selector grew from 1,715 to 2,165 code bytes. Its frame still saves 16 bytes of registers with no local allocation. The operand writer grew from 1,113 to 1,612 bytes. The old 2,731-byte transfer decoder gave way to a 1,104-byte structure decoder with remaining work in the common selector and projections. The [read and scan probes](../probe.rs) fell from 442 and 412 bytes to 374 and 359 bytes, with 11 jump sites each, down from 20. Both use 96 bytes of stack allocation and 56 bytes of register saves. The largest local backend frame remains 1,944 bytes. [Static frames](resources.csv) exclude callees. No dynamic peak-stack, startup or cache-counter measurements were taken. Record sizes remain 40 bytes for the decoder, 48 for the view and 304 for the editable instruction.

## Reproduction

Use an isolated pre-change snapshot with matching core and the same A64 semantics. Follow the [compiler setup](../README.md#active-a64-gate), add Clang 21.1.0 and use the pinned [fARM64 checkout](https://github.com/binsnake/fARM64/tree/3cf05d4d9399437bba7666332367cf3232056fd8). The baseline must include `backends/arm/README.md`, which the crate includes at compile time. The comparison builds both revisions with the standard A64 features only. No external decoder is linked into the product.

The command below recreates the isolated backend, mixed and SIMD streams. To reproduce the four-stream table, set `$archive` to the [historical LLVM-checked corpus](../README.md#historical-reproduction). Without that optional corpus, the newly compiled backend uses the name `backend`. Check the hashes before comparing across runs.

```powershell
$out = "target/arm-fp-streams"
python -I -B benchmarks/arm/prepare.py $base $out --llvm C:/LLVM21/bin/LLVM-C.dll --clang C:/LLVM21/bin/clang.exe
$checks = @($base, "--compact-baseline", "--streams", $out, "--extra-stream", "simd",
            "--farm", "../fARM64", "--transfers", "--fp-transfers", "--decode-only", "--raw")
if ($archive) {
    foreach ($suffix in "bin","names") {
        Copy-Item -LiteralPath "$out/backend.$suffix" -Destination "$out/isolated.$suffix"
        Copy-Item -LiteralPath "$archive/backend.$suffix" -Destination "$out/backend.$suffix"
    }
    $checks += @("--extra-stream", "isolated")
}
python -I -B benchmarks/arm/compare.py @checks --resources target/arm-fp-min
python -I -B benchmarks/arm/compare.py @checks --resources target/arm-fp-full --full --cycles 3
python -I -B benchmarks/arm/fp-transfer/verify.py
```

Omit `--resources` and its path on other platforms. Without `--cycles` the comparison only checks correctness. The [offline verifier](verify.py) checks the stored four-stream samples and medians independently. Sample rows after the `Sample ` prefix follow the column order in [samples.csv](samples.csv).

| SHA-256 input | Digest |
| --- | --- |
| Before | `97803caf21256e0b9ba5a1e73d5721ebc4607e1af79813379d04d92a0fc9344d` |
| After | `bc540e9c9c9da83afae9835900016dbfd335329d81afba4f1d839dfbeb96ea12` |
| fARM64 source | `a81d2d4805b7d6585d07a57d970da3b82e22a080d013d53ef7b5a760b4513016` |
| Clang input | `fd3fd2d4e3eadf45627f6a90b35a941ce40e80a9f02579e1514666ac86a8d23e` |
| Timing executable | `30e1d1c6fb97d5639b55a14a2734261d33cd45b7f89df3570af6e6b3b8357cae` |

For each Rust source digest, concatenate relative POSIX file paths in sorted order within each source directory, each followed by a zero byte and that file's LF-normalized contents. Include all Rust files in `crates/core/src` then `backends/arm/src` for Varcha and `src` for fARM64. The C and executable digests use raw bytes.
