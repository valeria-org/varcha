# Compact Advanced SIMD decoding

Of the 239,214 AArch64 compiler words, 713 previously fell back to the full decoder during compact reads and scans. They include immediate broadcasts, copies, vector arithmetic, reductions, indexed forms and eight LD1R instructions. [Extracting these words](slice.py) preserves compiler order and all repeated occurrences. The subset overlaps the four compiler streams.

A second census of the compact plan on all four compiler inputs found no remaining full-record fallbacks. Other workloads can still reach extension decoders that need a full record.

The [selector](../../../backends/arm/src/a64/simd.rs) now uses the same validation for compact and editable reads. For a summary it discards the operand list. When operand slots are requested, the same code fills them directly. The specialized reader avoids creating a 304-byte instruction. It still checks reserved fields and optional features. Separate decoders retain priority for crypto, mixed-precision and ordered transfers. The full decoder recognizes this SIMD space before testing unrelated extensions. Spelling tables for three-register instructions use static storage.

## Time

Median nanoseconds per input word on Windows x64, Intel Core i5-9600KF, rustc 1.100.1, `-O -C codegen-units=1`. Each row represents 27 rotated samples in record mode. The measurements include checksumming the code and consuming the record. Expand includes the initial compact read. fARM64 provides its own 104-byte record with operands. [Input hashes](streams.csv) · [Raw samples](samples.csv) · [Ranges](medians.csv) · [Paired results including ID-only loops](paired.csv)

| Stream | Compact before → after | Scan before → after | Expand before → after | Direct full before → after | fARM64 |
|---|---:|---:|---:|---:|---:|
| Rust backend | 11.73 → 11.91 | 11.03 → 11.01 | 31.51 → 31.77 | 40.83 → 41.59 | 20.52 |
| Mixed | 10.10 → 9.28 | 9.67 → 8.76 | 32.87 → 31.53 | 41.90 → 41.67 | 19.08 |
| SIMD C workload | 14.84 → 11.18 | 14.58 → 10.64 | 42.87 → 36.23 | 47.78 → 44.84 | 18.63 |
| Isolated Rust backend | 11.55 → 11.78 | 10.89 → 10.86 | 31.13 → 31.80 | 40.81 → 41.18 | 20.55 |
| Advanced SIMD subset | 49.71 → 27.30 | 51.47 → 27.10 | 100.10 → 56.95 | 70.35 → 51.41 | 21.50 |

On the subset, scanning took 47.4% less time and direct full decoding took 26.9% less. fARM64 remained faster on this subset. The larger Rust workloads contained 372 and 285 affected words respectively. Their compact reads slowed by 1.6% and 2.0% and full reads by 1.9% and 0.9%. Small changes are sensitive to scheduling and code placement. No affinity setting or hardware counters were used. An earlier version dispatched the editable SIMD reader after the other extension checks. That trial regressed direct full decoding of the subset, which prompted the change to shared early selection.

## Storage

The decoder and compact record remain 40 bytes each. Static measurements of Rust objects in the development harness include all emitted code before final linking. They do not measure resident memory. Frames include explicit stack allocation and saved registers. They exclude caller frames and recursive callees.

| Build or frame | Before, bytes | After, bytes |
|---|---:|---:|
| Minimal code | 261,718 | 275,263 |
| Minimal read-only data | 89,915 | 92,645 |
| Full code | 394,890 | 408,342 |
| Full read-only data | 99,357 | 101,956 |
| Read and scan probe frames, each | 152 | 152 |
| Three-register SIMD helper, full | 792 | 24 |
| Three-register SIMD helper, summary | 792 | 8 |

The extra specialization costs 13,452 bytes of code in the full build. The new general SIMD selector frames are 392 bytes for a summary and 472 bytes for a full read. The compact extension dispatch frame is 168 bytes. The general fallback for other extension classes still uses a separate 344-byte frame. The largest local frame across the backend remains 1,944 bytes.

## Correctness and reproduction

Both minimal and full builds passed 23,569,336 differential cases against the pre-change backend. These counts include prefix cuts, repeat checks, feature changes and errors. The new [selector matrix](../asimd.rs) contributes 3,932,160 cases, including 934,824 successful decodes of which 418,292 were unavailable. It varies all selector bits in twenty high-byte classes, two register samples per selector and six profiles. The full build also checks every compiler listing against LLVM's preferred spelling or the decoded mnemonic and compares both releases' encodings with the original word. The minimal build compares canonical form names before alias formatting. For example, 41 subset spellings use a MOV or MVN alias.

Use the [compiler stream recipe](../fp-transfer/README.md) with the four archived inputs. Supply the pre-change A64 and core source tree as `$base`. The optional fARM64 checkout and LLVM are development references.

```powershell
python -I -B benchmarks/arm/asimd/slice.py $out
$checks = @($base, "--compact-baseline", "--streams", $out, "--farm", "../fARM64",
            "--extra-stream", "simd", "--extra-stream", "isolated",
            "--extra-stream", "asimd", "--transfers", "--fp-transfers",
            "--integers", "--scalar-fp", "--asimd", "--decode-only", "--raw")
python -I -B benchmarks/arm/compare.py @checks --resources target/simd-min
python -I -B benchmarks/arm/compare.py @checks --full --cycles 3 --resources target/simd-full
python -I -B benchmarks/arm/asimd/verify.py --streams $out
```

The [verifier](verify.py) reconstructs the schedule, checksums and medians for all 2,430 samples. Rust source hashes use the [normalized path and content rule](../fp-transfer/README.md). The measured executable predates the addition of two unit tests to the source snapshot.

| SHA-256 input | Digest |
|---|---|
| Before | `be0e5228dc16cead7053c4ceb320a91e3bbce1bafbb48efd2ce50812cb06e13b` |
| After | `488fb40419158ba1d32a11304060ac7df80fdfc7b225c0e60923f2b26da9dcd8` |
| fARM64 source | `a81d2d4805b7d6585d07a57d970da3b82e22a080d013d53ef7b5a760b4513016` |
| Timing executable | `c1f1b949c18e306b9474cc253b0290f859e5752d8808f0ef959b90db99902b81` |
