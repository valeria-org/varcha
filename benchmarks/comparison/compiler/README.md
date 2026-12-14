# Compact AMD64 decoding on compiler output

On this host, recognizing a compact instruction took **13.0–18.5% less time** across the three large compiler workloads. Asking for a summary took 7–15% less time. These gains apply to the early recognition path. Later operand and expansion work showed mixed results.

## What took time

The [previous change](../direct/README.md) addressed vector operands. A census of the default profile found that only 339 Rust backend instructions, 31 C++ instructions and 70 held-out Rust instructions needed the general replay plan. Most of the work remained in the [plain long-mode recognizer](../../../backends/x86/src/read/compact/index.rs).

| Workload | Instructions | Plain with ModRM | Plain without ModRM | REX.B set | Primary 90h |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rust backend | 103,117 | 65,701 | 36,344 | 21,400 | 69 |
| C++ | 79,790 | 47,640 | 30,305 | 12,375 | 237 |
| Held-out Rust | 120,891 | 81,537 | 39,271 | 24,944 | 26 |

The two plain columns count records with the plain plan, excluding LOCK and alignment NOPs with ModRM. The last two columns independently inspect each LLVM boundary, skipping a single initial 66h and then recognizing one REX byte. They can overlap.

The old emitted code branched on REX.B before checking the rare primary 90h alias. Both values are already in registers. Evaluating both predicates let this compiler check 90h first. Layout selection also split these streams between instructions with and without a ModRM byte. Computing a candidate address length independently let the compiler select zero or that length with a conditional move. This is a property of the measured build.

Only bounded reads are used. A missing ModRM contributes one required byte via the existing length table at index zero. Groups still require a real ModRM before selecting an opcode. A missing SIB still takes precedence over displacement and immediate fields. Layouts without a ModRM discard the candidate length entirely. [Tests](../../../backends/x86/tests/compact.rs) cover all single REX values, the 66h selector, primary and escaped 90h and 8Dh, trailing bytes that resemble SIBs, and both input finalities.

## Paired timings

Median nanoseconds per instruction on one Intel Core i5-9600KF host running Windows x64, 13 December 2026. Each revision decodes the remaining suffix, exposes the requested result to a compiler barrier and checks both the count and the sum of end offset XOR native ID plus the availability bit. Sixteen rounds rotate all eight stages twice through every slot, rotate streams and alternate the revision measured first. Each sample covers whole passes reaching at least 65,536 instructions. [Loop](../packed_pair.rs) · [1,792 samples](packed.csv) · [All medians](packed-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust backend | 17.60 | 14.89 | −15.4% | 16.41 | 14.25 | −13.2% |
| C++ | 14.13 | 12.29 | −13.0% | 12.92 | 12.02 | −7.0% |
| Held-out Rust | 16.19 | 13.19 | −18.5% | 14.94 | 12.65 | −15.3% |
| Mixed | 9.94 | 9.98 | +0.4% | 10.45 | 10.35 | −1.0% |
| SSE | 50.73 | 48.42 | −4.6% | 46.41 | 46.18 | −0.5% |
| AVX | 76.39 | 75.28 | −1.5% | 74.81 | 76.91 | +2.8% |
| AVX-512 | 92.91 | 91.65 | −1.4% | 92.40 | 89.37 | −3.3% |

Changes use unrounded medians across 145,052,928 decoded instructions. The compiler workloads also saw 7–13% lower mnemonic times. Costs included 6.1% higher C++ operand time, 6.5% higher Rust backend expansion time and 7.4% higher SSE operand time. Direct editable decoding changed between −1.9% and +5.5%. Results on one machine do not guarantee similar code generation or timing on another.

## Independent engine comparison

Median nanoseconds per instruction from a separate [seven-way loop](../check_streams.rs) with the pinned iced 1.21.0 fork and yaxpeax-x86 2.2.1. **ID** consumes the end offset and native code or opcode. **Record** additionally exposes each native record to a compiler barrier. This loop checks Varcha availability in the timed path. The paired loop above incorporates it in a checksum. Only compare numbers within the same loop. [1,372 samples](references.csv) · [All medians and ranges](references-medians.csv)

| Stream | Compact ID | iced ID | yaxpeax ID | Compact record | iced record | yaxpeax record | Full Varcha record |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust backend | 10.91 | 15.65 | 20.10 | 16.17 | 16.48 | 19.72 | 92.25 |
| C++ | 8.54 | 12.41 | 15.33 | 13.25 | 12.70 | 15.04 | 87.38 |
| Held-out Rust | 9.70 | 16.14 | 20.76 | 14.84 | 16.61 | 20.07 | 91.18 |
| Mixed | 6.28 | 9.05 | 12.56 | 10.99 | 11.37 | 11.90 | 83.01 |
| SSE | 44.65 | 12.76 | 14.97 | 50.21 | 13.82 | 14.77 | 140.20 |
| AVX | 73.08 | 13.36 | 17.52 | 76.36 | 14.46 | 17.82 | 180.11 |
| AVX-512 | 84.83 | 14.04 | 22.99 | 89.82 | 15.41 | 23.20 | 189.96 |

Iced still led on the C++ record workload and all three vector-heavy workloads. Compact Varcha and iced were close on the backend record test, with overlapping sample ranges. Varcha’s compact record borrows input and defers operand work. Full Varcha asks the editable reader for an instruction and its physical fields. Each engine has a different native representation and ID namespace. The common work is to visit every boundary, reject invalid records where reported, and consume the native result. The preflight also checked iced physical constant offsets against both Varcha revisions on all 305,350 AMD64 instructions.

Two cycles rotate seven implementations through every position for each consumer. Each sample covers whole passes reaching at least 131,072 instructions, for 221,969,216 timed decodes in the reference run. The entire reference experiment was repeated after a large timing disturbance in the first attempt, which had one AVX-512 compact sample over 1,000 ns. The table and raw data include every sample from the repeat.

## Resource costs and validity

The all-feature x86 object changed from 478,167 to 478,179 bytes of executable COFF sections and from 155,666 to 155,571 bytes of read-only data. The compact view remains 48 bytes, the decoder and summary 40 each, and the editable record 304. Local allocation and saved-register space below come from the compiler’s Windows unwind directives for independent [caller probes](../../stages/probe.rs). Nested calls, incoming arguments and return addresses are excluded. The table cannot establish peak stack usage.

| Caller | Code before | Code after | Local + saves before | Local + saves after |
| --- | ---: | ---: | ---: | ---: |
| Compact | 697 | 761 | 56 + 64 | 56 + 64 |
| Summary | 682 | 720 | 64 + 56 | 56 + 64 |
| Expand | 834 | 874 | 152 + 64 | 152 + 64 |
| Raw | 1,719 | 1,636 | 552 + 64 | 536 + 64 |
| Scan | 895 | 924 | 104 + 48 | 96 + 56 |

The [matched-snapshot comparison](../compare_revision.rs) passed 27,453,360 outcomes with no differences. This included 7,112,730 fixture and extra cases, 12,023,808 wide-matrix cases, 1,757,472 vector cases and 6,559,350 stream cases, covering both finality values, availability, error priority, physical fields, replay, and reused operand storage. The [Zydis audit](../../zydis/README.md) reproduced the recorded checks and sizes across 17 streams. These are bounded checks. No feature or availability corrections were included in the comparison.

## Reproduction

Use the [seven frozen streams](../../zydis/streams.csv), [preparation steps](../PACKED.md#checks-and-reproduction) and external [iced fork](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33). Set `$previous` to an isolated copy of the pre-change tree, including the direct vector and reusable operand work. Set `$corpus` to the input directory. Run from the repository root with a fresh Windows COFF resource folder. Omit `--vector-resources` and its path on other platforms. The measured build used rustc 1.100.1, optimization level 3, one codegen unit and all x86 features. Affinity was unrestricted.

```powershell
$args52 = @($previous, "../iced/src/UnitTests/Intel", "--all-features", "--wide", "--vector-matrix",
            "--references", "--cycles", "2", "--vector-resources", "target/compiler-sizes",
            "--packed-rounds", "16", "--operand-rounds", "0")
foreach ($name in "sse","avx","evex","backend","cpp","holdout","mixed") {
    $args52 += @("--stream", "$corpus/$name.bin", "$corpus/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @args52
```

Set `--cycles` and `--packed-rounds` to zero for checks only. The timing executables were run separately on the same files after preflight. For paired samples, divide elapsed nanoseconds by passes times instructions per pass, then take the median by stream, stage and revision. For reference samples, take the median of the saved per-instruction values by stream, mode and engine.

| SHA-256 input | Digest |
| --- | --- |
| Before, [source convention](../../zydis/README.md#reproduction) | `63bf0207607c506be362be12a54d3c173dfbd1113dfef7bb5d6208f2dc274d66` |
| After | `12e808b431cdcda79b49f132acce2cc4809babd60ee49c50ffe1827fcdb2bcef` |
| Paired executable | `b3f5f551506ccd4ad31f291ab9f3ffc12740b26de353fede299ae756351eadab` |
| Reference executable | `3d3ad7cfe212bd9aceccdeb702569f1349bd3c61c07e6dd1856befca4d625b24` |
