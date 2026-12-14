# Measuring delayed map 0F operand access

A compact decode followed by an operand request took **35% less time on the SSE stream, 40% less on AVX and 39% less on AVX-512**. Requesting the complete editable instruction with flag effects took 27–33% less time. These savings apply to the vector-heavy compiler inputs. On the three large compiler workloads the cost of compact decode alone changed by less than 1%.

The [recognizer](../../backends/x86/src/read/compact/packed.rs) already validated these forms using the common prefix decoder and vector form rules. It previously discarded the decoded register extensions. Asking for a mnemonic, fields, operands or an editable instruction then invoked the general reader on the same bytes. This change keeps the validated extensions, source and opcode position in the compact record. The record remains 48 bytes on x64. These vector forms always fall through, so their two-byte payload fits within the existing space for the scalar layout, flow and opcode position.

The delayed reader resolves the form from its existing ID and uses the ordinary slot definitions, register fields, address reader, EVEX tuple rules and effects analyzer. RIP-relative addresses include any trailing immediate. No additional encoding enters this path. The earlier [recognition limits](VECTOR.md) still apply. The general reader keeps the other encodings, diagnostic priorities and operand-dependent validation. The x87 path only changes how it stores the replay plan.

## Timing

[Raw samples](packed-windows.csv) · [Medians](packed-medians.csv) · [Paired measurement](packed_pair.rs) · [Workload digests](../zydis/streams.csv)

Median nanoseconds per instruction on one Windows x64 i5-9600KF host, 13 December 2026. Each cell covers a compact read followed by a single request except **Compact**, which measures the read alone. **Expand** materializes an editable instruction with ordinary effects.

| Workload | Compact before → after | Mnemonic | Operands | Fields | Expand |
|---|---:|---:|---:|---:|---:|
| SSE | 46.47 → 46.26 | 126.48 → 66.39 | 148.60 → 96.74 | 142.71 → 92.80 | 183.47 → 133.75 |
| AVX | 76.23 → 74.81 | 231.41 → 105.04 | 251.11 → 150.68 | 242.44 → 145.74 | 284.52 → 191.18 |
| AVX-512 | 90.50 → 89.26 | 250.96 → 126.33 | 272.76 → 167.76 | 268.65 → 164.47 | 310.32 → 208.94 |
| Rust backend | 17.52 → 17.64 | 22.99 → 21.56 | 48.61 → 46.85 | 45.24 → 43.95 | 74.74 → 75.78 |
| C++ | 13.36 → 13.39 | 16.67 → 16.43 | 41.72 → 41.68 | 39.00 → 38.24 | 67.28 → 68.32 |
| Rust holdout | 16.20 → 16.17 | 20.30 → 20.27 | 45.59 → 45.66 | 41.76 → 42.33 | 71.01 → 71.99 |
| Mixed | 9.80 → 9.80 | 12.50 → 13.17 | 37.69 → 39.68 | 32.86 → 33.83 | 59.92 → 61.84 |

The full table also includes summary, simultaneous expansion and fields, and direct full decode. On the three large streams expansion regressed by 1.4–1.5%. Direct full decoding, a control with no new packed projection, varied by +0.5% to +2.0% there. On the small mixed stream, mnemonic and operands regressed by 5.3%. These estimates include code layout and scheduling effects on a shared host with unrestricted affinity. Distinguishing small changes requires further runs. The [Zydis comparison](../zydis/README.md) predates this change and its per-stage results should be compared only within that run.

A [pilot](packed-pilot.csv) used the same register, memory and tuple rules but reparsed the prefix for each projection. Its SSE, AVX and AVX-512 operand times were 108.24, 160.83 and 187.79 ns. Improvements relative to its own baseline were 26.5%, 35.2% and 30.3%. Caching the parsed fields gave larger savings on all three. The pilot also added less emitted code, 3,390 bytes versus 4,222.

Both builds used rustc 1.100.1, all x86 features, optimization level 3 and one codegen unit. Each sample covers whole passes reaching at least 65,536 instructions. Sixteen rounds rotate all eight stages twice through each slot, reverse snapshot order each round and rotate stream order. The 1,792 samples per experiment cover 145,052,928 decoded instructions. Each pass gets the entire remaining suffix, walks by the decoded length, exposes the requested value to a compiler barrier and checks its instruction count and native checksum. Widths are used only during preflight. There is no allocation inside the timed passes. Each timing includes recognition. For each stage and workload, take the median of elapsed nanoseconds divided by the product of pass count and instructions per pass. The change column uses those unrounded medians. See the [retained expansion experiment](EXPANSION.md) for views reused across passes.

### Resources

The all-feature x86 object has 471,578 bytes of executable COFF sections and 155,414 bytes of read-only data, up from 467,356 and 155,056. The compact record, decoder, summary and full record stayed at 48, 40, 40 and 304 bytes. Per-function stack allocations below come from the compiler's Windows unwind directives. These omit caller space, return addresses and nested callees. They cannot establish peak stack usage.

| Function | Code bytes before → after | Local allocation before → after | Saved registers in bytes before → after |
|---|---:|---:|---:|
| Compact operands | 214 → 529 | 408 → 616 | 16 → 32 |
| Compact fields | 159 → 445 | 416 → 448 | 8 → 40 |
| Compact expand | 474 → 527 | 400 → 408 | 40 → 48 |
| Compact expand with fields | 617 → 687 | 424 → 424 | 48 → 64 |
| Packed read | 1,921 → 1,852 | 248 → 280 | 64 → 64 |
| Packed operands and spans | added 2,266 | added 424 | added 64 |
| Packed expansion | added 832 | added 504 | added 64 |

## Checks and reproduction

The archived and current decoders agreed on **27,453,360 outcomes**. The identical frozen profiles needed no prefix substitutions. The 7,112,730 fixture and random outcomes, 12,023,808 wide outcomes, 1,757,472 vector matrix outcomes and 6,559,350 stream outcomes include errors, both finality states, exact spans, unavailable records and effects. The [vector matrix](vector_matrix.rs) contains 75,244 unavailable successes and 181,630 incomplete or truncated results. Independent iced and yaxpeax checks passed the same 305,350 AMD64 instruction boundaries. The [Zydis gate](../zydis/README.md) reproduced the 17-stream audit and sizes exactly, including the ten additional legacy streams. These checks cover selected field and operand semantics and successful common streams. They cannot establish whole-ISA conformance.

The packed unit tests also cover 32,768 EVEX register triples, extended SIB, negative compressed displacement and an IP-relative shuffle wrapping at the end of the address space. Use the same frozen inputs as the [map 0F workload](VECTOR.md), plus the [mixed stream](COMPACT.md). Set `$previous` to an isolated copy of the preceding revision and `$corpus` to the input directory. Use a fresh resource folder and an idle machine.

```powershell
cargo test --frozen -p varcha-x86 --all-features --lib --test compact --test compact_legacy
$args48 = @($previous, "../iced/src/UnitTests/Intel", "--all-features", "--wide", "--references",
            "--vector-matrix", "--vector-resources", "target/packed-sizes", "--packed-rounds", "16")
foreach ($name in "sse","avx","evex","backend","cpp","holdout","mixed") {
    $args48 += @("--stream", "$corpus/$name.bin", "$corpus/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @args48
```

With `--packed-rounds 0` the paired executable checks all projections without timing. Positive values must be multiples of eight. Each stage runs an untimed pass after checking default, Intel i9-13900 P-core and AMD Ryzen 9 3900X profiles. Only the default profile is timed. Resource collection uses the existing Windows COFF reporter. Omit `--vector-resources` and its path on other platforms.

[Source digest convention](../zydis/README.md#reproduction). Timed source hashes precede the addition of the two test functions and packing comments. Each binary is local to the measured run.

| SHA-256 input | Digest |
|---|---|
| Before | `042bdd6fdedff01c72b744850a121f772ce8c37911184bf9e6d7416520ca381c` |
| Pilot | `9a3fd5c531e5164c3ea3c70add306861e7620027f99b1c4e0d5b0c0d78c65438` |
| After | `4147a9ff10f86461a993c168d81511320cf35ce7f914a99b7c1d9f8d63390893` |
| Pilot paired executable | `eb2931ccd32a587eb271728861dd0039ca6753e5dd556258947aedc6173bebe2` |
| Final paired executable | `f917c6806cf84969bdaa1e35f9973c078985c87c739d6ddf7574c709cc6939c2` |
