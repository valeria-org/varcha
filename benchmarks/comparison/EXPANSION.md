# AMD64 expanded records and reuse

[Raw samples](expansion-windows.csv) · [Medians and percentages](expansion-medians.csv) · [Paired consumers](expand_pair.rs) · [Regression tests](../../crates/disasm/tests/reuse.rs)

The complete record includes the immutable profile, five editable operands, ordinary flag effects, mnemonic, exact source and instruction address. It occupies 304 bytes on this host. A compact view remains 48 bytes and borrows its profile and input.

## Why change this path

The public APIs of [iced](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder.rs) and [yaxpeax 2.2.1](https://docs.rs/crate/yaxpeax-x86/2.2.1/source/src/long_mode/mod.rs) both support a caller-provided record. Iced handles the first REX before dispatch through its primary table. Yaxpeax passes the output slot to its operand reader alongside an annotation sink. In Varcha the common compact recognizer already uses a handwritten layout cache. Compiler output showed that the next stage copied entire editable records to exchange the field map for state, wrap the record with a checkpoint, then unwrap it for reuse.

The x86 reader now fills the requested result with the shared operand reader and flag analyzer. Expansion of a retained view chooses its own output shape. The extended path can analyze effects within its replay slot. The stream decoder borrows the backend result to validate the next checkpoint before writing to caller storage. Truncation, unsupported inputs, empty streams and cursor errors leave that storage and the checkpoint unchanged. All changes use safe Rust. No instruction generation or product dependency is involved.

## Paired results

Eight samples per cell, median nanoseconds per instruction. Each entry shows before → after. Raw calls `x86::decode`. Raw fields calls `decode_fields` with physical spans. Full uses `Decoder::try_decode`, including origin. Reuse calls `Decoder::decode_into` on a single output slot. Expand and expand fields project retained compact views prepared outside timing. Compact decode is a control with no recognition changes. Every stage exposes the complete returned record to a compiler barrier and sums `(end_position XOR code) + available`.

| Stream | Profile | Raw | Raw fields | Full | Reuse | Expand | Expand fields | Compact |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| sse | default | 183.2 → 168.1 | 168.7 → 159.8 | 198.1 → 172.7 | 190.4 → 162.7 | 168.6 → 135.1 | 153.2 → 135.0 | 47.9 → 47.1 |
| avx | default | 251.9 → 242.0 | 249.6 → 230.3 | 275.6 → 244.1 | 267.0 → 235.6 | 236.8 → 214.7 | 233.1 → 211.7 | 79.8 → 77.6 |
| evex | default | 279.0 → 247.3 | 260.4 → 241.4 | 290.4 → 253.1 | 274.8 → 248.2 | 248.2 → 217.0 | 244.7 → 213.0 | 92.5 → 91.4 |
| backend | default | 101.2 → 87.1 | 93.1 → 85.5 | 123.2 → 100.9 | 113.6 → 91.1 | 83.5 → 62.8 | 75.8 → 65.6 | 17.0 → 17.0 |
| backend | intel-i9-13900-p | 102.7 → 88.8 | 91.3 → 87.9 | 120.8 → 99.0 | 111.2 → 90.5 | 83.3 → 63.9 | 76.6 → 64.7 | 17.3 → 17.3 |
| backend | amd-ryzen-9-3900x | 100.8 → 90.4 | 87.9 → 89.8 | 123.5 → 98.9 | 111.5 → 90.9 | 83.9 → 61.1 | 77.4 → 64.9 | 17.3 → 17.4 |
| cpp | default | 98.6 → 83.9 | 86.1 → 83.7 | 115.3 → 92.5 | 109.3 → 87.1 | 79.4 → 58.1 | 72.0 → 61.9 | 14.9 → 14.8 |
| holdout | default | 99.8 → 89.1 | 89.6 → 84.5 | 120.8 → 95.9 | 112.1 → 91.7 | 82.1 → 67.0 | 76.7 → 66.0 | 15.7 → 15.9 |
| mixed | default | 92.6 → 79.4 | 80.8 → 78.9 | 111.2 → 91.7 | 106.5 → 81.8 | 74.3 → 53.3 | 68.1 → 58.9 | 9.6 → 9.5 |

The three large general workloads with the default profile used 10.7–14.9% less time per raw instruction, 18.1–20.6% less for full streams, 18.2–20.3% less for reuse and 18.5–26.8% less for retained expansion. Raw fields on the AMD profile took 2.1% longer. The unchanged compact control varied from 2.8% faster to 1.6% slower across all workloads. One concurrent SDK test process occupied approximately one CPU core at the start of this run. The two revisions ran on the same host in alternating order. Treat small changes as inconclusive.

## Compiler output and limitations

The summed executable COFF sections grew from 461,749 to 463,710 bytes in x86 and fell from 8,575 to 7,721 in the x86-only stream crate. Read-only data fell from 153,108 to 153,042 and from 885 to 865 bytes respectively. Each build used distinct crate names. Absolute changes also reflect symbol layout and code inlining.

The table reports local frame bytes including register pushes, followed by static calls to `memcpy` in the named function. Caller and callee frames are separate. A call site may be conditional or in a mutually exclusive fallback. The counts exclude inlined copies and do not establish peak stack usage.

| Function | Frame before → after | Copy sites before → after |
|---|---:|---:|
| Plain expansion helper | 728 → inlined | 2 → inlined |
| Backend decode in the stream crate | 536 → 616 | 1 → 1 |
| Backend decode with fields | 200 → 616 | 0 → 1 |
| Expand retained compact view | 376 → 440 | 1 → 1 |
| Expand retained view with fields | 760 → 472 | 3 → 1 |
| Extended replay | 456 → 504 | 1 → 1 |
| Reuse stream output | 1,096 → 536 | 3 → 1 |

On a plain form the previous backend state path called the separate helper with two copies and copied again to replace the field output with state. The new state path constructs that pair first. The retained-view path also stops forwarding through an expanded tuple with fields when the caller requests just the editable instruction. The assembly keeps one final copy in each ordinary function. Extended recognition and operand parsing remain substantial costs, particularly for vector-heavy data.

Each measured x86 crate uses all features. The stream crate selects only the x86 backend to isolate the transfer cost. Tests separately exercise the common stream projections on Arm Thumb and EVM. Both revisions use rustc 1.100.1, one codegen unit, optimization level 3, Windows x64 MSVC, Intel Core i5-9600KF, no affinity control. Every sample includes complete passes over at least 100,000 instructions. One warm pass verifies count and checksum before timing. Stream and stage order rotate, with before-first and after-first trials in ABBA order. Wall times include consumer work. Hardware counter measurements were unavailable.

## Validation and reproduction

[Version comparison](compare_revision.rs) matched 27,453,360 calls, including prefix, profile, truncation and [vector](vector_matrix.rs) checks. Independent [stream checks](check_streams.rs) cover 305,350 compiler-produced instructions with LLVM-C boundaries, iced and yaxpeax lengths and iced physical constants. Both revisions independently checked the retained views, original state, slot contents, origin checkpoint and source identity at every boundary under all three profiles. No compiler workload was executed. This is coverage of the named streams and matrices.

Use the [vector preparation procedure](VECTOR.md) and add the [mixed stream](../stages/results/amd64/projection-inputs.csv) from the same frozen suite. Set `$previous` to a separate checkout with the same prefix and vector behavior before this change. Zero rounds runs the added equality checks without timing. Set `--scalar-repeat` and `--redundant-selectors` only for older snapshots that require both compatibility controls. The original pre-compact archive lacks the retained-view API and cannot serve as the paired expansion baseline.

```powershell
$compare = @($previous, "../iced/src/UnitTests/Intel", "--all-features", "--wide", "--references",
             "--vector-matrix", "--vector-resources", "target/expansion-sizes", "--expand-rounds", "8")
foreach ($name in "sse","avx","evex","backend","cpp","holdout","mixed") {
    $compare += @("--stream", "$out/$name.bin", "$out/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @compare
```

Source SHA-256 combines `crates/core/src`, `backends/x86/src` then `crates/disasm/src`, sorting Rust paths within each tree and hashing each slash-separated relative path, a zero byte and file bytes. The [vector suite](vector-inputs.csv) supplies six stream hashes.

| Input | SHA-256 |
|---|---|
| Before | `b405786984d914f4beaf56d2070f16f25a5e29f11a397206a0a064c0994bddf5` |
| After | `513bd5a668868a9e178e998162a55f70b3cd5d4f9cd7fd1c11926a9059e0a4a0` |
| Paired executable | `46fd1eb570f63dece6e0be5f7117790e28820ee21d73d0dd5b7746241a9cd0b2` |
