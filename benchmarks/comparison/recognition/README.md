# Sharing vector-prefix decisions on AMD64

The [map 0F recognizer](../../../backends/x86/src/read/compact/packed.rs) took **37–38% less time** to read compact records on three vector-heavy compiler workloads. The [full instruction reader](../../../backends/x86/src/read.rs) shares this path and took 14–19% less time. Iced and yaxpeax still decoded these streams faster.

## Where the time went

The former recognizer classified a small set of legacy SSE, VEX and EVEX prefixes, then started the full prefix parser at byte zero. It ran the general form lookup and validation again even when the map and applicable rules were already known. The new path uses the same prefix bit extraction, mandatory selectors, scalar move groups and [vector form recipes](../../../backends/x86/src/vector.rs) as the full reader. It calls the [EVEX decorator validator](../../../backends/x86/src/evex.rs) directly when needed. It still checks availability separately. Extra selectors, extended GPR addressing, malformed or incomplete forms, and other opcode maps retain the full reader’s error and profile handling.

An eight-round pilot isolated the form change first. Compact time fell 18–28% on the vector workloads. Sharing prefix decisions too reduced it by 35–41% in two further builds. The selected build kept the small prefix operations inline and retained the general parser as a separate function. The other prefix build inlined the entire general parser into the main decoder, costing an additional 2,302 code bytes. Pilot measurements served to select a build. The tables below use separate runs.

The baseline census found 80 packed records in 357 SSE instructions, 209 in 448 AVX instructions and 195 in 465 AVX-512 instructions. The remaining records include scalar operations and alignment. The general replay plan accounted for 19, 31 and 37 instructions respectively. These include packed shuffles, broadcasts and instructions in other maps. Workload names describe compiler targets and do not imply that every instruction uses that extension.

## Paired timings

One Windows x64 Intel Core i5-9600KF host, 13 December 2026. Median nanoseconds per instruction across 16 rounds, using the [same two-snapshot protocol](../compiler/README.md#paired-timings). The [eight-stage loop](../packed_pair.rs) rotates workloads, measurement order and stages. The 1,792 samples cover 145,052,928 decoded instructions. [Raw samples](packed.csv) · [Medians by stage](packed-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Direct before | Direct after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SSE | 47.57 | 29.51 | −38.0% | 47.35 | 29.85 | 139.32 | 119.72 |
| AVX | 76.90 | 48.33 | −37.2% | 77.82 | 45.91 | 183.95 | 148.33 |
| AVX-512 | 90.29 | 57.24 | −36.6% | 94.61 | 57.17 | 199.66 | 162.37 |
| Rust backend | 14.99 | 14.52 | −3.1% | 14.55 | 13.94 | 95.88 | 93.27 |
| C++ | 12.25 | 12.11 | −1.2% | 12.07 | 11.82 | 88.66 | 89.38 |
| Held-out Rust | 13.27 | 13.38 | +0.9% | 12.70 | 12.63 | 89.30 | 91.06 |
| Mixed | 9.85 | 9.87 | +0.2% | 10.31 | 10.41 | 85.04 | 80.86 |

Changes use unrounded medians. Direct asks for an editable instruction. Vector workloads improved across all eight stages, including operand access and expansion. Other workloads were mixed. The C++ mnemonic stage took 7.9% longer, and expansion on the small mixed workload took 9.1% longer. The large Rust and C++ compact results were within 3.1% of the baseline.

## Independent engine comparison

Median nanoseconds per instruction with the [independent loop](../check_streams.rs), the pinned iced 1.21.0 fork and yaxpeax-x86 2.2.1. The ID loop consumes each end offset and native identifier. The record loop also exposes the native result to a compiler barrier. Compact Varcha borrows the source and defers operand decoding. Full Varcha requests an editable instruction and its physical fields. Each engine has different record contents and ID conventions. See the [protocol details](../compiler/README.md#independent-engine-comparison) for the differences between the timed consumers. The 1,372 samples cover 221,969,216 decodes. [Raw samples](references.csv) · [Medians and ranges](references-medians.csv)

| Stream | Compact ID | iced ID | yaxpeax ID | Compact record | iced record | yaxpeax record | Full Varcha record |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SSE | 27.64 | 12.99 | 15.63 | 32.21 | 14.08 | 14.79 | 124.92 |
| AVX | 43.30 | 13.85 | 17.68 | 46.70 | 14.48 | 18.08 | 153.95 |
| AVX-512 | 54.29 | 14.33 | 23.11 | 57.66 | 15.31 | 24.09 | 161.83 |
| Rust backend | 10.81 | 15.75 | 19.76 | 15.87 | 16.23 | 20.39 | 92.59 |
| C++ | 8.42 | 12.15 | 15.16 | 13.20 | 12.74 | 14.99 | 87.25 |
| Held-out Rust | 9.44 | 15.90 | 20.02 | 14.82 | 17.05 | 19.92 | 91.51 |
| Mixed | 6.28 | 8.91 | 11.64 | 10.88 | 10.58 | 11.85 | 83.87 |

## Code size and verification

The all-feature x86 object grew from 481,361 to 482,844 executable COFF bytes. Read-only data fell from 156,433 to 156,333 bytes. Compact views, decoders, summaries and editable records stayed at 48, 40, 40 and 304 bytes. Static frames below include local allocation plus saved registers, excluding return addresses and nested calls. They cannot establish peak stack usage.

| Function | Code bytes before | Code bytes after | Local + saves before | Local + saves after |
| --- | ---: | ---: | ---: | ---: |
| Packed recognizer | 2,002 | 2,889 | 264 + 64 | 248 + 64 |
| General prefix parser | 14,046 | 14,433 | 280 + 64 | 280 + 64 |
| EVEX length | 320 | 356 | 32 + 56 | 0 + 24 |
| Compact caller | 761 | 761 | 56 + 64 | 56 + 64 |
| Summary caller | 720 | 720 | 56 + 64 | 56 + 64 |

The [matched-snapshot comparison](../compare_revision.rs) passed 27,453,360 outcomes, including the wide and [vector matrices](../vector_matrix.rs) and seven compiler streams. New [unit tests](../../../backends/x86/src/read/compact/packed.rs) exercise every opcode in the subset over representative legacy selectors, VEX and EVEX payloads, masks, ModRM classes and rounding fields. Every fast-path success is checked against the general reader. The independent stream check verified all 305,350 AMD64 boundaries and the iced physical constant offsets. The [Zydis audit](../../zydis/README.md) reproduced the recorded checks and sizes across its 17 streams. These are bounded conformance results.

## Reproduction

Follow the [compiler comparison instructions](../compiler/README.md#reproduction) with the seven frozen inputs, an isolated pre-change copy including the updated scalar address and REX decisions, and a fresh COFF output directory. Both revisions use the same profile rules. The recorded build used rustc 1.100.1, optimization level 3, one codegen unit, all x86 features and unrestricted CPU affinity. The [source digests](../../zydis/README.md#reproduction) describe the timed build before adding the new unit test.

| SHA-256 input | Digest |
| --- | --- |
| Before | `a35eee88bbe967f1d74df9052d11bc34ca734101185b410a7edebcd66c2ccc46` |
| After | `92d93e248073abf8f84eafa157c962f15a9f7f7f51558ef972624c1fa37ea5cb` |
| Paired executable | `19b4909a65d87d232ad966d8981087fa61e3f413a12a80ff5cf9757a059c4837` |
| Reference executable | `766b93b1277313f11498f4cc4947849c74a240a7f40a9484ddd4a15ae7704867` |
