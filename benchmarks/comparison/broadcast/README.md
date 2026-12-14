# Compact broadcasts and vector zeroing

Reading a compact instruction took **21% less time** on the AVX and AVX-512 compiler streams. Their summary times fell by 25% and 27%. The SSE stream had no newly recognized forms and took 4.9% longer for compact reads.

## Recognition and availability

The [vector recognizer](../../../backends/x86/src/read/compact/packed.rs) now handles VZEROUPPER, VZEROALL and explicit broadcasts from vector or memory sources on the 0F 38 map. VEX zeroing ends at the opcode, including when a following byte resembles a ModRM. Explicit broadcast opcodes 18h–1Bh, 58h–5Bh, 78h and 79h share the [map 38 recipes](../../../backends/x86/src/map38.rs), including width selection, memory-only tuples, compressed disp8 scaling, masking and register-source feature checks. General-register and opmask broadcasts, extended GPR addressing and structural diagnostics still use the full reader.

VEX VBROADCASTSS and VBROADCASTSD need AVX for memory sources and AVX2 for register sources. EVEX requirements depend on the element and vector widths. Testing those differences requires clearing AVX10 in the high extension word. Merely changing the option bits on the default profile leaves the alternative AVX10.1 path enabled. The [unit tests](../../../backends/x86/src/read/compact/packed.rs) start with a zeroed feature set and explicitly select AVX, AVX2, AVX-512 subsets and AVX10. They check expected availability with both normal and strict selection against the general reader.

On the default profile, 31 of 448 AVX instructions previously used the general replay plan. That fell to 11. Of 465 instructions in the AVX-512 workload, replay fell from 37 to 11. Six general-register broadcasts and five VPTERNLOGD instructions still use replay there. Counts stayed unchanged on the other five streams.

## Paired timings

One Intel Core i5-9600KF host running Windows x64, 13 December 2026. Median nanoseconds per instruction across 16 rounds under the [two-snapshot protocol](../compiler/README.md#paired-timings). The [eight-stage loop](../packed_pair.rs) rotates streams, stages and revision order. Its 1,792 samples cover 145,052,928 decoded instructions. [Raw samples](packed.csv) · [Medians by stage](packed-medians.csv)

| Stream | Compact before | Compact after | Change | Summary before | Summary after | Direct before | Direct after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AVX | 44.92 | 35.32 | −21.4% | 46.31 | 34.67 | 145.23 | 140.74 |
| AVX-512 | 55.85 | 44.17 | −20.9% | 58.26 | 42.53 | 154.89 | 143.79 |
| SSE | 29.11 | 30.53 | +4.9% | 29.24 | 29.69 | 118.35 | 119.54 |
| Rust backend | 14.65 | 14.62 | −0.3% | 14.01 | 14.17 | 91.78 | 94.41 |
| C++ | 12.31 | 12.14 | −1.4% | 11.96 | 11.86 | 85.67 | 85.42 |
| Held-out Rust | 13.38 | 13.67 | +2.2% | 12.74 | 12.60 | 89.57 | 88.58 |
| Mixed | 9.89 | 9.80 | −0.9% | 10.39 | 10.39 | 80.71 | 80.86 |

Changes use unrounded medians. Direct asks for an editable instruction. All eight stages improved on the two targeted vector streams, including 15–19% lower operand times. Operand time increased by 6.0% on held-out Rust and 4.5% on both the backend and mixed workloads. The Rust backend direct stage took 2.9% longer.

## Independent engine comparison

The [independent loop](../check_streams.rs) uses the pinned iced 1.21.0 fork and yaxpeax-x86 2.2.1. The ID loop consumes end offset and native identifier. The record loop also exposes the native result to a compiler barrier. Compact Varcha borrows the input and defers operand work. Full Varcha requests an editable instruction and its physical fields. Native record contents differ. Iced and yaxpeax remain faster on all three vector workloads. Small differences on the larger compiler streams fall within the observed timing variation. [Protocol](../compiler/README.md#independent-engine-comparison) · [1,372 samples](references.csv) · [Medians and ranges](references-medians.csv)

| Stream | Compact ID | iced ID | yaxpeax ID | Compact record | iced record | yaxpeax record | Full Varcha record |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AVX | 34.28 | 13.54 | 17.51 | 36.53 | 14.64 | 17.62 | 144.26 |
| AVX-512 | 40.96 | 15.82 | 24.29 | 45.22 | 15.35 | 24.37 | 151.15 |
| SSE | 26.58 | 12.69 | 14.96 | 31.30 | 14.04 | 14.69 | 121.58 |
| Rust backend | 11.11 | 16.80 | 21.66 | 18.35 | 18.39 | 21.18 | 111.45 |
| C++ | 9.15 | 12.58 | 16.17 | 14.23 | 14.05 | 16.40 | 98.46 |
| Held-out Rust | 9.88 | 17.79 | 21.88 | 15.75 | 18.12 | 20.14 | 100.18 |
| Mixed | 6.37 | 8.97 | 11.72 | 11.02 | 11.03 | 12.12 | 93.21 |

## Resources and verification

The all-feature x86 object changed from 493,973 to 494,027 executable COFF bytes and from 159,274 to 159,294 read-only bytes. Isolating the broadcast recipes reduced the need for general map dispatch. The packed recognizer grew from 2,959 to 3,985 code bytes and its local allocation rose from 248 to 264 bytes with 64 bytes of register saves in both builds. Compact and summary caller probes stayed at 761 and 720 code bytes with 56 bytes of locals and 64 bytes of saves each. These static unwind figures exclude nested callees and cannot establish peak stack usage. Record sizes stayed unchanged.

The [matched-snapshot comparison](../compare_revision.rs) passed 27,525,080 outcomes, including 1,828,768 [vector matrix cases](../vector_matrix.rs) and 424 AVX10.1 availability cases. The matrix includes all ModRM bytes for selected broadcast prefixes, payload sweeps, adjacent opcodes, malformed decorators and both input finalities. The independent stream check verified all 305,350 AMD64 boundaries and the iced physical constant offsets. The [Zydis audit](../../zydis/README.md) reproduced the recorded checks and sizes across its 17 streams. These are bounded conformance results.

## Reproduction

Follow the [compiler comparison instructions](../compiler/README.md#reproduction) with the seven frozen inputs, an isolated pre-change copy including [shared vector prefixes](../recognition/README.md) and the AVX10.1 profile logic, and a fresh COFF output directory. Add `--compare-avx10` alongside `--vector-matrix` for this matched archive. The recorded build used rustc 1.100.1, optimization level 3, one codegen unit, all x86 features and unrestricted CPU affinity. The [source digests](../../zydis/README.md#reproduction) describe the timed build before adding the unit tests.

| SHA-256 input | Digest |
| --- | --- |
| Before | `d34287bcf02cbc90a29ab16ee0c8b0e9af316b18bec0d3858c89d69d1b24e6c4` |
| After | `90fe517b5cd5ab44efd17b5caaf9e18305f1b17f2abef2e7141257e98ff6b90d` |
| Paired executable | `80995f01e8fff8a4b432df1a4530fcf60bc190956f76273bcb7343a6570873a2` |
| Reference executable | `ee36360eb6c11b6fe29ab70b235128c177c6d3fc70f3fd0508616e7a6b48567e` |
