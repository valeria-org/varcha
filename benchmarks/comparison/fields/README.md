# Compact x86 physical fields

**Decoding and reading physical fields took 52.7–64.4% less time across nine AMD64 inputs** and 18.8–57.5% less across ten 16- and 32-bit inputs. Repeated field lookups on retained AMD64 records improved by 70.3–86.9%.

A disassembler can expose byte offsets without projecting numeric operands. The previous `CompactInstruction::fields()` initialized five operand slots, selected a form and parsed its operands. On the [earlier AVX-512 workload](../fast-vector/packed-medians.csv), decoding and retrieving fields together cost 85.65 ns per instruction, compared with 27.88 ns for a compact read alone.

The [new projection](../../../backends/x86/src/read/compact.rs) uses the validated source length, opcode position and presence of ModRM. Ordinary scalar and packed instructions have at most one literal after the address. It reuses the [address reader](../../../backends/x86/src/read/compact/legacy.rs) to locate a SIB and the physical end of the displacement, including the no-base SIB case. A compressed EVEX displacement still occupies one byte. Additional physical fields, such as a second immediate, remain with the general reader. Instructions, the compact record and source lifetimes are unchanged.

## Measurements

The [fields runner](paired.rs) measures sequential compact decoding followed by a field lookup and a second workload reading previously retained compact records. The latter builds both vectors outside the timed interval. Each pass makes all returned spans observable and checks a sum of the end offset XOR the form ID. The two revisions and both workloads rotate through every slot four times. Each of the 16 samples covers full passes totaling at least 131,072 instructions. The tables use median nanoseconds per instruction. Negative changes mean less time.

[1,216 samples](samples.csv) · [Medians](medians.csv)

| Stream | Decode and fields before | After | Change | Retained before | After | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| address16 | 45.97 | 19.56 | -57.5% | 32.09 | 5.31 | -83.5% |
| arithmetic16 | 44.34 | 20.94 | -52.8% | 27.33 | 4.78 | -82.5% |
| branch16 | 40.34 | 23.17 | -42.6% | 24.27 | 6.94 | -71.4% |
| compiler16 | 39.01 | 17.87 | -54.2% | 24.88 | 3.98 | -84.0% |
| floating16 | 90.14 | 73.18 | -18.8% | 64.44 | 47.48 | -26.3% |
| address32 | 45.42 | 19.28 | -57.5% | 32.23 | 5.31 | -83.5% |
| arithmetic32 | 45.18 | 22.23 | -50.8% | 27.42 | 5.14 | -81.2% |
| branch32 | 41.38 | 23.47 | -43.3% | 25.08 | 6.96 | -72.2% |
| compiler32 | 36.70 | 17.29 | -52.9% | 22.26 | 3.92 | -82.4% |
| floating32 | 83.04 | 65.38 | -21.3% | 57.84 | 41.82 | -27.7% |
| SSE | 51.61 | 19.61 | -62.0% | 36.49 | 4.78 | -86.9% |
| AVX | 71.85 | 28.99 | -59.7% | 48.62 | 7.16 | -85.3% |
| AVX-512 | 83.20 | 39.35 | -52.7% | 56.01 | 12.21 | -78.2% |
| Rust backend | 43.10 | 19.57 | -54.6% | 31.73 | 9.42 | -70.3% |
| C++ | 37.81 | 15.67 | -58.6% | 28.39 | 7.14 | -74.9% |
| Held-out Rust | 41.44 | 18.46 | -55.5% | 31.69 | 9.20 | -71.0% |
| Mixed | 34.65 | 12.35 | -64.4% | 23.77 | 4.23 | -82.2% |
| C++ v3 | 48.06 | 19.76 | -58.9% | 35.36 | 7.52 | -78.7% |
| C++ v4 | 49.56 | 20.64 | -58.4% | 36.92 | 7.53 | -79.6% |

Both workloads improved on all 19 streams. The smallest gains came on legacy floating-point streams, where x87 forms still use the general parser for fields.

The [existing eight-stage runner](../packed_pair.rs) independently compares AMD64 summary, compact, mnemonic, operands, fields, expansion and direct record use. Its stream order also rotates, its two revisions alternate order and its minimum sample size is 65,536 instructions. [2,304 samples](packed.csv) · [Medians](packed-medians.csv)

In this separate loop, decoding and retrieving physical fields took 52.7–61.2% less time. Compact reads without field lookup changed by −0.9% to +1.8%, summaries by −0.7% to +0.4%, and operand queries by −2.6% to +0.3%. The largest regression was +4.4% on the short mixed stream for expansion together with fields.

All inputs were repeatedly read as data on one Windows x86-64 host. CPU scheduling and frequency were unrestricted. Small shifts in unaffected paths may reflect placement and host noise. These numbers measure warm throughput. Cached arrays also incur compact record memory traffic.

## Correctness

The [revision checks](../compare_revision.py) matched 29,727,679 cases in a minimal build and again with all x86 backend features, including Intel and AMD processor profiles, strict mode, historical forms, missing features, truncation, invalid controls and exact spans. They include the wide and vector matrices, AVX10 availability, all nine AMD64 streams and the iced fixtures. A separate pass covered the 1,179,648 [legacy prefix controls](../../x86-legacy/verify.rs) in the full-feature build.

The [focused tests](../../../backends/x86/tests/compact_fields.rs) construct expected offsets independently for 14,248 instructions. They cover every ModRM byte, representative SIB choices, all three code widths, independent address and operand overrides, RIP or absolute displacements, map escapes, compressed disp8, imm64, relative branches, VZEROUPPER and both ENTER immediates. Each check supplies trailing bytes beyond the record and compares direct, operand, expanded and fields-only paths.

Before measurement, the runner verifies all 408,306 boundaries and every physical constant span against iced 1.21.0. It compares all field spans between both revisions and with direct decoding. The inputs come from the [ten 16/32-bit streams](../../x86-legacy/paired-inputs.csv) and [nine AMD64 streams](../fast-vector/inputs.csv). The AMD64 comparison keeps the [15 pinned yaxpeax-x86 rejections](../fast-vector/masks.csv) on C++ v4 in its separate reference diagnostic. Those instructions remain in every measured loop.

## Choice and cost

[Eight-round pilots](pilots.csv) compared four alternatives. A recovered the address end and tested for SIB separately. B derived the literal size from the scalar layout or a spare bit added to the vector cache. C reused a single address traversal returning both the address end and SIB position. D also shared prefix and opcode initialization with expansion. C and D had similar timings and emitted the same backend code size. D keeps the header and address rules shared and leaves the recognition cache unchanged.

The full instruction stays at 304 bytes, the compact record at 48 bytes and the decoder at 40 bytes. Neither projection allocates. The two retained record arrays belong to the measurement harness and are populated outside timing. At 120,891 instructions, the largest stream uses 5,802,768 bytes per array, excluding allocator and container overhead.

The optimized x86 backend object grew from 531,570 to 531,927 executable bytes (+357 bytes or 0.07%). Read-only data moved from 164,098 to 164,058 bytes, including embedded source paths. The combined consumer probes remained at 4,915 code bytes. Rustc 1.100.1, x86_64-pc-windows-msvc, one codegen unit, all backend features.

The `fields()` frame fell from 328 to 88 bytes. Scalar and vector span lookups also avoid calling the 504-byte operand parser frames. A general replay uses a separate 456-byte helper and the general parser. These [per-function counts](resources.csv) use [COFF sections and unwind directives](../../stages/prepare.py), including local allocation and pushed registers. They exclude return addresses and do not measure peak stack depth.

## Reproduction

Use the [vector study preparation](../fast-vector/README.md#reproduction) to obtain the nine AMD64 inputs under `$corpus`. Set `$previous` to a separate matching source tree before the field projection. The first command prepares and checks the ten legacy streams in `target/x86-legacy`. The field runner checks their hashes against the recorded input manifest.

```powershell
python -I -B benchmarks/x86-legacy/run.py $previous $previous --paired --audit
$common = @($previous, "../iced/src/UnitTests/Intel", "--wide", "--vector-matrix", "--compare-avx10",
            "--references", "--cpp512-mask-controls", "--operand-rounds", "0",
            "--field-legacy", "target/x86-legacy")
foreach ($name in "sse","avx","evex","backend","cpp","holdout","mixed","cpp256","cpp512") {
    $common += @("--stream", "$corpus/$name.bin", "$corpus/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @common --field-rounds 0 --packed-rounds 0
python -I -B benchmarks/comparison/compare_revision.py @common --all-features --field-rounds 16 --packed-rounds 16
python -I -B benchmarks/comparison/dispatch/verify.py --fields
```

Set both counts to zero for verification only. The observations used the same independently linked runners after preflight. The final [offline sample check](../dispatch/verify.py) needs Python alone. [Source digests](sources.csv) use the [backend convention](../../zydis/README.md#reproduction) for Rust trees and raw SHA-256 for executables.
