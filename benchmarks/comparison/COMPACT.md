# Cross-checking the compact x86 decoder

> **Historical reference note (13–14 December 2026).** This guide covers the snapshot cross-check harness from the initial compact decoder work. For current `rustbox` x86 timings (Gates C1–C4 and C6 Pass), see [benchmarks/inst/README.md](../inst/README.md#current-standing-on-rustbox) and [benchmarks/README.md](../README.md).

[compare_revision.py](compare_revision.py) builds two copies of varcha-core and varcha-x86 from a trusted source snapshot and the current checkout. It links them into an independent Rust test program. This regression check uses no Cargo packages or network access. The optional second program uses only the external [comparison workspace](Cargo.toml) to build the pinned iced and yaxpeax engines. No fixture, compiled workload or decoded instruction is executed.

Add `--xabort-flow` only when the older snapshot reports XABORT as `Flow::Next`. This option requires the archived `C6 F8 ib` form, immediate and flow before checking [the corrected conditional classification](../../backends/x86/USAGE.md#transaction-abort-and-system-management-return) across both decoders and summaries. It preserves the original replay check. The runner reports the number of adjusted comparisons as `xabort_controls` and fails if there are none. Use the default comparison between snapshots with matching flow rules.

Use `--structural-jmpabs` only against a snapshot that returns `Invalid` for the [JMPABS W=1 encoding](../../backends/x86/APX-CENSUS.md#jmpabs-structural-decoding). The control applies only to non-strict 64-bit inputs beginning with D5, an M0=0 W=1 payload and A1. It requires the archived failure and checks the archived W=0 neighbor at the same IP, preserving offsets, operands and nominal effects. The expected record retains the W=1 bytes with `INVALID_ENCODING` set and availability cleared. Partial inputs must yield the exact archived W=0 truncation or missing-byte count. The seeded suite requires four controls and `--wide` requires another 256. The independent backend test covers forbidden legacy prefixes and the 15-byte limit.

The structural JMPABS run compared 31,983,623 cases in each of two builds, with all x86 backend features and with no optional features. Each total includes the [2,255,944 packed selector comparisons](PACKED-SELECTORS.md). In each build the archived failure controls applied to four seeded cases and 256 wide cases. All remaining comparisons matched directly. The packed selector set and compiler workloads required no adjustments.

Use `--rex2-xstate` only against a snapshot predating [structural XSAVE and XRSTOR decoding under REX2](../../backends/x86/STATE.md#forbidden-rex2-on-state-areas). The control pins four seeded long-mode instructions. It requires the archived `Invalid` result and derives the record from ordinary REX plus 0F at the same offsets. It checks the extended base and index, REX2 form bit, unavailable status, prefix length and both finality states. The seeded suite requires exactly eight controls. It can run with or without `--structural-jmpabs` according to the archive.

The [follow-up AMD64 run](../stages/results/amd64/README.md) includes an additional held-out workload and raw samples from all seven engines and projections.

The [AMD64 vector comparison](VECTOR.md) adds compiler-produced SSE, VEX and EVEX loops and measures the effect of deferring operand work in the compact reader.

The [editable and reused output comparison](EXPANSION.md) measures full, field and retained-view projections with a shared correctness check and paired samples.

Add `--packed-selectors` on a matched AVX10.1 snapshot to check [17 independent LLVM inputs and the packed selector matrix](PACKED-SELECTORS.md). This option also checks caller-provided operand storage.

## Reproduction

Run from the Varcha root. Set `$base` to a separate local source snapshot from before the compact decoder change. Both trees need compatible profiles, full records and field spans. Set `$out` to a new directory. Example PowerShell commands follow.

```powershell
$base = "target/perf-baseline39"
$out = "target/corpus-check"
$llvm = "C:/LLVM21/bin/LLVM-C.dll"
python -I -B benchmarks/stages/prepare.py --root $base --out $out --llvm $llvm
python -I -B benchmarks/comparison/prepare_cpp.py $base $out --llvm $llvm
$inputs = @(
    $base, "../iced/src/UnitTests/Intel", "--wide", "--references",
    "--stream", "$out/backend.bin", "$out/backend.widths",
    "--stream", "$out/mixed.bin", "$out/mixed.widths",
    "--stream", "$out/cpp.bin", "$out/cpp.widths"
)
python -I -B benchmarks/comparison/compare_revision.py @inputs
python -I -B benchmarks/comparison/compare_revision.py @inputs --all-features
```

The ordinary invocation with only `$base ../iced/src/UnitTests/Intel` checks the fixture, focused and random inputs. `--full-only` allows a control run when the candidate also predates the compact API. The optional `--wide` matrices and repeated `--stream CODE WIDTHS` arguments work independently. Each widths file contains one byte per instruction, from 1 through 15. A bad count, skipped byte, unexpected acceptance of a short prefix or changed boundary fails the run. Use the same saved bytes and widths for every candidate.

`--references` needs the local checkouts in the comparison manifest, its locked Cargo cache, and at least one stream. It builds iced with std, decoder and MVEX and yaxpeax-x86 2.2.1 without default features. All checks run before any optional timing. Assemble one set of streams from compiler output with the [stage helper](../stages/prepare.py) and [C++ helper](prepare_cpp.py). The latter compiles the baseline client with clang++ -O3 -std=c++17 for Windows x64, extracts all 488 code sections in object order and asks LLVM-C to measure boundaries separately in each. LLVM-C 21.1.0 reports some LOCK prefixes as a separate one-byte token. The stage helper combines such a token only with its following instruction in the same section and rejects a repeated, orphaned or oversized result. The pinned [iced fork](https://github.com/valeria-org/iced/commit/eb021de2c9296bd3916fbc0645de1882d766aa33) and yaxpeax independently confirm all 775 merged C++ boundaries, including `f0 ff 4f 08` at offset 0x178.

## Evidence and limits

The [revision check](compare_revision.rs) compares original and current full decodes, stream state, physical field locations, summaries and exact errors, including the argument to NeedMore. For a success it checks the compact getters, borrowed input pointer, all five operand slots, expansion with effects, and combined expansion with spans. Replaying only the recognized bytes under either finality must agree with the original context. This includes unavailable records, invalid LOCK, unsupported encodings and prefixes near the length limit.

The wider matrices include every single REX or no REX, both primary and 0F maps, every opcode and following byte, selected group and SIB products, all REX2 payload and opcode pairs, mixed and redundant prefixes, and profile-dependent lookahead in 16-, 32- and 64-bit modes. They include 66, F2 and F3 alone and followed by 40, 47, 48 or 4F for both maps. The stream check covers default, strict and all nine named processors plus every cut in both finality states under the default profile.

The [independent stream check](check_streams.rs) requires the saved boundaries to agree with iced, yaxpeax, both full Varcha decoders, compact, expanded compact and summary on the entire stream. It compares all displacement and immediate spans against iced, including absence. Eight additional controls exercise ENTER's second immediate, PC-relative addressing before a trailing immediate, LOCK, a 15-byte NOP, SIB without a base, MOV, VEX and EVEX. No engine filters the corpus. Agreement establishes compatibility with the earlier decoder and gives independent evidence for boundaries and constant spans. Other ISA semantics require separate validation.

The frozen baseline manifest SHA-256 is `f3b2cfa49119b25a0fe5e190b681300aa14244fa01fa7b0bab39212cc24efad8`. These Windows x64 inputs used rustc 1.100.1, clang++ 21.1.0 and LLVM-C 21.1.0. Compiler changes may change the output. The check prints a SHA-256 for each input pair.

| Source | Bytes | Instructions | Iced codes | LOCK | Displacements | First immediates |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust x86 backend | 436877 | 103117 | 284 | 0 | 23610 | 53041 |
| Rust mixed | 857 | 282 | 74 | 0 | 13 | 87 |
| C++ client | 334190 | 79790 | 191 | 775 | 28193 | 22556 |

| Stream | SHA-256 of bytes | SHA-256 of widths |
| --- | --- | --- |
| backend | `8370e14122e73bd6a8a2bab0e7a17f565046de63ef7e481b85004a749257e3fd` | `f9446393a71ade29879e5af8342c56a4defa9066572650f202c9b7a4e0cadc65` |
| mixed | `08300eae7e2e17033b224a1126ce6f8154cab7b9e3399b8658f087f9dc5ad33b` | `bcb6eec3f5fa7b7079d6f0a7d3787bfdf67c8b94a9a2ff1ac6c9c4d3deb0d524` |
| cpp | `439c7cf8bb78f3bc2e9a497f23402566b22e0601891a806f6e4fab7e0a0a9a9e` | `02d0175519eefea4f7c59988151d7452d9ca02642bbe4f18bc1491781fa61de0` |

## Optional timing

Add `--cycles 3` to a command with `--references`. This yields 21 samples per engine and consumption mode. Each sample consumes whole unpadded streams until it has visited at least 131072 instructions. The engines rotate through every position in each cycle. Both lane orders occur. The runner reports minimum, median and maximum nanoseconds per instruction. It uses optimized Rust with one code generation unit for each tested crate. Keep the CPU free of competing work and record the compiler, CPU, build settings and input hashes.

Every loop starts with the same bytes and consumes the end offset and form ID. The record mode also passes a reference to the complete returned value through black_box. Archived and Full use decode_fields and consume the full record. Compact exposes the borrowed result. Expand materializes an editable record including effects after compact recognition. Summary consumes the scan projection. Iced and yaxpeax expose their native records. These products contain different information. Decoder setup occurs once per pass on APIs offering reusable decoders. No loop reads the reference widths during timing.

## Windows x64 check on 13 December 2026

Both minimal and all-feature builds passed 22,682,963 comparisons each. Each run had 11,491,307 recognized instructions including 1,607,917 unavailable records and 477,806 carrying INVALID_LOCK. The other 11,191,656 comparisons returned matching errors. These counts include repetitions for different profiles, input lengths and finality. The independent stream check and the eight hand-counted controls also passed. The full record occupies 304 bytes, the compact view 48 bytes and the reusable decoder and summary 40 bytes each on this target.

The following medians in nanoseconds per instruction use the minimal build with three timing cycles on an Intel Core i5-9600KF under Windows x64 with a hypervisor present. The host was shared and CPU affinity was unrestricted. The [range and median for every path](compact-windows.csv) include a few large outliers. The measurements describe this build and these inputs. The measured candidate had `read/compact.rs` SHA-256 `f40c55623137d91c3b21b66249895d0f49c7c42b1f4919cb29b80ac1969ddd36` and `read/compact/index.rs` SHA-256 `78c95372f6bcc1098dac77f506ad383960f8213c8ff1921712e105a5a495230b`.

| Input and consumer | Archived | Full | Compact | Expand | Summary | iced | yaxpeax |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Backend, record | 227.98 | 95.23 | 20.88 | 103.90 | 19.96 | 17.21 | 20.18 |
| Mixed, record | 204.95 | 88.48 | 13.51 | 93.17 | 13.93 | 10.70 | 12.05 |
| C++, record | 215.83 | 92.48 | 19.79 | 103.01 | 18.85 | 12.90 | 15.12 |
| Backend, ID | 212.63 | 83.63 | 16.70 | 101.76 | 16.49 | 15.38 | 19.21 |
| Mixed, ID | 200.07 | 74.51 | 10.13 | 92.30 | 10.18 | 9.06 | 11.64 |
| C++, ID | 201.70 | 81.20 | 15.89 | 102.27 | 16.63 | 11.26 | 14.59 |

Iced led all six comparisons. The compact view was faster than yaxpeax with the ID consumer on the two Rust inputs. Yaxpeax led Varcha for the C++ ID consumer and the three record consumers. The full Varcha path was faster than expanding every compact view. For an application that always needs every operand and effect, measure the full path directly.

## Design observations

The [iced reader](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder.rs#L1364) groups per-instruction state resets, handles a leading REX before indexed dispatch, and indexes addressing handlers by the ModRM mode and r/m bits. [Yaxpeax](https://github.com/iximeow/yaxpeax-x86/blob/2d5ee5aac4c724cda308003f8103b15fe6ab2be7/src/long_mode/mod.rs#L2732) shares small register descriptors and separate immediate and displacement storage. Its [common prefix path](https://github.com/iximeow/yaxpeax-x86/blob/2d5ee5aac4c724cda308003f8103b15fe6ab2be7/src/long_mode/mod.rs#L5485) specializes REX and 66. [Zydis](https://github.com/zyantific/zydis/blob/v4.1.1/src/Decoder.c#L5004) separates recognition from operand expansion through retained context. These techniques motivate the per-layout checks, mandatory-prefix matrices and separate expansion measurements. The Varcha record borrows source bytes and a validated profile. Retaining a view requires retaining both. Expanded records materialize operands and effects, and extended forms can require replay.
