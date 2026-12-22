# Compact A64 verification

> **Current `rustbox` standing.** **Arm A64 (Gate C5 Pass, ABI 10):** `compact` `2.80–28.09` ns (`0.502–0.875×` fARM64), `record` `2.80–28.01` ns (`0.489–0.861×` fARM64), `record+print` `23.48–83.51` ns (`0.532–0.830×` `farm+print`, `0.140–0.281×` LLVM 21, `0.06–0.20×` Capstone 6 `336.89–499.11` ns) — see [c5/README.md](c5/README.md#current-standing-on-rustbox). **Arm A32 / T32:** `compact` `35.58–49.22` ns (`0.85–0.94×` `yaxpeax-arm` on Thumb, `2.52×` on A32) and `record+print` `192.62–251.52` ns (`0.49–0.62×` Capstone 6 `iter`, `0.71–0.85×` LLVM 21) — see [../isa/README.md](../isa/README.md#pinned-p-core-results-rustbox-22-december-2026). The sections below describe earlier Windows snapshots and verification harnesses.

The [gate C5 benchmark](c5/README.md) is the current paired comparison with fARM64, LLVM and Capstone on ten streams, including SVE2 and SME2 code. Its [equality oracle](c5/README.md#equality-oracle) checks every A64 change for identical decoding and printing results. The sections below describe earlier snapshots.

[The fixed-width A64 view](word/README.md) reduces each retained record from 48 to 40 bytes. The paired checks cover both decoding and subsequent use of retained records. Run `--retained FILE.csv` with `--compact-baseline` and `--streams` to measure the latter.

[FP transfer measurements](fp-transfer/README.md) include a newly compiled A64-only backend and an Advanced SIMD C workload, 2,097,152 additional selector and profile checks, raw timing samples and static resource use. Enable the extra comparison with `--fp-transfers`. The current harness can print samples with `--raw` and load additional compiler streams with `--extra-stream NAME`.

[Scalar integer extensions](integer/README.md) use the same selector for compact and editable records. The `--integers` option adds 3,145,728 comparisons. The [subset helper](integer/slice.py) selects the affected words from the four compiler inputs.

[Scalar floating point](scalar-fp/README.md) adds `--scalar-fp` with 1,695,744 comparisons. The [compiler subset](scalar-fp/slice.py) selects 152 scalar words. The measurements include the change in direct full decoding time on the complete compiler inputs.

[Native API results](native/README.md) compare the installed SDK with Capstone and LLVM on the four compiler workloads. A separate measurement includes decoding and relocating four blocks with internal branches.

[Advanced SIMD](asimd/README.md) covers the 713 compiler words previously requiring a full record during scanning. Enable `--asimd` for a 3,932,160-case selector and profile comparison.

## Active A64 gate

[compare.py](compare.py) builds the active backend with the decoder alone or, for `--full`, with `format,encode,asm,relocate,info`. The older `--all-features` spelling is an alias for this fixed feature list. Neither path enables `wip-arm32`. [prepare.py](prepare.py) uses the same fixed list when compiling the A64 backend workload. Keep one set of input bytes for every engine.

Use two source revisions with matching A64 semantics and an identical `crates/core`. Supply a separate baseline directory containing `backends/arm` and `crates/core`. The optional prepared corpus supplies `backend.bin`, `mixed.bin` and their corresponding LLVM `.names` files. To create that corpus, also include `benchmarks/mixed/workload.rs` in the baseline. Add `--cycles` only to collect timing samples after a successful check.

```powershell
$base = "path/to/previous-snapshot"
$out = "target/arm-check"
python -I -B benchmarks/arm/compare.py $base --compact-baseline
python -I -B benchmarks/arm/prepare.py $base $out --llvm C:/LLVM21/bin/LLVM-C.dll
python -I -B benchmarks/arm/compare.py $base --compact-baseline --full --streams $out --farm ../fARM64 --transfers --decode-only
cargo test --frozen -p varcha-arm --features asm,format,info,relocate
cargo check --frozen --target aarch64-unknown-none -p varcha-arm --features asm,format,info,relocate
```

The [runner](compare.rs) requires A64 mode and empty successful input and output states. It compares all 65,536 upper halfwords with four low halves on two profiles, 1,048,576 seeded words on four profiles, all 1,024 PSTATE selectors on two profiles, logical immediate and AMX selectors, malformed profiles, invalid state, truncation and alignment. The [backend tests](../../backends/arm/tests/a64_only.rs) separately reject inactive modes.

The A64 isolation check against the immediately preceding PSTATE reader used the two frozen streams identified below. It passed 11,783,162 comparisons with `--full --compact-baseline --transfers --decode-only` and fARM64. There were 1,648,530 main cases, including 687,107 successful reads with 155,677 unavailable forms. The optional transfer checks added 8,388,608 register offsets, 65,536 RPRFM and 196,608 adjacent cases. The streams added 1,483,880 comparisons, covering every cut and finality state. The full stream check found no LLVM spelling differences or decode errors and verified both encoders against the input bytes. This check collected no new timing samples.

## Historical measurements before A64 isolation

All remaining counts, timing tables, CSVs, build sizes and commands describe earlier snapshots. The original correctness matrix also visited A32 and Thumb. Only A64 compiler streams were timed. The archived runs require the corresponding historical harness and source pair. Current tests use the gate above.

The [comparison](compare.py) links two independently compiled Arm backends to the same unchanged no_std core. Use a separate trusted source snapshot from immediately before the Arm compact change. In this run the frozen A64 reader was `backends/arm/src/a64.rs` with SHA-256 `c7efae26880ad5e1ce6e35263ab41b9bf32063c571e47c798ec0821d4d413f54`. The two backends agree on complete successful records, exact errors, borrowed bytes, state transitions and scanning. The compact path must also agree after dereferencing the view, expanding it and reading the isolated instruction again with the other finality state.

## Historical reproduction

Run from the Varcha root. Supply a separate checkout with `crates/core`, `backends/arm` and `benchmarks/mixed/workload.rs`. Set `$out` to a new scratch directory. The basic comparison needs only Python and rustc. [Preparing the compiler workloads](prepare.py) needs the installed rustc `aarch64-unknown-none` target and an LLVM C API library with AArch64 MC enabled. The optional fARM64 reference remains outside the product. The resource flag uses the Windows x64 COFF helper in [stages](../stages/prepare.py).

```powershell
$base = "target/wip-arm40/base"
$out = "target/arm-check"
python -I -B benchmarks/arm/compare.py $base
python -I -B benchmarks/arm/prepare.py $base $out --llvm C:/LLVM21/bin/LLVM-C.dll
python -I -B benchmarks/arm/compare.py $base --streams $out --resources "$out/minimal"
python -I -B benchmarks/arm/compare.py $base --streams $out --resources "$out/full" --all-features --farm ../fARM64 --cycles 3
```

Compiler output is read only as bytes. The two A64 streams use rustc 1.100.1, optimization level 3, panic abort and one code generation unit. The backend stream includes all executable sections from the all-feature Arm backend. The mixed stream uses the ten [data processing functions](../mixed/workload.rs). The extractor requires ELF64 little-endian AArch64 and accepts only complete four-byte words. LLVM-C 21.1.0 independently checks every word and records its mnemonic. Compiler changes may alter the streams. Save a single copy of each input for all measurements.

| Stream | Sections | Bytes | LLVM words | LLVM spellings | SHA-256 |
| --- | ---: | ---: | ---: | ---: | --- |
| backend | 635 | 591736 | 147934 | 122 | `9da1295e0df51baa67bdc52086c2decf7407855a91bbbbda6bd36137f383542e` |
| mixed | 10 | 1816 | 454 | 57 | `3de8cf3e67e7164133a42d05841728a9c2c904dd31085c9c00721557b279ce77` |

## Historical correctness evidence

The [runner](compare.rs) covers every upper halfword with four lower halves on baseline and extension-rich A64 profiles. It includes every logical immediate selector at both widths, the Apple AMX selector space, all Thumb first halfwords in both byte orders on four profiles and 1,048,576 deterministic pseudorandom words each under A64 and legacy modes. It checks valid and invalid IT and VPT inputs, profile conflicts, address wraparound, alignment, short buffers and exact error priority. The [crate tests](../../backends/arm/tests/compact.rs) separately pin specific operand values and flows.

The wider cases total 3,820,242 comparisons. They include 2,436,755 successful reads, 131,955 unavailable records, 55,405 reads inside IT and 44 reads inside VPT. Each compiler word adds ten comparisons, covering every cut under both finality states. This yields 5,304,122 comparisons per configuration. The all-feature run additionally requires all of the following.

- Each LLVM spelling agrees with the canonical mnemonic or preferred rendering.
- Each current rendering equals the prior rendering.
- Both encoders reproduce all four original bytes.
- The [fARM64 reference](https://github.com/binsnake/fARM64/tree/3cf05d4d9399437bba7666332367cf3232056fd8), when enabled, and all Varcha paths accept every instruction, with identical positions. There is no instruction filtering.

These comparisons passed on the recorded streams. Agreement with a previous implementation can preserve earlier mistakes. The independent compiler and reference checks establish evidence for the tested spellings and boundaries. The [backend inventory](../../backends/arm/INVENTORY.md) tracks wider architectural coverage.

## Timing method

The [paired loops](compare.rs) pass each engine the same half-open byte stream, consume the end byte position and form ID and verify the exact count. The record mode also passes a reference to each native result through black_box. Each sample visits whole buffers covering at least 131072 instructions. The six paths rotate through every position in each cycle. Consumer order alternates. The release settings are rustc -O with a single code generation unit and the same feature selection for both Varcha builds. A decoder is constructed per pass for APIs exposing a reusable decoder.

Archived and Full use the old and new editable records respectively. Compact returns the borrowed record. Expand also materializes all operands and ordinary effects. Scan returns the summary and updated state. Farm uses fARM64 with SME, SVE and crypto enabled. These records expose different information.

The additional [stages](stages.rs) use predecoded input, rotating each operation across every position. Operands and Mnemonic read compact views, and Effects expands a compact view and consumes the resulting effects. Formatting reuses a string and encoding writes four bytes to a fixed buffer. Build constructs checked B and BL instructions at alternating word offsets with a target 16 bytes ahead. Move re-encodes each of those branches 4096 bytes later, checking the absolute target first. This measures a single-instruction move. Block layout and branch relaxation require a separate benchmark.

## Results on 13 December 2026

The [complete measurements](windows.csv) cover the all-feature configuration on an Intel Core i5-9600KF host under Windows x64 with a hypervisor present. Three cycles give 18 samples for each decode path and 33 for each downstream stage. The following tables use medians in nanoseconds per instruction. There was no CPU affinity pinning. Code layout, thread scheduling and input selection can change these timings.

| Workload and consumer | Archived | Full | Compact | Expand | Scan | fARM64 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Backend, record | 75.52 | 44.66 | 14.76 | 39.05 | 14.02 | 20.58 |
| Mixed, record | 77.49 | 47.78 | 14.25 | 42.15 | 13.62 | 19.16 |
| Backend, ID | 69.71 | 39.77 | 14.53 | 38.49 | 13.13 | 18.91 |
| Mixed, ID | 72.15 | 41.32 | 13.74 | 41.47 | 12.92 | 17.01 |

| Stage | Backend, prior | Backend, current | Mixed, prior | Mixed, current |
| --- | ---: | ---: | ---: | ---: |
| Operands from view | — | 24.17 | — | 25.55 |
| Mnemonic from view | — | 9.71 | — | 9.57 |
| Expansion for effects | — | 28.76 | — | 26.71 |
| Format | 168.52 | 164.11 | 169.87 | 171.30 |
| Encode | 161.66 | 130.79 | 160.12 | 128.11 |
| Build branch | 145.94 | 122.28 | 143.20 | 120.55 |
| Move branch | 138.77 | 115.81 | 131.35 | 109.16 |

The borrowed A64 view and summary led these two fixed-width workloads. Materializing every view costs more than fARM64's native result. Formatting showed little change. These measurements do not establish performance on A32, Thumb or streams dominated by SVE and SME.

## Static costs

The compact instruction uses 48 bytes and borrows both a 40-byte decoder and its input. The expanded record uses 304 bytes. The reference record uses 104 bytes. The harness sums executable COFF section sizes from unlinked Rust libraries. The [probe](probe.rs) exports separate non-inlined call boundaries to make the cost of the inline read and scan operations visible. Frame measurements add the stack allocation and saved-register pushes reported by local MSVC unwind directives. These exclude called functions and cannot predict peak live stack use.

| Build | Archived executable bytes | Current executable bytes | Largest local frame in either library |
| --- | ---: | ---: | ---: |
| Minimal | 394805 | 395969 | 1944 |
| All features | 614361 | 618610 | 1944 |

With all features, the original decode entry uses 440 bytes of local stack and the new entry uses 424. Read and scan probes each use 168. The shared A64 selector uses 24. The extension fallback still uses a full temporary and its local frame is 392 bytes.

An earlier candidate routed the compact paths through an intermediate result and returned the entire operand array into the expanded record. The final implementation inlines the common recognition wrapper, keeps the selector out of line and writes operands into the destination. The fill routine's frame changed from 232 to 88 bytes and the common mnemonic getter's frame changed from 360 to 56 bytes. In separate three-cycle runs, compact record medians on the backend changed from 15.44 to 14.76 and on mixed from 15.01 to 14.25. Variation between runs limits attribution of small differences.

## Conditional data processing

The [shared selector](../../backends/arm/src/a64/base.rs) now recognizes CSEL, CSINC, CSINV, CSNEG, CCMN and CCMP before expansion. The architectural condition is preserved for both AL and NV. The compare forms retain their register or immediate selector and fallback NZCV. The compact operand reader extracts the fields on demand. The typed form catalog and expansion reuse the same selector.

This moved 4,052 of the 6,949 formerly expanded words in `backend` onto the shared path. They include 3,194 conditional selects and 858 conditional compares. The remaining 2,897 words include indexed memory operands and FP transfers. On `mixed` it moved ten of 46. The counts come from the full streams, including both CCMN instances omitted from the top 30 mnemonic counts.

### Paired check

For comparisons where both snapshots implement the compact API, add `--compact-baseline`. It checks the prior scan and view expansion against the prior full result, then includes prior read, expansion and scan in the timing rotation. Use `--decode-only` to skip downstream measurements while retaining all format and encoding comparisons in an all-feature build.

```powershell
$base = "target/compact45/base"
$out = "target/wip-arm40/corpus"
python -I -B benchmarks/arm/compare.py $base --compact-baseline --streams $out --resources "$out/conditional-min"
python -I -B benchmarks/arm/compare.py $base --compact-baseline --streams $out --resources "$out/conditional-full" --all-features --farm ../fARM64 --decode-only --cycles 3
```

The measured snapshots share the scalar FP availability changes and predate the Advanced SIMD availability changes. Compare revisions with the same profile rules. The LF-normalized SHA-256 of `src/a64/base.rs` in this baseline is `e793f3ef08bcef514db70397369b506184e0e84a85fb96953c06803be52be730`. The same 5,304,122 comparisons passed in both configurations, including 2,438,932 successes and 134,132 unavailable results in the non-compiler matrices. All compiler words passed the spelling and encoding checks in the full build. The [compact test](../../backends/arm/tests/compact.rs) separately exercises 1,024 combinations of form, register width, condition and operands. The LLVM integer assembler test and emulated scalar register checks passed.

### Results

[Recorded minima, medians and maxima](conditional-windows.csv) use the same host, stream hashes and compiler settings as above. Each cell compares median ns per instruction from 27 samples for each engine. fARM64 provides a separate baseline. It has a 104-byte record and different semantics.

| Stream and result | Full | Compact | Expand | Scan | fARM64 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Backend record | 49.52 → 44.10 | 15.94 → 14.46 | 38.61 → 36.41 | 14.08 → 12.87 | 20.16 |
| Mixed record | 51.18 → 46.83 | 14.55 → 14.10 | 42.08 → 39.32 | 13.48 → 12.84 | 18.45 |
| Backend ID | 43.46 → 39.02 | 14.73 → 13.38 | 39.62 → 36.64 | 13.79 → 12.49 | 19.15 |
| Mixed ID | 45.11 → 40.54 | 13.75 → 12.84 | 43.50 → 39.65 | 12.98 → 12.29 | 16.95 |

The 40-byte decoder, 48-byte view and 304-byte expanded record are unchanged. Backend executable sections grew from 397,989 to 398,015 bytes in the minimal build and 632,779 to 632,859 in the full build. In the full build the selector frame stayed at 24 bytes, fill stayed at 88, and the operand writer grew from 120 to 136. The largest local backend frame stayed at 1,944 bytes. These static frames exclude callees. The numbers quantify this particular change on one host. The timing ranges overlap, especially on the smaller stream.

## Indexed integer transfers

[Transfer verification and timings](TRANSFERS.md) cover the register-offset selector, extension precedence and direct operand extraction. Use `--transfers --compact-baseline` for the supplemental comparison and paired operand measurements.

## Historical additional checks

The ordinary all-feature backend run passed 383 tests and doctests. A separate rerun of the docs passed all 22 examples, including the added compact API example. Eleven targeted opt-in LLVM MC tests also passed. The Mainline and other optional data-specific tests are outside this run.

```powershell
cargo test --frozen -p varcha-arm --all-features
cargo test --frozen -p varcha-arm --all-features --test aliases --test branch64 --test integer --test load_inventory --test predication -- --ignored --skip llvm_arm_files_lsui --test-threads=1
cargo check --frozen --target aarch64-unknown-none -p varcha-arm --all-features
```
