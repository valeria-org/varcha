# Legacy x86 compact projections

[Raw samples](paired-windows.csv) · [Medians and deltas](paired-medians.csv) · [Inputs](paired-inputs.csv) · [Test program](main.rs)

## Measured change

The [legacy recognizer](../../backends/x86/src/read/compact/legacy.rs) decodes up to three ordinary prefix bytes with a table that both sets the selected prefix and clears earlier members of the same group. It looks up lengths for 16-bit addresses and retains the 32-bit SIB-before-displacement checks. The existing recipe cache now stores the constant lockability, HLE and BND properties of each scalar form. Memory destination checks still depend on ModRM. Summaries and compact records project the same recognition result in their respective entry points.

The new i386 floating-point workloads exposed frequent fallback to the full decoder for x87 escapes. A separate path reuses the ordinary x87 width, form, validation and historical availability rules for complete D8–DF escapes under the default feature mask. LOCK, repeat selectors, restricted profiles, alternate early and Cyrix maps, incomplete inputs and unresolved forms still use full validation. Compact operands, fields, mnemonic and editable expansion on these forms still replay the full reader. The compact view remains 48 bytes, the summary 40 bytes and the full record 304 bytes.

## Results

The [baseline workloads](README.md) include all selected iced fixture rows for each address, arithmetic and near-branch family and all four C compiler loops. The two additional [floating-point workloads](../comparison/vector.c) contain six C loops compiled with the same clang 21.1.0 freestanding i386 options, including the scalar tails and padding. Code is used only as decoder input. The first pilot used these inputs to identify the x87 cost, so they are tuning workloads.

The two tables show median nanoseconds per instruction across 16 samples. Each Varcha cell reports the matched prior implementation → this revision. Compact uses a retained decoder and Summary calls its `summary_at`. Full uses `decode_fields` with flag effects and physical fields. Iced uses `decode`, and IcedReuse uses `decode_out` with the same destination slot. The ID consumer checks availability and consumes instruction boundaries and code IDs. The record consumer additionally exposes the entire output by reference. These interfaces return different amounts of data.

### ID and boundaries

| Stream | Compact | Summary | Full | Iced | IcedReuse |
|---|---:|---:|---:|---:|---:|
| address16 | 11.37 → 10.54 | 12.08 → 11.33 | 72.63 → 72.07 | 9.96 | 9.91 |
| arithmetic16 | 17.12 → 13.34 | 17.18 → 14.72 | 83.93 → 78.27 | 11.12 | 10.97 |
| branch16 | 15.43 → 13.60 | 16.24 → 14.23 | 79.89 → 74.14 | 9.80 | 9.81 |
| compiler16 | 13.16 → 10.93 | 13.80 → 11.65 | 75.42 → 75.84 | 11.85 | 11.66 |
| floating16 | 60.45 → 25.59 | 59.28 → 22.76 | 111.93 → 111.06 | 10.32 | 10.47 |
| address32 | 10.75 → 10.29 | 11.53 → 10.70 | 72.33 → 72.24 | 8.53 | 8.49 |
| arithmetic32 | 17.67 → 13.84 | 17.68 → 15.21 | 88.00 → 83.69 | 10.94 | 10.66 |
| branch32 | 15.21 → 13.55 | 15.95 → 14.69 | 78.76 → 75.89 | 10.56 | 10.36 |
| compiler32 | 9.99 → 10.21 | 11.25 → 10.90 | 69.65 → 70.76 | 8.09 | 7.99 |
| floating32 | 49.12 → 19.29 | 50.83 → 19.86 | 99.77 → 101.46 | 7.82 | 7.55 |

### Retained records

| Stream | Compact | Summary | Full | Iced | IcedReuse |
|---|---:|---:|---:|---:|---:|
| address16 | 12.63 → 12.60 | 17.04 → 13.60 | 84.05 → 84.70 | 12.13 | 9.65 |
| arithmetic16 | 18.31 → 15.46 | 21.47 → 15.83 | 102.80 → 94.10 | 13.06 | 10.75 |
| branch16 | 18.73 → 15.79 | 20.65 → 16.34 | 89.81 → 86.98 | 11.11 | 9.47 |
| compiler16 | 15.21 → 13.18 | 18.25 → 13.11 | 89.47 → 87.30 | 12.63 | 11.64 |
| floating16 | 60.82 → 24.93 | 62.92 → 25.48 | 126.70 → 122.75 | 11.55 | 10.22 |
| address32 | 11.73 → 11.84 | 16.42 → 13.19 | 84.77 → 83.59 | 11.39 | 8.57 |
| arithmetic32 | 19.33 → 15.84 | 21.75 → 16.13 | 99.31 → 93.30 | 12.72 | 10.54 |
| branch32 | 18.72 → 15.71 | 20.61 → 16.26 | 89.08 → 88.45 | 11.53 | 10.10 |
| compiler32 | 12.15 → 12.11 | 17.03 → 12.55 | 82.85 → 81.11 | 9.38 | 7.70 |
| floating32 | 51.62 → 21.33 | 55.39 → 21.83 | 111.40 → 111.10 | 9.25 | 7.33 |

Retained summaries on the two integer compiler inputs used 28% and 26% less time per instruction, respectively. Compact records on arithmetic and branches used 16–18% less. The compact record for compiler16 improved by 13% and compiler32 was within 1% of its prior result. The x87 workloads improved by about 59% for compact records and 60–61% for retained summaries. Iced remained faster on most workloads, especially x87.

The ID-only compact consumer on compiler32 took 2.2% longer, and the retained compact record on address32 took 0.9% longer. The full ID-only consumer on floating32 also took 1.7% longer. These small changes need independent repetition. Compiler inputs use the 32-bit C data model even for the 16-bit decoder and contain only a few hundred instructions each.

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, optimization level 3, one codegen unit, all x86 features. Each sample covers at least 65,536 instructions in complete passes. Engine order rotates and reverses. Each sample verifies the count and checksum after timing. The CSV checksum is the sum of end position XOR code over one pass and differs by engine. Wall time was measured without CPU affinity or hardware counters. The machine showed no competing high-CPU workloads at the start of the timed interval.

## Checks

The independent iced comparisons matched 4,631 instruction boundaries and physical constant spans. The selected address expressions and all 754 near-branch targets also matched. The frozen general-reader matrix checked 1,179,648 cases and used 255,996 prefix controls for rows whose old decoder lacked a more recent interpretation. The separate [prior-revision audit](audit.rs) compared 6,385,744 calls directly, without controls. This includes 1,850,368 x87 escape checks for every opcode and ModRM byte in both modes. The default profile tests every cut starting at the opcode, both finality choices and a trailing buffer. Other profiles cover strict encoding, disabled x87, disabled CMOV and SSE3, and historical x87 aliases. The [crate regression tests](../../backends/x86/tests/compact_legacy.rs) specify expected environment widths, SIB spans, unavailable profiles, old instructions and required byte counts.

The [three-mode regression](../comparison/compare_revision.rs) separately passed 20,894,010 checks each against the matched prior and the pre-redesign archive, including the wide and vector matrices. The prior comparison needed no controls. The pre-redesign comparison applied the two documented prefix controls on 1,660,663 calls. The optional iced x87 metadata and historical exception tests also passed.

## Resources

The linked MSVC scan probe grew from 262,776 to 263,848 executable bytes and from 136,202 to 136,426 read-only bytes. The local scan frame including register saves stayed at 264 bytes. The all-feature x86 object's executable sections grew from 463,710 to 466,001 bytes. Its legacy compact projection shrank from 2,546 to 2,033 code bytes, while the local frame increased from 184 to 200 bytes. The new legacy summary function occupies 1,868 bytes with a 200-byte frame. The x87 helper adds 1,358 bytes with a 264-byte frame. These compiler-reported frames exclude callees and cannot establish peak stack use. Distinct crate names and different inlining choices also affect object size.

## Reproduction

Use the [legacy runner prerequisites](README.md). Set `$previous` to a separate copy of the merged tree immediately before these changes. The first tree is the frozen pre-redesign general decoder. Both controls below apply to its older prefix coverage. Timing is optional. Omit `--cycles` and `--out` for correctness checks alone.

```powershell
python -I -B benchmarks/x86-legacy/run.py target/perf-baseline39 $previous --paired --audit --scalar-repeat --redundant-selectors --cycles 16 --out target/legacy-paired.csv
```

Source digests follow the [legacy runner](run.py) path and LF normalization rules.

| Input | SHA-256 |
|---|---|
| Frozen | `878979fbd6038f67c8498d6a7340f97fce84768d16af5b503a800a1d75e47683` |
| Prior | `278e91159639c4e794d7ccc85fee4593439edc9e3019d1385452f238ad2d1494` |
| Candidate | `258a278ef0f68eecaa02b112ee2cff510119edc81a8f8566526ce02ec67b464f` |
| Timing executable | `4a6c4f4a2de0467a412a96a7e91b949098f82726baedb44ae874b56e1ec888fe` |
