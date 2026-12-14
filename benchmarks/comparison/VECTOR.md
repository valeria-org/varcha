# Compact AMD64 map 0F vector reads

[Raw samples](vector-windows.csv) · [Input hashes and path counts](vector-inputs.csv) · [Compiler workload](vector.c) · [Paired loop](vector_pair.rs)

The [compact reader](../../backends/x86/src/read/compact/packed.rs) can recognize selected map 0F vector instructions without creating an editable instruction on the stack. It handles a mandatory legacy prefix with optional REX, both VEX lengths and standard EVEX. The first filter checks the location of the map and opcode. The existing prefix reader interprets the fields, including scalar moves, and the same vector forms and feature rules determine the final code and availability. The ordinary ModRM table measures addresses including SIB and displacement. The source span remains available for full operand, mnemonic and physical field queries. At this checkpoint those queries replayed the existing decoder. The subsequent [packed operand reader](PACKED.md) retains the validated prefix fields and avoids this replay for the same forms.

Knights Corner, EGPR address extensions on EVEX, extra maps, mask output registers, malformed decorators, reserved sources, truncated addresses and other unresolved cases fall back to the full decoder. The full decoder owns error priority. A partially recognized input can cost an extra prefix or validation pass. This change targets compact reads and summaries. It adds no faster path for full expansion, random malformed data, encoding or formatting.

## Measurements

The six [C loops](vector.c) implement blending, numerical integration, a three-point filter, a color transform, biased sample addition and bit selection. Clang 21.1.0 compiled them for three x86-64 targets with vector width preferences 128, 256 and 512 respectively. Every executable code section is included, including scalar tails and padding. The AVX-512 workload still contains some VEX. The compiler inputs are small and deliberately vector-heavy. The larger streams come from the [AMD64 suite](../stages/results/amd64/README.md).

The table gives median nanoseconds per instruction from 12 samples per stage, revision and input. Positive changes indicate a slowdown.

| Stream | Profile | Compact before → after | Change | Summary before → after | Change |
|---|---|---:|---:|---:|---:|
| sse | default | 82.48 → 45.95 | -44.3% | 84.63 → 48.11 | -43.2% |
| avx | default | 158.13 → 76.15 | -51.8% | 158.16 → 77.50 | -51.0% |
| avx | intel-i9-13900-p | 179.89 → 91.70 | -49.0% | 178.82 → 92.39 | -48.3% |
| avx | amd-ryzen-9-3900x | 177.08 → 92.53 | -47.7% | 179.86 → 92.31 | -48.7% |
| evex | default | 165.73 → 88.62 | -46.5% | 172.23 → 90.98 | -47.2% |
| evex | intel-i9-13900-p | 187.90 → 105.49 | -43.9% | 189.91 → 105.31 | -44.5% |
| evex | amd-ryzen-9-3900x | 192.20 → 104.00 | -45.9% | 190.66 → 105.92 | -44.4% |
| backend | default | 18.05 → 17.36 | -3.8% | 19.75 → 19.12 | -3.2% |
| cpp | default | 13.41 → 13.33 | -0.5% | 15.64 → 15.50 | -0.9% |
| holdout | default | 16.12 → 16.04 | -0.5% | 17.65 → 17.86 | +1.2% |

The three vector workloads used 44–52% less time per default-profile compact decode, with similar gains in summary mode. Default compact improvements in the larger streams ranged from 0.5% to 3.8%. The holdout summary took 1.2% longer, an increase of 0.21 ns per instruction on this host.

On the frozen Rust backend, 507 of the 846 prior fallbacks use the new path. This includes 269 memory forms. The C++ stream moves 108 of 139 prior fallbacks and the size-optimized holdout moves 13 of 83. On the three vector inputs the figures are 80 of 99, 209 of 240 and 195 of 232. These counts come from a separate untimed build which classified exact instruction slices by the existing plain layout, the new recognizer, then residual fallback. Leading residual cases include MOVD, SHUFPS, broadcasts and VZEROUPPER. No execution frequency outside these streams is implied.

## Checks and limitations

Both revisions used rustc 1.100.1, Windows x64 MSVC, optimization level 3, one codegen unit, all x86 features and an Intel Core i5-9600KF host. Each pass counts the complete input and sums `(end_position XOR code) + available` per instruction. Decoding exposes the whole borrowed record to a compiler barrier. Summary timing consumes length, code and availability. Every sample follows an untimed length and checksum check and runs at least 300,000 instructions in complete passes. Workload order rotates. Stage order rotates and reverses so both revisions run equally often first and second. Timing uses elapsed wall time. No performance counter or CPU affinity control was used. Small changes on the general workloads require repetition.

A separate [comparison](compare_revision.rs) ran 27,447,980 checks covering all six streams, profile changes, physical fields, replay and truncation against a frozen decoder. The [vector matrix](vector_matrix.rs) tests every opcode and ModRM under 13 prefix examples, sweeps payload bytes and varies strictness, feature subsets, historical profiles and truncated inputs. It added 1,757,472 comparisons across 1,245,184 buffers. The [independent check](check_streams.rs) used LLVM-C boundaries, iced and yaxpeax lengths and iced physical constants on 305,068 instructions across the six compiler streams. No input was linked or executed. The prefix matrix is a regression test against the prior implementation. Independent tools do not prove all operand and legality rules.

The compact record is 48 bytes and the expanded record 304 bytes in both builds. Summed executable COFF sections for the backend grow from 449,983 to 452,068 bytes. Read-only data totals are 152,930 and 152,840 bytes. The paired crates have different names, so these totals also reflect symbol and layout variation. The new recognizer accounts for 1,921 bytes of text and a 312-byte local unwind frame including pushes. The compact fallback functions still have 456-byte local frames, and the existing full inner reader has 712. Frame sizes exclude callees and do not establish peak stack usage.

## Reproduction

Use the [stream preparation instructions](COMPACT.md) and [holdout builder](prepare_holdout.py) with the original corpus snapshot. Set `$previous` to a separate checkout with the same core and compact API immediately before this change. Pass prebuilt streams in the order shown. Use a fresh resource folder and an idle machine. `--vector-resources` requires the MSVC object format. `--vector-rounds` requires both compact APIs and the reference comparison workspace. To check a later decoder against an older snapshot, use the prefix compatibility flags only when the corresponding feature was absent from the older tree.

```powershell
$llvm = "C:/LLVM21/bin/LLVM-C.dll"
python -I -B benchmarks/comparison/prepare_vector.py --llvm $llvm --clang C:/LLVM21/bin/clang.exe --out $out
$args43 = @($previous, "../iced/src/UnitTests/Intel", "--all-features", "--wide", "--references",
            "--vector-matrix", "--vector-resources", "target/vector-sizes", "--vector-rounds", "12")
foreach ($name in "sse","avx","evex","backend","cpp","holdout") {
    $args43 += @("--stream", "$out/$name.bin", "$out/$name.widths")
}
python -I -B benchmarks/comparison/compare_revision.py @args43
```

Source SHA-256 combines `crates/core/src` then `backends/x86/src`, sorting Rust paths within each tree and hashing each slash-separated relative path, a zero byte and the file bytes. The two measured snapshots and the timing executable were frozen separately from subsequent selector changes.

| Input | SHA-256 |
|---|---|
| Before | `4c63a042157add28c71a265cf6f8d8e22b2ee8398965d901a0ad9101ab71d4d9` |
| After | `5fb18decb438b9907d71097c7364977949367a3d0f53e34f5d17c032caf4d1ad` |
| Paired executable | `947adbd29eb82da3dab9b85d54fea6c4849e8c3351b77edb77d1ca68d6e743b7` |
| Clang | `3caf6ac742be8fe0b997ed7c21dd35122841e97fe15445e2df144e1cd5eaef33` |
| LLVM-C | `9ab3481cbf0a5d4f36a91574ab44ecf7f75e82a60b862d79ccee7c6b423c5c45` |
