# Compact A64 integer transfers

This record describes a historical A64 comparison before backend isolation. Reproducing the recorded totals requires its original revisions and harness. Use the [active A64 gate](README.md#active-a64-gate) for current builds.

The shared selector recognizes ordinary register offsets with bit 14 set, preserving the extension and shift selectors in the code. Checked single-transfer fields are validated independently of the spelling table. Pair, literal, scaled, unscaled and register-indexed operand access on the common path now writes directly from the word and IP. Expanding an editable record uses the same register and memory extraction. RPRFM, authenticated accesses and extension-specific pairs still take the extension path.

## Reproduction

Run in Varcha with a snapshot from before the indexed transfer change. Both snapshots must have the same A64 scalar FP, Advanced SIMD and crypto profile rules. In the archived snapshot the SHA-256 of LF-normalized `backends/arm/src/load.rs` is `cb76294904902f8af0541ff9689b385676c4bec6a16e0254382b82362a9a9d7c`. The [workload preparation and stream hashes](README.md) are unchanged.

```powershell
$base = "target/wip-transfer46/base"
$out = "target/wip-arm40/corpus"
python -I -B benchmarks/arm/compare.py $base --compact-baseline --transfers --streams $out --resources "$out/transfer-min" --farm ../fARM64 --cycles 3
python -I -B benchmarks/arm/compare.py $base --compact-baseline --transfers --streams $out --resources "$out/transfer-full" --farm ../fARM64 --all-features --decode-only --cycles 3
cargo test --frozen -p varcha-arm --all-features --test compact --test load --test load_inventory -- --include-ignored --skip llvm_arm_files_
```

The measured run also used the pinned LSUI listing with `VARCHA_LLVM_AARCH64` set. Omit the skip filter when that fixture is present.

## Checks

The [supplemental comparison](transfers.rs) covers every assignment of the register-offset selector, all RPRFM encodings again with the extension enabled, and neighboring classes under two profiles. It compares the pre-change and candidate decoders on each input, including errors, compact summaries, operands and expansion. The existing random, truncated, state and compiler checks also ran. Both builds passed 13,954,874 comparisons with 6,565,406 successes including 195,510 unavailable records.

| Additional cases | Attempts | Successes |
| --- | ---: | ---: |
| Register-offset space | 8,388,608 | 3,670,016 |
| RPRFM enabled | 65,536 | 65,536 |
| Adjacent selectors | 196,608 | 72,968 |

All 148,388 compiler words matched LLVM spellings and exact re-encoding in the full build. The separate [LLVM MC checks](../../backends/arm/tests/load_inventory.rs) verified base transfer decisions and reassembly, including all 65,536 RPRFM encodings. The [compact tests](../../backends/arm/tests/compact.rs) independently check scales, SP and ZR, W and X extension sources, typed hints, reserved selectors and the distinct byte shift-by-zero form.

## Measurements

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, `-O -C codegen-units=1`. Each cell below shows the archived and current median in ns per instruction from one paired run. Both executables verified the inputs before timing. The [full build](transfers-full-windows.csv) and [minimal build](transfers-minimal-windows.csv) include minima, medians and maxima. Many of the decode ranges overlap.

Full-build decode, 27 samples for each engine and consumer. fARM64 is a separate 104-byte record implementation with its own semantics.

| Stream and result | Full | Compact | Expand | Scan | fARM64 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Backend record | 44.79 → 43.74 | 14.60 → 14.21 | 36.63 → 35.34 | 12.82 → 12.76 | 20.22 |
| Mixed record | 48.21 → 46.18 | 13.80 → 13.36 | 39.18 → 38.49 | 12.77 → 12.23 | 18.21 |
| Backend ID | 39.81 → 38.68 | 13.42 → 12.99 | 36.65 → 36.08 | 12.57 → 12.28 | 18.65 |
| Mixed ID | 40.56 → 39.64 | 13.06 → 12.38 | 40.37 → 38.43 | 12.39 → 12.03 | 18.13 |

The minimal build also timed `operands()` and `expand().effects` on predecoded views with original IPs. The archived backend chose the transfer subset and its indexed subset. Both preserved the input order. Four stages rotated through every position for three cycles, giving 12 samples per stage, each over at least 131,072 visits. Construction, filtering and verification were outside timing. The five-word mixed indexed subset measures repeated access to very few records.

| Stream | Records | Operands | Expand and read effects |
| --- | ---: | ---: | ---: |
| Backend | 147,934 | 22.96 → 18.85 | 26.26 → 26.10 |
| Backend transfers | 29,690 | 30.45 → 15.09 | 21.90 → 19.77 |
| Backend indexed | 644 | 67.67 → 13.80 | 60.28 → 17.27 |
| Mixed | 454 | 24.48 → 19.72 | 25.80 → 25.56 |
| Mixed transfers | 104 | 30.75 → 13.80 | 22.27 → 17.80 |
| Mixed indexed | 5 | 67.29 → 14.42 | 59.30 → 18.06 |

The decoder, borrowed view and editable instruction remained 40, 48 and 304 bytes. Executable COFF sections totaled 400,254 → 400,103 bytes minimal and 635,025 → 634,845 bytes full. In both builds, the selector's local frame decreased from 24 to 16 bytes. The local operand getter frame decreased from 232 to 216 bytes. Common transfers use the 40-byte operand writer instead of the 360-byte expansion helper. Uncommon forms still use that helper. The largest backend frame was 1,944 bytes throughout. Frame counts include register pushes and exclude callees.
