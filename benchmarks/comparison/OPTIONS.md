# x86 decoder option inventory

The [six pinned decoder files](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder) contain **79,770 rows**. The [decoder comparison](../../backends/x86/examples/check_decoder.rs) and [remaining inventory](src/bin/remaining.rs) admit every option combination. See [measured results](REMAINING.md) for positive and negative outcomes, including the differences from the fork.

Of these rows, 10,195 specify an option. They use 25 names in 34 combinations. The [fork's parser](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/tests/test_parser.rs#L511-L547) combines repeated fields and semicolon lists. The inventory preserves the option order and checks both forms. There are 1,500 rows with repeated fields and 62 with semicolon lists.

| Interpretation | 16-bit | 32-bit | 64-bit | Total | Expected instructions | Expected errors |
|---|---:|---:|---:|---:|---:|---:|
| No option | 19,560 | 19,564 | 30,451 | 69,575 | 67,657 | 1,918 |
| [Knights Corner](../../backends/x86/KNC.md) | 0 | 0 | 7,320 | 7,320 | 5,906 | 1,414 |
| Standalone `NoInvalidCheck` | 376 | 374 | 499 | 1,249 | 1,214 | 35 |
| AMD, including combined validation options | 17 | 17 | 428 | 462 | 446 | 16 |
| [MPX](../../backends/x86/MPX.md) | 79 | 79 | 146 | 304 | 120 | 184 |
| Reserved NOP, PAUSE, WBNOINVD and LAHF/SAHF choices | 45 | 45 | 190 | 280 | 278 | 2 |
| [Cyrix](../../backends/x86/CYRIX.md) | 132 | 132 | 0 | 264 | 140 | 124 |
| [Other historical dialects](../../backends/x86/HISTORICAL.md) | 51 | 51 | 71 | 173 | 132 | 41 |
| No mandatory prefix on 0F BC/BD | 24 | 24 | 32 | 80 | 80 | 0 |
| Test-register MOV | 18 | 18 | 2 | 38 | 36 | 2 |
| [Historical x87](../../backends/x86/X87-HISTORICAL.md) | 5 | 5 | 3 | 13 | 10 | 3 |
| [Cyrix 3DNow!](../../backends/x86/VENDOR.md) | 4 | 4 | 4 | 12 | 8 | 4 |
| **Total** | **20,311** | **20,313** | **39,146** | **79,770** | **76,027** | **3,743** |

Each row occurs once in this table. The corpus contains 76,490 distinct pairs of mode and input bytes, and 4,915 distinct positive iced `Code` names. Of the 813 positive codes exercised with options, 449 also occur without options. A shared code can have different operand or prefix behavior under a different profile.

## How options interact

* Knights Corner covers 5,675 positive MVEX and 231 positive VEX examples. The inventory verifies that each of its 1,414 negative rows has a positive counterpart with identical bytes and code under `KNC+NoInvalidCheck`.
* The 462 AMD rows cover branch widths, alternate control-register or UD0 encodings and the three LSS, LFS and LGS load-width choices. The separate semantic group includes 268 `ForceReservedNop` rows and 12 `NoPause`, `NoWbnoinvd` or `NoLahfSahf64` rows. The two `NoMPFX` groups clear BMI1 or LZCNT.
* Eight `Xbts+Cmpxchg486A` cases select XBTS or IBTS. Four `Cyrix+Cyrix_DMI` cases select the debug-management interpretation. The early SMINT selector is independent. The four long-mode Cyrix cases exercise rejection of the 3DNow! forms.
* In total 2,799 rows specify `NoInvalidCheck`. Only the standalone 1,249 appear on its own line above. The other 1,550 stay with their selected dialect. The combined subset expects 2,724 instructions and 75 errors. Varcha's structural view records 2,720 of those instructions as unavailable. The four ordinary TR3 transfers are available in their selected test-register profile.

## Reproduce

Run from the Varcha root with a sibling iced checkout. [options.py](options.py) uses the Python standard library. It checks SHA-256 digests after normalizing CRLF and inventories text only. An optional positional argument overrides the fixture directory.

```sh
python benchmarks/comparison/options.py
python benchmarks/comparison/options.py --rows > target/options.tsv
cargo run -q --frozen -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder | python benchmarks/comparison/options.py --checker -
```

`--rows` writes all 79,770 rows as TSV. Each entry gives the source location, mode, bytes, original first option field, complete option list, group and expected result. The code on a negative row comes from the fixture's `code=` annotation. `--checker` accepts a saved UTF-8 comparison report or standard input. It checks each mode's partitions, zero skips, the relaxed subset and the separately reported MPX and SM2 counts. A changed difference count requires review.
