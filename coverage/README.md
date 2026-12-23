# Coverage ledgers

All **10 active target ledgers (`1..=10`)** are maintained under **C ABI `10`** with zero dormant backends (**`783` rows** validated by `tools/coverage.py`): `arm.psv` (`275`), `x86.psv` (`246`), `wasm.psv` (`61`), `mips.psv` (`55`), `cpython.psv` (`37`), `lua.psv` (`34`), `power.psv` (`32`), `cil.psv` (`31`), `evm.psv` (`7`), and `riscv.psv` (`5`).

- **Processor & evidence guides:** [x86 profiles](x86-profiles.md) (decode baselines & Haruspex), [x86 flag evidence](../backends/x86/FLAGS.md) (defined ISA vs measured observations), [Apple A64 vendor profile](../backends/arm/README.md#apple-a64-vendor-profile).
- **Native preset ledger:** [native-presets.csv](native-presets.csv) pins identity, lengths, and availability across all `28` native named profiles (`5` x86, `12` A64, `3` A32, `8` T32); see [PRESETS.md](PRESETS.md) for reproduction.
- **Language parity matrix:** [parity.psv](../consumers/examples/parity.psv) locks **`890` examples** across all **`100` active presets** (`5` x86, `23` Arm, `17` MIPS, `8` Power, `11` EVM, `6` Lua, `5` CPython, `11` Wasm, `10` CIL, `4` RISC-V) at IP `4096`, covering bytes, canonical encoding (`-` expects `VA_PROFILE`, `context` expects external state), form ID, advance, flow, availability, modifiers, operands, nine effect fields (`-1` = unknown stack count), semantic spans, and default text. [profile-bits.csv](../consumers/examples/profile-bits.csv) tracks **`2,560` bit positions** across `40` feature-word columns (`41` CSV columns). This matrix detects cross-language drift; it is not independent ISA evidence.

## Running the checks

```sh
cargo test --frozen -p varcha --features all --test parity
python3 -I -B tools/coverage.py          # add --backend x86 or --json
python3 -I -B tools/check_batches.py     # add --iced-fields ../iced/src/UnitTests/Intel/Decoder
```

`check_batches.py --iced-fields` checks physical offsets across all `30,061` annotated positive default-option inputs from the six [pinned iced files](../benchmarks/comparison/OPTIONS.md).

## Ledger schema

Each pipe-delimited `.psv` file is maintained independently of the Rust engine. Rows describe a revision, profile, family, and form or bounded test set (some rows overlap; full native ISA form counts remain unknown). A missing family means unexamined.

| Code | Interpretation |
|---|---|
| `?` | Unexamined or unknown denominator |
| `G` | Documented gap |
| `I` | Partially implemented, with remaining verification or implementation gaps |
| `V` | Independently verified for all units under the stated scope only |
| `D` | Disputed; requires an explicit evidence decision |
| `-` | Inapplicable (rationale recorded in scope column) |

Only `V` claims complete independent verification for the stated unit scope and column. Columns cover `defined`, `decode`, `effects`, `observations` (separate per-CPU evidence), printing, encoding, typed assembly, relocation, language parity, and portability. Before marking a column `V`, specify the comparison, negative/skipped accounting, reference tool or revision, and reproduction steps; add a regression test whenever resolving a disagreement.
