# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | corpus |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 5761472 |
| wall seconds | 720.3 |
| worker CPU seconds | 625.0 |
| llvm-mc CPU seconds | 61.0 (461 runs) |
| total CPU hours | 0.1906 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| agree.llvm | 5740906 |
| asm.default.same-bytes | 5113806 |
| asm.default.same-text | 13045 |
| cases.corpus | 5761472 |
| diff.llvm.llvm-decodes-retired-tme | 88 |
| diff.llvm.llvm-generic-sysreg-op0 | 783 |
| diff.llvm.llvm-softfail-unpredictable | 193 |
| diff.llvm.llvm21-lacks-newer-record | 389 |
| diff.llvm.structural.unavailable | 19113 |
| encode.identical | 5127442 |
| encode.ok | 5127442 |
| encode.refused-structural | 23277 |
| encode.roundtrip-equivalent | 5127442 |
| replay.exact | 5150719 |
| stream.bytes | 16058652 |
| stream.final-truncated | 12143249 |
| stream.instructions | 3858730 |
| stream.need-more | 38594568 |
| stream.nonfinal-early-error | 170019 |
| stream.nonfinal-exact | 11576190 |
| stream.sequences | 721607 |
| stream.splits | 16780259 |
| varcha.accepted | 5150719 |
| varcha.error.Invalid | 154052 |
| varcha.error.Unsupported | 456701 |
| varcha.unavailable | 23277 |
