# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | corpus |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 2142592 |
| wall seconds | 160.7 |
| worker CPU seconds | 230.5 |
| llvm-mc CPU seconds | 23.2 (170 runs) |
| total CPU hours | 0.0705 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| agree.llvm | 2134819 |
| asm.default.same-bytes | 1901284 |
| asm.default.same-text | 4815 |
| cases.corpus | 2142592 |
| diff.llvm.llvm-decodes-retired-tme | 21 |
| diff.llvm.llvm-generic-sysreg-op0 | 310 |
| diff.llvm.llvm-softfail-unpredictable | 66 |
| diff.llvm.llvm21-lacks-newer-record | 134 |
| diff.llvm.structural.unavailable | 7242 |
| encode.identical | 1906302 |
| encode.ok | 1906302 |
| encode.refused-structural | 8802 |
| encode.roundtrip-equivalent | 1906302 |
| replay.exact | 1915104 |
| stream.bytes | 5986270 |
| stream.final-truncated | 4526815 |
| stream.instructions | 1438372 |
| stream.need-more | 14387268 |
| stream.nonfinal-early-error | 63249 |
| stream.nonfinal-exact | 4315116 |
| stream.sequences | 268941 |
| stream.splits | 6255211 |
| varcha.accepted | 1915104 |
| varcha.error.Invalid | 57362 |
| varcha.error.Unsupported | 170126 |
| varcha.unavailable | 8802 |
