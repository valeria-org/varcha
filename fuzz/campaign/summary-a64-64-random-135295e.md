# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | random |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 16880832 |
| wall seconds | 481.4 |
| worker CPU seconds | 640.9 |
| llvm-mc CPU seconds | 78.0 (813 runs) |
| total CPU hours | 0.1997 |
| failures (unexplained) | 25 |
| distinct reproducers | 2 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.llvm | 25 |
| agree.llvm | 16648003 |
| asm.default.rejected.sys-alias-unknown-to-llvm21 | 6 |
| asm.default.rejected.sysreg-name-unknown-to-llvm21 | 88 |
| asm.default.same-bytes | 6469033 |
| asm.default.same-text | 76908 |
| cases.random | 16880832 |
| diff.llvm.llvm-decodes-retired-tme | 254 |
| diff.llvm.llvm-generic-sysreg-op0 | 7227 |
| diff.llvm.llvm-softfail-unpredictable | 2308 |
| diff.llvm.llvm21-lacks-newer-record | 5728 |
| diff.llvm.structural.unavailable | 217287 |
| encode.identical | 6554375 |
| encode.ok | 6554375 |
| encode.refused-structural | 252457 |
| encode.roundtrip-equivalent | 6554375 |
| replay.exact | 6806832 |
| stream.bytes | 23318543 |
| stream.final-truncated | 17877291 |
| stream.instructions | 4604626 |
| stream.need-more | 59958039 |
| stream.nonfinal-early-error | 2509878 |
| stream.nonfinal-exact | 13813878 |
| stream.sequences | 2108722 |
| stream.splits | 25427265 |
| varcha.accepted | 6806832 |
| varcha.error.Invalid | 1631040 |
| varcha.error.Unsupported | 8442960 |
| varcha.unavailable | 252457 |

## Reproducers

- `diff.llvm` [ucvtf/len4/reject] bytes `0034cc65` seed `0x4b0f86a7fd6afba1`
- `diff.llvm` [uqrshrn/len4/reject] bytes `1439ab45` seed `0x3303062185fa0285`
