# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 18216704 |
| wall seconds | 480.3 |
| worker CPU seconds | 608.5 |
| llvm-mc CPU seconds | 75.8 (742 runs) |
| total CPU hours | 0.1901 |
| failures (unexplained) | 28 |
| distinct reproducers | 2 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.llvm | 28 |
| agree.llvm | 18071635 |
| asm.default.rejected.sys-alias-unknown-to-llvm21 | 6 |
| asm.default.rejected.sysreg-name-unknown-to-llvm21 | 57 |
| asm.default.same-bytes | 6275520 |
| asm.default.same-text | 74818 |
| cases.structured | 18216704 |
| diff.llvm.llvm-decodes-retired-tme | 664 |
| diff.llvm.llvm-generic-sysreg-op0 | 7642 |
| diff.llvm.llvm-softfail-unpredictable | 1271 |
| diff.llvm.llvm21-lacks-newer-record | 14195 |
| diff.llvm.structural.unavailable | 121269 |
| encode.identical | 6366511 |
| encode.ok | 6366511 |
| encode.refused-structural | 140463 |
| encode.roundtrip-equivalent | 6366511 |
| replay.exact | 6506974 |
| stream.bytes | 22805137 |
| stream.final-truncated | 17525250 |
| stream.instructions | 4314366 |
| stream.need-more | 59409552 |
| stream.nonfinal-early-error | 2896563 |
| stream.nonfinal-exact | 12943098 |
| stream.sequences | 2277934 |
| stream.splits | 25083071 |
| varcha.accepted | 6506974 |
| varcha.error.Invalid | 1210288 |
| varcha.error.Unsupported | 10499442 |
| varcha.unavailable | 140463 |

## Reproducers

- `diff.llvm` [ucvtf/len4/reject] bytes `f737cc65` seed `0x774bf25bad67e51e`
- `diff.llvm` [uqrshrn/len4/reject] bytes `973baa45` seed `0x382d8ed6d20c7ee`
