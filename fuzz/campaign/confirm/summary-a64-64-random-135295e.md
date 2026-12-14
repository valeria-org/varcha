# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | random |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 4831872 |
| wall seconds | 161.4 |
| worker CPU seconds | 185.0 |
| llvm-mc CPU seconds | 22.1 (233 runs) |
| total CPU hours | 0.0575 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| agree.llvm | 4764974 |
| asm.default.rejected.sys-alias-unknown-to-llvm21 | 1 |
| asm.default.rejected.sysreg-name-unknown-to-llvm21 | 26 |
| asm.default.same-bytes | 1853516 |
| asm.default.same-text | 22021 |
| cases.random | 4831872 |
| diff.llvm.llvm-decodes-retired-tme | 74 |
| diff.llvm.llvm-generic-sysreg-op0 | 2150 |
| diff.llvm.llvm-softfail-unpredictable | 684 |
| diff.llvm.llvm21-lacks-newer-record | 1644 |
| diff.llvm.structural.unavailable | 62346 |
| encode.identical | 1877972 |
| encode.ok | 1877972 |
| encode.refused-structural | 72409 |
| encode.roundtrip-equivalent | 1877972 |
| replay.exact | 1950381 |
| stream.bytes | 6676395 |
| stream.final-truncated | 5118395 |
| stream.instructions | 1318721 |
| stream.need-more | 17167125 |
| stream.nonfinal-early-error | 717837 |
| stream.nonfinal-exact | 3956163 |
| stream.sequences | 603980 |
| stream.splits | 7280375 |
| varcha.accepted | 1950381 |
| varcha.error.Invalid | 466286 |
| varcha.error.Unsupported | 2415205 |
| varcha.unavailable | 72409 |
