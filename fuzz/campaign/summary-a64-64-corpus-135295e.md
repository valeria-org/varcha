# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | corpus |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 5034688 |
| wall seconds | 481.6 |
| worker CPU seconds | 543.7 |
| llvm-mc CPU seconds | 55.5 (400 runs) |
| total CPU hours | 0.1665 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| agree.llvm | 5016519 |
| asm.default.same-bytes | 4467094 |
| asm.default.same-text | 11484 |
| cases.corpus | 5034688 |
| diff.llvm.llvm-decodes-retired-tme | 55 |
| diff.llvm.llvm-generic-sysreg-op0 | 719 |
| diff.llvm.llvm-softfail-unpredictable | 165 |
| diff.llvm.llvm21-lacks-newer-record | 319 |
| diff.llvm.structural.unavailable | 16911 |
| encode.identical | 4479065 |
| encode.ok | 4479065 |
| encode.refused-structural | 20519 |
| encode.roundtrip-equivalent | 4479065 |
| replay.exact | 4499584 |
| stream.bytes | 14033100 |
| stream.final-truncated | 10611774 |
| stream.instructions | 3371879 |
| stream.need-more | 33726264 |
| stream.nonfinal-early-error | 148341 |
| stream.nonfinal-exact | 10115637 |
| stream.sequences | 630314 |
| stream.splits | 14663414 |
| varcha.accepted | 4499584 |
| varcha.error.Invalid | 134717 |
| varcha.error.Unsupported | 400387 |
| varcha.unavailable | 20519 |
