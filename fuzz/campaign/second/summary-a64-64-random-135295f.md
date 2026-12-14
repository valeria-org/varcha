# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | random |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 11863680 |
| wall seconds | 720.6 |
| worker CPU seconds | 460.3 |
| llvm-mc CPU seconds | 50.9 (577 runs) |
| total CPU hours | 0.1420 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| agree.llvm | 11700128 |
| asm.default.rejected.sys-alias-unknown-to-llvm21 | 5 |
| asm.default.rejected.sysreg-name-unknown-to-llvm21 | 66 |
| asm.default.same-bytes | 4548645 |
| asm.default.same-text | 54264 |
| cases.random | 11863680 |
| diff.llvm.llvm-decodes-retired-tme | 160 |
| diff.llvm.llvm-generic-sysreg-op0 | 5055 |
| diff.llvm.llvm-softfail-unpredictable | 1644 |
| diff.llvm.llvm21-lacks-newer-record | 4076 |
| diff.llvm.structural.unavailable | 152617 |
| encode.identical | 4608887 |
| encode.ok | 4608887 |
| encode.refused-structural | 177317 |
| encode.roundtrip-equivalent | 4608887 |
| replay.exact | 4786204 |
| stream.bytes | 16432457 |
| stream.final-truncated | 12599246 |
| stream.instructions | 3245751 |
| stream.need-more | 42254052 |
| stream.nonfinal-early-error | 1762380 |
| stream.nonfinal-exact | 9737253 |
| stream.sequences | 1485438 |
| stream.splits | 17917895 |
| varcha.accepted | 4786204 |
| varcha.error.Invalid | 1145629 |
| varcha.error.Unsupported | 5931847 |
| varcha.unavailable | 177317 |
