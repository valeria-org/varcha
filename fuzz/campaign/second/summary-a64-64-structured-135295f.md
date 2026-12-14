# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 19869376 |
| wall seconds | 720.5 |
| worker CPU seconds | 689.0 |
| llvm-mc CPU seconds | 76.3 (809 runs) |
| total CPU hours | 0.2126 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| agree.llvm | 19711571 |
| asm.default.rejected.sys-alias-unknown-to-llvm21 | 4 |
| asm.default.rejected.sysreg-name-unknown-to-llvm21 | 63 |
| asm.default.same-bytes | 6849665 |
| asm.default.same-text | 81114 |
| cases.structured | 19869376 |
| diff.llvm.llvm-decodes-retired-tme | 644 |
| diff.llvm.llvm-generic-sysreg-op0 | 8364 |
| diff.llvm.llvm-softfail-unpredictable | 1331 |
| diff.llvm.llvm21-lacks-newer-record | 15333 |
| diff.llvm.structural.unavailable | 132133 |
| encode.identical | 6948142 |
| encode.ok | 6948142 |
| encode.refused-structural | 153176 |
| encode.roundtrip-equivalent | 6948142 |
| replay.exact | 7101318 |
| stream.bytes | 24858217 |
| stream.final-truncated | 19105008 |
| stream.instructions | 4702894 |
| stream.need-more | 64765677 |
| stream.nonfinal-early-error | 3150945 |
| stream.nonfinal-exact | 14108682 |
| stream.sequences | 2483551 |
| stream.splits | 27341768 |
| varcha.accepted | 7101318 |
| varcha.error.Invalid | 1321034 |
| varcha.error.Unsupported | 11447024 |
| varcha.unavailable | 153176 |
