# varcha-fuzz summary

| Field | Value |
|---|---|
| family | a64 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 5508352 |
| wall seconds | 160.8 |
| worker CPU seconds | 185.0 |
| llvm-mc CPU seconds | 23.0 (230 runs) |
| total CPU hours | 0.0578 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: Arm, extensions: 9223301942988505087, extensions_hi: 0, extensions_2: 0, mode: 64, options: 18446497783054598088 }` |

## Counts

| Key | Count |
|---|---:|
| agree.llvm | 5464802 |
| asm.default.rejected.sys-alias-unknown-to-llvm21 | 3 |
| asm.default.rejected.sysreg-name-unknown-to-llvm21 | 20 |
| asm.default.same-bytes | 1897303 |
| asm.default.same-text | 22491 |
| cases.structured | 5508352 |
| diff.llvm.llvm-decodes-retired-tme | 180 |
| diff.llvm.llvm-generic-sysreg-op0 | 2303 |
| diff.llvm.llvm-softfail-unpredictable | 393 |
| diff.llvm.llvm21-lacks-newer-record | 4324 |
| diff.llvm.structural.unavailable | 36350 |
| encode.identical | 1924706 |
| encode.ok | 1924706 |
| encode.refused-structural | 42229 |
| encode.roundtrip-equivalent | 1924706 |
| replay.exact | 1966935 |
| stream.bytes | 6891633 |
| stream.final-truncated | 5296496 |
| stream.instructions | 1303930 |
| stream.need-more | 17956320 |
| stream.nonfinal-early-error | 873621 |
| stream.nonfinal-exact | 3911790 |
| stream.sequences | 688944 |
| stream.splits | 7580577 |
| varcha.accepted | 1966935 |
| varcha.error.Invalid | 366466 |
| varcha.error.Unsupported | 3174951 |
| varcha.unavailable | 42229 |
