# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | random |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 2789312 |
| wall seconds | 1217.1 |
| worker CPU seconds | 324.7 |
| llvm-mc CPU seconds | 64.2 (2236 runs) |
| total CPU hours | 0.1080 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 2517298 |
| agree.llvm | 2491747 |
| agree.yaxpeax | 2516436 |
| asm.att.equivalent.default-segment-dropped | 418 |
| asm.att.equivalent.encoding-choice | 102 |
| asm.att.equivalent.segment-without-memory-dropped | 2 |
| asm.att.equivalent.x87-st0-st0 | 1 |
| asm.att.equivalent.xchg-operand-order | 4676 |
| asm.att.rejected.bnd-prefix-keyword | 1002 |
| asm.att.rejected.llvm-own-listing-also-fails | 11272 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 17 |
| asm.att.same-bytes | 2065123 |
| asm.att.same-text | 242221 |
| asm.att.text-differs.equivalent.xchg-operand-order | 2 |
| asm.att.text-differs.llvm-own-listing-also-fails | 240 |
| asm.intel.equivalent.default-segment-dropped | 418 |
| asm.intel.equivalent.encoding-choice | 551 |
| asm.intel.equivalent.ignored-segment-dropped | 2 |
| asm.intel.equivalent.segment-without-memory-dropped | 14 |
| asm.intel.equivalent.x87-st0-st0 | 2 |
| asm.intel.equivalent.xchg-operand-order | 4676 |
| asm.intel.rejected.bnd-prefix-keyword | 1002 |
| asm.intel.rejected.intel-far-keyword | 39 |
| asm.intel.rejected.llvm-own-listing-also-fails | 13197 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 17 |
| asm.intel.same-bytes | 2022786 |
| asm.intel.same-text | 239575 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 2 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 42399 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 106 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 290 |
| cases.random | 2789312 |
| construct.same-bytes | 2365881 |
| diff.iced.newer-than-oracles.avx10.3 | 4 |
| diff.iced.oracle-lacks-apx | 6984 |
| diff.iced.oracle-lacks-isa | 2 |
| diff.iced.structural.i64-opcode | 213416 |
| diff.iced.structural.iced-nic-length | 10772 |
| diff.iced.structural.invalid-lock | 1060 |
| diff.iced.structural.reserved-encoding | 20501 |
| diff.iced.structural.unavailable | 7099 |
| diff.iced.udb | 12176 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 1764 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 22 |
| diff.llvm.llvm-amd-rel16-branch | 46 |
| diff.llvm.llvm-apx-sib-base101 | 14 |
| diff.llvm.llvm-ignores-field.evex-aaa | 4 |
| diff.llvm.llvm-ignores-field.evex-ll | 39 |
| diff.llvm.llvm-ignores-field.evex-r4 | 4 |
| diff.llvm.llvm-ignores-field.evex-u | 9 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 48 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 11 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 432 |
| diff.llvm.llvm-ignores-field.several | 80 |
| diff.llvm.llvm-lacks-apx-evex-form | 2 |
| diff.llvm.llvm-lacks-rex2-form | 199 |
| diff.llvm.llvm-only-accepts | 1 |
| diff.llvm.llvm-prefix-token | 14746 |
| diff.llvm.llvm-rejects-variant.sal-alias | 8559 |
| diff.llvm.llvm-rejects-variant.test-alias | 2703 |
| diff.llvm.llvm-rejects.iced-agrees | 15549 |
| diff.llvm.newer-than-oracles.avx10.3 | 4 |
| diff.llvm.prefix-before-vector-escape | 117 |
| diff.llvm.structural.i64-opcode | 213390 |
| diff.llvm.structural.iced-nic-length | 59 |
| diff.llvm.structural.invalid-lock | 97 |
| diff.llvm.structural.reserved-encoding | 20399 |
| diff.llvm.structural.unavailable | 7091 |
| diff.llvm.udb | 12176 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 4 |
| diff.yaxpeax.oracle-lacks-apx | 6984 |
| diff.yaxpeax.oracle-lacks-isa | 5 |
| diff.yaxpeax.prefix-before-vector-escape | 7 |
| diff.yaxpeax.structural.i64-opcode | 213416 |
| diff.yaxpeax.structural.iced-nic-length | 10780 |
| diff.yaxpeax.structural.invalid-lock | 1060 |
| diff.yaxpeax.structural.reserved-encoding | 19951 |
| diff.yaxpeax.structural.unavailable | 7099 |
| diff.yaxpeax.udb | 12176 |
| diff.yaxpeax.yaxpeax-only-accepts | 4 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 1390 |
| encode.identical | 2216015 |
| encode.ok | 2365881 |
| encode.refused-structural | 252858 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 71 |
| encode.roundtrip-equivalent | 2365881 |
| replay.exact | 2618810 |
| stream.bytes | 5627948 |
| stream.final-truncated | 3517011 |
| stream.instructions | 2015915 |
| stream.need-more | 11596752 |
| stream.nonfinal-early-error | 285066 |
| stream.nonfinal-exact | 6047745 |
| stream.sequences | 348573 |
| stream.splits | 5976521 |
| varcha.accepted | 2618810 |
| varcha.error.Invalid | 34288 |
| varcha.error.Operand | 22 |
| varcha.error.Truncated | 100906 |
| varcha.error.Unsupported | 35286 |
| varcha.unavailable | 252858 |
