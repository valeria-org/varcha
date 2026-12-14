# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | random |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 5734016 |
| wall seconds | 482.5 |
| worker CPU seconds | 611.9 |
| llvm-mc CPU seconds | 110.1 (3643 runs) |
| total CPU hours | 0.2006 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 5657971 |
| agree.llvm | 5599786 |
| asm.att.equivalent.default-segment-dropped | 714 |
| asm.att.equivalent.encoding-choice | 177 |
| asm.att.equivalent.x87-st0-st0 | 5 |
| asm.att.equivalent.xchg-operand-order | 9205 |
| asm.att.rejected.bnd-prefix-keyword | 1775 |
| asm.att.rejected.llvm-own-listing-also-fails | 77 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 10 |
| asm.att.same-bytes | 5072683 |
| asm.att.same-text | 257470 |
| asm.att.text-differs.equivalent.xchg-operand-order | 1 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 192 |
| asm.att.text-differs.llvm-own-listing-also-fails | 1075 |
| asm.intel.equivalent.default-segment-dropped | 714 |
| asm.intel.equivalent.encoding-choice | 159073 |
| asm.intel.equivalent.x87-st0-st0 | 11 |
| asm.intel.equivalent.xchg-operand-order | 9205 |
| asm.intel.rejected.bnd-prefix-keyword | 1775 |
| asm.intel.rejected.intel-far-keyword | 40582 |
| asm.intel.rejected.llvm-own-listing-also-fails | 4228 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 10 |
| asm.intel.same-bytes | 4868694 |
| asm.intel.same-text | 254254 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 1 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 192 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 4645 |
| cases.random | 5734016 |
| construct.same-bytes | 5398456 |
| diff.iced.iced-dialect-option.cyrix | 2 |
| diff.iced.oracle-lacks-isa | 3 |
| diff.iced.structural.iced-nic-length | 23013 |
| diff.iced.structural.invalid-lock | 194 |
| diff.iced.structural.reserved-encoding | 39425 |
| diff.iced.structural.unavailable | 13408 |
| diff.llvm.llvm-ignores-field.evex-b4 | 6 |
| diff.llvm.llvm-ignores-field.evex-u | 6 |
| diff.llvm.llvm-ignores-field.evex-v4 | 5 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 49 |
| diff.llvm.llvm-ignores-field.several | 64 |
| diff.llvm.llvm-only-accepts | 38 |
| diff.llvm.llvm-prefix-token | 29417 |
| diff.llvm.llvm-rejects-variant.sal-alias | 16361 |
| diff.llvm.llvm-rejects-variant.test-alias | 5220 |
| diff.llvm.llvm-rejects.iced-agrees | 30276 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 2 |
| diff.llvm.prefix-before-vector-escape | 13 |
| diff.llvm.structural.iced-nic-length | 100 |
| diff.llvm.structural.invalid-lock | 2 |
| diff.llvm.structural.reserved-encoding | 39266 |
| diff.llvm.structural.unavailable | 13405 |
| encode.identical | 5378761 |
| encode.ok | 5398456 |
| encode.refused-structural | 76056 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 1 |
| encode.roundtrip-equivalent | 5398456 |
| replay.exact | 5474513 |
| stream.bytes | 10659670 |
| stream.final-truncated | 6314516 |
| stream.instructions | 4233192 |
| stream.need-more | 21093069 |
| stream.nonfinal-early-error | 335886 |
| stream.nonfinal-exact | 12699576 |
| stream.sequences | 716507 |
| stream.splits | 11376177 |
| varcha.accepted | 5474513 |
| varcha.error.Invalid | 41146 |
| varcha.error.Operand | 1 |
| varcha.error.Truncated | 182243 |
| varcha.error.Unsupported | 36113 |
| varcha.unavailable | 76056 |
