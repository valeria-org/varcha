# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | random |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 5948032 |
| wall seconds | 480.7 |
| worker CPU seconds | 598.7 |
| llvm-mc CPU seconds | 171.6 (6757 runs) |
| total CPU hours | 0.2140 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 5867709 |
| agree.llvm | 5806970 |
| asm.att.equivalent.default-segment-dropped | 751 |
| asm.att.equivalent.encoding-choice | 889 |
| asm.att.equivalent.x87-st0-st0 | 5 |
| asm.att.equivalent.xchg-operand-order | 9544 |
| asm.att.rejected.bnd-prefix-keyword | 1851 |
| asm.att.rejected.llvm-own-listing-also-fails | 1645 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 291 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 26 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 107 |
| asm.att.same-bytes | 5321691 |
| asm.att.same-text | 253382 |
| asm.att.text-differs.equivalent.xchg-operand-order | 1 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 1985 |
| asm.att.text-differs.llvm-own-listing-also-fails | 608 |
| asm.intel.equivalent.default-segment-dropped | 751 |
| asm.intel.equivalent.encoding-choice | 60240 |
| asm.intel.equivalent.x87-st0-st0 | 11 |
| asm.intel.equivalent.xchg-operand-order | 9544 |
| asm.intel.rejected.bnd-prefix-keyword | 1664 |
| asm.intel.rejected.intel-far-keyword | 48044 |
| asm.intel.rejected.llvm-own-listing-also-fails | 1659 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 290 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 26 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 107 |
| asm.intel.same-bytes | 5160229 |
| asm.intel.same-text | 295868 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 1 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 1 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 1985 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 10185 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 2171 |
| cases.random | 5948032 |
| construct.same-bytes | 5650491 |
| diff.iced.iced-dialect-option.cyrix | 2 |
| diff.iced.oracle-lacks-isa | 3 |
| diff.iced.structural.iced-nic-length | 24067 |
| diff.iced.structural.invalid-lock | 211 |
| diff.iced.structural.reserved-encoding | 41974 |
| diff.iced.structural.unavailable | 14066 |
| diff.llvm.llvm-ignores-field.evex-b4 | 6 |
| diff.llvm.llvm-ignores-field.evex-u | 7 |
| diff.llvm.llvm-ignores-field.evex-v4 | 5 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 51 |
| diff.llvm.llvm-ignores-field.several | 67 |
| diff.llvm.llvm-length.iced-agrees | 77 |
| diff.llvm.llvm-only-accepts | 38 |
| diff.llvm.llvm-prefix-token | 30549 |
| diff.llvm.llvm-rejects-variant.sal-alias | 17259 |
| diff.llvm.llvm-rejects-variant.test-alias | 5537 |
| diff.llvm.llvm-rejects.iced-agrees | 31471 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 2 |
| diff.llvm.prefix-before-vector-escape | 13 |
| diff.llvm.structural.iced-nic-length | 105 |
| diff.llvm.structural.invalid-lock | 3 |
| diff.llvm.structural.reserved-encoding | 41809 |
| diff.llvm.structural.unavailable | 14063 |
| encode.identical | 5632277 |
| encode.ok | 5650491 |
| encode.refused-structural | 80334 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 1 |
| encode.roundtrip-equivalent | 5650491 |
| replay.exact | 5730826 |
| stream.bytes | 9429153 |
| stream.final-truncated | 4872315 |
| stream.instructions | 4440609 |
| stream.need-more | 16846734 |
| stream.nonfinal-early-error | 348687 |
| stream.nonfinal-exact | 13321827 |
| stream.sequences | 743263 |
| stream.splits | 10172416 |
| varcha.accepted | 5730826 |
| varcha.error.Invalid | 42706 |
| varcha.error.Operand | 1 |
| varcha.error.Truncated | 137055 |
| varcha.error.Unsupported | 37444 |
| varcha.unavailable | 80334 |
