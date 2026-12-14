# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | corpus |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 674560 |
| wall seconds | 1016.7 |
| worker CPU seconds | 108.9 |
| llvm-mc CPU seconds | 116.0 (6451 runs) |
| total CPU hours | 0.0625 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 653690 |
| agree.llvm | 650319 |
| asm.att.equivalent.default-segment-dropped | 59 |
| asm.att.equivalent.encoding-choice | 796 |
| asm.att.equivalent.segment-without-memory-dropped | 93 |
| asm.att.equivalent.xchg-operand-order | 211 |
| asm.att.rejected.bnd-prefix-keyword | 1877 |
| asm.att.rejected.llvm-own-listing-also-fails | 1714 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 24 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 70 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 374 |
| asm.att.same-bytes | 541703 |
| asm.att.same-text | 96685 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 1382 |
| asm.att.text-differs.llvm-own-listing-also-fails | 56 |
| asm.intel.equivalent.default-segment-dropped | 59 |
| asm.intel.equivalent.encoding-choice | 17480 |
| asm.intel.equivalent.segment-without-memory-dropped | 3076 |
| asm.intel.equivalent.xchg-operand-order | 211 |
| asm.intel.rejected.bnd-prefix-keyword | 1668 |
| asm.intel.rejected.intel-far-keyword | 1303 |
| asm.intel.rejected.llvm-own-listing-also-fails | 1905 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 24 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 70 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 374 |
| asm.intel.same-bytes | 521211 |
| asm.intel.same-text | 94009 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 1382 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 1932 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 340 |
| cases.corpus | 674560 |
| construct.same-bytes | 649360 |
| diff.iced.iced-dialect-option.cyrix | 8 |
| diff.iced.structural.iced-nic-length | 15616 |
| diff.iced.structural.invalid-lock | 139 |
| diff.iced.structural.reserved-encoding | 1961 |
| diff.iced.structural.unavailable | 3146 |
| diff.llvm.llvm-ignores-field.evex-u | 1 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 481 |
| diff.llvm.llvm-ignores-field.several | 1 |
| diff.llvm.llvm-length.iced-agrees | 3 |
| diff.llvm.llvm-only-accepts | 1 |
| diff.llvm.llvm-prefix-token | 15672 |
| diff.llvm.llvm-rejects-variant.sal-alias | 720 |
| diff.llvm.llvm-rejects-variant.test-alias | 463 |
| diff.llvm.llvm-rejects.iced-agrees | 1781 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 8 |
| diff.llvm.prefix-before-vector-escape | 2 |
| diff.llvm.structural.iced-nic-length | 24 |
| diff.llvm.structural.invalid-lock | 11 |
| diff.llvm.structural.reserved-encoding | 1933 |
| diff.llvm.structural.unavailable | 3140 |
| encode.identical | 628753 |
| encode.ok | 649360 |
| encode.refused-structural | 20865 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 1 |
| encode.roundtrip-equivalent | 649360 |
| replay.exact | 670226 |
| stream.bytes | 1148643 |
| stream.final-truncated | 624917 |
| stream.instructions | 517350 |
| stream.need-more | 2126991 |
| stream.nonfinal-early-error | 19128 |
| stream.nonfinal-exact | 1552050 |
| stream.sequences | 84080 |
| stream.splits | 1232723 |
| varcha.accepted | 670226 |
| varcha.error.Invalid | 1970 |
| varcha.error.Truncated | 240 |
| varcha.error.Unsupported | 2124 |
| varcha.unavailable | 20865 |
