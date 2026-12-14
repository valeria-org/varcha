# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | random |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 2664000 |
| wall seconds | 729.0 |
| worker CPU seconds | 295.2 |
| llvm-mc CPU seconds | 52.1 (1687 runs) |
| total CPU hours | 0.0965 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 2628786 |
| agree.llvm | 2601826 |
| asm.att.equivalent.default-segment-dropped | 348 |
| asm.att.equivalent.encoding-choice | 90 |
| asm.att.equivalent.segment-without-memory-dropped | 2 |
| asm.att.equivalent.x87-st0-st0 | 1 |
| asm.att.equivalent.xchg-operand-order | 4154 |
| asm.att.rejected.bnd-prefix-keyword | 839 |
| asm.att.rejected.llvm-own-listing-also-fails | 41 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 4 |
| asm.att.same-bytes | 2356393 |
| asm.att.same-text | 119970 |
| asm.att.text-differs.equivalent.xchg-operand-order | 2 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 79 |
| asm.att.text-differs.llvm-own-listing-also-fails | 509 |
| asm.intel.equivalent.default-segment-dropped | 348 |
| asm.intel.equivalent.encoding-choice | 73103 |
| asm.intel.equivalent.segment-without-memory-dropped | 1745 |
| asm.intel.equivalent.x87-st0-st0 | 1 |
| asm.intel.equivalent.xchg-operand-order | 4154 |
| asm.intel.rejected.bnd-prefix-keyword | 836 |
| asm.intel.rejected.intel-far-keyword | 18631 |
| asm.intel.rejected.llvm-own-listing-also-fails | 1863 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 4 |
| asm.intel.same-bytes | 2262800 |
| asm.intel.same-text | 118448 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 2 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 79 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 418 |
| cases.random | 2664000 |
| construct.same-bytes | 2507984 |
| diff.iced.iced-dialect-option.cyrix | 1 |
| diff.iced.structural.iced-nic-length | 10739 |
| diff.iced.structural.invalid-lock | 88 |
| diff.iced.structural.reserved-encoding | 18187 |
| diff.iced.structural.unavailable | 6199 |
| diff.llvm.llvm-ignores-field.evex-b4 | 7 |
| diff.llvm.llvm-ignores-field.evex-u | 1 |
| diff.llvm.llvm-ignores-field.evex-v4 | 3 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 25 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1 |
| diff.llvm.llvm-ignores-field.several | 28 |
| diff.llvm.llvm-only-accepts | 25 |
| diff.llvm.llvm-prefix-token | 13665 |
| diff.llvm.llvm-rejects-variant.sal-alias | 7666 |
| diff.llvm.llvm-rejects-variant.test-alias | 2431 |
| diff.llvm.llvm-rejects.iced-agrees | 13954 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 1 |
| diff.llvm.prefix-before-vector-escape | 7 |
| diff.llvm.structural.iced-nic-length | 31 |
| diff.llvm.structural.invalid-lock | 3 |
| diff.llvm.structural.reserved-encoding | 18127 |
| diff.llvm.structural.unavailable | 6199 |
| encode.identical | 2498823 |
| encode.ok | 2507984 |
| encode.refused-structural | 35221 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 3 |
| encode.roundtrip-equivalent | 2507984 |
| replay.exact | 2543208 |
| stream.bytes | 4952006 |
| stream.final-truncated | 2931885 |
| stream.instructions | 1967611 |
| stream.need-more | 9794724 |
| stream.nonfinal-early-error | 157530 |
| stream.nonfinal-exact | 5902833 |
| stream.sequences | 333023 |
| stream.splits | 5285029 |
| varcha.accepted | 2543208 |
| varcha.error.Invalid | 19561 |
| varcha.error.Truncated | 84433 |
| varcha.error.Unsupported | 16798 |
| varcha.unavailable | 35221 |
