# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | corpus |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 809152 |
| wall seconds | 486.1 |
| worker CPU seconds | 128.4 |
| llvm-mc CPU seconds | 133.8 (7274 runs) |
| total CPU hours | 0.0729 |
| failures (unexplained) | 2 |
| distinct reproducers | 1 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.iced | 2 |
| agree.iced | 783895 |
| agree.llvm | 779853 |
| asm.att.equivalent.default-segment-dropped | 82 |
| asm.att.equivalent.encoding-choice | 903 |
| asm.att.equivalent.xchg-operand-order | 216 |
| asm.att.rejected.bnd-prefix-keyword | 2101 |
| asm.att.rejected.llvm-own-listing-also-fails | 2077 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 39 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 96 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 409 |
| asm.att.same-bytes | 649986 |
| asm.att.same-text | 115891 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 1696 |
| asm.att.text-differs.llvm-own-listing-also-fails | 140 |
| asm.intel.equivalent.default-segment-dropped | 82 |
| asm.intel.equivalent.encoding-choice | 21062 |
| asm.intel.equivalent.x87-st0-st0 | 1 |
| asm.intel.equivalent.xchg-operand-order | 216 |
| asm.intel.rejected.bnd-prefix-keyword | 1870 |
| asm.intel.rejected.intel-far-keyword | 1535 |
| asm.intel.rejected.llvm-own-listing-also-fails | 2305 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 39 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 95 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 409 |
| asm.intel.same-bytes | 625377 |
| asm.intel.same-text | 112674 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 1696 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 4450 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 1825 |
| cases.corpus | 809152 |
| construct.same-bytes | 778849 |
| diff.iced.iced-dialect-option.cyrix | 9 |
| diff.iced.structural.iced-nic-length | 18817 |
| diff.iced.structural.invalid-lock | 162 |
| diff.iced.structural.reserved-encoding | 2341 |
| diff.iced.structural.unavailable | 3926 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 578 |
| diff.llvm.llvm-ignores-field.several | 1 |
| diff.llvm.llvm-length.iced-agrees | 3 |
| diff.llvm.llvm-prefix-token | 18894 |
| diff.llvm.llvm-rejects-variant.sal-alias | 857 |
| diff.llvm.llvm-rejects-variant.test-alias | 524 |
| diff.llvm.llvm-rejects.iced-agrees | 2142 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 9 |
| diff.llvm.prefix-before-vector-escape | 2 |
| diff.llvm.structural.iced-nic-length | 35 |
| diff.llvm.structural.invalid-lock | 12 |
| diff.llvm.structural.reserved-encoding | 2319 |
| diff.llvm.structural.unavailable | 3923 |
| encode.identical | 754055 |
| encode.ok | 778849 |
| encode.refused-structural | 25248 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 1 |
| encode.roundtrip-equivalent | 778849 |
| replay.exact | 804098 |
| stream.bytes | 1383799 |
| stream.final-truncated | 752285 |
| stream.instructions | 623723 |
| stream.need-more | 2560347 |
| stream.nonfinal-early-error | 23373 |
| stream.nonfinal-exact | 1871169 |
| stream.sequences | 101164 |
| stream.splits | 1484963 |
| varcha.accepted | 804098 |
| varcha.error.Invalid | 2293 |
| varcha.error.Truncated | 283 |
| varcha.error.Unsupported | 2478 |
| varcha.unavailable | 25248 |

## Reproducers

- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0x3d0dc26d7daa5bda`
