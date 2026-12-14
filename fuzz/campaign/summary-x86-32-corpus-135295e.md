# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | corpus |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 6515712 |
| wall seconds | 480.4 |
| worker CPU seconds | 695.7 |
| llvm-mc CPU seconds | 137.5 (4874 runs) |
| total CPU hours | 0.2314 |
| failures (unexplained) | 8 |
| distinct reproducers | 2 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.iced | 8 |
| agree.iced | 6313067 |
| agree.llvm | 6287461 |
| asm.att.equivalent.default-segment-dropped | 514 |
| asm.att.equivalent.encoding-choice | 267 |
| asm.att.equivalent.x87-st0-st0 | 3 |
| asm.att.equivalent.xchg-operand-order | 1771 |
| asm.att.rejected.bnd-prefix-keyword | 21208 |
| asm.att.rejected.llvm-own-listing-also-fails | 2388 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 8 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 2 |
| asm.att.same-bytes | 5278846 |
| asm.att.same-text | 919687 |
| asm.att.text-differs.equivalent.branch-relaxation-f2-spelling | 4 |
| asm.att.text-differs.equivalent.xchg-operand-order | 4 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 10229 |
| asm.att.text-differs.llvm-own-listing-also-fails | 1232 |
| asm.intel.equivalent.default-segment-dropped | 514 |
| asm.intel.equivalent.encoding-choice | 47056 |
| asm.intel.equivalent.x87-st0-st0 | 6 |
| asm.intel.equivalent.xchg-operand-order | 1771 |
| asm.intel.rejected.bnd-prefix-keyword | 21132 |
| asm.intel.rejected.intel-far-keyword | 11174 |
| asm.intel.rejected.llvm-own-listing-also-fails | 3801 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 2 |
| asm.intel.same-bytes | 5219166 |
| asm.intel.same-text | 914406 |
| asm.intel.text-differs.equivalent.branch-relaxation-f2-spelling | 4 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 4 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 10229 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 6898 |
| cases.corpus | 6515712 |
| construct.same-bytes | 6270512 |
| diff.iced.iced-dialect-option.cyrix | 86 |
| diff.iced.oracle-lacks-isa | 9 |
| diff.iced.structural.iced-nic-length | 151257 |
| diff.iced.structural.invalid-lock | 1263 |
| diff.iced.structural.reserved-encoding | 18988 |
| diff.iced.structural.unavailable | 31034 |
| diff.llvm.llvm-exceeds-15-bytes | 125 |
| diff.llvm.llvm-ignores-field.evex-b4 | 1 |
| diff.llvm.llvm-ignores-field.evex-u | 2 |
| diff.llvm.llvm-ignores-field.evex-v4 | 4 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 4661 |
| diff.llvm.llvm-ignores-field.modrm-reg | 2 |
| diff.llvm.llvm-ignores-field.several | 7 |
| diff.llvm.llvm-length.iced-agrees | 220 |
| diff.llvm.llvm-only-accepts | 10 |
| diff.llvm.llvm-prefix-token | 151988 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 32 |
| diff.llvm.llvm-rejects-variant.sal-alias | 7018 |
| diff.llvm.llvm-rejects-variant.test-alias | 4191 |
| diff.llvm.llvm-rejects.iced-agrees | 9746 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 86 |
| diff.llvm.prefix-before-vector-escape | 15 |
| diff.llvm.structural.iced-nic-length | 270 |
| diff.llvm.structural.invalid-lock | 117 |
| diff.llvm.structural.reserved-encoding | 18756 |
| diff.llvm.structural.unavailable | 31000 |
| encode.identical | 6076333 |
| encode.ok | 6270512 |
| encode.refused-structural | 202574 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 13 |
| encode.roundtrip-equivalent | 6270512 |
| replay.exact | 6473099 |
| stream.bytes | 12871289 |
| stream.final-truncated | 7797524 |
| stream.instructions | 5008230 |
| stream.need-more | 25836369 |
| stream.nonfinal-early-error | 196605 |
| stream.nonfinal-exact | 15024690 |
| stream.sequences | 814599 |
| stream.splits | 13685888 |
| varcha.accepted | 6473099 |
| varcha.error.Invalid | 19385 |
| varcha.error.Truncated | 2794 |
| varcha.error.Unsupported | 20434 |
| varcha.unavailable | 202574 |

## Reproducers

- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0x3d0dc26d7daa5bda`
- `diff.iced` [getsec/len4/reject] bytes `36660f37` seed `0xc84920a6af3cc165`
