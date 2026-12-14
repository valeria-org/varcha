# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | corpus |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 1318848 |
| wall seconds | 788.7 |
| worker CPU seconds | 148.9 |
| llvm-mc CPU seconds | 30.0 (975 runs) |
| total CPU hours | 0.0497 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 1278059 |
| agree.llvm | 1272980 |
| asm.att.equivalent.default-segment-dropped | 121 |
| asm.att.equivalent.encoding-choice | 61 |
| asm.att.equivalent.segment-without-memory-dropped | 5 |
| asm.att.equivalent.xchg-operand-order | 390 |
| asm.att.rejected.bnd-prefix-keyword | 4336 |
| asm.att.rejected.llvm-own-listing-also-fails | 473 |
| asm.att.same-bytes | 1069020 |
| asm.att.same-text | 185757 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 2114 |
| asm.att.text-differs.llvm-own-listing-also-fails | 248 |
| asm.intel.equivalent.default-segment-dropped | 121 |
| asm.intel.equivalent.encoding-choice | 9630 |
| asm.intel.equivalent.segment-without-memory-dropped | 1102 |
| asm.intel.equivalent.xchg-operand-order | 390 |
| asm.intel.rejected.bnd-prefix-keyword | 4321 |
| asm.intel.rejected.intel-far-keyword | 2247 |
| asm.intel.rejected.llvm-own-listing-also-fails | 751 |
| asm.intel.same-bytes | 1056871 |
| asm.intel.same-text | 184665 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 2114 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 313 |
| cases.corpus | 1318848 |
| construct.same-bytes | 1269439 |
| diff.iced.iced-dialect-option.cyrix | 15 |
| diff.iced.structural.iced-nic-length | 30512 |
| diff.iced.structural.invalid-lock | 278 |
| diff.iced.structural.reserved-encoding | 3798 |
| diff.iced.structural.unavailable | 6186 |
| diff.llvm.llvm-exceeds-15-bytes | 37 |
| diff.llvm.llvm-ignores-field.evex-u | 1 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 958 |
| diff.llvm.llvm-ignores-field.modrm-reg | 1 |
| diff.llvm.llvm-ignores-field.several | 1 |
| diff.llvm.llvm-length.iced-agrees | 42 |
| diff.llvm.llvm-only-accepts | 2 |
| diff.llvm.llvm-prefix-token | 30560 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 11 |
| diff.llvm.llvm-rejects-variant.sal-alias | 1381 |
| diff.llvm.llvm-rejects-variant.test-alias | 890 |
| diff.llvm.llvm-rejects.iced-agrees | 1973 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 15 |
| diff.llvm.prefix-before-vector-escape | 3 |
| diff.llvm.structural.iced-nic-length | 43 |
| diff.llvm.structural.invalid-lock | 22 |
| diff.llvm.structural.reserved-encoding | 3750 |
| diff.llvm.structural.unavailable | 6178 |
| encode.identical | 1230131 |
| encode.ok | 1269439 |
| encode.refused-structural | 40781 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 2 |
| encode.roundtrip-equivalent | 1269439 |
| replay.exact | 1310222 |
| stream.bytes | 2594857 |
| stream.final-truncated | 1572023 |
| stream.instructions | 1009842 |
| stream.need-more | 5209353 |
| stream.nonfinal-early-error | 38976 |
| stream.nonfinal-exact | 3029526 |
| stream.sequences | 164428 |
| stream.splits | 2759285 |
| varcha.accepted | 1310222 |
| varcha.error.Invalid | 3924 |
| varcha.error.Truncated | 563 |
| varcha.error.Unsupported | 4139 |
| varcha.unavailable | 40781 |
