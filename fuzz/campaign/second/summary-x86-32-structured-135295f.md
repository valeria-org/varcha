# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | structured |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 1192704 |
| wall seconds | 834.5 |
| worker CPU seconds | 105.7 |
| llvm-mc CPU seconds | 16.4 (554 runs) |
| total CPU hours | 0.0339 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 1107001 |
| agree.llvm | 1030521 |
| asm.att.equivalent.default-segment-dropped | 1727 |
| asm.att.equivalent.encoding-choice | 6 |
| asm.att.equivalent.segment-without-memory-dropped | 4 |
| asm.att.equivalent.xchg-operand-order | 409 |
| asm.att.rejected.bnd-prefix-keyword | 3773 |
| asm.att.rejected.llvm-own-listing-also-fails | 1779 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 1 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 9 |
| asm.att.same-bytes | 249040 |
| asm.att.same-text | 195702 |
| asm.att.text-differs.equivalent.xchg-operand-order | 18 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 1913 |
| asm.att.text-differs.llvm-own-listing-also-fails | 858 |
| asm.intel.equivalent.default-segment-dropped | 1727 |
| asm.intel.equivalent.encoding-choice | 4023 |
| asm.intel.equivalent.segment-without-memory-dropped | 2350 |
| asm.intel.equivalent.xchg-operand-order | 409 |
| asm.intel.rejected.bnd-prefix-keyword | 3496 |
| asm.intel.rejected.intel-far-keyword | 1085 |
| asm.intel.rejected.llvm-own-listing-also-fails | 2292 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 9 |
| asm.intel.same-bytes | 244059 |
| asm.intel.same-text | 193184 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 18 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 1913 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 674 |
| cases.structured | 1192704 |
| construct.same-bytes | 472562 |
| diff.iced.iced-dialect-option.cyrix | 3027 |
| diff.iced.newer-than-oracles.avx10.3 | 21 |
| diff.iced.oracle-lacks-isa | 88 |
| diff.iced.structural.iced-nic-length | 64152 |
| diff.iced.structural.invalid-lock | 2045 |
| diff.iced.structural.reserved-encoding | 1312 |
| diff.iced.structural.unavailable | 15058 |
| diff.llvm.llvm-exceeds-15-bytes | 4501 |
| diff.llvm.llvm-ignores-field.evex-b4 | 270 |
| diff.llvm.llvm-ignores-field.evex-ll | 192 |
| diff.llvm.llvm-ignores-field.evex-u | 93 |
| diff.llvm.llvm-ignores-field.evex-v4 | 828 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 10227 |
| diff.llvm.llvm-ignores-field.modrm-reg | 24 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 870 |
| diff.llvm.llvm-ignores-field.several | 1221 |
| diff.llvm.llvm-ignores-field.vex-map | 39 |
| diff.llvm.llvm-length.iced-agrees | 208 |
| diff.llvm.llvm-only-accepts | 2729 |
| diff.llvm.llvm-prefix-token | 105473 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 562 |
| diff.llvm.llvm-rejects-variant.sal-alias | 467 |
| diff.llvm.llvm-rejects-variant.test-alias | 152 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 4 |
| diff.llvm.llvm-rejects.iced-agrees | 10537 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 3027 |
| diff.llvm.newer-than-oracles.avx10.3 | 21 |
| diff.llvm.prefix-before-vector-escape | 2045 |
| diff.llvm.structural.iced-nic-length | 1877 |
| diff.llvm.structural.invalid-lock | 644 |
| diff.llvm.structural.reserved-encoding | 1167 |
| diff.llvm.structural.unavailable | 15005 |
| encode.identical | 328818 |
| encode.ok | 472562 |
| encode.refused-structural | 82912 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 21 |
| encode.roundtrip-equivalent | 472562 |
| replay.exact | 555495 |
| stream.bytes | 2797114 |
| stream.final-truncated | 1818655 |
| stream.instructions | 382160 |
| stream.need-more | 5904885 |
| stream.nonfinal-early-error | 1788897 |
| stream.nonfinal-exact | 1146480 |
| stream.sequences | 149640 |
| stream.splits | 2946754 |
| varcha.accepted | 555495 |
| varcha.error.Invalid | 252531 |
| varcha.error.Operand | 112 |
| varcha.error.Truncated | 61954 |
| varcha.error.Unsupported | 322612 |
| varcha.unavailable | 82912 |
