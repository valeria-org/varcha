# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | corpus |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 2566464 |
| wall seconds | 1208.3 |
| worker CPU seconds | 440.9 |
| llvm-mc CPU seconds | 59.4 (1896 runs) |
| total CPU hours | 0.1390 |
| failures (unexplained) | 6 |
| distinct reproducers | 2 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.asm.att.text-differs | 3 |
| FAIL.asm.intel.text-differs | 3 |
| agree.iced | 2418240 |
| agree.llvm | 2401121 |
| agree.yaxpeax | 2375355 |
| asm.att.equivalent.default-segment-dropped | 268 |
| asm.att.equivalent.encoding-choice | 205 |
| asm.att.equivalent.segment-without-memory-dropped | 23 |
| asm.att.equivalent.x87-st0-st0 | 1 |
| asm.att.equivalent.xchg-operand-order | 1450 |
| asm.att.rejected.bnd-prefix-keyword | 8161 |
| asm.att.rejected.llvm-own-listing-also-fails | 3597 |
| asm.att.same-bytes | 1695919 |
| asm.att.same-text | 650769 |
| asm.att.text-differs.equivalent.xchg-operand-order | 24 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.att.text-differs.llvm-own-listing-also-fails | 88 |
| asm.intel.equivalent.default-segment-dropped | 268 |
| asm.intel.equivalent.encoding-choice | 888 |
| asm.intel.equivalent.segment-without-memory-dropped | 93 |
| asm.intel.equivalent.x87-st0-st0 | 1 |
| asm.intel.equivalent.xchg-operand-order | 1450 |
| asm.intel.rejected.bnd-prefix-keyword | 8161 |
| asm.intel.rejected.intel-far-keyword | 180 |
| asm.intel.rejected.llvm-own-listing-also-fails | 4210 |
| asm.intel.same-bytes | 1686946 |
| asm.intel.same-text | 647929 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 24 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 9992 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 119 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 244 |
| cases.corpus | 2566464 |
| construct.same-bytes | 2386030 |
| diff.iced.newer-than-oracles.avx10.3 | 1 |
| diff.iced.oracle-lacks-apx | 1331 |
| diff.iced.oracle-lacks-isa | 7 |
| diff.iced.structural.i64-opcode | 62439 |
| diff.iced.structural.iced-nic-length | 51861 |
| diff.iced.structural.invalid-lock | 1669 |
| diff.iced.structural.reserved-encoding | 12619 |
| diff.iced.structural.unavailable | 15406 |
| diff.iced.udb | 2891 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 334 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 4 |
| diff.llvm.llvm-amd-rel16-branch | 2772 |
| diff.llvm.llvm-exceeds-15-bytes | 86 |
| diff.llvm.llvm-ignores-field.evex-aaa | 2 |
| diff.llvm.llvm-ignores-field.evex-ll | 4 |
| diff.llvm.llvm-ignores-field.evex-r4 | 2 |
| diff.llvm.llvm-ignores-field.evex-u | 7 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 1830 |
| diff.llvm.llvm-ignores-field.modrm-reg | 1 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 10 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 453 |
| diff.llvm.llvm-ignores-field.several | 15 |
| diff.llvm.llvm-lacks-rex2-form | 9 |
| diff.llvm.llvm-only-accepts | 2 |
| diff.llvm.llvm-prefix-token | 52971 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 13 |
| diff.llvm.llvm-rejects-variant.sal-alias | 4551 |
| diff.llvm.llvm-rejects-variant.test-alias | 3260 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 6 |
| diff.llvm.llvm-rejects.iced-agrees | 5252 |
| diff.llvm.newer-than-oracles.avx10.3 | 1 |
| diff.llvm.prefix-before-vector-escape | 200 |
| diff.llvm.structural.i64-opcode | 62424 |
| diff.llvm.structural.iced-nic-length | 177 |
| diff.llvm.structural.invalid-lock | 178 |
| diff.llvm.structural.reserved-encoding | 12523 |
| diff.llvm.structural.unavailable | 15365 |
| diff.llvm.udb | 2891 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 1 |
| diff.yaxpeax.oracle-lacks-apx | 1331 |
| diff.yaxpeax.oracle-lacks-isa | 7 |
| diff.yaxpeax.prefix-before-vector-escape | 18 |
| diff.yaxpeax.structural.i64-opcode | 62439 |
| diff.yaxpeax.structural.iced-nic-length | 51881 |
| diff.yaxpeax.structural.invalid-lock | 1669 |
| diff.yaxpeax.structural.reserved-encoding | 12329 |
| diff.yaxpeax.structural.unavailable | 15406 |
| diff.yaxpeax.udb | 2891 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 43137 |
| encode.identical | 1891087 |
| encode.ok | 2386030 |
| encode.refused-structural | 144014 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 90 |
| encode.roundtrip-equivalent | 2386030 |
| replay.exact | 2530134 |
| stream.bytes | 8317664 |
| stream.final-truncated | 6343011 |
| stream.instructions | 1918121 |
| stream.need-more | 19991394 |
| stream.nonfinal-early-error | 169596 |
| stream.nonfinal-exact | 5754363 |
| stream.sequences | 320787 |
| stream.splits | 8638451 |
| varcha.accepted | 2530134 |
| varcha.error.Invalid | 21810 |
| varcha.error.Operand | 1 |
| varcha.error.Truncated | 1114 |
| varcha.error.Unsupported | 13405 |
| varcha.unavailable | 144014 |

## Reproducers

- `asm.intel.text-differs` [mov] bytes `6748b9f2b8ffffffffffff` seed `0xe080b3e40c2345d0`
- `asm.att.text-differs` [mov] bytes `6748b9f2b8ffffffffffff` seed `0xe080b3e40c2345d0`
