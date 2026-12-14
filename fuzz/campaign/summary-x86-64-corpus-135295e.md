# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | corpus |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 5270720 |
| wall seconds | 601.3 |
| worker CPU seconds | 874.4 |
| llvm-mc CPU seconds | 124.8 (4195 runs) |
| total CPU hours | 0.2776 |
| failures (unexplained) | 36 |
| distinct reproducers | 8 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.asm.att.text-differs | 7 |
| FAIL.asm.intel.text-differs | 7 |
| FAIL.diff.iced | 11 |
| FAIL.diff.yaxpeax | 11 |
| agree.iced | 4965827 |
| agree.llvm | 4930411 |
| agree.yaxpeax | 4877031 |
| asm.att.equivalent.default-segment-dropped | 535 |
| asm.att.equivalent.encoding-choice | 397 |
| asm.att.equivalent.ignored-segment-dropped | 31 |
| asm.att.equivalent.x87-st0-st0 | 1 |
| asm.att.equivalent.xchg-operand-order | 2904 |
| asm.att.rejected.bnd-prefix-keyword | 16551 |
| asm.att.rejected.llvm-own-listing-also-fails | 7470 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 13 |
| asm.att.same-bytes | 3482590 |
| asm.att.same-text | 1336222 |
| asm.att.text-differs.equivalent.branch-relaxation-f2-spelling | 1 |
| asm.att.text-differs.equivalent.xchg-operand-order | 43 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.att.text-differs.llvm-own-listing-also-fails | 168 |
| asm.intel.equivalent.default-segment-dropped | 535 |
| asm.intel.equivalent.encoding-choice | 1705 |
| asm.intel.equivalent.ignored-segment-dropped | 117 |
| asm.intel.equivalent.x87-st0-st0 | 4 |
| asm.intel.equivalent.xchg-operand-order | 2904 |
| asm.intel.rejected.bnd-prefix-keyword | 16551 |
| asm.intel.rejected.intel-far-keyword | 350 |
| asm.intel.rejected.llvm-own-listing-also-fails | 8710 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 13 |
| asm.intel.same-bytes | 3463977 |
| asm.intel.same-text | 1330513 |
| asm.intel.text-differs.equivalent.branch-relaxation-f2-spelling | 1 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 43 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 20717 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 214 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 572 |
| cases.corpus | 5270720 |
| construct.same-bytes | 4899344 |
| diff.iced.oracle-lacks-apx | 2654 |
| diff.iced.oracle-lacks-isa | 14 |
| diff.iced.structural.i64-opcode | 128332 |
| diff.iced.structural.iced-nic-length | 106447 |
| diff.iced.structural.invalid-lock | 3457 |
| diff.iced.structural.reserved-encoding | 26159 |
| diff.iced.structural.unavailable | 31897 |
| diff.iced.udb | 5922 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 700 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 3 |
| diff.llvm.llvm-amd-rel16-branch | 5753 |
| diff.llvm.llvm-exceeds-15-bytes | 151 |
| diff.llvm.llvm-ignores-field.evex-aaa | 1 |
| diff.llvm.llvm-ignores-field.evex-ll | 13 |
| diff.llvm.llvm-ignores-field.evex-r4 | 1 |
| diff.llvm.llvm-ignores-field.evex-u | 16 |
| diff.llvm.llvm-ignores-field.evex-z | 1 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 3721 |
| diff.llvm.llvm-ignores-field.modrm-reg | 3 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 29 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 993 |
| diff.llvm.llvm-ignores-field.several | 36 |
| diff.llvm.llvm-lacks-rex2-form | 26 |
| diff.llvm.llvm-only-accepts | 3 |
| diff.llvm.llvm-prefix-token | 108885 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 18 |
| diff.llvm.llvm-rejects-variant.sal-alias | 9638 |
| diff.llvm.llvm-rejects-variant.test-alias | 6509 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 4 |
| diff.llvm.llvm-rejects.iced-agrees | 10641 |
| diff.llvm.prefix-before-vector-escape | 443 |
| diff.llvm.structural.i64-opcode | 128267 |
| diff.llvm.structural.iced-nic-length | 385 |
| diff.llvm.structural.invalid-lock | 369 |
| diff.llvm.structural.reserved-encoding | 25957 |
| diff.llvm.structural.unavailable | 31821 |
| diff.llvm.udb | 5922 |
| diff.yaxpeax.oracle-lacks-apx | 2654 |
| diff.yaxpeax.oracle-lacks-isa | 17 |
| diff.yaxpeax.prefix-before-vector-escape | 31 |
| diff.yaxpeax.structural.i64-opcode | 128332 |
| diff.yaxpeax.structural.iced-nic-length | 106486 |
| diff.yaxpeax.structural.invalid-lock | 3457 |
| diff.yaxpeax.structural.reserved-encoding | 25508 |
| diff.yaxpeax.structural.unavailable | 31897 |
| diff.yaxpeax.udb | 5922 |
| diff.yaxpeax.yaxpeax-only-accepts | 2 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 89372 |
| encode.identical | 3882206 |
| encode.ok | 4899344 |
| encode.refused-structural | 296331 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 184 |
| encode.roundtrip-equivalent | 4899344 |
| replay.exact | 5195859 |
| stream.bytes | 17116698 |
| stream.final-truncated | 13054514 |
| stream.instructions | 3945074 |
| stream.need-more | 41141073 |
| stream.nonfinal-early-error | 351330 |
| stream.nonfinal-exact | 11835222 |
| stream.sequences | 659177 |
| stream.splits | 17775875 |
| varcha.accepted | 5195859 |
| varcha.error.Invalid | 45131 |
| varcha.error.Operand | 1 |
| varcha.error.Truncated | 2408 |
| varcha.error.Unsupported | 27321 |
| varcha.unavailable | 296331 |

## Reproducers

- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0x3d0dc26d7daa5bda`
- `diff.yaxpeax` [getsec/len3/reject] bytes `660f37` seed `0x3d0dc26d7daa5bda`
- `diff.iced` [getsec/len5/reject] bytes `3666410f37` seed `0x1fb7401d9e09b39`
- `diff.yaxpeax` [getsec/len5/reject] bytes `3666410f37` seed `0x1fb7401d9e09b39`
- `diff.iced` [getsec/len4/reject] bytes `36660f37` seed `0xc84920a6af3cc165`
- `diff.yaxpeax` [getsec/len4/reject] bytes `36660f37` seed `0xc84920a6af3cc165`
- `asm.intel.text-differs` [mov] bytes `6448b8ffffffffffffffff` seed `0xdc9e32bac5c10e03`
- `asm.att.text-differs` [mov] bytes `6448b8ffffffffffffffff` seed `0xdc9e32bac5c10e03`
