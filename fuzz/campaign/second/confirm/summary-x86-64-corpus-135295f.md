# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | corpus |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 10203904 |
| wall seconds | 1200.5 |
| worker CPU seconds | 1721.2 |
| llvm-mc CPU seconds | 231.8 (7994 runs) |
| total CPU hours | 0.5425 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 9614644 |
| agree.llvm | 9546245 |
| agree.yaxpeax | 9443196 |
| asm.att.equivalent.address-size-without-memory-dropped | 25 |
| asm.att.equivalent.default-segment-dropped | 1050 |
| asm.att.equivalent.encoding-choice | 791 |
| asm.att.equivalent.segment-without-memory-dropped | 96 |
| asm.att.equivalent.xchg-operand-order | 5630 |
| asm.att.rejected.bnd-prefix-keyword | 31781 |
| asm.att.rejected.llvm-own-listing-also-fails | 14341 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 20 |
| asm.att.same-bytes | 6745714 |
| asm.att.same-text | 2585116 |
| asm.att.text-differs.equivalent.xchg-operand-order | 99 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 2 |
| asm.att.text-differs.llvm-own-listing-also-fails | 288 |
| asm.intel.equivalent.address-size-without-memory-dropped | 61 |
| asm.intel.equivalent.default-segment-dropped | 1050 |
| asm.intel.equivalent.encoding-choice | 3366 |
| asm.intel.equivalent.segment-without-memory-dropped | 339 |
| asm.intel.equivalent.xchg-operand-order | 5630 |
| asm.intel.rejected.bnd-prefix-keyword | 31781 |
| asm.intel.rejected.intel-far-keyword | 682 |
| asm.intel.rejected.llvm-own-listing-also-fails | 16738 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 20 |
| asm.intel.same-bytes | 6709672 |
| asm.intel.same-text | 2574132 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 99 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 40084 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 2 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 440 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 857 |
| cases.corpus | 10203904 |
| construct.same-bytes | 9486354 |
| diff.iced.newer-than-oracles.avx10.3 | 2 |
| diff.iced.oracle-lacks-apx | 5233 |
| diff.iced.oracle-lacks-isa | 21 |
| diff.iced.structural.i64-opcode | 248345 |
| diff.iced.structural.iced-nic-length | 205779 |
| diff.iced.structural.invalid-lock | 6924 |
| diff.iced.structural.reserved-encoding | 50467 |
| diff.iced.structural.unavailable | 61023 |
| diff.iced.udb | 11466 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 1244 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 8 |
| diff.llvm.llvm-amd-rel16-branch | 11110 |
| diff.llvm.llvm-exceeds-15-bytes | 335 |
| diff.llvm.llvm-ignores-field.evex-aaa | 4 |
| diff.llvm.llvm-ignores-field.evex-ll | 19 |
| diff.llvm.llvm-ignores-field.evex-pp | 1 |
| diff.llvm.llvm-ignores-field.evex-r4 | 2 |
| diff.llvm.llvm-ignores-field.evex-u | 19 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 7255 |
| diff.llvm.llvm-ignores-field.modrm-reg | 3 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 54 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 1754 |
| diff.llvm.llvm-ignores-field.several | 58 |
| diff.llvm.llvm-lacks-rex2-form | 46 |
| diff.llvm.llvm-only-accepts | 11 |
| diff.llvm.llvm-prefix-token | 210981 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 45 |
| diff.llvm.llvm-rejects-variant.sal-alias | 18581 |
| diff.llvm.llvm-rejects-variant.test-alias | 12842 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 14 |
| diff.llvm.llvm-rejects.iced-agrees | 20357 |
| diff.llvm.newer-than-oracles.avx10.3 | 2 |
| diff.llvm.prefix-before-vector-escape | 832 |
| diff.llvm.structural.i64-opcode | 248259 |
| diff.llvm.structural.iced-nic-length | 721 |
| diff.llvm.structural.invalid-lock | 717 |
| diff.llvm.structural.reserved-encoding | 50065 |
| diff.llvm.structural.unavailable | 60854 |
| diff.llvm.udb | 11466 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 2 |
| diff.yaxpeax.oracle-lacks-apx | 5233 |
| diff.yaxpeax.oracle-lacks-isa | 27 |
| diff.yaxpeax.prefix-before-vector-escape | 64 |
| diff.yaxpeax.structural.i64-opcode | 248345 |
| diff.yaxpeax.structural.iced-nic-length | 205863 |
| diff.yaxpeax.structural.invalid-lock | 6924 |
| diff.yaxpeax.structural.reserved-encoding | 49259 |
| diff.yaxpeax.structural.unavailable | 61023 |
| diff.yaxpeax.udb | 11466 |
| diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix | 1 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 172501 |
| encode.identical | 7520351 |
| encode.ok | 9486354 |
| encode.refused-structural | 572622 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 296 |
| encode.roundtrip-equivalent | 9486354 |
| replay.exact | 10059272 |
| stream.bytes | 33104879 |
| stream.final-truncated | 25249244 |
| stream.instructions | 7628693 |
| stream.need-more | 79572282 |
| stream.nonfinal-early-error | 680826 |
| stream.nonfinal-exact | 22886079 |
| stream.sequences | 1274850 |
| stream.splits | 34379729 |
| varcha.accepted | 10059272 |
| varcha.error.Invalid | 87088 |
| varcha.error.Operand | 10 |
| varcha.error.Truncated | 4499 |
| varcha.error.Unsupported | 53035 |
| varcha.unavailable | 572622 |
