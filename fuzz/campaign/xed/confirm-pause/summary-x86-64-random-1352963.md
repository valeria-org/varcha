# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | random |
| campaign seed | 0x1352963 |
| threads | 2 |
| cases | 5666944 |
| wall seconds | 480.5 |
| worker CPU seconds | 704.8 |
| llvm-mc CPU seconds | 102.3 (4482 runs) |
| total CPU hours | 0.2242 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 5113513 |
| agree.llvm | 5061246 |
| agree.xed | 5152412 |
| agree.yaxpeax | 5111561 |
| asm.att.equivalent.default-segment-dropped | 790 |
| asm.att.equivalent.encoding-choice | 183 |
| asm.att.equivalent.segment-without-memory-dropped | 3 |
| asm.att.equivalent.xchg-operand-order | 9810 |
| asm.att.rejected.bnd-prefix-keyword | 2063 |
| asm.att.rejected.llvm-own-listing-also-fails | 22716 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 32 |
| asm.att.same-bytes | 4195904 |
| asm.att.same-text | 491841 |
| asm.att.text-differs.equivalent.xchg-operand-order | 4 |
| asm.att.text-differs.llvm-own-listing-also-fails | 494 |
| asm.intel.equivalent.address-size-without-memory-dropped | 1 |
| asm.intel.equivalent.default-segment-dropped | 790 |
| asm.intel.equivalent.encoding-choice | 1090 |
| asm.intel.equivalent.ignored-segment-dropped | 4 |
| asm.intel.equivalent.segment-without-memory-dropped | 37 |
| asm.intel.equivalent.xchg-operand-order | 9810 |
| asm.intel.rejected.bnd-prefix-keyword | 2063 |
| asm.intel.rejected.intel-far-keyword | 69 |
| asm.intel.rejected.llvm-own-listing-also-fails | 26887 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 32 |
| asm.intel.same-bytes | 4110340 |
| asm.intel.same-text | 486711 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 4 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 85270 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 176 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 556 |
| cases.random | 5666944 |
| construct.same-bytes | 4806771 |
| diff.iced.newer-than-oracles.avx10.3 | 12 |
| diff.iced.oracle-lacks-apx | 14342 |
| diff.iced.oracle-lacks-isa | 6 |
| diff.iced.structural.i64-opcode | 434311 |
| diff.iced.structural.iced-nic-length | 21821 |
| diff.iced.structural.invalid-lock | 2194 |
| diff.iced.structural.reserved-encoding | 41934 |
| diff.iced.structural.unavailable | 14205 |
| diff.iced.udb | 24606 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 3707 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 46 |
| diff.llvm.llvm-amd-rel16-branch | 102 |
| diff.llvm.llvm-apx-evex-short-modrm | 1 |
| diff.llvm.llvm-apx-sib-base101 | 25 |
| diff.llvm.llvm-exceeds-15-bytes | 1 |
| diff.llvm.llvm-ignores-field.evex-aaa | 11 |
| diff.llvm.llvm-ignores-field.evex-ll | 64 |
| diff.llvm.llvm-ignores-field.evex-pp | 3 |
| diff.llvm.llvm-ignores-field.evex-r4 | 3 |
| diff.llvm.llvm-ignores-field.evex-u | 29 |
| diff.llvm.llvm-ignores-field.evex-z | 1 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 80 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 17 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 899 |
| diff.llvm.llvm-ignores-field.several | 119 |
| diff.llvm.llvm-lacks-apx-evex-form | 1 |
| diff.llvm.llvm-lacks-rex2-form | 419 |
| diff.llvm.llvm-only-accepts | 5 |
| diff.llvm.llvm-prefix-token | 30185 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 3 |
| diff.llvm.llvm-rejects-variant.sal-alias | 17284 |
| diff.llvm.llvm-rejects-variant.test-alias | 5608 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 1 |
| diff.llvm.llvm-rejects.iced-agrees | 31738 |
| diff.llvm.newer-than-oracles.avx10.3 | 12 |
| diff.llvm.prefix-before-vector-escape | 242 |
| diff.llvm.structural.i64-opcode | 434249 |
| diff.llvm.structural.iced-nic-length | 120 |
| diff.llvm.structural.invalid-lock | 179 |
| diff.llvm.structural.reserved-encoding | 41754 |
| diff.llvm.structural.unavailable | 14184 |
| diff.llvm.udb | 24606 |
| diff.xed.structural.i64-opcode | 434311 |
| diff.xed.structural.iced-nic-length | 21821 |
| diff.xed.structural.invalid-lock | 2194 |
| diff.xed.structural.reserved-encoding | 41934 |
| diff.xed.structural.unavailable | 14189 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 45 |
| diff.xed.xed-padlock-exact-selector | 4 |
| diff.xed.xed-rex2-udb | 34 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 12 |
| diff.yaxpeax.oracle-lacks-apx | 14342 |
| diff.yaxpeax.oracle-lacks-isa | 21 |
| diff.yaxpeax.prefix-before-vector-escape | 19 |
| diff.yaxpeax.structural.i64-opcode | 434311 |
| diff.yaxpeax.structural.iced-nic-length | 21847 |
| diff.yaxpeax.structural.invalid-lock | 2194 |
| diff.yaxpeax.structural.reserved-encoding | 40862 |
| diff.yaxpeax.structural.unavailable | 14205 |
| diff.yaxpeax.udb | 24606 |
| diff.yaxpeax.yaxpeax-only-accepts | 5 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 2959 |
| encode.identical | 4501897 |
| encode.ok | 4806771 |
| encode.refused-structural | 514494 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 130 |
| encode.roundtrip-equivalent | 4806771 |
| replay.exact | 5321395 |
| stream.bytes | 11465303 |
| stream.final-truncated | 7167293 |
| stream.instructions | 4104972 |
| stream.need-more | 23629248 |
| stream.nonfinal-early-error | 579114 |
| stream.nonfinal-exact | 12314916 |
| stream.sequences | 709123 |
| stream.splits | 12174426 |
| varcha.accepted | 5321395 |
| varcha.error.Invalid | 69054 |
| varcha.error.Operand | 39 |
| varcha.error.Truncated | 204995 |
| varcha.error.Unsupported | 71461 |
| varcha.unavailable | 514494 |
| xed-vote.llvm.llvm-only-accepts.varcha | 5 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 4 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 31734 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 5 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 2955 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 4 |
| xed.available.same | 4806942 |
| xed.identity.same | 4806942 |
| xed.operands.address-only-memory | 13 |
| xed.operands.agen-segment | 146 |
| xed.operands.equal | 4416652 |
| xed.operands.gpr32-ignored-w | 22 |
| xed.operands.is4-immediate | 1 |
| xed.operands.lsl-source-width | 3 |
| xed.operands.masked-store-destination | 39 |
| xed.operands.reserved-nop-fields | 347 |
| xed.operands.segment-source-width | 3678 |
| xed.operands.selector-register-width | 24 |
| xed.operands.string-accumulator | 147494 |
| xed.operands.string-io-port | 98825 |
| xed.operands.system-implicit-registers | 4 |
| xed.operands.ud-operand-width | 40 |
| xed.operands.x87-implicit-st0 | 115215 |
| xed.operands.xed-writemask-operand | 1 |
| xed.operands.xlat-table | 24438 |
| xed.profile.force-reserved-nop | 863 |
