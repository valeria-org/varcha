# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | random |
| campaign seed | 0x1352965 |
| threads | 2 |
| cases | 5683968 |
| wall seconds | 480.7 |
| worker CPU seconds | 713.5 |
| llvm-mc CPU seconds | 104.0 (4516 runs) |
| total CPU hours | 0.2271 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 5129125 |
| agree.llvm | 5076829 |
| agree.xed | 5168131 |
| agree.yaxpeax | 5127278 |
| asm.att.equivalent.default-segment-dropped | 811 |
| asm.att.equivalent.encoding-choice | 181 |
| asm.att.equivalent.segment-without-memory-dropped | 6 |
| asm.att.equivalent.x87-st0-st0 | 1 |
| asm.att.equivalent.xchg-operand-order | 10059 |
| asm.att.rejected.bnd-prefix-keyword | 2124 |
| asm.att.rejected.llvm-own-listing-also-fails | 22747 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 33 |
| asm.att.same-bytes | 4206181 |
| asm.att.same-text | 493399 |
| asm.att.text-differs.equivalent.xchg-operand-order | 3 |
| asm.att.text-differs.llvm-own-listing-also-fails | 518 |
| asm.intel.equivalent.address-size-without-memory-dropped | 7 |
| asm.intel.equivalent.default-segment-dropped | 811 |
| asm.intel.equivalent.encoding-choice | 1099 |
| asm.intel.equivalent.ignored-segment-dropped | 2 |
| asm.intel.equivalent.segment-without-memory-dropped | 28 |
| asm.intel.equivalent.x87-st0-st0 | 2 |
| asm.intel.equivalent.xchg-operand-order | 10059 |
| asm.intel.rejected.bnd-prefix-keyword | 2124 |
| asm.intel.rejected.intel-far-keyword | 66 |
| asm.intel.rejected.llvm-own-listing-also-fails | 27018 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 33 |
| asm.intel.same-bytes | 4119954 |
| asm.intel.same-text | 488225 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 3 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 85852 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 188 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 592 |
| cases.random | 5683968 |
| construct.same-bytes | 4819075 |
| diff.iced.newer-than-oracles.avx10.3 | 13 |
| diff.iced.oracle-lacks-apx | 14444 |
| diff.iced.oracle-lacks-isa | 7 |
| diff.iced.structural.i64-opcode | 434903 |
| diff.iced.structural.iced-nic-length | 21729 |
| diff.iced.structural.invalid-lock | 2142 |
| diff.iced.structural.reserved-encoding | 42318 |
| diff.iced.structural.unavailable | 14666 |
| diff.iced.udb | 24621 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 3825 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 47 |
| diff.llvm.llvm-amd-rel16-branch | 91 |
| diff.llvm.llvm-apx-sib-base101 | 22 |
| diff.llvm.llvm-ignores-field.evex-aaa | 14 |
| diff.llvm.llvm-ignores-field.evex-ll | 77 |
| diff.llvm.llvm-ignores-field.evex-pp | 2 |
| diff.llvm.llvm-ignores-field.evex-r4 | 3 |
| diff.llvm.llvm-ignores-field.evex-u | 26 |
| diff.llvm.llvm-ignores-field.evex-z | 6 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 79 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 23 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 920 |
| diff.llvm.llvm-ignores-field.several | 119 |
| diff.llvm.llvm-lacks-apx-evex-form | 1 |
| diff.llvm.llvm-lacks-rex2-form | 384 |
| diff.llvm.llvm-only-accepts | 2 |
| diff.llvm.llvm-prefix-token | 29868 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 1 |
| diff.llvm.llvm-rejects-variant.sal-alias | 17629 |
| diff.llvm.llvm-rejects-variant.test-alias | 5576 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 2 |
| diff.llvm.llvm-rejects.iced-agrees | 31618 |
| diff.llvm.newer-than-oracles.avx10.3 | 13 |
| diff.llvm.prefix-before-vector-escape | 226 |
| diff.llvm.structural.i64-opcode | 434859 |
| diff.llvm.structural.iced-nic-length | 157 |
| diff.llvm.structural.invalid-lock | 187 |
| diff.llvm.structural.reserved-encoding | 42102 |
| diff.llvm.structural.unavailable | 14639 |
| diff.llvm.udb | 24621 |
| diff.xed.structural.i64-opcode | 434903 |
| diff.xed.structural.iced-nic-length | 21729 |
| diff.xed.structural.invalid-lock | 2142 |
| diff.xed.structural.reserved-encoding | 42318 |
| diff.xed.structural.unavailable | 14653 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 46 |
| diff.xed.xed-padlock-exact-selector | 6 |
| diff.xed.xed-rex2-udb | 40 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 13 |
| diff.yaxpeax.oracle-lacks-apx | 14444 |
| diff.yaxpeax.oracle-lacks-isa | 24 |
| diff.yaxpeax.prefix-before-vector-escape | 11 |
| diff.yaxpeax.structural.i64-opcode | 434903 |
| diff.yaxpeax.structural.iced-nic-length | 21762 |
| diff.yaxpeax.structural.invalid-lock | 2142 |
| diff.yaxpeax.structural.reserved-encoding | 41216 |
| diff.yaxpeax.structural.unavailable | 14666 |
| diff.yaxpeax.udb | 24621 |
| diff.yaxpeax.yaxpeax-only-accepts | 4 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 2884 |
| encode.identical | 4514180 |
| encode.ok | 4819075 |
| encode.refused-structural | 515793 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 137 |
| encode.roundtrip-equivalent | 4819075 |
| replay.exact | 5335005 |
| stream.bytes | 11448047 |
| stream.final-truncated | 7155879 |
| stream.instructions | 4101088 |
| stream.need-more | 23594088 |
| stream.nonfinal-early-error | 573240 |
| stream.nonfinal-exact | 12303264 |
| stream.sequences | 708817 |
| stream.splits | 12156864 |
| varcha.accepted | 5335005 |
| varcha.error.Invalid | 69959 |
| varcha.error.Operand | 36 |
| varcha.error.Truncated | 206842 |
| varcha.error.Unsupported | 72126 |
| varcha.unavailable | 515793 |
| xed-vote.llvm.llvm-only-accepts.varcha | 2 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 6 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 31612 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 4 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 2878 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 6 |
| xed.available.same | 4819254 |
| xed.identity.same | 4819254 |
| xed.operands.address-only-memory | 10 |
| xed.operands.agen-segment | 158 |
| xed.operands.equal | 4428554 |
| xed.operands.gpr32-ignored-w | 25 |
| xed.operands.is4-immediate | 3 |
| xed.operands.lsl-source-width | 2 |
| xed.operands.masked-store-destination | 35 |
| xed.operands.reserved-nop-fields | 357 |
| xed.operands.segment-source-width | 3719 |
| xed.operands.selector-register-width | 21 |
| xed.operands.string-accumulator | 147785 |
| xed.operands.string-io-port | 98829 |
| xed.operands.system-implicit-registers | 2 |
| xed.operands.ud-operand-width | 59 |
| xed.operands.x87-implicit-st0 | 115152 |
| xed.operands.xlat-table | 24543 |
| xed.profile.force-reserved-nop | 826 |
