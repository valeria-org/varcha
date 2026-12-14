# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | corpus |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 2733248 |
| wall seconds | 600.5 |
| worker CPU seconds | 532.2 |
| llvm-mc CPU seconds | 66.9 (2193 runs) |
| total CPU hours | 0.1664 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 2575424 |
| agree.llvm | 2557072 |
| agree.xed | 2579964 |
| agree.yaxpeax | 2529619 |
| asm.att.equivalent.address-size-without-memory-dropped | 4 |
| asm.att.equivalent.default-segment-dropped | 280 |
| asm.att.equivalent.encoding-choice | 190 |
| asm.att.equivalent.segment-without-memory-dropped | 22 |
| asm.att.equivalent.xchg-operand-order | 1509 |
| asm.att.rejected.bnd-prefix-keyword | 8410 |
| asm.att.rejected.llvm-own-listing-also-fails | 3778 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 7 |
| asm.att.same-bytes | 1806988 |
| asm.att.same-text | 692633 |
| asm.att.text-differs.equivalent.xchg-operand-order | 29 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 2 |
| asm.att.text-differs.llvm-own-listing-also-fails | 73 |
| asm.intel.equivalent.address-size-without-memory-dropped | 17 |
| asm.intel.equivalent.default-segment-dropped | 280 |
| asm.intel.equivalent.encoding-choice | 774 |
| asm.intel.equivalent.segment-without-memory-dropped | 93 |
| asm.intel.equivalent.xchg-operand-order | 1509 |
| asm.intel.rejected.bnd-prefix-keyword | 8410 |
| asm.intel.rejected.intel-far-keyword | 195 |
| asm.intel.rejected.llvm-own-listing-also-fails | 4465 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 7 |
| asm.intel.same-bytes | 1797303 |
| asm.intel.same-text | 689608 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 29 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 10850 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 2 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 138 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 245 |
| cases.corpus | 2733248 |
| construct.same-bytes | 2541177 |
| diff.iced.newer-than-oracles.avx10.3 | 1 |
| diff.iced.oracle-lacks-apx | 1348 |
| diff.iced.oracle-lacks-isa | 6 |
| diff.iced.structural.i64-opcode | 66929 |
| diff.iced.structural.iced-nic-length | 55121 |
| diff.iced.structural.invalid-lock | 1759 |
| diff.iced.structural.reserved-encoding | 13472 |
| diff.iced.structural.unavailable | 15972 |
| diff.iced.udb | 3216 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 378 |
| diff.llvm.llvm-amd-rel16-branch | 2870 |
| diff.llvm.llvm-exceeds-15-bytes | 86 |
| diff.llvm.llvm-ignores-field.evex-aaa | 4 |
| diff.llvm.llvm-ignores-field.evex-ll | 9 |
| diff.llvm.llvm-ignores-field.evex-u | 3 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 1992 |
| diff.llvm.llvm-ignores-field.modrm-reg | 1 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 13 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 508 |
| diff.llvm.llvm-ignores-field.several | 22 |
| diff.llvm.llvm-lacks-rex2-form | 18 |
| diff.llvm.llvm-prefix-token | 56238 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 5 |
| diff.llvm.llvm-rejects-variant.sal-alias | 5074 |
| diff.llvm.llvm-rejects-variant.test-alias | 3403 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 4 |
| diff.llvm.llvm-rejects.iced-agrees | 5566 |
| diff.llvm.newer-than-oracles.avx10.3 | 1 |
| diff.llvm.prefix-before-vector-escape | 218 |
| diff.llvm.structural.i64-opcode | 66896 |
| diff.llvm.structural.iced-nic-length | 190 |
| diff.llvm.structural.invalid-lock | 182 |
| diff.llvm.structural.reserved-encoding | 13355 |
| diff.llvm.structural.unavailable | 15924 |
| diff.llvm.udb | 3216 |
| diff.xed.structural.i64-opcode | 66929 |
| diff.xed.structural.iced-nic-length | 55121 |
| diff.xed.structural.invalid-lock | 1759 |
| diff.xed.structural.reserved-encoding | 13472 |
| diff.xed.structural.unavailable | 15972 |
| diff.xed.xed-lacks-zhaoxin-selector | 2 |
| diff.xed.xed-padlock-exact-selector | 29 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 1 |
| diff.yaxpeax.oracle-lacks-apx | 1348 |
| diff.yaxpeax.oracle-lacks-isa | 6 |
| diff.yaxpeax.prefix-before-vector-escape | 21 |
| diff.yaxpeax.structural.i64-opcode | 66929 |
| diff.yaxpeax.structural.iced-nic-length | 55140 |
| diff.yaxpeax.structural.invalid-lock | 1759 |
| diff.yaxpeax.structural.reserved-encoding | 13160 |
| diff.yaxpeax.structural.unavailable | 15972 |
| diff.yaxpeax.udb | 3216 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 46077 |
| encode.identical | 2015233 |
| encode.ok | 2541177 |
| encode.refused-structural | 153272 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 86 |
| encode.roundtrip-equivalent | 2541177 |
| replay.exact | 2694535 |
| stream.bytes | 8876034 |
| stream.final-truncated | 6769079 |
| stream.instructions | 2044647 |
| stream.need-more | 21332151 |
| stream.nonfinal-early-error | 186924 |
| stream.nonfinal-exact | 6133941 |
| stream.sequences | 341638 |
| stream.splits | 9217672 |
| varcha.accepted | 2694535 |
| varcha.error.Invalid | 23406 |
| varcha.error.Operand | 2 |
| varcha.error.Truncated | 1267 |
| varcha.error.Unsupported | 14038 |
| varcha.unavailable | 153272 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 30 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 5536 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 46047 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 30 |
| xed.available.same | 2541251 |
| xed.identity.same | 2541251 |
| xed.operands.address-only-memory | 5 |
| xed.operands.agen-segment | 6484 |
| xed.operands.equal | 2486702 |
| xed.operands.gpr32-ignored-w | 44 |
| xed.operands.lsl-source-width | 13 |
| xed.operands.masked-store-destination | 81 |
| xed.operands.reserved-nop-fields | 1010 |
| xed.operands.segment-source-width | 245 |
| xed.operands.selector-register-width | 18 |
| xed.operands.string-accumulator | 16155 |
| xed.operands.string-io-port | 13009 |
| xed.operands.system-implicit-registers | 4 |
| xed.operands.ud-operand-width | 80 |
| xed.operands.x87-implicit-st0 | 14070 |
| xed.operands.xlat-table | 3331 |
| xed.profile.force-reserved-nop | 825 |
| xed.profile.no-sev-es | 1 |
