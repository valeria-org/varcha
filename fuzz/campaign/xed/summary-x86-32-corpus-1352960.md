# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | corpus |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 2837056 |
| wall seconds | 482.4 |
| worker CPU seconds | 358.9 |
| llvm-mc CPU seconds | 61.7 (2079 runs) |
| total CPU hours | 0.1168 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 2749220 |
| agree.llvm | 2738166 |
| agree.xed | 2749205 |
| asm.att.equivalent.default-segment-dropped | 210 |
| asm.att.equivalent.encoding-choice | 100 |
| asm.att.equivalent.segment-without-memory-dropped | 14 |
| asm.att.equivalent.xchg-operand-order | 770 |
| asm.att.rejected.bnd-prefix-keyword | 9084 |
| asm.att.rejected.llvm-own-listing-also-fails | 1012 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 2 |
| asm.att.same-bytes | 2298423 |
| asm.att.same-text | 401120 |
| asm.att.text-differs.equivalent.xchg-operand-order | 1 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 4338 |
| asm.att.text-differs.llvm-own-listing-also-fails | 514 |
| asm.intel.equivalent.address-size-without-memory-dropped | 366 |
| asm.intel.equivalent.default-segment-dropped | 210 |
| asm.intel.equivalent.encoding-choice | 20912 |
| asm.intel.equivalent.segment-without-memory-dropped | 2339 |
| asm.intel.equivalent.xchg-operand-order | 770 |
| asm.intel.rejected.bnd-prefix-keyword | 9057 |
| asm.intel.rejected.intel-far-keyword | 4904 |
| asm.intel.rejected.llvm-own-listing-also-fails | 1612 |
| asm.intel.same-bytes | 2271978 |
| asm.intel.same-text | 398818 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 1 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 4338 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 283 |
| cases.corpus | 2837056 |
| construct.same-bytes | 2730608 |
| diff.iced.iced-dialect-option.cyrix | 36 |
| diff.iced.oracle-lacks-isa | 3 |
| diff.iced.structural.iced-nic-length | 66096 |
| diff.iced.structural.invalid-lock | 537 |
| diff.iced.structural.reserved-encoding | 8151 |
| diff.iced.structural.unavailable | 13013 |
| diff.llvm.llvm-exceeds-15-bytes | 60 |
| diff.llvm.llvm-ignores-field.evex-v4 | 2 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 2054 |
| diff.llvm.llvm-ignores-field.modrm-reg | 1 |
| diff.llvm.llvm-ignores-field.several | 1 |
| diff.llvm.llvm-length.iced-agrees | 73 |
| diff.llvm.llvm-only-accepts | 4 |
| diff.llvm.llvm-prefix-token | 66090 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 15 |
| diff.llvm.llvm-rejects-variant.sal-alias | 3148 |
| diff.llvm.llvm-rejects-variant.test-alias | 1855 |
| diff.llvm.llvm-rejects.iced-agrees | 4384 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 36 |
| diff.llvm.prefix-before-vector-escape | 5 |
| diff.llvm.structural.iced-nic-length | 108 |
| diff.llvm.structural.invalid-lock | 39 |
| diff.llvm.structural.reserved-encoding | 8024 |
| diff.llvm.structural.unavailable | 12991 |
| diff.xed.structural.iced-nic-length | 66096 |
| diff.xed.structural.invalid-lock | 537 |
| diff.xed.structural.reserved-encoding | 8151 |
| diff.xed.structural.unavailable | 13013 |
| diff.xed.xed-lacks-zhaoxin-selector | 2 |
| diff.xed.xed-padlock-exact-selector | 16 |
| diff.xed.xed-rejects.iced-dialect-option-agrees | 36 |
| encode.identical | 2646029 |
| encode.ok | 2730608 |
| encode.refused-structural | 87816 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 6 |
| encode.roundtrip-equivalent | 2730608 |
| replay.exact | 2818430 |
| stream.bytes | 5613309 |
| stream.final-truncated | 3397951 |
| stream.instructions | 2185511 |
| stream.need-more | 11259633 |
| stream.nonfinal-early-error | 89541 |
| stream.nonfinal-exact | 6556533 |
| stream.sequences | 355260 |
| stream.splits | 5968569 |
| varcha.accepted | 2818430 |
| varcha.error.Invalid | 8486 |
| varcha.error.Truncated | 1235 |
| varcha.error.Unsupported | 8905 |
| varcha.unavailable | 87816 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 73 |
| xed-vote.llvm.llvm-only-accepts.varcha | 4 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 17 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 4367 |
| xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm | 36 |
| xed.available.same | 2730579 |
| xed.identity.same | 2730579 |
| xed.operands.address-only-memory | 4 |
| xed.operands.agen-segment | 1639 |
| xed.operands.equal | 2689730 |
| xed.operands.masked-store-destination | 66 |
| xed.operands.reserved-nop-fields | 1003 |
| xed.operands.segment-source-width | 166 |
| xed.operands.selector-register-width | 2315 |
| xed.operands.string-accumulator | 11053 |
| xed.operands.string-io-port | 11473 |
| xed.operands.system-implicit-registers | 3 |
| xed.operands.ud-operand-width | 14 |
| xed.operands.x87-implicit-st0 | 10786 |
| xed.operands.xlat-table | 2327 |
| xed.profile.force-reserved-nop | 726 |
