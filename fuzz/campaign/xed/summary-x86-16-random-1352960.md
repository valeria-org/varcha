# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | random |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 3097280 |
| wall seconds | 481.4 |
| worker CPU seconds | 385.0 |
| llvm-mc CPU seconds | 91.1 (3377 runs) |
| total CPU hours | 0.1323 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 3055487 |
| agree.llvm | 3023618 |
| agree.xed | 3055486 |
| asm.att.equivalent.default-segment-dropped | 419 |
| asm.att.equivalent.encoding-choice | 438 |
| asm.att.equivalent.segment-without-memory-dropped | 9 |
| asm.att.equivalent.xchg-operand-order | 5131 |
| asm.att.rejected.bnd-prefix-keyword | 995 |
| asm.att.rejected.llvm-own-listing-also-fails | 805 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 144 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 13 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 49 |
| asm.att.same-bytes | 2770237 |
| asm.att.same-text | 132029 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 1009 |
| asm.att.text-differs.llvm-own-listing-also-fails | 312 |
| asm.intel.equivalent.address-size-without-memory-dropped | 103 |
| asm.intel.equivalent.default-segment-dropped | 419 |
| asm.intel.equivalent.encoding-choice | 31476 |
| asm.intel.equivalent.segment-without-memory-dropped | 771 |
| asm.intel.equivalent.xchg-operand-order | 5131 |
| asm.intel.rejected.bnd-prefix-keyword | 908 |
| asm.intel.rejected.intel-far-keyword | 25399 |
| asm.intel.rejected.llvm-own-listing-also-fails | 834 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 144 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 13 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 49 |
| asm.intel.same-bytes | 2685475 |
| asm.intel.same-text | 154258 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 1009 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 5156 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 445 |
| cases.random | 3097280 |
| construct.same-bytes | 2941899 |
| diff.iced.oracle-lacks-isa | 1 |
| diff.iced.structural.iced-nic-length | 12659 |
| diff.iced.structural.invalid-lock | 119 |
| diff.iced.structural.reserved-encoding | 21736 |
| diff.iced.structural.unavailable | 7278 |
| diff.llvm.llvm-ignores-field.evex-b4 | 4 |
| diff.llvm.llvm-ignores-field.evex-u | 1 |
| diff.llvm.llvm-ignores-field.evex-v4 | 9 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 24 |
| diff.llvm.llvm-ignores-field.several | 36 |
| diff.llvm.llvm-ignores-field.vex-map | 1 |
| diff.llvm.llvm-length.iced-agrees | 46 |
| diff.llvm.llvm-only-accepts | 16 |
| diff.llvm.llvm-prefix-token | 15994 |
| diff.llvm.llvm-rejects-variant.sal-alias | 8988 |
| diff.llvm.llvm-rejects-variant.test-alias | 2984 |
| diff.llvm.llvm-rejects.iced-agrees | 16577 |
| diff.llvm.prefix-before-vector-escape | 6 |
| diff.llvm.structural.iced-nic-length | 43 |
| diff.llvm.structural.invalid-lock | 4 |
| diff.llvm.structural.reserved-encoding | 21653 |
| diff.llvm.structural.unavailable | 7276 |
| diff.xed.structural.iced-nic-length | 12659 |
| diff.xed.structural.invalid-lock | 119 |
| diff.xed.structural.reserved-encoding | 21736 |
| diff.xed.structural.unavailable | 7278 |
| diff.xed.xed-padlock-exact-selector | 2 |
| encode.identical | 2932406 |
| encode.ok | 2941899 |
| encode.refused-structural | 41806 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 1 |
| encode.roundtrip-equivalent | 2941899 |
| replay.exact | 2983706 |
| stream.bytes | 4903027 |
| stream.final-truncated | 2534517 |
| stream.instructions | 2309379 |
| stream.need-more | 8764008 |
| stream.nonfinal-early-error | 177393 |
| stream.nonfinal-exact | 6928137 |
| stream.sequences | 386819 |
| stream.splits | 5289846 |
| varcha.accepted | 2983706 |
| varcha.error.Invalid | 22531 |
| varcha.error.Truncated | 71692 |
| varcha.error.Unsupported | 19351 |
| varcha.unavailable | 41806 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 46 |
| xed-vote.llvm.llvm-only-accepts.varcha | 16 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 2 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 16575 |
| xed.available.same | 2941912 |
| xed.identity.same | 2941912 |
| xed.operands.address-only-memory | 2 |
| xed.operands.agen-segment | 185 |
| xed.operands.equal | 2742876 |
| xed.operands.masked-store-destination | 13 |
| xed.operands.reserved-nop-fields | 127 |
| xed.operands.segment-source-width | 6 |
| xed.operands.selector-register-width | 40 |
| xed.operands.string-accumulator | 75428 |
| xed.operands.string-io-port | 50402 |
| xed.operands.ud-operand-width | 80 |
| xed.operands.x87-implicit-st0 | 60243 |
| xed.operands.xlat-table | 12510 |
| xed.profile.force-reserved-nop | 279 |
