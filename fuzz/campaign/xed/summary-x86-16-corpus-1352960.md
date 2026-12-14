# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | corpus |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 878656 |
| wall seconds | 484.6 |
| worker CPU seconds | 162.0 |
| llvm-mc CPU seconds | 154.6 (7990 runs) |
| total CPU hours | 0.0879 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 851402 |
| agree.llvm | 847032 |
| agree.xed | 851395 |
| asm.att.equivalent.address-size-without-memory-dropped | 17 |
| asm.att.equivalent.default-segment-dropped | 58 |
| asm.att.equivalent.encoding-choice | 994 |
| asm.att.equivalent.segment-without-memory-dropped | 132 |
| asm.att.equivalent.xchg-operand-order | 251 |
| asm.att.rejected.bnd-prefix-keyword | 2340 |
| asm.att.rejected.llvm-own-listing-also-fails | 2248 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 52 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 86 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 449 |
| asm.att.same-bytes | 705272 |
| asm.att.same-text | 126311 |
| asm.att.text-differs.equivalent.xchg-operand-order | 1 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 1801 |
| asm.att.text-differs.llvm-own-listing-also-fails | 50 |
| asm.intel.equivalent.address-size-without-memory-dropped | 668 |
| asm.intel.equivalent.default-segment-dropped | 58 |
| asm.intel.equivalent.encoding-choice | 23037 |
| asm.intel.equivalent.segment-without-memory-dropped | 3940 |
| asm.intel.equivalent.xchg-operand-order | 251 |
| asm.intel.rejected.bnd-prefix-keyword | 2067 |
| asm.intel.rejected.intel-far-keyword | 1580 |
| asm.intel.rejected.llvm-own-listing-also-fails | 2519 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 52 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 86 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 449 |
| asm.intel.same-bytes | 678482 |
| asm.intel.same-text | 122798 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 1 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 1801 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 2078 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 195 |
| cases.corpus | 878656 |
| construct.same-bytes | 845696 |
| diff.iced.iced-dialect-option.cyrix | 12 |
| diff.iced.oracle-lacks-isa | 1 |
| diff.iced.structural.iced-nic-length | 20495 |
| diff.iced.structural.invalid-lock | 151 |
| diff.iced.structural.reserved-encoding | 2535 |
| diff.iced.structural.unavailable | 4060 |
| diff.llvm.llvm-exceeds-15-bytes | 2 |
| diff.llvm.llvm-ignores-field.evex-v4 | 1 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 658 |
| diff.llvm.llvm-ignores-field.several | 1 |
| diff.llvm.llvm-length.iced-agrees | 4 |
| diff.llvm.llvm-prefix-token | 20494 |
| diff.llvm.llvm-rejects-variant.sal-alias | 937 |
| diff.llvm.llvm-rejects-variant.test-alias | 587 |
| diff.llvm.llvm-rejects.iced-agrees | 2344 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 12 |
| diff.llvm.prefix-before-vector-escape | 1 |
| diff.llvm.structural.iced-nic-length | 28 |
| diff.llvm.structural.invalid-lock | 6 |
| diff.llvm.structural.reserved-encoding | 2498 |
| diff.llvm.structural.unavailable | 4051 |
| diff.xed.structural.iced-nic-length | 20495 |
| diff.xed.structural.invalid-lock | 151 |
| diff.xed.structural.reserved-encoding | 2535 |
| diff.xed.structural.unavailable | 4060 |
| diff.xed.xed-padlock-exact-selector | 8 |
| diff.xed.xed-rejects.iced-dialect-option-agrees | 12 |
| encode.identical | 818844 |
| encode.ok | 845696 |
| encode.refused-structural | 27245 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 2 |
| encode.roundtrip-equivalent | 845696 |
| replay.exact | 872943 |
| stream.bytes | 1497955 |
| stream.final-truncated | 813233 |
| stream.instructions | 675380 |
| stream.need-more | 2768814 |
| stream.nonfinal-early-error | 28026 |
| stream.nonfinal-exact | 2026140 |
| stream.sequences | 109705 |
| stream.splits | 1607660 |
| varcha.accepted | 872943 |
| varcha.error.Invalid | 2633 |
| varcha.error.Truncated | 312 |
| varcha.error.Unsupported | 2768 |
| varcha.unavailable | 27245 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 4 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 8 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 2336 |
| xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm | 12 |
| xed.available.same | 845682 |
| xed.identity.same | 845682 |
| xed.operands.address-only-memory | 2 |
| xed.operands.agen-segment | 533 |
| xed.operands.equal | 833652 |
| xed.operands.masked-store-destination | 28 |
| xed.operands.reserved-nop-fields | 307 |
| xed.operands.segment-source-width | 1 |
| xed.operands.selector-register-width | 10 |
| xed.operands.string-accumulator | 3420 |
| xed.operands.string-io-port | 3568 |
| xed.operands.ud-operand-width | 73 |
| xed.operands.x87-implicit-st0 | 3387 |
| xed.operands.xlat-table | 701 |
| xed.profile.force-reserved-nop | 207 |
