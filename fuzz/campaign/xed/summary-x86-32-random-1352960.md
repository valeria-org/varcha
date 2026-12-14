# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | random |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 5095424 |
| wall seconds | 481.4 |
| worker CPU seconds | 630.5 |
| llvm-mc CPU seconds | 98.3 (3220 runs) |
| total CPU hours | 0.2024 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 5027911 |
| agree.llvm | 4975728 |
| agree.xed | 5027910 |
| asm.att.equivalent.default-segment-dropped | 712 |
| asm.att.equivalent.encoding-choice | 171 |
| asm.att.equivalent.segment-without-memory-dropped | 3 |
| asm.att.equivalent.xchg-operand-order | 8370 |
| asm.att.rejected.bnd-prefix-keyword | 1620 |
| asm.att.rejected.llvm-own-listing-also-fails | 70 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 9 |
| asm.att.same-bytes | 4505589 |
| asm.att.same-text | 229558 |
| asm.att.text-differs.equivalent.xchg-operand-order | 1 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 137 |
| asm.att.text-differs.llvm-own-listing-also-fails | 926 |
| asm.intel.equivalent.address-size-without-memory-dropped | 519 |
| asm.intel.equivalent.default-segment-dropped | 712 |
| asm.intel.equivalent.encoding-choice | 140867 |
| asm.intel.equivalent.segment-without-memory-dropped | 3409 |
| asm.intel.equivalent.xchg-operand-order | 8370 |
| asm.intel.rejected.bnd-prefix-keyword | 1618 |
| asm.intel.rejected.intel-far-keyword | 36207 |
| asm.intel.rejected.llvm-own-listing-also-fails | 3809 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 9 |
| asm.intel.same-bytes | 4324668 |
| asm.intel.same-text | 226565 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 1 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 137 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 275 |
| cases.random | 5095424 |
| construct.same-bytes | 4796490 |
| diff.iced.oracle-lacks-isa | 1 |
| diff.iced.structural.iced-nic-length | 20432 |
| diff.iced.structural.invalid-lock | 197 |
| diff.iced.structural.reserved-encoding | 35073 |
| diff.iced.structural.unavailable | 11810 |
| diff.llvm.llvm-ignores-field.evex-b4 | 7 |
| diff.llvm.llvm-ignores-field.evex-ll | 1 |
| diff.llvm.llvm-ignores-field.evex-u | 2 |
| diff.llvm.llvm-ignores-field.evex-v4 | 11 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 50 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 2 |
| diff.llvm.llvm-ignores-field.several | 66 |
| diff.llvm.llvm-ignores-field.vex-map | 1 |
| diff.llvm.llvm-only-accepts | 27 |
| diff.llvm.llvm-prefix-token | 26174 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 2 |
| diff.llvm.llvm-rejects-variant.sal-alias | 14509 |
| diff.llvm.llvm-rejects-variant.test-alias | 4708 |
| diff.llvm.llvm-rejects.iced-agrees | 27294 |
| diff.llvm.prefix-before-vector-escape | 10 |
| diff.llvm.structural.iced-nic-length | 74 |
| diff.llvm.structural.invalid-lock | 5 |
| diff.llvm.structural.reserved-encoding | 34946 |
| diff.llvm.structural.unavailable | 11807 |
| diff.xed.structural.iced-nic-length | 20432 |
| diff.xed.structural.invalid-lock | 197 |
| diff.xed.structural.reserved-encoding | 35073 |
| diff.xed.structural.unavailable | 11810 |
| diff.xed.xed-padlock-exact-selector | 2 |
| encode.identical | 4779003 |
| encode.ok | 4796490 |
| encode.refused-structural | 67533 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 2 |
| encode.roundtrip-equivalent | 4796490 |
| replay.exact | 4864025 |
| stream.bytes | 9463022 |
| stream.final-truncated | 5604448 |
| stream.instructions | 3760805 |
| stream.need-more | 18721911 |
| stream.nonfinal-early-error | 293307 |
| stream.nonfinal-exact | 11282415 |
| stream.sequences | 636189 |
| stream.splits | 10099211 |
| varcha.accepted | 4864025 |
| varcha.error.Invalid | 36973 |
| varcha.error.Truncated | 162269 |
| varcha.error.Unsupported | 32157 |
| varcha.unavailable | 67533 |
| xed-vote.llvm.llvm-only-accepts.varcha | 27 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 2 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 27292 |
| xed.available.same | 4796511 |
| xed.identity.same | 4796511 |
| xed.operands.address-only-memory | 4 |
| xed.operands.agen-segment | 297 |
| xed.operands.equal | 4448512 |
| xed.operands.masked-store-destination | 16 |
| xed.operands.reserved-nop-fields | 194 |
| xed.operands.segment-source-width | 3158 |
| xed.operands.selector-register-width | 19622 |
| xed.operands.string-accumulator | 124248 |
| xed.operands.string-io-port | 82698 |
| xed.operands.ud-operand-width | 2 |
| xed.operands.x87-implicit-st0 | 97201 |
| xed.operands.xlat-table | 20559 |
| xed.profile.force-reserved-nop | 441 |
