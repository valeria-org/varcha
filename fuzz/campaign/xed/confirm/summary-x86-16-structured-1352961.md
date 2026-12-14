# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | structured |
| campaign seed | 0x1352961 |
| threads | 2 |
| cases | 378112 |
| wall seconds | 187.2 |
| worker CPU seconds | 56.5 |
| llvm-mc CPU seconds | 50.9 (2794 runs) |
| total CPU hours | 0.0298 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 350977 |
| agree.llvm | 325959 |
| agree.xed | 350993 |
| asm.att.equivalent.address-size-without-memory-dropped | 1 |
| asm.att.equivalent.default-segment-dropped | 543 |
| asm.att.equivalent.encoding-choice | 18 |
| asm.att.equivalent.segment-without-memory-dropped | 20 |
| asm.att.equivalent.xchg-operand-order | 139 |
| asm.att.rejected.bnd-prefix-keyword | 1053 |
| asm.att.rejected.llvm-own-listing-also-fails | 2743 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 56 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 346 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 247 |
| asm.att.same-bytes | 78371 |
| asm.att.same-text | 60153 |
| asm.att.text-differs.equivalent.xchg-operand-order | 7 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 264 |
| asm.att.text-differs.llvm-own-listing-also-fails | 26 |
| asm.intel.equivalent.address-size-without-memory-dropped | 62 |
| asm.intel.equivalent.default-segment-dropped | 543 |
| asm.intel.equivalent.encoding-choice | 395 |
| asm.intel.equivalent.segment-without-memory-dropped | 845 |
| asm.intel.equivalent.x87-st0-st0 | 1 |
| asm.intel.equivalent.xchg-operand-order | 139 |
| asm.intel.rejected.bnd-prefix-keyword | 818 |
| asm.intel.rejected.intel-far-keyword | 348 |
| asm.intel.rejected.llvm-own-listing-also-fails | 2892 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 54 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 344 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 247 |
| asm.intel.same-bytes | 77534 |
| asm.intel.same-text | 58538 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 7 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 2 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 264 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 481 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 473 |
| cases.structured | 378112 |
| construct.same-bytes | 150014 |
| diff.iced.iced-dialect-option.cyrix | 969 |
| diff.iced.newer-than-oracles.avx10.3 | 12 |
| diff.iced.oracle-lacks-isa | 30 |
| diff.iced.structural.iced-nic-length | 20243 |
| diff.iced.structural.invalid-lock | 666 |
| diff.iced.structural.reserved-encoding | 400 |
| diff.iced.structural.unavailable | 4815 |
| diff.llvm.llvm-exceeds-15-bytes | 1529 |
| diff.llvm.llvm-ignores-field.evex-b4 | 87 |
| diff.llvm.llvm-ignores-field.evex-ll | 54 |
| diff.llvm.llvm-ignores-field.evex-u | 38 |
| diff.llvm.llvm-ignores-field.evex-v4 | 278 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 3324 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 285 |
| diff.llvm.llvm-ignores-field.several | 385 |
| diff.llvm.llvm-ignores-field.vex-map | 16 |
| diff.llvm.llvm-length.iced-agrees | 4 |
| diff.llvm.llvm-only-accepts | 922 |
| diff.llvm.llvm-prefix-token | 33407 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 3 |
| diff.llvm.llvm-rejects-variant.sal-alias | 150 |
| diff.llvm.llvm-rejects-variant.test-alias | 52 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 3 |
| diff.llvm.llvm-rejects.iced-agrees | 4084 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 969 |
| diff.llvm.newer-than-oracles.avx10.3 | 12 |
| diff.llvm.prefix-before-vector-escape | 656 |
| diff.llvm.structural.iced-nic-length | 543 |
| diff.llvm.structural.invalid-lock | 210 |
| diff.llvm.structural.reserved-encoding | 349 |
| diff.llvm.structural.unavailable | 4793 |
| diff.xed.structural.iced-nic-length | 20243 |
| diff.xed.structural.invalid-lock | 666 |
| diff.xed.structural.reserved-encoding | 400 |
| diff.xed.structural.unavailable | 4814 |
| diff.xed.xed-lacks-invlpgb-a16 | 3 |
| diff.xed.xed-lacks-zhaoxin-selector | 9 |
| diff.xed.xed-padlock-exact-selector | 15 |
| diff.xed.xed-rejects.iced-dialect-option-agrees | 969 |
| encode.identical | 104617 |
| encode.ok | 150014 |
| encode.refused-structural | 26231 |
| encode.roundtrip-equivalent | 150014 |
| replay.exact | 176245 |
| stream.bytes | 845760 |
| stream.final-truncated | 536095 |
| stream.instructions | 121124 |
| stream.need-more | 1750245 |
| stream.nonfinal-early-error | 565623 |
| stream.nonfinal-exact | 363372 |
| stream.sequences | 47320 |
| stream.splits | 893080 |
| varcha.accepted | 176245 |
| varcha.error.Invalid | 80064 |
| varcha.error.Operand | 45 |
| varcha.error.Truncated | 19426 |
| varcha.error.Unsupported | 102332 |
| varcha.unavailable | 26231 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 4 |
| xed-vote.llvm.llvm-only-accepts.varcha | 922 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 24 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 4060 |
| xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm | 969 |
| xed.available.rmpquery-legacy-mode | 1 |
| xed.available.same | 149125 |
| xed.identity.rmpquery-amd-assignment | 1 |
| xed.identity.same | 149125 |
| xed.operands.address-only-memory | 13 |
| xed.operands.agen-segment | 531 |
| xed.operands.equal | 141571 |
| xed.operands.is4-immediate | 8 |
| xed.operands.masked-store-destination | 100 |
| xed.operands.reserved-nop-fields | 566 |
| xed.operands.segment-source-width | 3 |
| xed.operands.selector-register-width | 18 |
| xed.operands.string-accumulator | 4043 |
| xed.operands.string-io-port | 831 |
| xed.operands.system-implicit-registers | 5 |
| xed.operands.ud-operand-width | 455 |
| xed.operands.x87-implicit-st0 | 759 |
| xed.operands.xed-register-block | 3 |
| xed.operands.xed-segment-operand | 5 |
| xed.operands.xlat-table | 215 |
| xed.profile.force-reserved-nop | 1590 |
| xed.profile.no-sev-es | 2 |
