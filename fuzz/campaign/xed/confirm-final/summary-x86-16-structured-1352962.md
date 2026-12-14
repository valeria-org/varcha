# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | structured |
| campaign seed | 0x1352962 |
| threads | 2 |
| cases | 711744 |
| wall seconds | 182.0 |
| worker CPU seconds | 102.8 |
| llvm-mc CPU seconds | 102.7 (5268 runs) |
| total CPU hours | 0.0571 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 660834 |
| agree.llvm | 613658 |
| agree.xed | 660861 |
| asm.att.equivalent.address-size-without-memory-dropped | 6 |
| asm.att.equivalent.default-segment-dropped | 1038 |
| asm.att.equivalent.encoding-choice | 38 |
| asm.att.equivalent.segment-without-memory-dropped | 33 |
| asm.att.equivalent.xchg-operand-order | 274 |
| asm.att.rejected.bnd-prefix-keyword | 1884 |
| asm.att.rejected.llvm-own-listing-also-fails | 5477 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 90 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 597 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 475 |
| asm.att.rejected.reservednop-mnemonic | 2 |
| asm.att.same-bytes | 146777 |
| asm.att.same-text | 113177 |
| asm.att.text-differs.equivalent.xchg-operand-order | 14 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 525 |
| asm.att.text-differs.llvm-own-listing-also-fails | 56 |
| asm.intel.equivalent.address-size-without-memory-dropped | 120 |
| asm.intel.equivalent.default-segment-dropped | 1038 |
| asm.intel.equivalent.encoding-choice | 765 |
| asm.intel.equivalent.segment-without-memory-dropped | 1671 |
| asm.intel.equivalent.xchg-operand-order | 274 |
| asm.intel.rejected.bnd-prefix-keyword | 1514 |
| asm.intel.rejected.intel-far-keyword | 654 |
| asm.intel.rejected.llvm-own-listing-also-fails | 5643 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 84 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 597 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 474 |
| asm.intel.rejected.reservednop-mnemonic | 2 |
| asm.intel.same-bytes | 145164 |
| asm.intel.same-text | 110079 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 14 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 6 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 525 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 891 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 948 |
| cases.structured | 711744 |
| construct.same-bytes | 281520 |
| diff.iced.iced-dialect-option.cyrix | 1826 |
| diff.iced.newer-than-oracles.avx10.3 | 13 |
| diff.iced.oracle-lacks-isa | 56 |
| diff.iced.structural.iced-nic-length | 37697 |
| diff.iced.structural.invalid-lock | 1308 |
| diff.iced.structural.reserved-encoding | 785 |
| diff.iced.structural.unavailable | 9225 |
| diff.llvm.llvm-exceeds-15-bytes | 2789 |
| diff.llvm.llvm-ignores-field.evex-b4 | 213 |
| diff.llvm.llvm-ignores-field.evex-ll | 111 |
| diff.llvm.llvm-ignores-field.evex-u | 51 |
| diff.llvm.llvm-ignores-field.evex-v4 | 490 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 6083 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 525 |
| diff.llvm.llvm-ignores-field.several | 705 |
| diff.llvm.llvm-ignores-field.vex-map | 21 |
| diff.llvm.llvm-length.iced-agrees | 10 |
| diff.llvm.llvm-only-accepts | 1743 |
| diff.llvm.llvm-prefix-token | 63019 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 1 |
| diff.llvm.llvm-rejects-variant.sal-alias | 266 |
| diff.llvm.llvm-rejects-variant.test-alias | 95 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 5 |
| diff.llvm.llvm-rejects.iced-agrees | 7512 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 1826 |
| diff.llvm.newer-than-oracles.avx10.3 | 13 |
| diff.llvm.prefix-before-vector-escape | 1199 |
| diff.llvm.structural.iced-nic-length | 1071 |
| diff.llvm.structural.invalid-lock | 438 |
| diff.llvm.structural.reserved-encoding | 712 |
| diff.llvm.structural.unavailable | 9188 |
| diff.xed.structural.iced-nic-length | 37697 |
| diff.xed.structural.invalid-lock | 1308 |
| diff.xed.structural.reserved-encoding | 785 |
| diff.xed.structural.unavailable | 9224 |
| diff.xed.xed-lacks-invlpgb-a16 | 1 |
| diff.xed.xed-lacks-zhaoxin-selector | 16 |
| diff.xed.xed-padlock-exact-selector | 26 |
| diff.xed.xed-rejects.iced-dialect-option-agrees | 1826 |
| encode.identical | 196289 |
| encode.ok | 281520 |
| encode.refused-structural | 49215 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 9 |
| encode.roundtrip-equivalent | 281520 |
| replay.exact | 330744 |
| stream.bytes | 1593704 |
| stream.final-truncated | 1009939 |
| stream.instructions | 228761 |
| stream.need-more | 3298104 |
| stream.nonfinal-early-error | 1065012 |
| stream.nonfinal-exact | 686283 |
| stream.sequences | 89429 |
| stream.splits | 1683133 |
| varcha.accepted | 330744 |
| varcha.error.Invalid | 151092 |
| varcha.error.Operand | 61 |
| varcha.error.Truncated | 36751 |
| varcha.error.Unsupported | 193096 |
| varcha.unavailable | 49215 |
| xed-vote.llvm.llvm-length.iced-agrees.neither | 1 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 9 |
| xed-vote.llvm.llvm-only-accepts.varcha | 1743 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 41 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 7471 |
| xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm | 1826 |
| xed.available.rmpquery-legacy-mode | 1 |
| xed.available.same | 279860 |
| xed.identity.rmpquery-amd-assignment | 1 |
| xed.identity.same | 279860 |
| xed.operands.address-only-memory | 25 |
| xed.operands.agen-segment | 1032 |
| xed.operands.equal | 265558 |
| xed.operands.is4-immediate | 5 |
| xed.operands.masked-store-destination | 165 |
| xed.operands.reserved-nop-fields | 997 |
| xed.operands.segment-source-width | 7 |
| xed.operands.selector-register-width | 37 |
| xed.operands.string-accumulator | 7737 |
| xed.operands.string-io-port | 1608 |
| xed.operands.system-implicit-registers | 16 |
| xed.operands.ud-operand-width | 800 |
| xed.operands.x87-implicit-st0 | 1486 |
| xed.operands.xed-padlock-segment-operand | 1 |
| xed.operands.xed-register-block | 2 |
| xed.operands.xed-register-outside-64-bit | 1 |
| xed.operands.xed-segment-operand | 5 |
| xed.operands.xlat-table | 379 |
| xed.profile.force-reserved-nop | 2924 |
| xed.profile.no-sev-es | 2 |
