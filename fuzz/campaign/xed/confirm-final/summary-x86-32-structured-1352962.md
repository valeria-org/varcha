# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | structured |
| campaign seed | 0x1352962 |
| threads | 2 |
| cases | 1728768 |
| wall seconds | 180.8 |
| worker CPU seconds | 169.4 |
| llvm-mc CPU seconds | 20.1 (666 runs) |
| total CPU hours | 0.0526 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 1604241 |
| agree.llvm | 1493732 |
| agree.xed | 1604272 |
| asm.att.equivalent.default-segment-dropped | 2495 |
| asm.att.equivalent.encoding-choice | 11 |
| asm.att.equivalent.segment-without-memory-dropped | 7 |
| asm.att.equivalent.xchg-operand-order | 624 |
| asm.att.rejected.bnd-prefix-keyword | 5522 |
| asm.att.rejected.llvm-own-listing-also-fails | 2609 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 6 |
| asm.att.rejected.reservednop-mnemonic | 1 |
| asm.att.same-bytes | 360791 |
| asm.att.same-text | 282059 |
| asm.att.text-differs.equivalent.xchg-operand-order | 24 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 2806 |
| asm.att.text-differs.llvm-own-listing-also-fails | 1187 |
| asm.intel.equivalent.address-size-without-memory-dropped | 452 |
| asm.intel.equivalent.default-segment-dropped | 2495 |
| asm.intel.equivalent.encoding-choice | 5609 |
| asm.intel.equivalent.segment-without-memory-dropped | 3478 |
| asm.intel.equivalent.xchg-operand-order | 624 |
| asm.intel.rejected.bnd-prefix-keyword | 5115 |
| asm.intel.rejected.intel-far-keyword | 1627 |
| asm.intel.rejected.llvm-own-listing-also-fails | 3314 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 6 |
| asm.intel.rejected.reservednop-mnemonic | 1 |
| asm.intel.same-bytes | 353719 |
| asm.intel.same-text | 278407 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 24 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 2806 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 465 |
| cases.structured | 1728768 |
| construct.same-bytes | 682953 |
| diff.iced.iced-dialect-option.cyrix | 4454 |
| diff.iced.newer-than-oracles.avx10.3 | 29 |
| diff.iced.oracle-lacks-isa | 122 |
| diff.iced.structural.iced-nic-length | 92794 |
| diff.iced.structural.invalid-lock | 3032 |
| diff.iced.structural.reserved-encoding | 1900 |
| diff.iced.structural.unavailable | 22196 |
| diff.llvm.llvm-exceeds-15-bytes | 6520 |
| diff.llvm.llvm-ignores-field.evex-b4 | 453 |
| diff.llvm.llvm-ignores-field.evex-ll | 256 |
| diff.llvm.llvm-ignores-field.evex-u | 141 |
| diff.llvm.llvm-ignores-field.evex-v4 | 1227 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 14468 |
| diff.llvm.llvm-ignores-field.modrm-reg | 30 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1276 |
| diff.llvm.llvm-ignores-field.several | 1705 |
| diff.llvm.llvm-ignores-field.vex-map | 47 |
| diff.llvm.llvm-length.iced-agrees | 275 |
| diff.llvm.llvm-only-accepts | 4105 |
| diff.llvm.llvm-prefix-token | 152888 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 818 |
| diff.llvm.llvm-rejects-variant.sal-alias | 682 |
| diff.llvm.llvm-rejects-variant.test-alias | 241 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 7 |
| diff.llvm.llvm-rejects.iced-agrees | 14978 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 4454 |
| diff.llvm.newer-than-oracles.avx10.3 | 29 |
| diff.llvm.prefix-before-vector-escape | 2929 |
| diff.llvm.structural.iced-nic-length | 2720 |
| diff.llvm.structural.invalid-lock | 983 |
| diff.llvm.structural.reserved-encoding | 1700 |
| diff.llvm.structural.unavailable | 22104 |
| diff.xed.structural.iced-nic-length | 92794 |
| diff.xed.structural.invalid-lock | 3032 |
| diff.xed.structural.reserved-encoding | 1900 |
| diff.xed.structural.unavailable | 22195 |
| diff.xed.xed-lacks-invlpgb-a16 | 1 |
| diff.xed.xed-lacks-zhaoxin-selector | 49 |
| diff.xed.xed-padlock-exact-selector | 71 |
| diff.xed.xed-rejects.iced-dialect-option-agrees | 4454 |
| encode.identical | 474938 |
| encode.ok | 682953 |
| encode.refused-structural | 120422 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 24 |
| encode.roundtrip-equivalent | 682953 |
| replay.exact | 803399 |
| stream.bytes | 4056394 |
| stream.final-truncated | 2643991 |
| stream.instructions | 554457 |
| stream.need-more | 8581017 |
| stream.nonfinal-early-error | 2573838 |
| stream.nonfinal-exact | 1663371 |
| stream.sequences | 216348 |
| stream.splits | 4272742 |
| varcha.accepted | 803399 |
| varcha.error.Invalid | 366791 |
| varcha.error.Operand | 146 |
| varcha.error.Truncated | 89548 |
| varcha.error.Unsupported | 468884 |
| varcha.unavailable | 120422 |
| xed-vote.llvm.llvm-length.iced-agrees.neither | 33 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 242 |
| xed-vote.llvm.llvm-only-accepts.varcha | 4105 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 119 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 14859 |
| xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm | 4454 |
| xed.available.rmpquery-legacy-mode | 1 |
| xed.available.same | 678902 |
| xed.identity.rmpquery-amd-assignment | 1 |
| xed.identity.same | 678902 |
| xed.operands.address-only-memory | 63 |
| xed.operands.agen-segment | 2588 |
| xed.operands.equal | 644720 |
| xed.operands.is4-immediate | 13 |
| xed.operands.masked-store-destination | 441 |
| xed.operands.reserved-nop-fields | 2478 |
| xed.operands.segment-source-width | 257 |
| xed.operands.selector-register-width | 1078 |
| xed.operands.string-accumulator | 18557 |
| xed.operands.string-io-port | 3864 |
| xed.operands.system-implicit-registers | 43 |
| xed.operands.ud-operand-width | 204 |
| xed.operands.x87-implicit-st0 | 3633 |
| xed.operands.xed-padlock-segment-operand | 2 |
| xed.operands.xed-register-block | 5 |
| xed.operands.xed-register-outside-64-bit | 10 |
| xed.operands.xed-segment-operand | 7 |
| xed.operands.xlat-table | 940 |
| xed.profile.force-reserved-nop | 7135 |
| xed.profile.no-sev-es | 5 |
