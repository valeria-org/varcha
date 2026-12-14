# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | structured |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 2739008 |
| wall seconds | 482.7 |
| worker CPU seconds | 288.3 |
| llvm-mc CPU seconds | 34.5 (1108 runs) |
| total CPU hours | 0.0897 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 2542368 |
| agree.llvm | 2367354 |
| agree.xed | 2542410 |
| asm.att.equivalent.address-size-without-memory-dropped | 2 |
| asm.att.equivalent.default-segment-dropped | 3941 |
| asm.att.equivalent.encoding-choice | 15 |
| asm.att.equivalent.segment-without-memory-dropped | 10 |
| asm.att.equivalent.xchg-operand-order | 967 |
| asm.att.rejected.bnd-prefix-keyword | 8794 |
| asm.att.rejected.llvm-own-listing-also-fails | 4039 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 1 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 13 |
| asm.att.same-bytes | 571377 |
| asm.att.same-text | 447123 |
| asm.att.text-differs.equivalent.xchg-operand-order | 48 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 4442 |
| asm.att.text-differs.llvm-own-listing-also-fails | 1980 |
| asm.intel.equivalent.address-size-without-memory-dropped | 754 |
| asm.intel.equivalent.default-segment-dropped | 3941 |
| asm.intel.equivalent.encoding-choice | 9098 |
| asm.intel.equivalent.segment-without-memory-dropped | 5524 |
| asm.intel.equivalent.x87-st0-st0 | 2 |
| asm.intel.equivalent.xchg-operand-order | 967 |
| asm.intel.rejected.bnd-prefix-keyword | 8116 |
| asm.intel.rejected.intel-far-keyword | 2460 |
| asm.intel.rejected.llvm-own-listing-also-fails | 5208 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 13 |
| asm.intel.same-bytes | 559994 |
| asm.intel.same-text | 441407 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 48 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 4442 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 778 |
| cases.structured | 2739008 |
| construct.same-bytes | 1081977 |
| diff.iced.iced-dialect-option.cyrix | 6904 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 56 |
| diff.iced.oracle-lacks-isa | 189 |
| diff.iced.structural.iced-nic-length | 147093 |
| diff.iced.structural.invalid-lock | 4746 |
| diff.iced.structural.reserved-encoding | 2909 |
| diff.iced.structural.unavailable | 34742 |
| diff.llvm.llvm-exceeds-15-bytes | 10309 |
| diff.llvm.llvm-ignores-field.evex-b4 | 608 |
| diff.llvm.llvm-ignores-field.evex-ll | 455 |
| diff.llvm.llvm-ignores-field.evex-u | 247 |
| diff.llvm.llvm-ignores-field.evex-v4 | 1977 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 22933 |
| diff.llvm.llvm-ignores-field.modrm-reg | 46 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1976 |
| diff.llvm.llvm-ignores-field.several | 2829 |
| diff.llvm.llvm-ignores-field.vex-map | 104 |
| diff.llvm.llvm-length.iced-agrees | 459 |
| diff.llvm.llvm-only-accepts | 6314 |
| diff.llvm.llvm-prefix-token | 242189 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 1309 |
| diff.llvm.llvm-rejects-variant.sal-alias | 1159 |
| diff.llvm.llvm-rejects-variant.test-alias | 367 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 17 |
| diff.llvm.llvm-rejects.iced-agrees | 23741 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 6904 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 56 |
| diff.llvm.prefix-before-vector-escape | 4704 |
| diff.llvm.structural.iced-nic-length | 4221 |
| diff.llvm.structural.invalid-lock | 1546 |
| diff.llvm.structural.reserved-encoding | 2598 |
| diff.llvm.structural.unavailable | 34585 |
| diff.xed.structural.iced-nic-length | 147093 |
| diff.xed.structural.invalid-lock | 4746 |
| diff.xed.structural.reserved-encoding | 2909 |
| diff.xed.structural.unavailable | 34741 |
| diff.xed.xed-ignores-prefix-on-rdpru | 2 |
| diff.xed.xed-lacks-invlpgb-a16 | 1 |
| diff.xed.xed-lacks-zhaoxin-selector | 52 |
| diff.xed.xed-padlock-exact-selector | 150 |
| diff.xed.xed-rejects.iced-dialect-option-agrees | 6904 |
| encode.identical | 752055 |
| encode.ok | 1081977 |
| encode.refused-structural | 190316 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 35 |
| encode.roundtrip-equivalent | 1081977 |
| replay.exact | 1272328 |
| stream.bytes | 6416053 |
| stream.final-truncated | 4176111 |
| stream.instructions | 875802 |
| stream.need-more | 13555167 |
| stream.nonfinal-early-error | 4092420 |
| stream.nonfinal-exact | 2627406 |
| stream.sequences | 342278 |
| stream.splits | 6758331 |
| varcha.accepted | 1272328 |
| varcha.error.Invalid | 581159 |
| varcha.error.Operand | 251 |
| varcha.error.Truncated | 142118 |
| varcha.error.Unsupported | 743152 |
| varcha.unavailable | 190316 |
| xed-vote.llvm.llvm-length.iced-agrees.neither | 69 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 390 |
| xed-vote.llvm.llvm-only-accepts.varcha | 6314 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 202 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 23539 |
| xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm | 6904 |
| xed.available.rmpquery-legacy-mode | 1 |
| xed.available.same | 1075731 |
| xed.identity.rmpquery-amd-assignment | 1 |
| xed.identity.same | 1075731 |
| xed.operands.address-only-memory | 108 |
| xed.operands.agen-segment | 3941 |
| xed.operands.equal | 1022125 |
| xed.operands.is4-immediate | 34 |
| xed.operands.masked-store-destination | 680 |
| xed.operands.reserved-nop-fields | 3834 |
| xed.operands.segment-source-width | 418 |
| xed.operands.selector-register-width | 1748 |
| xed.operands.string-accumulator | 29314 |
| xed.operands.string-io-port | 6092 |
| xed.operands.system-implicit-registers | 45 |
| xed.operands.ud-operand-width | 331 |
| xed.operands.x87-implicit-st0 | 5421 |
| xed.operands.xed-padlock-segment-operand | 2 |
| xed.operands.xed-register-block | 6 |
| xed.operands.xed-register-outside-64-bit | 15 |
| xed.operands.xed-segment-operand | 23 |
| xed.operands.xlat-table | 1595 |
| xed.profile.force-reserved-nop | 11526 |
| xed.profile.no-sev-es | 17 |
