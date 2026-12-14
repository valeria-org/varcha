# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | random |
| campaign seed | 0x1352964 |
| threads | 2 |
| cases | 5730240 |
| wall seconds | 480.4 |
| worker CPU seconds | 710.9 |
| llvm-mc CPU seconds | 102.3 (4393 runs) |
| total CPU hours | 0.2259 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 5170531 |
| agree.llvm | 5117793 |
| agree.xed | 5209939 |
| agree.yaxpeax | 5168776 |
| asm.att.equivalent.default-segment-dropped | 787 |
| asm.att.equivalent.encoding-choice | 192 |
| asm.att.equivalent.segment-without-memory-dropped | 3 |
| asm.att.equivalent.xchg-operand-order | 9859 |
| asm.att.rejected.bnd-prefix-keyword | 1987 |
| asm.att.rejected.llvm-own-listing-also-fails | 22966 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 27 |
| asm.att.same-bytes | 4241848 |
| asm.att.same-text | 498348 |
| asm.att.text-differs.equivalent.xchg-operand-order | 7 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.att.text-differs.llvm-own-listing-also-fails | 475 |
| asm.intel.equivalent.address-size-without-memory-dropped | 4 |
| asm.intel.equivalent.default-segment-dropped | 787 |
| asm.intel.equivalent.encoding-choice | 1136 |
| asm.intel.equivalent.ignored-segment-dropped | 1 |
| asm.intel.equivalent.segment-without-memory-dropped | 33 |
| asm.intel.equivalent.xchg-operand-order | 9859 |
| asm.intel.rejected.bnd-prefix-keyword | 1987 |
| asm.intel.rejected.intel-far-keyword | 67 |
| asm.intel.rejected.llvm-own-listing-also-fails | 27354 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 27 |
| asm.intel.same-bytes | 4154733 |
| asm.intel.same-text | 492994 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 7 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 86697 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 193 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 620 |
| cases.random | 5730240 |
| construct.same-bytes | 4860381 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 14 |
| diff.iced.oracle-lacks-apx | 14456 |
| diff.iced.oracle-lacks-isa | 5 |
| diff.iced.structural.i64-opcode | 439657 |
| diff.iced.structural.iced-nic-length | 21697 |
| diff.iced.structural.invalid-lock | 2224 |
| diff.iced.structural.reserved-encoding | 42534 |
| diff.iced.structural.unavailable | 14129 |
| diff.iced.udb | 24992 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 3682 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 49 |
| diff.llvm.llvm-amd-rel16-branch | 117 |
| diff.llvm.llvm-apx-evex-short-modrm | 1 |
| diff.llvm.llvm-apx-sib-base101 | 29 |
| diff.llvm.llvm-ignores-field.evex-aaa | 11 |
| diff.llvm.llvm-ignores-field.evex-ll | 77 |
| diff.llvm.llvm-ignores-field.evex-pp | 1 |
| diff.llvm.llvm-ignores-field.evex-r4 | 1 |
| diff.llvm.llvm-ignores-field.evex-u | 33 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 89 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 19 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 979 |
| diff.llvm.llvm-ignores-field.several | 126 |
| diff.llvm.llvm-lacks-apx-evex-form | 2 |
| diff.llvm.llvm-lacks-rex2-form | 402 |
| diff.llvm.llvm-prefix-token | 30156 |
| diff.llvm.llvm-rejects-variant.sal-alias | 17518 |
| diff.llvm.llvm-rejects-variant.test-alias | 5626 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 2 |
| diff.llvm.llvm-rejects.iced-agrees | 31929 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 14 |
| diff.llvm.prefix-before-vector-escape | 224 |
| diff.llvm.structural.i64-opcode | 439602 |
| diff.llvm.structural.iced-nic-length | 120 |
| diff.llvm.structural.invalid-lock | 204 |
| diff.llvm.structural.reserved-encoding | 42334 |
| diff.llvm.structural.unavailable | 14107 |
| diff.llvm.udb | 24992 |
| diff.xed.structural.i64-opcode | 439657 |
| diff.xed.structural.iced-nic-length | 21697 |
| diff.xed.structural.invalid-lock | 2224 |
| diff.xed.structural.reserved-encoding | 42534 |
| diff.xed.structural.unavailable | 14112 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 46 |
| diff.xed.xed-padlock-exact-selector | 1 |
| diff.xed.xed-rex2-udb | 30 |
| diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 14 |
| diff.yaxpeax.oracle-lacks-apx | 14456 |
| diff.yaxpeax.oracle-lacks-isa | 24 |
| diff.yaxpeax.prefix-before-vector-escape | 28 |
| diff.yaxpeax.structural.i64-opcode | 439657 |
| diff.yaxpeax.structural.iced-nic-length | 21716 |
| diff.yaxpeax.structural.invalid-lock | 2224 |
| diff.yaxpeax.structural.reserved-encoding | 41412 |
| diff.yaxpeax.structural.unavailable | 14129 |
| diff.yaxpeax.udb | 24992 |
| diff.yaxpeax.yaxpeax-only-accepts | 3 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 2808 |
| encode.identical | 4551619 |
| encode.ok | 4860381 |
| encode.refused-structural | 520263 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 155 |
| encode.roundtrip-equivalent | 4860381 |
| replay.exact | 5380799 |
| stream.bytes | 11572755 |
| stream.final-truncated | 7234439 |
| stream.instructions | 4145017 |
| stream.need-more | 23850186 |
| stream.nonfinal-early-error | 579897 |
| stream.nonfinal-exact | 12435051 |
| stream.sequences | 715623 |
| stream.splits | 12288378 |
| varcha.accepted | 5380799 |
| varcha.error.Invalid | 69584 |
| varcha.error.Operand | 35 |
| varcha.error.Truncated | 207426 |
| varcha.error.Unsupported | 72396 |
| varcha.unavailable | 520263 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 1 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 31928 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 3 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 2807 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 1 |
| xed.available.same | 4860574 |
| xed.identity.same | 4860574 |
| xed.operands.address-only-memory | 13 |
| xed.operands.agen-segment | 145 |
| xed.operands.equal | 4467115 |
| xed.operands.gpr32-ignored-w | 22 |
| xed.operands.is4-immediate | 1 |
| xed.operands.lsl-source-width | 6 |
| xed.operands.masked-store-destination | 35 |
| xed.operands.reserved-nop-fields | 342 |
| xed.operands.segment-source-width | 3741 |
| xed.operands.selector-register-width | 28 |
| xed.operands.string-accumulator | 149248 |
| xed.operands.string-io-port | 98960 |
| xed.operands.system-implicit-registers | 4 |
| xed.operands.ud-operand-width | 44 |
| xed.operands.x87-implicit-st0 | 115943 |
| xed.operands.xlat-table | 24927 |
| xed.profile.force-reserved-nop | 866 |
| xed.profile.no-sev-es | 1 |
