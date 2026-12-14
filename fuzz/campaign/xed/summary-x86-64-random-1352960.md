# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | random |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 4001024 |
| wall seconds | 601.7 |
| worker CPU seconds | 545.2 |
| llvm-mc CPU seconds | 98.3 (3333 runs) |
| total CPU hours | 0.1788 |
| failures (unexplained) | 1 |
| distinct reproducers | 1 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.xed | 1 |
| agree.iced | 3610841 |
| agree.llvm | 3574033 |
| agree.xed | 3638584 |
| agree.yaxpeax | 3609502 |
| asm.att.equivalent.default-segment-dropped | 607 |
| asm.att.equivalent.encoding-choice | 126 |
| asm.att.equivalent.segment-without-memory-dropped | 3 |
| asm.att.equivalent.x87-st0-st0 | 1 |
| asm.att.equivalent.xchg-operand-order | 7073 |
| asm.att.rejected.bnd-prefix-keyword | 1467 |
| asm.att.rejected.llvm-own-listing-also-fails | 16096 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 30 |
| asm.att.same-bytes | 2961140 |
| asm.att.same-text | 348329 |
| asm.att.text-differs.equivalent.xchg-operand-order | 3 |
| asm.att.text-differs.llvm-own-listing-also-fails | 338 |
| asm.intel.equivalent.address-size-without-memory-dropped | 2 |
| asm.intel.equivalent.default-segment-dropped | 607 |
| asm.intel.equivalent.encoding-choice | 781 |
| asm.intel.equivalent.ignored-segment-dropped | 3 |
| asm.intel.equivalent.segment-without-memory-dropped | 24 |
| asm.intel.equivalent.x87-st0-st0 | 1 |
| asm.intel.equivalent.xchg-operand-order | 7073 |
| asm.intel.rejected.bnd-prefix-keyword | 1467 |
| asm.intel.rejected.intel-far-keyword | 45 |
| asm.intel.rejected.llvm-own-listing-also-fails | 19071 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 30 |
| asm.intel.same-bytes | 2900393 |
| asm.intel.same-text | 344672 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 3 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 60488 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 110 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 443 |
| cases.random | 4001024 |
| construct.same-bytes | 3394116 |
| diff.iced.newer-than-oracles.avx10.3 | 4 |
| diff.iced.oracle-lacks-apx | 10365 |
| diff.iced.oracle-lacks-isa | 10 |
| diff.iced.structural.i64-opcode | 305752 |
| diff.iced.structural.iced-nic-length | 15547 |
| diff.iced.structural.invalid-lock | 1543 |
| diff.iced.structural.reserved-encoding | 29364 |
| diff.iced.structural.unavailable | 10180 |
| diff.iced.udb | 17418 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 2584 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 30 |
| diff.llvm.llvm-amd-rel16-branch | 65 |
| diff.llvm.llvm-apx-evex-short-modrm | 1 |
| diff.llvm.llvm-apx-sib-base101 | 14 |
| diff.llvm.llvm-ignores-field.evex-aaa | 7 |
| diff.llvm.llvm-ignores-field.evex-ll | 37 |
| diff.llvm.llvm-ignores-field.evex-pp | 1 |
| diff.llvm.llvm-ignores-field.evex-r4 | 2 |
| diff.llvm.llvm-ignores-field.evex-u | 14 |
| diff.llvm.llvm-ignores-field.evex-z | 1 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 67 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 15 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 645 |
| diff.llvm.llvm-ignores-field.several | 76 |
| diff.llvm.llvm-lacks-apx-evex-form | 1 |
| diff.llvm.llvm-lacks-rex2-form | 312 |
| diff.llvm.llvm-only-accepts | 3 |
| diff.llvm.llvm-prefix-token | 21345 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 2 |
| diff.llvm.llvm-rejects-variant.sal-alias | 12193 |
| diff.llvm.llvm-rejects-variant.test-alias | 3962 |
| diff.llvm.llvm-rejects.iced-agrees | 22706 |
| diff.llvm.newer-than-oracles.avx10.3 | 4 |
| diff.llvm.prefix-before-vector-escape | 158 |
| diff.llvm.structural.i64-opcode | 305714 |
| diff.llvm.structural.iced-nic-length | 81 |
| diff.llvm.structural.invalid-lock | 153 |
| diff.llvm.structural.reserved-encoding | 29211 |
| diff.llvm.structural.unavailable | 10169 |
| diff.llvm.udb | 17418 |
| diff.xed.structural.i64-opcode | 305752 |
| diff.xed.structural.iced-nic-length | 15547 |
| diff.xed.structural.invalid-lock | 1543 |
| diff.xed.structural.reserved-encoding | 29364 |
| diff.xed.structural.unavailable | 10172 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 28 |
| diff.xed.xed-padlock-exact-selector | 2 |
| diff.xed.xed-rex2-udb | 31 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 4 |
| diff.yaxpeax.oracle-lacks-apx | 10365 |
| diff.yaxpeax.oracle-lacks-isa | 24 |
| diff.yaxpeax.prefix-before-vector-escape | 13 |
| diff.yaxpeax.structural.i64-opcode | 305752 |
| diff.yaxpeax.structural.iced-nic-length | 15564 |
| diff.yaxpeax.structural.invalid-lock | 1543 |
| diff.yaxpeax.structural.reserved-encoding | 28612 |
| diff.yaxpeax.structural.unavailable | 10180 |
| diff.yaxpeax.udb | 17418 |
| diff.yaxpeax.yaxpeax-only-accepts | 1 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 2046 |
| encode.identical | 3178590 |
| encode.ok | 3394116 |
| encode.refused-structural | 362405 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 90 |
| encode.roundtrip-equivalent | 3394116 |
| replay.exact | 3756611 |
| stream.bytes | 8067545 |
| stream.final-truncated | 5042655 |
| stream.instructions | 2890873 |
| stream.need-more | 16626924 |
| stream.nonfinal-early-error | 402051 |
| stream.nonfinal-exact | 8672619 |
| stream.sequences | 499653 |
| stream.splits | 8567198 |
| varcha.accepted | 3756611 |
| varcha.error.Invalid | 48654 |
| varcha.error.Operand | 29 |
| varcha.error.Truncated | 145319 |
| varcha.error.Unsupported | 50411 |
| varcha.unavailable | 362405 |
| xed-vote.llvm.llvm-only-accepts.varcha | 3 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 2 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 22704 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 1 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 2044 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 2 |
| xed.available.same | 3394231 |
| xed.identity.same | 3394231 |
| xed.operands.address-only-memory | 5 |
| xed.operands.agen-segment | 102 |
| xed.operands.equal | 3118552 |
| xed.operands.gpr32-ignored-w | 20 |
| xed.operands.is4-immediate | 2 |
| xed.operands.lsl-source-width | 10 |
| xed.operands.masked-store-destination | 18 |
| xed.operands.reserved-nop-fields | 266 |
| xed.operands.segment-source-width | 2679 |
| xed.operands.selector-register-width | 10 |
| xed.operands.string-accumulator | 104124 |
| xed.operands.string-io-port | 69552 |
| xed.operands.system-implicit-registers | 2 |
| xed.operands.ud-operand-width | 36 |
| xed.operands.x87-implicit-st0 | 81593 |
| xed.operands.xed-register-block | 1 |
| xed.operands.xlat-table | 17259 |
| xed.profile.force-reserved-nop | 594 |

## Reproducers

- `diff.xed` [Some(Unsupported)/reject/len4] bytes `f3d50090` seed `0x927a26537db7b7ea`
