# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x1352963 |
| threads | 2 |
| cases | 8906496 |
| wall seconds | 481.0 |
| worker CPU seconds | 704.7 |
| llvm-mc CPU seconds | 88.4 (4341 runs) |
| total CPU hours | 0.2203 |
| failures (unexplained) | 2 |
| distinct reproducers | 2 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.iced | 1 |
| FAIL.diff.yaxpeax | 1 |
| agree.iced | 7774792 |
| agree.llvm | 7529281 |
| agree.xed | 8267350 |
| agree.yaxpeax | 7679218 |
| asm.att.equivalent.address-size-without-memory-dropped | 3 |
| asm.att.equivalent.default-segment-dropped | 9458 |
| asm.att.equivalent.encoding-choice | 133 |
| asm.att.equivalent.ignored-segment-dropped | 7 |
| asm.att.equivalent.segment-without-memory-dropped | 35 |
| asm.att.equivalent.x87-st0-st0 | 9 |
| asm.att.equivalent.xchg-operand-order | 4670 |
| asm.att.rejected.bnd-prefix-keyword | 26944 |
| asm.att.rejected.llvm-imm32-requires-signed-spelling | 3 |
| asm.att.rejected.llvm-own-listing-also-fails | 15248 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 109 |
| asm.att.rejected.reservednop-mnemonic | 4 |
| asm.att.same-bytes | 860799 |
| asm.att.same-text | 1841216 |
| asm.att.text-differs.equivalent.branch-relaxation-f2-spelling | 2 |
| asm.att.text-differs.equivalent.xchg-operand-order | 461 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 2 |
| asm.att.text-differs.llvm-own-listing-also-fails | 894 |
| asm.att.text-differs.llvm-urdmsr-register-order | 36 |
| asm.intel.equivalent.address-size-without-memory-dropped | 528 |
| asm.intel.equivalent.default-segment-dropped | 9458 |
| asm.intel.equivalent.encoding-choice | 7071 |
| asm.intel.equivalent.ignored-segment-dropped | 1711 |
| asm.intel.equivalent.segment-without-memory-dropped | 4636 |
| asm.intel.equivalent.x87-st0-st0 | 45 |
| asm.intel.equivalent.xchg-operand-order | 4670 |
| asm.intel.rejected.bnd-prefix-keyword | 26944 |
| asm.intel.rejected.intel-far-keyword | 115 |
| asm.intel.rejected.llvm-imm32-requires-signed-spelling | 3 |
| asm.intel.rejected.llvm-own-listing-also-fails | 16039 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 109 |
| asm.intel.rejected.reservednop-mnemonic | 4 |
| asm.intel.same-bytes | 846298 |
| asm.intel.same-text | 1817713 |
| asm.intel.text-differs.equivalent.branch-relaxation-f2-spelling | 2 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 461 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 16122 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 2 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 664 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 7402 |
| asm.intel.text-differs.llvm-urdmsr-register-order | 36 |
| cases.structured | 8906496 |
| construct.same-bytes | 2850483 |
| diff.iced.newer-than-oracles.ace | 1 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 5 |
| diff.iced.newer-than-oracles.avx10.3 | 539 |
| diff.iced.oracle-lacks-apx | 486236 |
| diff.iced.oracle-lacks-isa | 2708 |
| diff.iced.structural.i64-opcode | 93630 |
| diff.iced.structural.iced-nic-length | 326623 |
| diff.iced.structural.invalid-lock | 71860 |
| diff.iced.structural.reserved-encoding | 15918 |
| diff.iced.structural.unavailable | 128418 |
| diff.iced.udb | 5765 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 123728 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 1678 |
| diff.llvm.llvm-amd-rel16-branch | 4379 |
| diff.llvm.llvm-apx-evex-short-modrm | 31 |
| diff.llvm.llvm-apx-length.iced-base-form-agrees | 2 |
| diff.llvm.llvm-apx-sib-base101 | 523 |
| diff.llvm.llvm-exceeds-15-bytes | 42639 |
| diff.llvm.llvm-ignores-field.evex-aaa | 909 |
| diff.llvm.llvm-ignores-field.evex-ll | 5656 |
| diff.llvm.llvm-ignores-field.evex-pp | 219 |
| diff.llvm.llvm-ignores-field.evex-r4 | 246 |
| diff.llvm.llvm-ignores-field.evex-u | 1159 |
| diff.llvm.llvm-ignores-field.evex-z | 134 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 72724 |
| diff.llvm.llvm-ignores-field.modrm-reg | 118 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 5954 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 1231 |
| diff.llvm.llvm-ignores-field.several | 10757 |
| diff.llvm.llvm-ignores-field.vex-w | 2 |
| diff.llvm.llvm-lacks-apx-evex-form | 22 |
| diff.llvm.llvm-lacks-rex2-form | 14798 |
| diff.llvm.llvm-length.iced-agrees | 1 |
| diff.llvm.llvm-only-accepts | 4456 |
| diff.llvm.llvm-only-accepts.xed-agrees | 3 |
| diff.llvm.llvm-prefix-token | 755303 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 4605 |
| diff.llvm.llvm-rejects-variant.sal-alias | 5183 |
| diff.llvm.llvm-rejects-variant.test-alias | 1663 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 148 |
| diff.llvm.llvm-rejects.iced-agrees | 38864 |
| diff.llvm.newer-than-oracles.ace | 1 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 5 |
| diff.llvm.newer-than-oracles.avx10.3 | 539 |
| diff.llvm.prefix-before-vector-escape | 22526 |
| diff.llvm.structural.i64-opcode | 93468 |
| diff.llvm.structural.iced-nic-length | 7888 |
| diff.llvm.structural.invalid-lock | 9767 |
| diff.llvm.structural.reserved-encoding | 13026 |
| diff.llvm.structural.unavailable | 127095 |
| diff.llvm.udb | 5765 |
| diff.xed.structural.i64-opcode | 93630 |
| diff.xed.structural.iced-nic-length | 326623 |
| diff.xed.structural.invalid-lock | 71860 |
| diff.xed.structural.reserved-encoding | 15917 |
| diff.xed.structural.unavailable | 127663 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 1533 |
| diff.xed.xed-ignores-prefix-on-rdpru | 5 |
| diff.xed.xed-lacks-withdrawn-amx | 8 |
| diff.xed.xed-lacks-zhaoxin-selector | 119 |
| diff.xed.xed-padlock-exact-selector | 262 |
| diff.xed.xed-rex2-udb | 1526 |
| diff.yaxpeax.newer-than-oracles.ace | 1 |
| diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly | 5 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 539 |
| diff.yaxpeax.oracle-lacks-apx | 486236 |
| diff.yaxpeax.oracle-lacks-isa | 4471 |
| diff.yaxpeax.prefix-before-vector-escape | 10052 |
| diff.yaxpeax.structural.i64-opcode | 93630 |
| diff.yaxpeax.structural.iced-nic-length | 327755 |
| diff.yaxpeax.structural.invalid-lock | 71860 |
| diff.yaxpeax.structural.reserved-encoding | 15467 |
| diff.yaxpeax.structural.unavailable | 128418 |
| diff.yaxpeax.udb | 5765 |
| diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix | 15 |
| diff.yaxpeax.yaxpeax-only-accepts | 824 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 82239 |
| encode.identical | 1173589 |
| encode.ok | 2850483 |
| encode.refused-structural | 637943 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 306 |
| encode.roundtrip-equivalent | 2850483 |
| replay.exact | 3488732 |
| stream.bytes | 20290976 |
| stream.final-truncated | 13438485 |
| stream.instructions | 2313888 |
| stream.need-more | 43659255 |
| stream.nonfinal-early-error | 13615809 |
| stream.nonfinal-exact | 6941664 |
| stream.sequences | 1114600 |
| stream.splits | 21405576 |
| varcha.accepted | 3488732 |
| varcha.error.Invalid | 2607729 |
| varcha.error.Operand | 2950 |
| varcha.error.Truncated | 514955 |
| varcha.error.Unsupported | 2292130 |
| varcha.unavailable | 637943 |
| xed-vote.llvm.llvm-length.iced-agrees.neither | 1 |
| xed-vote.llvm.llvm-only-accepts.varcha | 4456 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 379 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 38485 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 824 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 81859 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 380 |
| xed.available.reserved-bf16-sae | 1 |
| xed.available.same | 2852649 |
| xed.identity.rmpquery-amd-assignment | 2 |
| xed.identity.same | 2852648 |
| xed.operands.address-only-memory | 282 |
| xed.operands.agen-segment | 8382 |
| xed.operands.equal | 2658368 |
| xed.operands.gpr32-ignored-w | 2041 |
| xed.operands.is4-immediate | 125 |
| xed.operands.lsl-source-width | 638 |
| xed.operands.masked-store-destination | 1900 |
| xed.operands.reserved-nop-fields | 11229 |
| xed.operands.segment-source-width | 1848 |
| xed.operands.selector-register-width | 1343 |
| xed.operands.string-accumulator | 103310 |
| xed.operands.string-io-port | 26490 |
| xed.operands.system-implicit-registers | 160 |
| xed.operands.ud-operand-width | 3111 |
| xed.operands.x87-implicit-st0 | 25968 |
| xed.operands.xed-padlock-segment-operand | 1 |
| xed.operands.xed-register-block | 80 |
| xed.operands.xlat-table | 7374 |
| xed.profile.force-reserved-nop | 31977 |
| xed.profile.no-sev-es | 28 |

## Reproducers

- `diff.iced` [wrmsrns/len10/reject] bytes `36c4c77af6c200000000` seed `0xe1bda1fb7c0fe582`
- `diff.yaxpeax` [wrmsrns/len10/reject] bytes `36c4c77af6c200000000` seed `0xe1bda1fb7c0fe582`
