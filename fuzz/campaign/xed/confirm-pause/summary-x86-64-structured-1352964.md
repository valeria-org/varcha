# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x1352964 |
| threads | 2 |
| cases | 9563584 |
| wall seconds | 480.5 |
| worker CPU seconds | 741.9 |
| llvm-mc CPU seconds | 89.5 (4470 runs) |
| total CPU hours | 0.2309 |
| failures (unexplained) | 3 |
| distinct reproducers | 3 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.iced | 1 |
| FAIL.diff.llvm | 1 |
| FAIL.diff.yaxpeax | 1 |
| agree.iced | 8344394 |
| agree.llvm | 8082537 |
| agree.xed | 8873974 |
| agree.yaxpeax | 8242285 |
| asm.att.equivalent.address-size-without-memory-dropped | 4 |
| asm.att.equivalent.default-segment-dropped | 10245 |
| asm.att.equivalent.encoding-choice | 174 |
| asm.att.equivalent.ignored-segment-dropped | 12 |
| asm.att.equivalent.segment-without-memory-dropped | 33 |
| asm.att.equivalent.x87-st0-st0 | 15 |
| asm.att.equivalent.xchg-operand-order | 4887 |
| asm.att.rejected.bnd-prefix-keyword | 28890 |
| asm.att.rejected.llvm-imm32-requires-signed-spelling | 1 |
| asm.att.rejected.llvm-own-listing-also-fails | 16504 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 106 |
| asm.att.rejected.reservednop-mnemonic | 3 |
| asm.att.same-bytes | 922435 |
| asm.att.same-text | 1975439 |
| asm.att.text-differs.equivalent.xchg-operand-order | 503 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 3 |
| asm.att.text-differs.llvm-own-listing-also-fails | 947 |
| asm.att.text-differs.llvm-urdmsr-register-order | 31 |
| asm.intel.equivalent.address-size-without-memory-dropped | 616 |
| asm.intel.equivalent.default-segment-dropped | 10245 |
| asm.intel.equivalent.encoding-choice | 7754 |
| asm.intel.equivalent.ignored-segment-dropped | 1721 |
| asm.intel.equivalent.segment-without-memory-dropped | 4968 |
| asm.intel.equivalent.x87-st0-st0 | 50 |
| asm.intel.equivalent.xchg-operand-order | 4887 |
| asm.intel.rejected.bnd-prefix-keyword | 28890 |
| asm.intel.rejected.intel-far-keyword | 123 |
| asm.intel.rejected.llvm-imm32-requires-signed-spelling | 1 |
| asm.intel.rejected.llvm-own-listing-also-fails | 17420 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 106 |
| asm.intel.rejected.reservednop-mnemonic | 3 |
| asm.intel.same-bytes | 906867 |
| asm.intel.same-text | 1950230 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 503 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 17099 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 3 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 661 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 8054 |
| asm.intel.text-differs.llvm-urdmsr-register-order | 31 |
| cases.structured | 9563584 |
| construct.same-bytes | 3057507 |
| diff.iced.newer-than-oracles.ace | 3 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 6 |
| diff.iced.newer-than-oracles.avx10.3 | 664 |
| diff.iced.oracle-lacks-apx | 522821 |
| diff.iced.oracle-lacks-isa | 2741 |
| diff.iced.structural.i64-opcode | 100261 |
| diff.iced.structural.iced-nic-length | 352258 |
| diff.iced.structural.invalid-lock | 77702 |
| diff.iced.structural.reserved-encoding | 17263 |
| diff.iced.structural.unavailable | 139351 |
| diff.iced.udb | 6119 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 132052 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 1673 |
| diff.llvm.llvm-amd-rel16-branch | 4546 |
| diff.llvm.llvm-apx-evex-short-modrm | 46 |
| diff.llvm.llvm-apx-length.iced-base-form-agrees | 2 |
| diff.llvm.llvm-apx-sib-base101 | 544 |
| diff.llvm.llvm-exceeds-15-bytes | 46096 |
| diff.llvm.llvm-ignores-field.evex-aaa | 1112 |
| diff.llvm.llvm-ignores-field.evex-ll | 6067 |
| diff.llvm.llvm-ignores-field.evex-pp | 210 |
| diff.llvm.llvm-ignores-field.evex-r4 | 217 |
| diff.llvm.llvm-ignores-field.evex-u | 1292 |
| diff.llvm.llvm-ignores-field.evex-z | 151 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 78059 |
| diff.llvm.llvm-ignores-field.modrm-reg | 123 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 6270 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 1435 |
| diff.llvm.llvm-ignores-field.several | 11678 |
| diff.llvm.llvm-lacks-apx-evex-form | 26 |
| diff.llvm.llvm-lacks-rex2-form | 15984 |
| diff.llvm.llvm-only-accepts | 4923 |
| diff.llvm.llvm-prefix-token | 812486 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 4757 |
| diff.llvm.llvm-rejects-variant.sal-alias | 5670 |
| diff.llvm.llvm-rejects-variant.test-alias | 1770 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 149 |
| diff.llvm.llvm-rejects.iced-agrees | 42054 |
| diff.llvm.newer-than-oracles.ace | 3 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 6 |
| diff.llvm.newer-than-oracles.avx10.3 | 664 |
| diff.llvm.prefix-before-vector-escape | 23814 |
| diff.llvm.structural.i64-opcode | 100105 |
| diff.llvm.structural.iced-nic-length | 8279 |
| diff.llvm.structural.invalid-lock | 10604 |
| diff.llvm.structural.reserved-encoding | 14135 |
| diff.llvm.structural.unavailable | 137925 |
| diff.llvm.udb | 6119 |
| diff.xed.structural.i64-opcode | 100261 |
| diff.xed.structural.iced-nic-length | 352258 |
| diff.xed.structural.invalid-lock | 77702 |
| diff.xed.structural.reserved-encoding | 17260 |
| diff.xed.structural.unavailable | 138569 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 1550 |
| diff.xed.xed-ignores-prefix-on-rdpru | 5 |
| diff.xed.xed-lacks-withdrawn-amx | 7 |
| diff.xed.xed-lacks-zhaoxin-selector | 122 |
| diff.xed.xed-padlock-exact-selector | 299 |
| diff.xed.xed-rex2-udb | 1577 |
| diff.yaxpeax.newer-than-oracles.ace | 3 |
| diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly | 6 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 664 |
| diff.yaxpeax.oracle-lacks-apx | 522821 |
| diff.yaxpeax.oracle-lacks-isa | 4562 |
| diff.yaxpeax.prefix-before-vector-escape | 10523 |
| diff.yaxpeax.structural.i64-opcode | 100261 |
| diff.yaxpeax.structural.iced-nic-length | 353513 |
| diff.yaxpeax.structural.invalid-lock | 77702 |
| diff.yaxpeax.structural.reserved-encoding | 16771 |
| diff.yaxpeax.structural.unavailable | 139351 |
| diff.yaxpeax.udb | 6119 |
| diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix | 12 |
| diff.yaxpeax.yaxpeax-ignores-field.other | 1 |
| diff.yaxpeax.yaxpeax-only-accepts | 839 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 88150 |
| encode.identical | 1258345 |
| encode.ok | 3057507 |
| encode.refused-structural | 688447 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 303 |
| encode.roundtrip-equivalent | 3057507 |
| replay.exact | 3746257 |
| stream.bytes | 21776303 |
| stream.final-truncated | 14433761 |
| stream.instructions | 2486780 |
| stream.need-more | 46887852 |
| stream.nonfinal-early-error | 14567286 |
| stream.nonfinal-exact | 7460340 |
| stream.sequences | 1195523 |
| stream.splits | 22971826 |
| varcha.accepted | 3746257 |
| varcha.error.Invalid | 2796170 |
| varcha.error.Operand | 2998 |
| varcha.error.Truncated | 553713 |
| varcha.error.Unsupported | 2464446 |
| varcha.unavailable | 688447 |
| xed-vote.llvm.llvm-only-accepts.varcha | 4923 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 416 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 41638 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 839 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 87729 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 421 |
| xed.available.comx-reserved-ll | 1 |
| xed.available.reserved-bf16-sae | 2 |
| xed.available.same | 3059776 |
| xed.identity.rmpquery-amd-assignment | 4 |
| xed.identity.same | 3059775 |
| xed.operands.address-only-memory | 291 |
| xed.operands.agen-segment | 8962 |
| xed.operands.equal | 2851099 |
| xed.operands.gpr32-ignored-w | 2271 |
| xed.operands.is4-immediate | 150 |
| xed.operands.lsl-source-width | 672 |
| xed.operands.masked-store-destination | 1971 |
| xed.operands.reserved-nop-fields | 11890 |
| xed.operands.segment-source-width | 2010 |
| xed.operands.selector-register-width | 1389 |
| xed.operands.string-accumulator | 111034 |
| xed.operands.string-io-port | 28423 |
| xed.operands.system-implicit-registers | 147 |
| xed.operands.ud-operand-width | 3447 |
| xed.operands.x87-implicit-st0 | 28227 |
| xed.operands.xed-padlock-segment-operand | 5 |
| xed.operands.xed-register-block | 74 |
| xed.operands.xed-writemask-operand | 1 |
| xed.operands.xlat-table | 7716 |
| xed.profile.force-reserved-nop | 34376 |
| xed.profile.no-sev-es | 44 |

## Reproducers

- `diff.iced` [uwrmsr/len10/reject] bytes `262e66f345660f38f8c2` seed `0x2301eea80f82bf0`
- `diff.llvm` [uwrmsr/len10/reject] bytes `262e66f345660f38f8c2` seed `0x2301eea80f82bf0`
- `diff.yaxpeax` [uwrmsr/len10/reject] bytes `262e66f345660f38f8c2` seed `0x2301eea80f82bf0`
