# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 6508992 |
| wall seconds | 603.8 |
| worker CPU seconds | 570.1 |
| llvm-mc CPU seconds | 77.0 (2712 runs) |
| total CPU hours | 0.1798 |
| failures (unexplained) | 97 |
| distinct reproducers | 10 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.xed | 97 |
| agree.iced | 5682396 |
| agree.llvm | 5502323 |
| agree.xed | 6041530 |
| agree.yaxpeax | 5613150 |
| asm.att.equivalent.address-size-without-memory-dropped | 3 |
| asm.att.equivalent.default-segment-dropped | 7010 |
| asm.att.equivalent.encoding-choice | 102 |
| asm.att.equivalent.ignored-segment-dropped | 5 |
| asm.att.equivalent.segment-without-memory-dropped | 25 |
| asm.att.equivalent.x87-st0-st0 | 12 |
| asm.att.equivalent.xchg-operand-order | 3296 |
| asm.att.rejected.bnd-prefix-keyword | 19488 |
| asm.att.rejected.llvm-imm32-requires-signed-spelling | 1 |
| asm.att.rejected.llvm-own-listing-also-fails | 11114 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 55 |
| asm.att.rejected.reservednop-mnemonic | 3 |
| asm.att.same-bytes | 628743 |
| asm.att.same-text | 1343950 |
| asm.att.text-differs.equivalent.xchg-operand-order | 353 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.att.text-differs.llvm-own-listing-also-fails | 583 |
| asm.att.text-differs.llvm-urdmsr-register-order | 26 |
| asm.intel.equivalent.address-size-without-memory-dropped | 421 |
| asm.intel.equivalent.default-segment-dropped | 7010 |
| asm.intel.equivalent.encoding-choice | 5246 |
| asm.intel.equivalent.ignored-segment-dropped | 1164 |
| asm.intel.equivalent.segment-without-memory-dropped | 3442 |
| asm.intel.equivalent.x87-st0-st0 | 35 |
| asm.intel.equivalent.xchg-operand-order | 3296 |
| asm.intel.rejected.bnd-prefix-keyword | 19488 |
| asm.intel.rejected.intel-far-keyword | 90 |
| asm.intel.rejected.llvm-imm32-requires-signed-spelling | 1 |
| asm.intel.rejected.llvm-own-listing-also-fails | 11680 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 55 |
| asm.intel.rejected.reservednop-mnemonic | 3 |
| asm.intel.same-bytes | 618110 |
| asm.intel.same-text | 1326854 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 353 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 11620 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 479 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 5396 |
| asm.intel.text-differs.llvm-urdmsr-register-order | 26 |
| cases.structured | 6508992 |
| construct.same-bytes | 2080778 |
| diff.iced.newer-than-oracles.ace | 2 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 398 |
| diff.iced.oracle-lacks-apx | 354538 |
| diff.iced.oracle-lacks-isa | 1915 |
| diff.iced.structural.i64-opcode | 67776 |
| diff.iced.structural.iced-nic-length | 239279 |
| diff.iced.structural.invalid-lock | 52266 |
| diff.iced.structural.reserved-encoding | 11693 |
| diff.iced.structural.unavailable | 94453 |
| diff.iced.udb | 4275 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 90317 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 1157 |
| diff.llvm.llvm-amd-rel16-branch | 3214 |
| diff.llvm.llvm-apx-evex-short-modrm | 21 |
| diff.llvm.llvm-apx-length.iced-base-form-agrees | 3 |
| diff.llvm.llvm-apx-sib-base101 | 363 |
| diff.llvm.llvm-exceeds-15-bytes | 31299 |
| diff.llvm.llvm-ignores-field.evex-aaa | 712 |
| diff.llvm.llvm-ignores-field.evex-ll | 4030 |
| diff.llvm.llvm-ignores-field.evex-pp | 132 |
| diff.llvm.llvm-ignores-field.evex-r4 | 148 |
| diff.llvm.llvm-ignores-field.evex-u | 881 |
| diff.llvm.llvm-ignores-field.evex-z | 91 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 52900 |
| diff.llvm.llvm-ignores-field.modrm-reg | 67 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 4203 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 887 |
| diff.llvm.llvm-ignores-field.several | 7913 |
| diff.llvm.llvm-lacks-apx-evex-form | 20 |
| diff.llvm.llvm-lacks-rex2-form | 10901 |
| diff.llvm.llvm-only-accepts | 3303 |
| diff.llvm.llvm-prefix-token | 552833 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 3264 |
| diff.llvm.llvm-rejects-variant.sal-alias | 3816 |
| diff.llvm.llvm-rejects-variant.test-alias | 1255 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 109 |
| diff.llvm.llvm-rejects-variant.x4-without-index | 1 |
| diff.llvm.llvm-rejects.iced-agrees | 28271 |
| diff.llvm.newer-than-oracles.ace | 2 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 398 |
| diff.llvm.prefix-before-vector-escape | 16250 |
| diff.llvm.structural.i64-opcode | 67665 |
| diff.llvm.structural.iced-nic-length | 5800 |
| diff.llvm.structural.invalid-lock | 7040 |
| diff.llvm.structural.reserved-encoding | 9661 |
| diff.llvm.structural.unavailable | 93466 |
| diff.llvm.udb | 4275 |
| diff.xed.structural.i64-opcode | 67776 |
| diff.xed.structural.iced-nic-length | 239279 |
| diff.xed.structural.invalid-lock | 52266 |
| diff.xed.structural.reserved-encoding | 11692 |
| diff.xed.structural.unavailable | 93889 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 1063 |
| diff.xed.xed-ignores-prefix-on-rdpru | 5 |
| diff.xed.xed-lacks-withdrawn-amx | 5 |
| diff.xed.xed-lacks-zhaoxin-selector | 94 |
| diff.xed.xed-padlock-exact-selector | 198 |
| diff.xed.xed-rex2-udb | 1098 |
| diff.yaxpeax.newer-than-oracles.ace | 2 |
| diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 398 |
| diff.yaxpeax.oracle-lacks-apx | 354538 |
| diff.yaxpeax.oracle-lacks-isa | 3222 |
| diff.yaxpeax.prefix-before-vector-escape | 7163 |
| diff.yaxpeax.structural.i64-opcode | 67776 |
| diff.yaxpeax.structural.iced-nic-length | 240156 |
| diff.yaxpeax.structural.invalid-lock | 52266 |
| diff.yaxpeax.structural.reserved-encoding | 11336 |
| diff.yaxpeax.structural.unavailable | 94453 |
| diff.yaxpeax.udb | 4275 |
| diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix | 10 |
| diff.yaxpeax.yaxpeax-only-accepts | 553 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 59693 |
| encode.identical | 857944 |
| encode.ok | 2080778 |
| encode.refused-structural | 466582 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 195 |
| encode.roundtrip-equivalent | 2080778 |
| replay.exact | 2547555 |
| stream.bytes | 14856128 |
| stream.final-truncated | 9840640 |
| stream.instructions | 1694104 |
| stream.need-more | 31966800 |
| stream.nonfinal-early-error | 9964152 |
| stream.nonfinal-exact | 5082312 |
| stream.sequences | 814960 |
| stream.splits | 15671088 |
| varcha.accepted | 2547555 |
| varcha.error.Invalid | 1903431 |
| varcha.error.Operand | 2097 |
| varcha.error.Truncated | 377414 |
| varcha.error.Unsupported | 1678495 |
| varcha.unavailable | 466582 |
| xed-vote.llvm.llvm-only-accepts.varcha | 3303 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 286 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 27985 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 553 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 59404 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 289 |
| xed.available.comx-reserved-ll | 1 |
| xed.available.same | 2082355 |
| xed.identity.rmpquery-amd-assignment | 2 |
| xed.identity.same | 2082354 |
| xed.operands.address-only-memory | 204 |
| xed.operands.agen-segment | 6243 |
| xed.operands.equal | 1940963 |
| xed.operands.gpr32-ignored-w | 1534 |
| xed.operands.is4-immediate | 88 |
| xed.operands.lsl-source-width | 456 |
| xed.operands.masked-store-destination | 1437 |
| xed.operands.reserved-nop-fields | 7951 |
| xed.operands.segment-source-width | 1310 |
| xed.operands.selector-register-width | 1023 |
| xed.operands.string-accumulator | 75191 |
| xed.operands.string-io-port | 19407 |
| xed.operands.system-implicit-registers | 138 |
| xed.operands.ud-operand-width | 2253 |
| xed.operands.x87-implicit-st0 | 18922 |
| xed.operands.xed-register-block | 42 |
| xed.operands.xed-writemask-operand | 2 |
| xed.operands.xlat-table | 5192 |
| xed.profile.force-reserved-nop | 23211 |
| xed.profile.no-sev-es | 24 |

## Reproducers

- `diff.xed` [Some(Unsupported)/reject/len4] bytes `f3d50090` seed `0xe5e082de1f6d2ed7`
- `diff.xed` [Some(Unsupported)/reject/len5] bytes `f3f3d50090` seed `0xf1515f0cbeab065f`
- `diff.xed` [Some(Unsupported)/reject/len7] bytes `f3653e3ed50090` seed `0x42a5b7fed0d525f9`
- `diff.xed` [Some(Unsupported)/reject/len12] bytes `3ef33e663ef3673e2ed50090` seed `0x8a7c48a4e0e3b06e`
- `diff.xed` [Some(Unsupported)/reject/len10] bytes `2626f32626663ed50090` seed `0xf58dd07eca75546d`
- `diff.xed` [Some(Unsupported)/reject/len6] bytes `f3f3f3d50090` seed `0x4744bf1ad43ce8d7`
- `diff.xed` [Some(Unsupported)/reject/len8] bytes `f2f3262666d50090` seed `0x8ad5960effbf742e`
- `diff.xed` [Some(Unsupported)/reject/len13] bytes `6664666664f3652e362ed50090` seed `0x574930c6eb713edb`
- `diff.xed` [Some(Unsupported)/reject/len11] bytes `f365656567f22ef3d50090` seed `0x8e19eccbe1bec55f`
- `diff.xed` [Some(Unsupported)/reject/len14] bytes `f2f2f2f2f266f3f264f32ed50090` seed `0xdb57b8839105d41c`
