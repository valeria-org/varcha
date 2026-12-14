# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x1352962 |
| threads | 2 |
| cases | 2085312 |
| wall seconds | 184.6 |
| worker CPU seconds | 173.4 |
| llvm-mc CPU seconds | 24.6 (859 runs) |
| total CPU hours | 0.0550 |
| failures (unexplained) | 30 |
| distinct reproducers | 10 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.xed | 30 |
| agree.iced | 1820251 |
| agree.llvm | 1761457 |
| agree.xed | 1935488 |
| agree.yaxpeax | 1797656 |
| asm.att.equivalent.address-size-without-memory-dropped | 1 |
| asm.att.equivalent.default-segment-dropped | 2132 |
| asm.att.equivalent.encoding-choice | 40 |
| asm.att.equivalent.ignored-segment-dropped | 1 |
| asm.att.equivalent.segment-without-memory-dropped | 11 |
| asm.att.equivalent.x87-st0-st0 | 3 |
| asm.att.equivalent.xchg-operand-order | 1086 |
| asm.att.rejected.bnd-prefix-keyword | 6166 |
| asm.att.rejected.llvm-own-listing-also-fails | 3556 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 16 |
| asm.att.rejected.reservednop-mnemonic | 1 |
| asm.att.same-bytes | 201234 |
| asm.att.same-text | 430277 |
| asm.att.text-differs.equivalent.xchg-operand-order | 115 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.att.text-differs.llvm-own-listing-also-fails | 210 |
| asm.att.text-differs.llvm-urdmsr-register-order | 8 |
| asm.intel.equivalent.address-size-without-memory-dropped | 141 |
| asm.intel.equivalent.default-segment-dropped | 2132 |
| asm.intel.equivalent.encoding-choice | 1624 |
| asm.intel.equivalent.ignored-segment-dropped | 388 |
| asm.intel.equivalent.segment-without-memory-dropped | 1088 |
| asm.intel.equivalent.x87-st0-st0 | 10 |
| asm.intel.equivalent.xchg-operand-order | 1086 |
| asm.intel.rejected.bnd-prefix-keyword | 6166 |
| asm.intel.rejected.intel-far-keyword | 23 |
| asm.intel.rejected.llvm-own-listing-also-fails | 3760 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 16 |
| asm.intel.rejected.reservednop-mnemonic | 1 |
| asm.intel.same-bytes | 197849 |
| asm.intel.same-text | 424799 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 115 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 3755 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 154 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 1742 |
| asm.intel.text-differs.llvm-urdmsr-register-order | 8 |
| cases.structured | 2085312 |
| construct.same-bytes | 665987 |
| diff.iced.newer-than-oracles.ace | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 124 |
| diff.iced.oracle-lacks-apx | 113830 |
| diff.iced.oracle-lacks-isa | 629 |
| diff.iced.structural.i64-opcode | 21618 |
| diff.iced.structural.iced-nic-length | 76568 |
| diff.iced.structural.invalid-lock | 16869 |
| diff.iced.structural.reserved-encoding | 3687 |
| diff.iced.structural.unavailable | 30396 |
| diff.iced.udb | 1339 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 28836 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 398 |
| diff.llvm.llvm-amd-rel16-branch | 1041 |
| diff.llvm.llvm-apx-evex-short-modrm | 9 |
| diff.llvm.llvm-apx-length.iced-base-form-agrees | 1 |
| diff.llvm.llvm-apx-sib-base101 | 120 |
| diff.llvm.llvm-exceeds-15-bytes | 10144 |
| diff.llvm.llvm-ignores-field.evex-aaa | 222 |
| diff.llvm.llvm-ignores-field.evex-ll | 1304 |
| diff.llvm.llvm-ignores-field.evex-pp | 63 |
| diff.llvm.llvm-ignores-field.evex-r4 | 64 |
| diff.llvm.llvm-ignores-field.evex-u | 276 |
| diff.llvm.llvm-ignores-field.evex-z | 46 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 17363 |
| diff.llvm.llvm-ignores-field.modrm-reg | 17 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1353 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 297 |
| diff.llvm.llvm-ignores-field.several | 2548 |
| diff.llvm.llvm-ignores-field.vex-w | 1 |
| diff.llvm.llvm-lacks-apx-evex-form | 9 |
| diff.llvm.llvm-lacks-rex2-form | 3435 |
| diff.llvm.llvm-length.iced-agrees | 1 |
| diff.llvm.llvm-only-accepts | 1100 |
| diff.llvm.llvm-prefix-token | 177636 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 1036 |
| diff.llvm.llvm-rejects-variant.sal-alias | 1240 |
| diff.llvm.llvm-rejects-variant.test-alias | 373 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 36 |
| diff.llvm.llvm-rejects.iced-agrees | 9214 |
| diff.llvm.newer-than-oracles.ace | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 124 |
| diff.llvm.prefix-before-vector-escape | 5390 |
| diff.llvm.structural.i64-opcode | 21581 |
| diff.llvm.structural.iced-nic-length | 1794 |
| diff.llvm.structural.invalid-lock | 2305 |
| diff.llvm.structural.reserved-encoding | 3017 |
| diff.llvm.structural.unavailable | 30121 |
| diff.llvm.udb | 1339 |
| diff.xed.structural.i64-opcode | 21618 |
| diff.xed.structural.iced-nic-length | 76568 |
| diff.xed.structural.invalid-lock | 16869 |
| diff.xed.structural.reserved-encoding | 3687 |
| diff.xed.structural.unavailable | 30223 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 372 |
| diff.xed.xed-ignores-prefix-on-rdpru | 1 |
| diff.xed.xed-lacks-withdrawn-amx | 3 |
| diff.xed.xed-lacks-zhaoxin-selector | 28 |
| diff.xed.xed-padlock-exact-selector | 71 |
| diff.xed.xed-rex2-udb | 354 |
| diff.yaxpeax.newer-than-oracles.ace | 1 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 124 |
| diff.yaxpeax.oracle-lacks-apx | 113830 |
| diff.yaxpeax.oracle-lacks-isa | 1084 |
| diff.yaxpeax.prefix-before-vector-escape | 2425 |
| diff.yaxpeax.structural.i64-opcode | 21618 |
| diff.yaxpeax.structural.iced-nic-length | 76848 |
| diff.yaxpeax.structural.invalid-lock | 16869 |
| diff.yaxpeax.structural.reserved-encoding | 3582 |
| diff.yaxpeax.structural.unavailable | 30396 |
| diff.yaxpeax.udb | 1339 |
| diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix | 2 |
| diff.yaxpeax.yaxpeax-only-accepts | 188 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 19350 |
| encode.identical | 274384 |
| encode.ok | 665987 |
| encode.refused-structural | 149480 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 63 |
| encode.roundtrip-equivalent | 665987 |
| replay.exact | 815530 |
| stream.bytes | 4735758 |
| stream.final-truncated | 3134593 |
| stream.instructions | 539731 |
| stream.need-more | 10184364 |
| stream.nonfinal-early-error | 3184302 |
| stream.nonfinal-exact | 1619193 |
| stream.sequences | 260195 |
| stream.splits | 4995953 |
| varcha.accepted | 815530 |
| varcha.error.Invalid | 610896 |
| varcha.error.Operand | 680 |
| varcha.error.Truncated | 120742 |
| varcha.error.Unsupported | 537464 |
| varcha.unavailable | 149480 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 1 |
| xed-vote.llvm.llvm-only-accepts.varcha | 1100 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 99 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 9115 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 188 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 19251 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 99 |
| xed.available.same | 666463 |
| xed.identity.rmpquery-amd-assignment | 1 |
| xed.identity.same | 666462 |
| xed.operands.address-only-memory | 62 |
| xed.operands.agen-segment | 1987 |
| xed.operands.equal | 621067 |
| xed.operands.gpr32-ignored-w | 503 |
| xed.operands.is4-immediate | 33 |
| xed.operands.lsl-source-width | 162 |
| xed.operands.masked-store-destination | 456 |
| xed.operands.reserved-nop-fields | 2662 |
| xed.operands.segment-source-width | 458 |
| xed.operands.selector-register-width | 295 |
| xed.operands.string-accumulator | 24282 |
| xed.operands.string-io-port | 6139 |
| xed.operands.system-implicit-registers | 42 |
| xed.operands.ud-operand-width | 716 |
| xed.operands.x87-implicit-st0 | 5872 |
| xed.operands.xed-padlock-segment-operand | 1 |
| xed.operands.xed-register-block | 14 |
| xed.operands.xed-writemask-operand | 3 |
| xed.operands.xlat-table | 1709 |
| xed.profile.force-reserved-nop | 7533 |
| xed.profile.no-sev-es | 5 |

## Reproducers

- `diff.xed` [Some(Unsupported)/reject/len5] bytes `f3f3d50090` seed `0x817ca4e751d1751b`
- `diff.xed` [Some(Unsupported)/reject/len14] bytes `262636673667f367363636d50090` seed `0xa6a33625c3502218`
- `diff.xed` [Some(Unsupported)/reject/len4] bytes `f3d50090` seed `0x3b5587923f370aa2`
- `diff.xed` [Some(Unsupported)/reject/len12] bytes `6464673ef32ef264f3d50090` seed `0x9bf1fc2256d782da`
- `diff.xed` [Some(Unsupported)/reject/len13] bytes `6766f3f33e652667f326d50090` seed `0xc1fb7453c534864c`
- `diff.xed` [Some(Unsupported)/reject/len11] bytes `f336363e66663636d50090` seed `0xa89503af68a62d81`
- `diff.xed` [Some(Unsupported)/reject/len8] bytes `f367f36465d50090` seed `0x633257bc49f0f320`
- `diff.xed` [Some(Unsupported)/reject/len6] bytes `f2f336d50090` seed `0x86739af79222794c`
- `diff.xed` [Some(Unsupported)/reject/len7] bytes `3ef366f3d50090` seed `0x50516c77d6fe1747`
- `diff.xed` [Some(Unsupported)/reject/len9] bytes `656736f36536d50090` seed `0x9d2aabc1b7049e0d`
