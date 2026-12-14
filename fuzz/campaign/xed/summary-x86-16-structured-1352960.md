# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | structured |
| campaign seed | 0x1352960 |
| threads | 2 |
| cases | 909184 |
| wall seconds | 493.0 |
| worker CPU seconds | 143.7 |
| llvm-mc CPU seconds | 134.0 (7029 runs) |
| total CPU hours | 0.0771 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 843567 |
| agree.llvm | 783549 |
| agree.xed | 843575 |
| asm.att.equivalent.address-size-without-memory-dropped | 3 |
| asm.att.equivalent.default-segment-dropped | 1304 |
| asm.att.equivalent.encoding-choice | 43 |
| asm.att.equivalent.segment-without-memory-dropped | 31 |
| asm.att.equivalent.xchg-operand-order | 310 |
| asm.att.rejected.bnd-prefix-keyword | 2420 |
| asm.att.rejected.llvm-own-listing-also-fails | 6601 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 139 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 777 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 657 |
| asm.att.rejected.reservednop-mnemonic | 1 |
| asm.att.same-bytes | 187372 |
| asm.att.same-text | 144577 |
| asm.att.text-differs.equivalent.xchg-operand-order | 8 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 690 |
| asm.att.text-differs.llvm-own-listing-also-fails | 76 |
| asm.intel.equivalent.address-size-without-memory-dropped | 153 |
| asm.intel.equivalent.default-segment-dropped | 1304 |
| asm.intel.equivalent.encoding-choice | 948 |
| asm.intel.equivalent.segment-without-memory-dropped | 2123 |
| asm.intel.equivalent.xchg-operand-order | 310 |
| asm.intel.rejected.bnd-prefix-keyword | 1988 |
| asm.intel.rejected.intel-far-keyword | 852 |
| asm.intel.rejected.llvm-own-listing-also-fails | 6783 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 128 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 774 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 657 |
| asm.intel.rejected.reservednop-mnemonic | 1 |
| asm.intel.same-bytes | 185286 |
| asm.intel.same-text | 140725 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 8 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 11 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 690 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 1103 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 1165 |
| cases.structured | 909184 |
| construct.same-bytes | 359267 |
| diff.iced.iced-dialect-option.cyrix | 2338 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 16 |
| diff.iced.oracle-lacks-isa | 65 |
| diff.iced.structural.iced-nic-length | 48935 |
| diff.iced.structural.invalid-lock | 1625 |
| diff.iced.structural.reserved-encoding | 964 |
| diff.iced.structural.unavailable | 11673 |
| diff.llvm.llvm-exceeds-15-bytes | 3616 |
| diff.llvm.llvm-ignores-field.evex-b4 | 198 |
| diff.llvm.llvm-ignores-field.evex-ll | 152 |
| diff.llvm.llvm-ignores-field.evex-u | 79 |
| diff.llvm.llvm-ignores-field.evex-v4 | 628 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 7770 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 683 |
| diff.llvm.llvm-ignores-field.several | 941 |
| diff.llvm.llvm-ignores-field.vex-map | 39 |
| diff.llvm.llvm-length.iced-agrees | 10 |
| diff.llvm.llvm-only-accepts | 2223 |
| diff.llvm.llvm-prefix-token | 80791 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 7 |
| diff.llvm.llvm-rejects-variant.sal-alias | 370 |
| diff.llvm.llvm-rejects-variant.test-alias | 113 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 4 |
| diff.llvm.llvm-rejects.iced-agrees | 9718 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 2338 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 16 |
| diff.llvm.prefix-before-vector-escape | 1571 |
| diff.llvm.structural.iced-nic-length | 1377 |
| diff.llvm.structural.invalid-lock | 507 |
| diff.llvm.structural.reserved-encoding | 866 |
| diff.llvm.structural.unavailable | 11617 |
| diff.xed.structural.iced-nic-length | 48935 |
| diff.xed.structural.invalid-lock | 1625 |
| diff.xed.structural.reserved-encoding | 964 |
| diff.xed.structural.unavailable | 11672 |
| diff.xed.xed-ignores-prefix-on-rdpru | 1 |
| diff.xed.xed-lacks-invlpgb-a16 | 1 |
| diff.xed.xed-lacks-zhaoxin-selector | 26 |
| diff.xed.xed-padlock-exact-selector | 47 |
| diff.xed.xed-rejects.iced-dialect-option-agrees | 2338 |
| encode.identical | 250272 |
| encode.ok | 359267 |
| encode.refused-structural | 63455 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 7 |
| encode.roundtrip-equivalent | 359267 |
| replay.exact | 422729 |
| stream.bytes | 2031937 |
| stream.final-truncated | 1288595 |
| stream.instructions | 291498 |
| stream.need-more | 4206939 |
| stream.nonfinal-early-error | 1355532 |
| stream.nonfinal-exact | 874494 |
| stream.sequences | 113718 |
| stream.splits | 2145655 |
| varcha.accepted | 422729 |
| varcha.error.Invalid | 192997 |
| varcha.error.Operand | 87 |
| varcha.error.Truncated | 46932 |
| varcha.error.Unsupported | 246439 |
| varcha.unavailable | 63455 |
| xed-vote.llvm.llvm-length.iced-agrees.neither | 2 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 8 |
| xed-vote.llvm.llvm-only-accepts.varcha | 2223 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 73 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 9645 |
| xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm | 2338 |
| xed.available.rmpquery-legacy-mode | 1 |
| xed.available.same | 357120 |
| xed.identity.rmpquery-amd-assignment | 1 |
| xed.identity.same | 357120 |
| xed.operands.address-only-memory | 41 |
| xed.operands.agen-segment | 1314 |
| xed.operands.equal | 339093 |
| xed.operands.is4-immediate | 7 |
| xed.operands.masked-store-destination | 198 |
| xed.operands.reserved-nop-fields | 1287 |
| xed.operands.segment-source-width | 19 |
| xed.operands.selector-register-width | 62 |
| xed.operands.string-accumulator | 9768 |
| xed.operands.string-io-port | 2021 |
| xed.operands.system-implicit-registers | 13 |
| xed.operands.ud-operand-width | 980 |
| xed.operands.x87-implicit-st0 | 1783 |
| xed.operands.xed-padlock-segment-operand | 1 |
| xed.operands.xed-register-block | 3 |
| xed.operands.xed-segment-operand | 6 |
| xed.operands.xlat-table | 525 |
| xed.profile.force-reserved-nop | 3786 |
| xed.profile.no-sev-es | 7 |
