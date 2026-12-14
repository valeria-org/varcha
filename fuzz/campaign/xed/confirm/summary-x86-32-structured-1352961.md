# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | structured |
| campaign seed | 0x1352961 |
| threads | 2 |
| cases | 2101568 |
| wall seconds | 182.1 |
| worker CPU seconds | 200.3 |
| llvm-mc CPU seconds | 24.9 (830 runs) |
| total CPU hours | 0.0626 |
| failures (unexplained) | 1 |
| distinct reproducers | 1 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| FAIL.xed.operands | 1 |
| agree.iced | 1950654 |
| agree.llvm | 1816117 |
| agree.xed | 1950652 |
| asm.att.equivalent.default-segment-dropped | 2917 |
| asm.att.equivalent.encoding-choice | 11 |
| asm.att.equivalent.segment-without-memory-dropped | 9 |
| asm.att.equivalent.x87-st0-st0 | 1 |
| asm.att.equivalent.xchg-operand-order | 736 |
| asm.att.rejected.bnd-prefix-keyword | 6775 |
| asm.att.rejected.llvm-own-listing-also-fails | 3026 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 9 |
| asm.att.rejected.reservednop-mnemonic | 2 |
| asm.att.same-bytes | 438714 |
| asm.att.same-text | 343975 |
| asm.att.text-differs.equivalent.xchg-operand-order | 28 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 3382 |
| asm.att.text-differs.llvm-own-listing-also-fails | 1478 |
| asm.intel.equivalent.address-size-without-memory-dropped | 560 |
| asm.intel.equivalent.default-segment-dropped | 2917 |
| asm.intel.equivalent.encoding-choice | 6980 |
| asm.intel.equivalent.segment-without-memory-dropped | 4414 |
| asm.intel.equivalent.x87-st0-st0 | 3 |
| asm.intel.equivalent.xchg-operand-order | 736 |
| asm.intel.rejected.bnd-prefix-keyword | 6259 |
| asm.intel.rejected.intel-far-keyword | 1943 |
| asm.intel.rejected.llvm-own-listing-also-fails | 3937 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 9 |
| asm.intel.rejected.reservednop-mnemonic | 2 |
| asm.intel.same-bytes | 430006 |
| asm.intel.same-text | 339298 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 28 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 3382 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 589 |
| cases.structured | 2101568 |
| construct.same-bytes | 831549 |
| diff.iced.iced-dialect-option.cyrix | 5426 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 36 |
| diff.iced.oracle-lacks-isa | 131 |
| diff.iced.structural.iced-nic-length | 112550 |
| diff.iced.structural.invalid-lock | 3688 |
| diff.iced.structural.reserved-encoding | 2258 |
| diff.iced.structural.unavailable | 26824 |
| diff.llvm.llvm-exceeds-15-bytes | 7980 |
| diff.llvm.llvm-ignores-field.evex-b4 | 506 |
| diff.llvm.llvm-ignores-field.evex-ll | 339 |
| diff.llvm.llvm-ignores-field.evex-u | 202 |
| diff.llvm.llvm-ignores-field.evex-v4 | 1510 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 17602 |
| diff.llvm.llvm-ignores-field.modrm-reg | 31 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1598 |
| diff.llvm.llvm-ignores-field.several | 2139 |
| diff.llvm.llvm-ignores-field.vex-map | 75 |
| diff.llvm.llvm-length.iced-agrees | 321 |
| diff.llvm.llvm-only-accepts | 4909 |
| diff.llvm.llvm-prefix-token | 185458 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 1000 |
| diff.llvm.llvm-rejects-variant.sal-alias | 872 |
| diff.llvm.llvm-rejects-variant.test-alias | 288 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 13 |
| diff.llvm.llvm-rejects.iced-agrees | 18346 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 5426 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 36 |
| diff.llvm.prefix-before-vector-escape | 3558 |
| diff.llvm.structural.iced-nic-length | 3270 |
| diff.llvm.structural.invalid-lock | 1231 |
| diff.llvm.structural.reserved-encoding | 2016 |
| diff.llvm.structural.unavailable | 26724 |
| diff.xed.structural.iced-nic-length | 112550 |
| diff.xed.structural.invalid-lock | 3688 |
| diff.xed.structural.reserved-encoding | 2258 |
| diff.xed.structural.unavailable | 26822 |
| diff.xed.xed-ignores-prefix-on-rdpru | 1 |
| diff.xed.xed-lacks-invlpgb-a16 | 2 |
| diff.xed.xed-lacks-zhaoxin-selector | 49 |
| diff.xed.xed-padlock-exact-selector | 120 |
| diff.xed.xed-rejects.iced-dialect-option-agrees | 5426 |
| encode.identical | 578133 |
| encode.ok | 831549 |
| encode.refused-structural | 145961 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 20 |
| encode.roundtrip-equivalent | 831549 |
| replay.exact | 977530 |
| stream.bytes | 4931897 |
| stream.final-truncated | 3214722 |
| stream.instructions | 674438 |
| stream.need-more | 10432410 |
| stream.nonfinal-early-error | 3128211 |
| stream.nonfinal-exact | 2023314 |
| stream.sequences | 262748 |
| stream.splits | 5194645 |
| varcha.accepted | 977530 |
| varcha.error.Invalid | 446136 |
| varcha.error.Operand | 210 |
| varcha.error.Truncated | 108305 |
| varcha.error.Unsupported | 569387 |
| varcha.unavailable | 145961 |
| xed-vote.llvm.llvm-length.iced-agrees.neither | 42 |
| xed-vote.llvm.llvm-length.iced-agrees.varcha | 279 |
| xed-vote.llvm.llvm-only-accepts.varcha | 4909 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 168 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 18178 |
| xed-vote.llvm.llvm-rejects.iced-dialect-option-agrees.llvm | 5426 |
| xed.available.rmpquery-legacy-mode | 2 |
| xed.available.same | 826613 |
| xed.identity.rmpquery-amd-assignment | 2 |
| xed.identity.same | 826613 |
| xed.operands.address-only-memory | 85 |
| xed.operands.agen-segment | 3053 |
| xed.operands.equal | 784906 |
| xed.operands.is4-immediate | 25 |
| xed.operands.masked-store-destination | 573 |
| xed.operands.reserved-nop-fields | 3100 |
| xed.operands.segment-source-width | 298 |
| xed.operands.selector-register-width | 1434 |
| xed.operands.string-accumulator | 22543 |
| xed.operands.string-io-port | 4774 |
| xed.operands.system-implicit-registers | 40 |
| xed.operands.ud-operand-width | 230 |
| xed.operands.x87-implicit-st0 | 4278 |
| xed.operands.xed-padlock-segment-operand | 2 |
| xed.operands.xed-register-block | 6 |
| xed.operands.xed-register-outside-64-bit | 9 |
| xed.operands.xed-segment-operand | 15 |
| xed.operands.xlat-table | 1243 |
| xed.profile.force-reserved-nop | 8835 |
| xed.profile.no-sev-es | 15 |

## Reproducers

- `xed.operands` [VPMADCSWD_XMMdq_XMMdq_MEMdq_XMMdq/index] bytes `8fa800b63ca700` seed `0xa32483443dd22098`
