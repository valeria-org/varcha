# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 4118592 |
| wall seconds | 1369.7 |
| worker CPU seconds | 312.7 |
| llvm-mc CPU seconds | 50.9 (1965 runs) |
| total CPU hours | 0.1010 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 3593483 |
| agree.llvm | 3480331 |
| agree.yaxpeax | 3549199 |
| asm.att.equivalent.default-segment-dropped | 4388 |
| asm.att.equivalent.encoding-choice | 73 |
| asm.att.equivalent.ignored-segment-dropped | 2 |
| asm.att.equivalent.segment-without-memory-dropped | 19 |
| asm.att.equivalent.x87-st0-st0 | 5 |
| asm.att.equivalent.xchg-operand-order | 2179 |
| asm.att.rejected.bnd-prefix-keyword | 12374 |
| asm.att.rejected.llvm-own-listing-also-fails | 7050 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 48 |
| asm.att.rejected.reservednop-mnemonic | 1 |
| asm.att.same-bytes | 397160 |
| asm.att.same-text | 851060 |
| asm.att.text-differs.equivalent.branch-relaxation-f2-spelling | 1 |
| asm.att.text-differs.equivalent.xchg-operand-order | 236 |
| asm.att.text-differs.llvm-own-listing-also-fails | 394 |
| asm.att.text-differs.llvm-urdmsr-register-order | 28 |
| asm.intel.equivalent.default-segment-dropped | 4388 |
| asm.intel.equivalent.encoding-choice | 3242 |
| asm.intel.equivalent.ignored-segment-dropped | 742 |
| asm.intel.equivalent.segment-without-memory-dropped | 2159 |
| asm.intel.equivalent.x87-st0-st0 | 29 |
| asm.intel.equivalent.xchg-operand-order | 2179 |
| asm.intel.rejected.bnd-prefix-keyword | 12374 |
| asm.intel.rejected.intel-far-keyword | 69 |
| asm.intel.rejected.llvm-own-listing-also-fails | 7414 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 48 |
| asm.intel.rejected.reservednop-mnemonic | 1 |
| asm.intel.same-bytes | 390486 |
| asm.intel.same-text | 840248 |
| asm.intel.text-differs.equivalent.branch-relaxation-f2-spelling | 1 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 236 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 7421 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 293 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 3660 |
| asm.intel.text-differs.llvm-urdmsr-register-order | 28 |
| cases.structured | 4118592 |
| construct.same-bytes | 1316807 |
| diff.iced.newer-than-oracles.ace | 1 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 3 |
| diff.iced.newer-than-oracles.avx10.3 | 260 |
| diff.iced.oracle-lacks-apx | 225011 |
| diff.iced.oracle-lacks-isa | 1313 |
| diff.iced.structural.i64-opcode | 43503 |
| diff.iced.structural.iced-nic-length | 151534 |
| diff.iced.structural.invalid-lock | 33590 |
| diff.iced.structural.reserved-encoding | 7412 |
| diff.iced.structural.unavailable | 59860 |
| diff.iced.udb | 2622 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 57069 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 722 |
| diff.llvm.llvm-amd-rel16-branch | 1938 |
| diff.llvm.llvm-apx-evex-short-modrm | 19 |
| diff.llvm.llvm-apx-length.iced-base-form-agrees | 1 |
| diff.llvm.llvm-apx-sib-base101 | 262 |
| diff.llvm.llvm-exceeds-15-bytes | 19675 |
| diff.llvm.llvm-ignores-field.evex-aaa | 457 |
| diff.llvm.llvm-ignores-field.evex-ll | 2541 |
| diff.llvm.llvm-ignores-field.evex-pp | 92 |
| diff.llvm.llvm-ignores-field.evex-r4 | 100 |
| diff.llvm.llvm-ignores-field.evex-u | 522 |
| diff.llvm.llvm-ignores-field.evex-z | 48 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 33871 |
| diff.llvm.llvm-ignores-field.modrm-reg | 54 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 2588 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 576 |
| diff.llvm.llvm-ignores-field.several | 5113 |
| diff.llvm.llvm-lacks-apx-evex-form | 12 |
| diff.llvm.llvm-lacks-rex2-form | 6836 |
| diff.llvm.llvm-only-accepts | 2075 |
| diff.llvm.llvm-prefix-token | 350217 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 2048 |
| diff.llvm.llvm-rejects-variant.sal-alias | 2392 |
| diff.llvm.llvm-rejects-variant.test-alias | 794 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 60 |
| diff.llvm.llvm-rejects.iced-agrees | 18046 |
| diff.llvm.newer-than-oracles.ace | 1 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 3 |
| diff.llvm.newer-than-oracles.avx10.3 | 260 |
| diff.llvm.prefix-before-vector-escape | 10306 |
| diff.llvm.structural.i64-opcode | 43431 |
| diff.llvm.structural.iced-nic-length | 3695 |
| diff.llvm.structural.invalid-lock | 4532 |
| diff.llvm.structural.reserved-encoding | 6086 |
| diff.llvm.structural.unavailable | 59197 |
| diff.llvm.udb | 2622 |
| diff.yaxpeax.newer-than-oracles.ace | 1 |
| diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly | 3 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 260 |
| diff.yaxpeax.oracle-lacks-apx | 225011 |
| diff.yaxpeax.oracle-lacks-isa | 2090 |
| diff.yaxpeax.prefix-before-vector-escape | 4647 |
| diff.yaxpeax.structural.i64-opcode | 43503 |
| diff.yaxpeax.structural.iced-nic-length | 152095 |
| diff.yaxpeax.structural.invalid-lock | 33590 |
| diff.yaxpeax.structural.reserved-encoding | 7218 |
| diff.yaxpeax.structural.unavailable | 59860 |
| diff.yaxpeax.udb | 2622 |
| diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix | 5 |
| diff.yaxpeax.yaxpeax-only-accepts | 367 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 38121 |
| encode.identical | 542245 |
| encode.ok | 1316807 |
| encode.refused-structural | 296639 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 129 |
| encode.roundtrip-equivalent | 1316807 |
| replay.exact | 1613575 |
| stream.bytes | 9377572 |
| stream.final-truncated | 6214044 |
| stream.instructions | 1071970 |
| stream.need-more | 20185233 |
| stream.nonfinal-early-error | 6274674 |
| stream.nonfinal-exact | 3215910 |
| stream.sequences | 514367 |
| stream.splits | 9891939 |
| varcha.accepted | 1613575 |
| varcha.error.Invalid | 1204640 |
| varcha.error.Operand | 1270 |
| varcha.error.Truncated | 239085 |
| varcha.error.Unsupported | 1060022 |
| varcha.unavailable | 296639 |
