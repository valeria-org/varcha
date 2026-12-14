# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | random |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 5794880 |
| wall seconds | 600.9 |
| worker CPU seconds | 669.6 |
| llvm-mc CPU seconds | 134.1 (4730 runs) |
| total CPU hours | 0.2232 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 5228614 |
| agree.llvm | 5175482 |
| agree.yaxpeax | 5226790 |
| asm.att.equivalent.default-segment-dropped | 825 |
| asm.att.equivalent.encoding-choice | 205 |
| asm.att.equivalent.ignored-segment-dropped | 4 |
| asm.att.equivalent.x87-st0-st0 | 2 |
| asm.att.equivalent.xchg-operand-order | 10039 |
| asm.att.rejected.bnd-prefix-keyword | 2071 |
| asm.att.rejected.llvm-own-listing-also-fails | 23308 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 40 |
| asm.att.same-bytes | 4290147 |
| asm.att.same-text | 502921 |
| asm.att.text-differs.equivalent.xchg-operand-order | 7 |
| asm.att.text-differs.llvm-own-listing-also-fails | 502 |
| asm.intel.equivalent.default-segment-dropped | 825 |
| asm.intel.equivalent.encoding-choice | 1129 |
| asm.intel.equivalent.ignored-segment-dropped | 22 |
| asm.intel.equivalent.x87-st0-st0 | 7 |
| asm.intel.equivalent.xchg-operand-order | 10039 |
| asm.intel.rejected.bnd-prefix-keyword | 2071 |
| asm.intel.rejected.intel-far-keyword | 68 |
| asm.intel.rejected.llvm-own-listing-also-fails | 27571 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 40 |
| asm.intel.same-bytes | 4202241 |
| asm.intel.same-text | 497635 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 7 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 87634 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 199 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 583 |
| cases.random | 5794880 |
| construct.same-bytes | 4914705 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 10 |
| diff.iced.oracle-lacks-apx | 14832 |
| diff.iced.oracle-lacks-isa | 13 |
| diff.iced.structural.i64-opcode | 444323 |
| diff.iced.structural.iced-nic-length | 22460 |
| diff.iced.structural.invalid-lock | 2186 |
| diff.iced.structural.reserved-encoding | 42683 |
| diff.iced.structural.unavailable | 14790 |
| diff.iced.udb | 24968 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 3784 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 42 |
| diff.llvm.llvm-amd-rel16-branch | 105 |
| diff.llvm.llvm-apx-sib-base101 | 21 |
| diff.llvm.llvm-ignores-field.evex-aaa | 11 |
| diff.llvm.llvm-ignores-field.evex-ll | 69 |
| diff.llvm.llvm-ignores-field.evex-r4 | 4 |
| diff.llvm.llvm-ignores-field.evex-u | 34 |
| diff.llvm.llvm-ignores-field.evex-z | 2 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 83 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 22 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 947 |
| diff.llvm.llvm-ignores-field.several | 125 |
| diff.llvm.llvm-lacks-apx-evex-form | 1 |
| diff.llvm.llvm-lacks-rex2-form | 415 |
| diff.llvm.llvm-only-accepts | 3 |
| diff.llvm.llvm-prefix-token | 30818 |
| diff.llvm.llvm-rejects-variant.sal-alias | 17665 |
| diff.llvm.llvm-rejects-variant.test-alias | 5689 |
| diff.llvm.llvm-rejects.iced-agrees | 32502 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 10 |
| diff.llvm.prefix-before-vector-escape | 232 |
| diff.llvm.structural.i64-opcode | 444277 |
| diff.llvm.structural.iced-nic-length | 134 |
| diff.llvm.structural.invalid-lock | 220 |
| diff.llvm.structural.reserved-encoding | 42442 |
| diff.llvm.structural.unavailable | 14772 |
| diff.llvm.udb | 24968 |
| diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 10 |
| diff.yaxpeax.oracle-lacks-apx | 14832 |
| diff.yaxpeax.oracle-lacks-isa | 23 |
| diff.yaxpeax.prefix-before-vector-escape | 25 |
| diff.yaxpeax.structural.i64-opcode | 444323 |
| diff.yaxpeax.structural.iced-nic-length | 22478 |
| diff.yaxpeax.structural.invalid-lock | 2186 |
| diff.yaxpeax.structural.reserved-encoding | 41568 |
| diff.yaxpeax.structural.unavailable | 14790 |
| diff.yaxpeax.udb | 24968 |
| diff.yaxpeax.yaxpeax-only-accepts | 3 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 2883 |
| encode.identical | 4602911 |
| encode.ok | 4914705 |
| encode.refused-structural | 526461 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 135 |
| encode.roundtrip-equivalent | 4914705 |
| replay.exact | 5441301 |
| stream.bytes | 11697092 |
| stream.final-truncated | 7308308 |
| stream.instructions | 4190095 |
| stream.need-more | 24097926 |
| stream.nonfinal-early-error | 596067 |
| stream.nonfinal-exact | 12570285 |
| stream.sequences | 724334 |
| stream.splits | 12421426 |
| varcha.accepted | 5441301 |
| varcha.error.Invalid | 70181 |
| varcha.error.Operand | 40 |
| varcha.error.Truncated | 209928 |
| varcha.error.Unsupported | 73430 |
| varcha.unavailable | 526461 |
