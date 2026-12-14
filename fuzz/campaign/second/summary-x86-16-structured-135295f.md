# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | structured |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 118208 |
| wall seconds | 835.5 |
| worker CPU seconds | 16.0 |
| llvm-mc CPU seconds | 16.9 (871 runs) |
| total CPU hours | 0.0091 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 109698 |
| agree.llvm | 101746 |
| asm.att.equivalent.default-segment-dropped | 149 |
| asm.att.equivalent.encoding-choice | 4 |
| asm.att.equivalent.segment-without-memory-dropped | 3 |
| asm.att.equivalent.xchg-operand-order | 37 |
| asm.att.rejected.bnd-prefix-keyword | 340 |
| asm.att.rejected.llvm-own-listing-also-fails | 907 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 19 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 114 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 83 |
| asm.att.same-bytes | 24394 |
| asm.att.same-text | 18868 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 92 |
| asm.att.text-differs.llvm-own-listing-also-fails | 8 |
| asm.intel.equivalent.default-segment-dropped | 149 |
| asm.intel.equivalent.encoding-choice | 120 |
| asm.intel.equivalent.segment-without-memory-dropped | 278 |
| asm.intel.equivalent.xchg-operand-order | 37 |
| asm.intel.rejected.bnd-prefix-keyword | 268 |
| asm.intel.rejected.intel-far-keyword | 105 |
| asm.intel.rejected.llvm-own-listing-also-fails | 953 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 16 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 114 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 83 |
| asm.intel.same-bytes | 24135 |
| asm.intel.same-text | 18322 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 3 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 92 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 179 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 164 |
| cases.structured | 118208 |
| construct.same-bytes | 46889 |
| diff.iced.iced-dialect-option.cyrix | 277 |
| diff.iced.newer-than-oracles.avx10.3 | 1 |
| diff.iced.oracle-lacks-isa | 4 |
| diff.iced.structural.iced-nic-length | 6443 |
| diff.iced.structural.invalid-lock | 215 |
| diff.iced.structural.reserved-encoding | 123 |
| diff.iced.structural.unavailable | 1447 |
| diff.llvm.llvm-exceeds-15-bytes | 460 |
| diff.llvm.llvm-ignores-field.evex-b4 | 20 |
| diff.llvm.llvm-ignores-field.evex-ll | 17 |
| diff.llvm.llvm-ignores-field.evex-u | 10 |
| diff.llvm.llvm-ignores-field.evex-v4 | 87 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 1024 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 97 |
| diff.llvm.llvm-ignores-field.several | 104 |
| diff.llvm.llvm-ignores-field.vex-map | 4 |
| diff.llvm.llvm-length.iced-agrees | 1 |
| diff.llvm.llvm-only-accepts | 270 |
| diff.llvm.llvm-prefix-token | 10757 |
| diff.llvm.llvm-rejects-variant.sal-alias | 45 |
| diff.llvm.llvm-rejects-variant.test-alias | 11 |
| diff.llvm.llvm-rejects.iced-agrees | 1266 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 277 |
| diff.llvm.newer-than-oracles.avx10.3 | 1 |
| diff.llvm.prefix-before-vector-escape | 196 |
| diff.llvm.structural.iced-nic-length | 198 |
| diff.llvm.structural.invalid-lock | 63 |
| diff.llvm.structural.reserved-encoding | 114 |
| diff.llvm.structural.unavailable | 1440 |
| encode.identical | 32679 |
| encode.ok | 46889 |
| encode.refused-structural | 8258 |
| encode.roundtrip-equivalent | 46889 |
| replay.exact | 55147 |
| stream.bytes | 265221 |
| stream.final-truncated | 167935 |
| stream.instructions | 38260 |
| stream.need-more | 548253 |
| stream.nonfinal-early-error | 177078 |
| stream.nonfinal-exact | 114780 |
| stream.sequences | 14816 |
| stream.splits | 280037 |
| varcha.accepted | 55147 |
| varcha.error.Invalid | 25175 |
| varcha.error.Operand | 10 |
| varcha.error.Truncated | 6155 |
| varcha.error.Unsupported | 31721 |
| varcha.unavailable | 8258 |
