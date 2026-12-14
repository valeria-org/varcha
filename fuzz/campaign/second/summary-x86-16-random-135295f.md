# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | random |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 394496 |
| wall seconds | 850.4 |
| worker CPU seconds | 44.8 |
| llvm-mc CPU seconds | 12.2 (453 runs) |
| total CPU hours | 0.0159 |
| failures (unexplained) | 0 |
| distinct reproducers | 0 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| agree.iced | 389234 |
| agree.llvm | 385142 |
| asm.att.equivalent.default-segment-dropped | 58 |
| asm.att.equivalent.encoding-choice | 53 |
| asm.att.equivalent.segment-without-memory-dropped | 5 |
| asm.att.equivalent.xchg-operand-order | 652 |
| asm.att.rejected.bnd-prefix-keyword | 117 |
| asm.att.rejected.llvm-own-listing-also-fails | 122 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 20 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 1 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 7 |
| asm.att.same-bytes | 352819 |
| asm.att.same-text | 16927 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 128 |
| asm.att.text-differs.llvm-own-listing-also-fails | 48 |
| asm.intel.equivalent.default-segment-dropped | 58 |
| asm.intel.equivalent.encoding-choice | 4057 |
| asm.intel.equivalent.segment-without-memory-dropped | 102 |
| asm.intel.equivalent.xchg-operand-order | 652 |
| asm.intel.rejected.bnd-prefix-keyword | 107 |
| asm.intel.rejected.intel-far-keyword | 3085 |
| asm.intel.rejected.llvm-own-listing-also-fails | 115 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 20 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 1 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 7 |
| asm.intel.same-bytes | 342146 |
| asm.intel.same-text | 19702 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 128 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 694 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 83 |
| cases.random | 394496 |
| construct.same-bytes | 374845 |
| diff.iced.structural.iced-nic-length | 1585 |
| diff.iced.structural.invalid-lock | 10 |
| diff.iced.structural.reserved-encoding | 2737 |
| diff.iced.structural.unavailable | 930 |
| diff.llvm.llvm-ignores-field.evex-b4 | 1 |
| diff.llvm.llvm-ignores-field.evex-v4 | 1 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 5 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1 |
| diff.llvm.llvm-ignores-field.several | 6 |
| diff.llvm.llvm-length.iced-agrees | 6 |
| diff.llvm.llvm-only-accepts | 6 |
| diff.llvm.llvm-prefix-token | 2005 |
| diff.llvm.llvm-rejects-variant.sal-alias | 1128 |
| diff.llvm.llvm-rejects-variant.test-alias | 368 |
| diff.llvm.llvm-rejects.iced-agrees | 2167 |
| diff.llvm.prefix-before-vector-escape | 1 |
| diff.llvm.structural.iced-nic-length | 2 |
| diff.llvm.structural.reserved-encoding | 2727 |
| diff.llvm.structural.unavailable | 930 |
| encode.identical | 373639 |
| encode.ok | 374845 |
| encode.refused-structural | 5263 |
| encode.roundtrip-equivalent | 374845 |
| replay.exact | 380108 |
| stream.bytes | 623649 |
| stream.final-truncated | 322217 |
| stream.instructions | 293583 |
| stream.need-more | 1114113 |
| stream.nonfinal-early-error | 23547 |
| stream.nonfinal-exact | 880749 |
| stream.sequences | 49154 |
| stream.splits | 672803 |
| varcha.accepted | 380108 |
| varcha.error.Invalid | 2909 |
| varcha.error.Truncated | 9015 |
| varcha.error.Unsupported | 2464 |
| varcha.unavailable | 5263 |
