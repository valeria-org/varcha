# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | structured |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 485056 |
| wall seconds | 168.4 |
| worker CPU seconds | 62.0 |
| llvm-mc CPU seconds | 64.1 (3531 runs) |
| total CPU hours | 0.0350 |
| failures (unexplained) | 33 |
| distinct reproducers | 8 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.asm.att.rejected | 1 |
| FAIL.diff.iced | 32 |
| agree.iced | 450009 |
| agree.llvm | 417833 |
| asm.att.equivalent.default-segment-dropped | 674 |
| asm.att.equivalent.encoding-choice | 17 |
| asm.att.equivalent.segment-without-memory-dropped | 9 |
| asm.att.equivalent.xchg-operand-order | 181 |
| asm.att.rejected.bnd-prefix-keyword | 1282 |
| asm.att.rejected.llvm-own-listing-also-fails | 3600 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 69 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 446 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 327 |
| asm.att.same-bytes | 100457 |
| asm.att.same-text | 77436 |
| asm.att.text-differs.equivalent.xchg-operand-order | 6 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 367 |
| asm.att.text-differs.llvm-own-listing-also-fails | 41 |
| asm.intel.equivalent.default-segment-dropped | 674 |
| asm.intel.equivalent.encoding-choice | 493 |
| asm.intel.equivalent.segment-without-memory-dropped | 1156 |
| asm.intel.equivalent.xchg-operand-order | 181 |
| asm.intel.rejected.bnd-prefix-keyword | 1032 |
| asm.intel.rejected.intel-far-keyword | 448 |
| asm.intel.rejected.llvm-own-listing-also-fails | 3728 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 61 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 446 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 327 |
| asm.intel.same-bytes | 99406 |
| asm.intel.same-text | 75201 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 6 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 8 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 367 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 679 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 700 |
| cases.structured | 485056 |
| construct.same-bytes | 192720 |
| diff.iced.iced-dialect-option.cyrix | 1197 |
| diff.iced.newer-than-oracles.avx10.3 | 11 |
| diff.iced.oracle-lacks-isa | 35 |
| diff.iced.structural.iced-nic-length | 26352 |
| diff.iced.structural.invalid-lock | 844 |
| diff.iced.structural.reserved-encoding | 467 |
| diff.iced.structural.unavailable | 6109 |
| diff.llvm.llvm-exceeds-15-bytes | 1901 |
| diff.llvm.llvm-ignores-field.evex-b4 | 99 |
| diff.llvm.llvm-ignores-field.evex-ll | 77 |
| diff.llvm.llvm-ignores-field.evex-u | 39 |
| diff.llvm.llvm-ignores-field.evex-v4 | 336 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 4247 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 383 |
| diff.llvm.llvm-ignores-field.several | 503 |
| diff.llvm.llvm-ignores-field.vex-map | 16 |
| diff.llvm.llvm-length.iced-agrees | 3 |
| diff.llvm.llvm-only-accepts | 1119 |
| diff.llvm.llvm-prefix-token | 43322 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 3 |
| diff.llvm.llvm-rejects-variant.sal-alias | 211 |
| diff.llvm.llvm-rejects-variant.test-alias | 53 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 2 |
| diff.llvm.llvm-rejects.iced-agrees | 5325 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 1197 |
| diff.llvm.newer-than-oracles.avx10.3 | 11 |
| diff.llvm.prefix-before-vector-escape | 845 |
| diff.llvm.structural.iced-nic-length | 734 |
| diff.llvm.structural.invalid-lock | 268 |
| diff.llvm.structural.reserved-encoding | 446 |
| diff.llvm.structural.unavailable | 6083 |
| encode.identical | 134534 |
| encode.ok | 192720 |
| encode.refused-structural | 33913 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 7 |
| encode.roundtrip-equivalent | 192720 |
| replay.exact | 226640 |
| stream.bytes | 1081667 |
| stream.final-truncated | 685562 |
| stream.instructions | 155506 |
| stream.need-more | 2238486 |
| stream.nonfinal-early-error | 721797 |
| stream.nonfinal-exact | 466518 |
| stream.sequences | 60600 |
| stream.splits | 1142267 |
| varcha.accepted | 226640 |
| varcha.error.Invalid | 102765 |
| varcha.error.Operand | 38 |
| varcha.error.Truncated | 25015 |
| varcha.error.Unsupported | 130598 |
| varcha.unavailable | 33913 |

## Reproducers

- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0x1686954969fb85f9`
- `diff.iced` [getsec/len5/reject] bytes `6626660f37` seed `0x798c81e0b698c2b4`
- `diff.iced` [getsec/len7/reject] bytes `66663e2e2e0f37` seed `0x70383c1c64df03e8`
- `diff.iced` [getsec/len4/reject] bytes `663e0f37` seed `0xbf834541ee732975`
- `asm.att.rejected` [vcvtph2bf8] bytes `62c27e0e741c` seed `0xb42ebbeb4175a51b`
- `diff.iced` [getsec/len10/reject] bytes `3e263e3e642667660f37` seed `0x3e8350c26c49270d`
- `diff.iced` [getsec/len15/reject] bytes `666666652e2e2e263e263e36650f37` seed `0x6b624fd7def6e8ab`
- `diff.iced` [getsec/len8/reject] bytes `6567676565660f37` seed `0x4cc953f52accf70e`
