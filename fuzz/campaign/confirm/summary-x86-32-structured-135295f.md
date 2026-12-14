# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | structured |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 1588544 |
| wall seconds | 160.6 |
| worker CPU seconds | 134.5 |
| llvm-mc CPU seconds | 20.9 (747 runs) |
| total CPU hours | 0.0432 |
| failures (unexplained) | 79 |
| distinct reproducers | 11 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.asm.att.rejected | 2 |
| FAIL.diff.iced | 77 |
| agree.iced | 1474297 |
| agree.llvm | 1372302 |
| asm.att.equivalent.default-segment-dropped | 2315 |
| asm.att.equivalent.encoding-choice | 9 |
| asm.att.equivalent.segment-without-memory-dropped | 4 |
| asm.att.equivalent.xchg-operand-order | 563 |
| asm.att.rejected.bnd-prefix-keyword | 5043 |
| asm.att.rejected.llvm-own-listing-also-fails | 2373 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 2 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 12 |
| asm.att.same-bytes | 331385 |
| asm.att.same-text | 260386 |
| asm.att.text-differs.equivalent.xchg-operand-order | 25 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 2572 |
| asm.att.text-differs.llvm-own-listing-also-fails | 1146 |
| asm.intel.equivalent.default-segment-dropped | 2315 |
| asm.intel.equivalent.encoding-choice | 5367 |
| asm.intel.equivalent.segment-without-memory-dropped | 3194 |
| asm.intel.equivalent.x87-st0-st0 | 1 |
| asm.intel.equivalent.xchg-operand-order | 563 |
| asm.intel.rejected.bnd-prefix-keyword | 4663 |
| asm.intel.rejected.intel-far-keyword | 1458 |
| asm.intel.rejected.llvm-own-listing-also-fails | 3047 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 12 |
| asm.intel.same-bytes | 324742 |
| asm.intel.same-text | 256977 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 25 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 2572 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 901 |
| cases.structured | 1588544 |
| construct.same-bytes | 628935 |
| diff.iced.iced-dialect-option.cyrix | 4034 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 28 |
| diff.iced.oracle-lacks-isa | 119 |
| diff.iced.structural.iced-nic-length | 85437 |
| diff.iced.structural.invalid-lock | 2671 |
| diff.iced.structural.reserved-encoding | 1632 |
| diff.iced.structural.unavailable | 20248 |
| diff.llvm.llvm-exceeds-15-bytes | 6106 |
| diff.llvm.llvm-ignores-field.evex-b4 | 370 |
| diff.llvm.llvm-ignores-field.evex-ll | 255 |
| diff.llvm.llvm-ignores-field.evex-u | 128 |
| diff.llvm.llvm-ignores-field.evex-v4 | 1119 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 13575 |
| diff.llvm.llvm-ignores-field.modrm-reg | 35 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1156 |
| diff.llvm.llvm-ignores-field.several | 1648 |
| diff.llvm.llvm-ignores-field.vex-map | 52 |
| diff.llvm.llvm-length.iced-agrees | 266 |
| diff.llvm.llvm-only-accepts | 3646 |
| diff.llvm.llvm-prefix-token | 140448 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 749 |
| diff.llvm.llvm-rejects-variant.sal-alias | 637 |
| diff.llvm.llvm-rejects-variant.test-alias | 204 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 6 |
| diff.llvm.llvm-rejects.iced-agrees | 14018 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 4034 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 28 |
| diff.llvm.prefix-before-vector-escape | 2722 |
| diff.llvm.structural.iced-nic-length | 2499 |
| diff.llvm.structural.invalid-lock | 839 |
| diff.llvm.structural.reserved-encoding | 1532 |
| diff.llvm.structural.unavailable | 20169 |
| encode.identical | 437532 |
| encode.ok | 628935 |
| encode.refused-structural | 110445 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 29 |
| encode.roundtrip-equivalent | 628935 |
| replay.exact | 739409 |
| stream.bytes | 3726036 |
| stream.final-truncated | 2423072 |
| stream.instructions | 508390 |
| stream.need-more | 7867080 |
| stream.nonfinal-early-error | 2383722 |
| stream.nonfinal-exact | 1525170 |
| stream.sequences | 199288 |
| stream.splits | 3925324 |
| varcha.accepted | 739409 |
| varcha.error.Invalid | 336396 |
| varcha.error.Operand | 144 |
| varcha.error.Truncated | 82285 |
| varcha.error.Unsupported | 430310 |
| varcha.unavailable | 110445 |

## Reproducers

- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0x1686954969fb85f9`
- `diff.iced` [getsec/len5/reject] bytes `6626660f37` seed `0x798c81e0b698c2b4`
- `diff.iced` [getsec/len7/reject] bytes `66663e2e2e0f37` seed `0x70383c1c64df03e8`
- `diff.iced` [getsec/len4/reject] bytes `663e0f37` seed `0xbf834541ee732975`
- `asm.att.rejected` [vcvtph2bf8] bytes `62c27e0e741c358cd0a7b3` seed `0xb42ebbeb4175a51b`
- `diff.iced` [getsec/len10/reject] bytes `3e263e3e642667660f37` seed `0x3e8350c26c49270d`
- `diff.iced` [getsec/len15/reject] bytes `666666652e2e2e263e263e36650f37` seed `0x6b624fd7def6e8ab`
- `diff.iced` [getsec/len8/reject] bytes `6567676565660f37` seed `0x4cc953f52accf70e`
- `diff.iced` [getsec/len6/reject] bytes `263666660f37` seed `0x49b02e56d643937b`
- `diff.iced` [getsec/len13/reject] bytes `642e6536672e366536662e0f37` seed `0xab68677921ce0c48`
- `asm.att.rejected` [vcvtph2bf8s] bytes `363662f57e097429` seed `0xa68bbed50ceb2993`
