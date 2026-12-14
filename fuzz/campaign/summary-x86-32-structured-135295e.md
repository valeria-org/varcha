# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 32 |
| generator | structured |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 8437632 |
| wall seconds | 481.4 |
| worker CPU seconds | 691.2 |
| llvm-mc CPU seconds | 94.7 (3259 runs) |
| total CPU hours | 0.2183 |
| failures (unexplained) | 356 |
| distinct reproducers | 13 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 32, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.iced | 356 |
| agree.iced | 7832312 |
| agree.llvm | 7291316 |
| asm.att.equivalent.default-segment-dropped | 11982 |
| asm.att.equivalent.encoding-choice | 45 |
| asm.att.equivalent.x87-st0-st0 | 23 |
| asm.att.equivalent.xchg-operand-order | 2985 |
| asm.att.rejected.bnd-prefix-keyword | 26950 |
| asm.att.rejected.llvm-own-listing-also-fails | 12184 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 4 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 33 |
| asm.att.rejected.reservednop-mnemonic | 15 |
| asm.att.same-bytes | 1760733 |
| asm.att.same-text | 1381303 |
| asm.att.text-differs.equivalent.branch-relaxation-f2-spelling | 2 |
| asm.att.text-differs.equivalent.xchg-operand-order | 147 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 13446 |
| asm.att.text-differs.llvm-own-listing-also-fails | 6051 |
| asm.intel.equivalent.default-segment-dropped | 11982 |
| asm.intel.equivalent.encoding-choice | 28178 |
| asm.intel.equivalent.x87-st0-st0 | 86 |
| asm.intel.equivalent.xchg-operand-order | 2985 |
| asm.intel.rejected.bnd-prefix-keyword | 24957 |
| asm.intel.rejected.intel-far-keyword | 7615 |
| asm.intel.rejected.llvm-own-listing-also-fails | 15681 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 33 |
| asm.intel.rejected.reservednop-mnemonic | 15 |
| asm.intel.same-bytes | 1725659 |
| asm.intel.same-text | 1363645 |
| asm.intel.text-differs.equivalent.branch-relaxation-f2-spelling | 2 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 147 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 13446 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 21472 |
| cases.structured | 8437632 |
| construct.same-bytes | 3336932 |
| diff.iced.iced-dialect-option.cyrix | 21264 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 154 |
| diff.iced.oracle-lacks-isa | 641 |
| diff.iced.structural.iced-nic-length | 452611 |
| diff.iced.structural.invalid-lock | 14591 |
| diff.iced.structural.reserved-encoding | 8526 |
| diff.iced.structural.unavailable | 107176 |
| diff.llvm.llvm-exceeds-15-bytes | 31927 |
| diff.llvm.llvm-ignores-field.evex-b4 | 1951 |
| diff.llvm.llvm-ignores-field.evex-ll | 1390 |
| diff.llvm.llvm-ignores-field.evex-u | 723 |
| diff.llvm.llvm-ignores-field.evex-v4 | 6021 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 70834 |
| diff.llvm.llvm-ignores-field.modrm-reg | 135 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 6115 |
| diff.llvm.llvm-ignores-field.several | 8584 |
| diff.llvm.llvm-ignores-field.vex-map | 264 |
| diff.llvm.llvm-length.iced-agrees | 1367 |
| diff.llvm.llvm-only-accepts | 19843 |
| diff.llvm.llvm-prefix-token | 746775 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 4088 |
| diff.llvm.llvm-rejects-variant.sal-alias | 3473 |
| diff.llvm.llvm-rejects-variant.test-alias | 1156 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 41 |
| diff.llvm.llvm-rejects.iced-agrees | 73178 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 21264 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 154 |
| diff.llvm.prefix-before-vector-escape | 14286 |
| diff.llvm.structural.iced-nic-length | 13231 |
| diff.llvm.structural.invalid-lock | 4828 |
| diff.llvm.structural.reserved-encoding | 7998 |
| diff.llvm.structural.unavailable | 106689 |
| encode.identical | 2320153 |
| encode.ok | 3336932 |
| encode.refused-structural | 585433 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 106 |
| encode.roundtrip-equivalent | 3336932 |
| replay.exact | 3922471 |
| stream.bytes | 19731982 |
| stream.final-truncated | 12846495 |
| stream.instructions | 2693309 |
| stream.need-more | 41705526 |
| stream.nonfinal-early-error | 12576534 |
| stream.nonfinal-exact | 8079927 |
| stream.sequences | 1055347 |
| stream.splits | 20787329 |
| varcha.accepted | 3922471 |
| varcha.error.Invalid | 1788718 |
| varcha.error.Operand | 833 |
| varcha.error.Truncated | 436696 |
| varcha.error.Unsupported | 2288914 |
| varcha.unavailable | 585433 |

## Reproducers

- `diff.iced` [getsec/len4/reject] bytes `66650f37` seed `0xfdf82756230ab0ee`
- `diff.iced` [getsec/len7/reject] bytes `662e2e65650f37` seed `0xe9d5d9daee4c2c68`
- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0xc2c8dee5cd3acab0`
- `diff.iced` [getsec/len6/reject] bytes `663665660f37` seed `0xc6006f90d8093a6c`
- `diff.iced` [getsec/len5/reject] bytes `2666260f37` seed `0xe47de969be519d1d`
- `diff.iced` [getsec/len13/reject] bytes `67263e66366666266666360f37` seed `0x5ea16a94f3255e06`
- `diff.iced` [getsec/len12/reject] bytes `2e362e2e2e2e2e662e660f37` seed `0xfa111b1b18c0a9c0`
- `diff.iced` [getsec/len10/reject] bytes `67666666646765650f37` seed `0x1599f2e7ff9c2c08`
- `diff.iced` [getsec/len9/reject] bytes `366636672e65660f37` seed `0xbfe8959af0110f7e`
- `diff.iced` [getsec/len8/reject] bytes `6767672666650f37` seed `0x778f15e00dd57427`
- `diff.iced` [getsec/len14/reject] bytes `6565363626266767652e65660f37` seed `0xf9aa4d99e486cdfa`
- `diff.iced` [getsec/len15/reject] bytes `26262e6626362666642e6566260f37` seed `0xedce07ec3e43bc5d`
- `diff.iced` [getsec/len11/reject] bytes `2e26672e653e6666260f37` seed `0xe144472a0d6521aa`
