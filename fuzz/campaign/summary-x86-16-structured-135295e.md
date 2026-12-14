# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 16 |
| generator | structured |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 1815168 |
| wall seconds | 507.6 |
| worker CPU seconds | 235.5 |
| llvm-mc CPU seconds | 237.4 (13395 runs) |
| total CPU hours | 0.1314 |
| failures (unexplained) | 83 |
| distinct reproducers | 6 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 0, mode: 16, options: 9115268053611832318 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.iced | 83 |
| agree.iced | 1684692 |
| agree.llvm | 1564755 |
| asm.att.equivalent.default-segment-dropped | 2671 |
| asm.att.equivalent.encoding-choice | 105 |
| asm.att.equivalent.x87-st0-st0 | 8 |
| asm.att.equivalent.xchg-operand-order | 655 |
| asm.att.rejected.bnd-prefix-keyword | 4654 |
| asm.att.rejected.llvm-own-listing-also-fails | 13419 |
| asm.att.rejected.llvm-rejects-addr32-in-code16 | 256 |
| asm.att.rejected.llvm-size-prefix-keyword-sequence | 1523 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 1232 |
| asm.att.rejected.reservednop-mnemonic | 1 |
| asm.att.same-bytes | 374607 |
| asm.att.same-text | 289328 |
| asm.att.text-differs.equivalent.xchg-operand-order | 35 |
| asm.att.text-differs.llvm-drops-size-prefix-on-short-branch | 1350 |
| asm.att.text-differs.llvm-own-listing-also-fails | 197 |
| asm.intel.equivalent.default-segment-dropped | 2671 |
| asm.intel.equivalent.encoding-choice | 1939 |
| asm.intel.equivalent.x87-st0-st0 | 21 |
| asm.intel.equivalent.xchg-operand-order | 655 |
| asm.intel.rejected.bnd-prefix-keyword | 3740 |
| asm.intel.rejected.intel-far-keyword | 1692 |
| asm.intel.rejected.llvm-own-listing-also-fails | 13740 |
| asm.intel.rejected.llvm-rejects-addr32-in-code16 | 238 |
| asm.intel.rejected.llvm-size-prefix-keyword-sequence | 1521 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 1230 |
| asm.intel.rejected.reservednop-mnemonic | 1 |
| asm.intel.same-bytes | 370520 |
| asm.intel.same-text | 281330 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 35 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 18 |
| asm.intel.text-differs.llvm-drops-size-prefix-on-short-branch | 1350 |
| asm.intel.text-differs.llvm-intel-code16-call-adds-data32 | 3603 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 5737 |
| cases.structured | 1815168 |
| construct.same-bytes | 718441 |
| diff.iced.iced-dialect-option.cyrix | 4529 |
| diff.iced.newer-than-oracles.avx10.3 | 34 |
| diff.iced.oracle-lacks-isa | 117 |
| diff.iced.structural.iced-nic-length | 97441 |
| diff.iced.structural.invalid-lock | 3184 |
| diff.iced.structural.reserved-encoding | 1910 |
| diff.iced.structural.unavailable | 23178 |
| diff.llvm.llvm-exceeds-15-bytes | 7094 |
| diff.llvm.llvm-ignores-field.evex-b4 | 397 |
| diff.llvm.llvm-ignores-field.evex-ll | 288 |
| diff.llvm.llvm-ignores-field.evex-u | 148 |
| diff.llvm.llvm-ignores-field.evex-v4 | 1275 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 15502 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1348 |
| diff.llvm.llvm-ignores-field.several | 1835 |
| diff.llvm.llvm-ignores-field.vex-map | 58 |
| diff.llvm.llvm-length.iced-agrees | 12 |
| diff.llvm.llvm-only-accepts | 4338 |
| diff.llvm.llvm-prefix-token | 161625 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 10 |
| diff.llvm.llvm-rejects-variant.sal-alias | 715 |
| diff.llvm.llvm-rejects-variant.test-alias | 244 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 10 |
| diff.llvm.llvm-rejects.iced-agrees | 19290 |
| diff.llvm.llvm-rejects.iced-dialect-option-agrees | 4529 |
| diff.llvm.newer-than-oracles.avx10.3 | 34 |
| diff.llvm.prefix-before-vector-escape | 3000 |
| diff.llvm.structural.iced-nic-length | 2742 |
| diff.llvm.structural.invalid-lock | 1059 |
| diff.llvm.structural.reserved-encoding | 1789 |
| diff.llvm.structural.unavailable | 23071 |
| encode.identical | 500716 |
| encode.ok | 718441 |
| encode.refused-structural | 126245 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 28 |
| encode.roundtrip-equivalent | 718441 |
| replay.exact | 844714 |
| stream.bytes | 4063748 |
| stream.final-truncated | 2578315 |
| stream.instructions | 583327 |
| stream.need-more | 8418513 |
| stream.nonfinal-early-error | 2706318 |
| stream.nonfinal-exact | 1749981 |
| stream.sequences | 227856 |
| stream.splits | 4291604 |
| varcha.accepted | 844714 |
| varcha.error.Invalid | 383761 |
| varcha.error.Operand | 175 |
| varcha.error.Truncated | 94027 |
| varcha.error.Unsupported | 492491 |
| varcha.unavailable | 126245 |

## Reproducers

- `diff.iced` [getsec/len4/reject] bytes `66650f37` seed `0xfdf82756230ab0ee`
- `diff.iced` [getsec/len7/reject] bytes `662e2e65650f37` seed `0xe9d5d9daee4c2c68`
- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0xc2c8dee5cd3acab0`
- `diff.iced` [getsec/len6/reject] bytes `663665660f37` seed `0xc6006f90d8093a6c`
- `diff.iced` [getsec/len5/reject] bytes `2666260f37` seed `0xe47de969be519d1d`
- `diff.iced` [getsec/len13/reject] bytes `67263e66366666266666360f37` seed `0x5ea16a94f3255e06`
