# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x135295f |
| threads | 2 |
| cases | 1936256 |
| wall seconds | 162.3 |
| worker CPU seconds | 140.6 |
| llvm-mc CPU seconds | 24.2 (927 runs) |
| total CPU hours | 0.0458 |
| failures (unexplained) | 81 |
| distinct reproducers | 13 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.asm.att.rejected | 1 |
| FAIL.diff.iced | 40 |
| FAIL.diff.yaxpeax | 40 |
| agree.iced | 1689355 |
| agree.llvm | 1636318 |
| agree.yaxpeax | 1668522 |
| asm.att.equivalent.default-segment-dropped | 2083 |
| asm.att.equivalent.encoding-choice | 31 |
| asm.att.equivalent.ignored-segment-dropped | 2 |
| asm.att.equivalent.segment-without-memory-dropped | 8 |
| asm.att.equivalent.x87-st0-st0 | 3 |
| asm.att.equivalent.xchg-operand-order | 1006 |
| asm.att.rejected.bnd-prefix-keyword | 5793 |
| asm.att.rejected.llvm-own-listing-also-fails | 3359 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 22 |
| asm.att.same-bytes | 186824 |
| asm.att.same-text | 400545 |
| asm.att.text-differs.equivalent.xchg-operand-order | 136 |
| asm.att.text-differs.llvm-own-listing-also-fails | 186 |
| asm.att.text-differs.llvm-urdmsr-register-order | 16 |
| asm.intel.equivalent.default-segment-dropped | 2083 |
| asm.intel.equivalent.encoding-choice | 1527 |
| asm.intel.equivalent.ignored-segment-dropped | 329 |
| asm.intel.equivalent.segment-without-memory-dropped | 1025 |
| asm.intel.equivalent.x87-st0-st0 | 12 |
| asm.intel.equivalent.xchg-operand-order | 1006 |
| asm.intel.rejected.bnd-prefix-keyword | 5793 |
| asm.intel.rejected.intel-far-keyword | 30 |
| asm.intel.rejected.llvm-own-listing-also-fails | 3529 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 22 |
| asm.intel.same-bytes | 183678 |
| asm.intel.same-text | 395496 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 136 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 3450 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 138 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 1745 |
| asm.intel.text-differs.llvm-urdmsr-register-order | 16 |
| cases.structured | 1936256 |
| construct.same-bytes | 619687 |
| diff.iced.newer-than-oracles.ace | 1 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 123 |
| diff.iced.oracle-lacks-apx | 105887 |
| diff.iced.oracle-lacks-isa | 636 |
| diff.iced.structural.i64-opcode | 20392 |
| diff.iced.structural.iced-nic-length | 71338 |
| diff.iced.structural.invalid-lock | 15765 |
| diff.iced.structural.reserved-encoding | 3433 |
| diff.iced.structural.unavailable | 28010 |
| diff.iced.udb | 1275 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 26825 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 335 |
| diff.llvm.llvm-amd-rel16-branch | 939 |
| diff.llvm.llvm-apx-evex-short-modrm | 12 |
| diff.llvm.llvm-apx-length.iced-base-form-agrees | 1 |
| diff.llvm.llvm-apx-sib-base101 | 119 |
| diff.llvm.llvm-exceeds-15-bytes | 9346 |
| diff.llvm.llvm-ignores-field.evex-aaa | 208 |
| diff.llvm.llvm-ignores-field.evex-ll | 1137 |
| diff.llvm.llvm-ignores-field.evex-pp | 52 |
| diff.llvm.llvm-ignores-field.evex-r4 | 55 |
| diff.llvm.llvm-ignores-field.evex-u | 249 |
| diff.llvm.llvm-ignores-field.evex-z | 26 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 16026 |
| diff.llvm.llvm-ignores-field.modrm-reg | 26 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 1235 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 268 |
| diff.llvm.llvm-ignores-field.several | 2378 |
| diff.llvm.llvm-lacks-apx-evex-form | 5 |
| diff.llvm.llvm-lacks-rex2-form | 3256 |
| diff.llvm.llvm-only-accepts | 936 |
| diff.llvm.llvm-prefix-token | 164564 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 950 |
| diff.llvm.llvm-rejects-variant.sal-alias | 1122 |
| diff.llvm.llvm-rejects-variant.test-alias | 378 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 33 |
| diff.llvm.llvm-rejects.iced-agrees | 8417 |
| diff.llvm.newer-than-oracles.ace | 1 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 123 |
| diff.llvm.prefix-before-vector-escape | 4871 |
| diff.llvm.structural.i64-opcode | 20355 |
| diff.llvm.structural.iced-nic-length | 1767 |
| diff.llvm.structural.invalid-lock | 2082 |
| diff.llvm.structural.reserved-encoding | 2878 |
| diff.llvm.structural.unavailable | 27687 |
| diff.llvm.udb | 1275 |
| diff.yaxpeax.newer-than-oracles.ace | 1 |
| diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly | 1 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 123 |
| diff.yaxpeax.oracle-lacks-apx | 105887 |
| diff.yaxpeax.oracle-lacks-isa | 1007 |
| diff.yaxpeax.prefix-before-vector-escape | 2211 |
| diff.yaxpeax.structural.i64-opcode | 20392 |
| diff.yaxpeax.structural.iced-nic-length | 71620 |
| diff.yaxpeax.structural.invalid-lock | 15765 |
| diff.yaxpeax.structural.reserved-encoding | 3343 |
| diff.yaxpeax.structural.unavailable | 28010 |
| diff.yaxpeax.udb | 1275 |
| diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix | 3 |
| diff.yaxpeax.yaxpeax-only-accepts | 182 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 17874 |
| encode.identical | 255148 |
| encode.ok | 619687 |
| encode.refused-structural | 139308 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 56 |
| encode.roundtrip-equivalent | 619687 |
| replay.exact | 759051 |
| stream.bytes | 4416257 |
| stream.final-truncated | 2926361 |
| stream.instructions | 504710 |
| stream.need-more | 9506901 |
| stream.nonfinal-early-error | 2955558 |
| stream.nonfinal-exact | 1514130 |
| stream.sequences | 242606 |
| stream.splits | 4658863 |
| varcha.accepted | 759051 |
| varcha.error.Invalid | 566210 |
| varcha.error.Operand | 610 |
| varcha.error.Truncated | 112514 |
| varcha.error.Unsupported | 497871 |
| varcha.unavailable | 139308 |

## Reproducers

- `diff.iced` [getsec/len5/reject] bytes `66662e0f37` seed `0xd9b6e4610bee8ded`
- `diff.yaxpeax` [getsec/len5/reject] bytes `66662e0f37` seed `0xd9b6e4610bee8ded`
- `asm.att.rejected` [vcvtph2bf8s] bytes `2e62c57eaf74b4de51bff5e0` seed `0xb8ec7643d40779a2`
- `diff.iced` [getsec/len7/reject] bytes `36663e36420f37` seed `0xedc0e5ae14687a7a`
- `diff.yaxpeax` [getsec/len7/reject] bytes `36663e36420f37` seed `0xedc0e5ae14687a7a`
- `diff.iced` [getsec/len6/reject] bytes `666766660f37` seed `0x347e6193d54d73c6`
- `diff.yaxpeax` [getsec/len6/reject] bytes `666766660f37` seed `0x347e6193d54d73c6`
- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0xdf724a12c55d19cd`
- `diff.yaxpeax` [getsec/len3/reject] bytes `660f37` seed `0xdf724a12c55d19cd`
- `diff.iced` [getsec/len4/reject] bytes `65660f37` seed `0x5d6762023c63793d`
- `diff.yaxpeax` [getsec/len4/reject] bytes `65660f37` seed `0x5d6762023c63793d`
- `diff.iced` [getsecq/len4/reject] bytes `664c0f37` seed `0x954031593c657f6e`
- `diff.yaxpeax` [getsecq/len4/reject] bytes `664c0f37` seed `0x954031593c657f6e`
