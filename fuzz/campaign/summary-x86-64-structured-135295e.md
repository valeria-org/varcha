# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x135295e |
| threads | 2 |
| cases | 11935808 |
| wall seconds | 601.7 |
| worker CPU seconds | 844.8 |
| llvm-mc CPU seconds | 137.6 (5371 runs) |
| total CPU hours | 0.2729 |
| failures (unexplained) | 632 |
| distinct reproducers | 46 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |

## Counts

| Key | Count |
|---|---:|
| FAIL.asm.att.rejected | 1 |
| FAIL.diff.iced | 315 |
| FAIL.diff.llvm | 1 |
| FAIL.diff.yaxpeax | 315 |
| agree.iced | 10418704 |
| agree.llvm | 10086516 |
| agree.yaxpeax | 10291652 |
| asm.att.equivalent.default-segment-dropped | 12760 |
| asm.att.equivalent.encoding-choice | 177 |
| asm.att.equivalent.ignored-segment-dropped | 25 |
| asm.att.equivalent.x87-st0-st0 | 47 |
| asm.att.equivalent.xchg-operand-order | 5979 |
| asm.att.rejected.bnd-prefix-keyword | 35922 |
| asm.att.rejected.llvm-imm32-requires-signed-spelling | 1 |
| asm.att.rejected.llvm-own-listing-also-fails | 20299 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 122 |
| asm.att.rejected.reservednop-mnemonic | 7 |
| asm.att.same-bytes | 1153803 |
| asm.att.same-text | 2464651 |
| asm.att.text-differs.equivalent.branch-relaxation-f2-spelling | 2 |
| asm.att.text-differs.equivalent.xchg-operand-order | 642 |
| asm.att.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.att.text-differs.llvm-own-listing-also-fails | 1143 |
| asm.att.text-differs.llvm-urdmsr-register-order | 49 |
| asm.intel.equivalent.default-segment-dropped | 12760 |
| asm.intel.equivalent.encoding-choice | 9614 |
| asm.intel.equivalent.ignored-segment-dropped | 5760 |
| asm.intel.equivalent.x87-st0-st0 | 121 |
| asm.intel.equivalent.xchg-operand-order | 5979 |
| asm.intel.rejected.bnd-prefix-keyword | 35922 |
| asm.intel.rejected.intel-far-keyword | 155 |
| asm.intel.rejected.llvm-imm32-requires-signed-spelling | 1 |
| asm.intel.rejected.llvm-own-listing-also-fails | 21355 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 122 |
| asm.intel.rejected.reservednop-mnemonic | 7 |
| asm.intel.same-bytes | 1134421 |
| asm.intel.same-text | 2433181 |
| asm.intel.text-differs.equivalent.branch-relaxation-f2-spelling | 2 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 642 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 21414 |
| asm.intel.text-differs.llvm-data16-branch-rel32 | 1 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 875 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 13250 |
| asm.intel.text-differs.llvm-urdmsr-register-order | 49 |
| cases.structured | 11935808 |
| construct.same-bytes | 3817494 |
| diff.iced.newer-than-oracles.ace | 4 |
| diff.iced.newer-than-oracles.avx10-bmm-bfly | 11 |
| diff.iced.newer-than-oracles.avx10.3 | 776 |
| diff.iced.oracle-lacks-apx | 650236 |
| diff.iced.oracle-lacks-isa | 3477 |
| diff.iced.structural.i64-opcode | 125361 |
| diff.iced.structural.iced-nic-length | 439066 |
| diff.iced.structural.invalid-lock | 96457 |
| diff.iced.structural.reserved-encoding | 20881 |
| diff.iced.structural.unavailable | 172696 |
| diff.iced.udb | 7824 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 165802 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 2206 |
| diff.llvm.llvm-amd-rel16-branch | 5724 |
| diff.llvm.llvm-apx-evex-short-modrm | 41 |
| diff.llvm.llvm-apx-length.iced-base-form-agrees | 2 |
| diff.llvm.llvm-apx-sib-base101 | 600 |
| diff.llvm.llvm-exceeds-15-bytes | 57308 |
| diff.llvm.llvm-ignores-field.evex-aaa | 1347 |
| diff.llvm.llvm-ignores-field.evex-ll | 7336 |
| diff.llvm.llvm-ignores-field.evex-pp | 290 |
| diff.llvm.llvm-ignores-field.evex-r4 | 312 |
| diff.llvm.llvm-ignores-field.evex-u | 1600 |
| diff.llvm.llvm-ignores-field.evex-z | 219 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 97223 |
| diff.llvm.llvm-ignores-field.modrm-reg | 157 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 7807 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 1680 |
| diff.llvm.llvm-ignores-field.several | 14586 |
| diff.llvm.llvm-ignores-field.vex-w | 2 |
| diff.llvm.llvm-lacks-apx-evex-form | 30 |
| diff.llvm.llvm-lacks-rex2-form | 20051 |
| diff.llvm.llvm-length.iced-agrees | 1 |
| diff.llvm.llvm-only-accepts | 6185 |
| diff.llvm.llvm-prefix-token | 1015210 |
| diff.llvm.llvm-rejects-variant.nf | 1 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 5996 |
| diff.llvm.llvm-rejects-variant.sal-alias | 6978 |
| diff.llvm.llvm-rejects-variant.test-alias | 2210 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 212 |
| diff.llvm.llvm-rejects.iced-agrees | 52579 |
| diff.llvm.newer-than-oracles.ace | 4 |
| diff.llvm.newer-than-oracles.avx10-bmm-bfly | 11 |
| diff.llvm.newer-than-oracles.avx10.3 | 776 |
| diff.llvm.prefix-before-vector-escape | 29943 |
| diff.llvm.structural.i64-opcode | 125150 |
| diff.llvm.structural.iced-nic-length | 10558 |
| diff.llvm.structural.invalid-lock | 12948 |
| diff.llvm.structural.reserved-encoding | 17449 |
| diff.llvm.structural.unavailable | 170933 |
| diff.llvm.udb | 7824 |
| diff.yaxpeax.newer-than-oracles.ace | 4 |
| diff.yaxpeax.newer-than-oracles.avx10-bmm-bfly | 11 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 776 |
| diff.yaxpeax.oracle-lacks-apx | 650236 |
| diff.yaxpeax.oracle-lacks-isa | 5764 |
| diff.yaxpeax.prefix-before-vector-escape | 13291 |
| diff.yaxpeax.structural.i64-opcode | 125361 |
| diff.yaxpeax.structural.iced-nic-length | 440715 |
| diff.yaxpeax.structural.invalid-lock | 96457 |
| diff.yaxpeax.structural.reserved-encoding | 20266 |
| diff.yaxpeax.structural.unavailable | 172696 |
| diff.yaxpeax.udb | 7824 |
| diff.yaxpeax.yaxpeax-ignores-field.mandatory-prefix | 13 |
| diff.yaxpeax.yaxpeax-ignores-field.other | 1 |
| diff.yaxpeax.yaxpeax-only-accepts | 1048 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 109378 |
| encode.identical | 1573087 |
| encode.ok | 3817494 |
| encode.refused-structural | 856598 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 368 |
| encode.roundtrip-equivalent | 3817494 |
| replay.exact | 4674460 |
| stream.bytes | 27202841 |
| stream.final-truncated | 18024694 |
| stream.instructions | 3103781 |
| stream.need-more | 58555959 |
| stream.nonfinal-early-error | 18223098 |
| stream.nonfinal-exact | 9311343 |
| stream.sequences | 1493959 |
| stream.splits | 28696800 |
| varcha.accepted | 4674460 |
| varcha.error.Invalid | 3488125 |
| varcha.error.Operand | 3820 |
| varcha.error.Truncated | 691682 |
| varcha.error.Unsupported | 3077721 |
| varcha.unavailable | 856598 |

## Reproducers

- `diff.iced` [getsec/len4/reject] bytes `66410f37` seed `0xc5e7172a40388183`
- `diff.yaxpeax` [getsec/len4/reject] bytes `66410f37` seed `0xc5e7172a40388183`
- `diff.iced` [getsec/len5/reject] bytes `3e662e0f37` seed `0xcbea4383b6ac3613`
- `diff.yaxpeax` [getsec/len5/reject] bytes `3e662e0f37` seed `0xcbea4383b6ac3613`
- `diff.iced` [getsecq/len4/reject] bytes `664a0f37` seed `0x83a76ead0e5e6aeb`
- `diff.yaxpeax` [getsecq/len4/reject] bytes `664a0f37` seed `0x83a76ead0e5e6aeb`
- `diff.iced` [getsec/len6/reject] bytes `366565660f37` seed `0xf1b97994d18f6d24`
- `diff.yaxpeax` [getsec/len6/reject] bytes `366565660f37` seed `0xf1b97994d18f6d24`
- `diff.iced` [getsec/len3/reject] bytes `660f37` seed `0xd393d8b975b8b286`
- `diff.yaxpeax` [getsec/len3/reject] bytes `660f37` seed `0xd393d8b975b8b286`
- `diff.iced` [getsec/len15/reject] bytes `66676567366565656526652e650f37` seed `0xd263977241c3894a`
- `diff.yaxpeax` [getsec/len15/reject] bytes `66676567366565656526652e650f37` seed `0xd263977241c3894a`
- `diff.iced` [getsec/len7/reject] bytes `67676667260f37` seed `0xcf9f933104aa8fa1`
- `diff.yaxpeax` [getsec/len7/reject] bytes `67676667260f37` seed `0xcf9f933104aa8fa1`
- `diff.iced` [getsec/len9/reject] bytes `666666653e64650f37` seed `0x5da54aa48c862f91`
- `diff.yaxpeax` [getsec/len9/reject] bytes `666666653e64650f37` seed `0x5da54aa48c862f91`
- `diff.iced` [getsec/len8/reject] bytes `6566666664400f37` seed `0xae6f90e23f1c52c8`
- `diff.yaxpeax` [getsec/len8/reject] bytes `6566666664400f37` seed `0xae6f90e23f1c52c8`
- `diff.iced` [getsec/len13/reject] bytes `2626263e67263e66262e440f37` seed `0xfa7eb01da503564e`
- `diff.yaxpeax` [getsec/len13/reject] bytes `2626263e67263e66262e440f37` seed `0xfa7eb01da503564e`
- `diff.iced` [getsecq/len6/reject] bytes `2e67664d0f37` seed `0x22e4d574dc2061ad`
- `diff.yaxpeax` [getsecq/len6/reject] bytes `2e67664d0f37` seed `0x22e4d574dc2061ad`
- `diff.iced` [getsecq/len5/reject] bytes `66644f0f37` seed `0x5a6f08848bd5187f`
- `diff.yaxpeax` [getsecq/len5/reject] bytes `66644f0f37` seed `0x5a6f08848bd5187f`
- `diff.iced` [getsecq/len7/reject] bytes `2e2e6666490f37` seed `0xafe3528c0a31eddd`
- `diff.yaxpeax` [getsecq/len7/reject] bytes `2e2e6666490f37` seed `0xafe3528c0a31eddd`
- `diff.iced` [getsec/len11/reject] bytes `26262e366467662e470f37` seed `0xd2ac69f285d8ab68`
- `diff.yaxpeax` [getsec/len11/reject] bytes `26262e366467662e470f37` seed `0xd2ac69f285d8ab68`
- `diff.iced` [getsec/len10/reject] bytes `65656643674642650f37` seed `0x7b44c096d5b2808f`
- `diff.yaxpeax` [getsec/len10/reject] bytes `65656643674642650f37` seed `0x7b44c096d5b2808f`
- `diff.iced` [getsecq/len12/reject] bytes `6765656666656664654f0f37` seed `0x405aba05502188`
- `diff.yaxpeax` [getsecq/len12/reject] bytes `6765656666656664654f0f37` seed `0x405aba05502188`
- `asm.att.rejected` [vcvtph2bf8] bytes `626a7e2874bc24ef6f9cf0` seed `0x7d1d18b7e9f673e3`
- `diff.iced` [getsecq/len9/reject] bytes `6666676767674b0f37` seed `0xafe386a0a0290e27`
- `diff.yaxpeax` [getsecq/len9/reject] bytes `6666676767674b0f37` seed `0xafe386a0a0290e27`
- `diff.iced` [getsec/len12/reject] bytes `646664643666676667360f37` seed `0x8bd80547b4b854e0`
- `diff.yaxpeax` [getsec/len12/reject] bytes `646664643666676667360f37` seed `0x8bd80547b4b854e0`
- `diff.iced` [getsecq/len10/reject] bytes `6626434045262e4f0f37` seed `0x4af1f4d4678ac4bc`
- `diff.yaxpeax` [getsecq/len10/reject] bytes `6626434045262e4f0f37` seed `0x4af1f4d4678ac4bc`
- `diff.iced` [vcvttbf162iubs/len7/reject] bytes `2e62657ffa6ae8` seed `0x6141d67644f68f32`
- `diff.llvm` [vcvttbf162iubs/len7/reject] bytes `2e62657ffa6ae8` seed `0x6141d67644f68f32`
- `diff.yaxpeax` [vcvttbf162iubs/len7/reject] bytes `2e62657ffa6ae8` seed `0x6141d67644f68f32`
- `diff.iced` [getsecq/len8/reject] bytes `64646636674f0f37` seed `0xeacca4fcb179a1f4`
- `diff.yaxpeax` [getsecq/len8/reject] bytes `64646636674f0f37` seed `0xeacca4fcb179a1f4`
- `diff.iced` [getsec/len14/reject] bytes `67666766672e3e3e663e67400f37` seed `0x61bac4e5a58d3b0c`
- `diff.yaxpeax` [getsec/len14/reject] bytes `67666766672e3e3e663e67400f37` seed `0x61bac4e5a58d3b0c`
