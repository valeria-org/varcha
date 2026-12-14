# varcha-fuzz summary

| Field | Value |
|---|---|
| family | x86 |
| mode | 64 |
| generator | structured |
| campaign seed | 0x1352961 |
| threads | 2 |
| cases | 1458880 |
| wall seconds | 181.6 |
| worker CPU seconds | 127.3 |
| llvm-mc CPU seconds | 19.0 (735 runs) |
| total CPU hours | 0.0406 |
| failures (unexplained) | 23 |
| distinct reproducers | 6 |
| profile | `Profile { target: X86, extensions: 9223370937330565119, extensions_hi: 17793722677530198015, extensions_2: 15, mode: 64, options: 9115268053611832319 }` |
| xed | v2026.11.29 (D:/binsnake/disassemblers/varcha/target/wip-x86scope27/xed/obj/wkit/bin/xed.dll) |

## Counts

| Key | Count |
|---|---:|
| FAIL.diff.xed | 23 |
| agree.iced | 1273639 |
| agree.llvm | 1232952 |
| agree.xed | 1353987 |
| agree.yaxpeax | 1257885 |
| asm.att.equivalent.address-size-without-memory-dropped | 1 |
| asm.att.equivalent.default-segment-dropped | 1586 |
| asm.att.equivalent.encoding-choice | 24 |
| asm.att.equivalent.ignored-segment-dropped | 1 |
| asm.att.equivalent.segment-without-memory-dropped | 3 |
| asm.att.equivalent.x87-st0-st0 | 3 |
| asm.att.equivalent.xchg-operand-order | 721 |
| asm.att.rejected.bnd-prefix-keyword | 4353 |
| asm.att.rejected.llvm-own-listing-also-fails | 2435 |
| asm.att.rejected.rel-target-unreachable-without-redundant-prefixes | 19 |
| asm.att.rejected.reservednop-mnemonic | 3 |
| asm.att.same-bytes | 141127 |
| asm.att.same-text | 301265 |
| asm.att.text-differs.equivalent.branch-relaxation-f2-spelling | 1 |
| asm.att.text-differs.equivalent.xchg-operand-order | 86 |
| asm.att.text-differs.llvm-own-listing-also-fails | 124 |
| asm.att.text-differs.llvm-urdmsr-register-order | 8 |
| asm.intel.equivalent.address-size-without-memory-dropped | 78 |
| asm.intel.equivalent.default-segment-dropped | 1586 |
| asm.intel.equivalent.encoding-choice | 1150 |
| asm.intel.equivalent.ignored-segment-dropped | 281 |
| asm.intel.equivalent.segment-without-memory-dropped | 735 |
| asm.intel.equivalent.x87-st0-st0 | 8 |
| asm.intel.equivalent.xchg-operand-order | 721 |
| asm.intel.rejected.bnd-prefix-keyword | 4353 |
| asm.intel.rejected.intel-far-keyword | 15 |
| asm.intel.rejected.llvm-own-listing-also-fails | 2560 |
| asm.intel.rejected.rel-target-unreachable-without-redundant-prefixes | 19 |
| asm.intel.rejected.reservednop-mnemonic | 3 |
| asm.intel.same-bytes | 138777 |
| asm.intel.same-text | 297431 |
| asm.intel.text-differs.equivalent.branch-relaxation-f2-spelling | 1 |
| asm.intel.text-differs.equivalent.xchg-operand-order | 86 |
| asm.intel.text-differs.llvm-absolute-address-truncated | 2568 |
| asm.intel.text-differs.llvm-intel-moffs64-truncated | 102 |
| asm.intel.text-differs.llvm-own-listing-also-fails | 1278 |
| asm.intel.text-differs.llvm-urdmsr-register-order | 8 |
| cases.structured | 1458880 |
| construct.same-bytes | 466578 |
| diff.iced.newer-than-oracles.ace | 1 |
| diff.iced.newer-than-oracles.avx10.3 | 97 |
| diff.iced.oracle-lacks-apx | 79321 |
| diff.iced.oracle-lacks-isa | 460 |
| diff.iced.structural.i64-opcode | 15324 |
| diff.iced.structural.iced-nic-length | 53562 |
| diff.iced.structural.invalid-lock | 11743 |
| diff.iced.structural.reserved-encoding | 2684 |
| diff.iced.structural.unavailable | 21121 |
| diff.iced.udb | 928 |
| diff.llvm.llvm-accepts-rex2-reserved-opcode | 20030 |
| diff.llvm.llvm-accepts-rex2-vendor-opcode | 263 |
| diff.llvm.llvm-amd-rel16-branch | 684 |
| diff.llvm.llvm-apx-evex-short-modrm | 6 |
| diff.llvm.llvm-apx-sib-base101 | 90 |
| diff.llvm.llvm-exceeds-15-bytes | 7119 |
| diff.llvm.llvm-ignores-field.evex-aaa | 144 |
| diff.llvm.llvm-ignores-field.evex-ll | 855 |
| diff.llvm.llvm-ignores-field.evex-pp | 46 |
| diff.llvm.llvm-ignores-field.evex-r4 | 39 |
| diff.llvm.llvm-ignores-field.evex-u | 170 |
| diff.llvm.llvm-ignores-field.evex-z | 24 |
| diff.llvm.llvm-ignores-field.mandatory-prefix | 11824 |
| diff.llvm.llvm-ignores-field.modrm-reg | 15 |
| diff.llvm.llvm-ignores-field.prefix-and-fields | 983 |
| diff.llvm.llvm-ignores-field.rex-before-escape | 217 |
| diff.llvm.llvm-ignores-field.several | 1715 |
| diff.llvm.llvm-lacks-apx-evex-form | 2 |
| diff.llvm.llvm-lacks-rex2-form | 2379 |
| diff.llvm.llvm-only-accepts | 766 |
| diff.llvm.llvm-prefix-token | 124177 |
| diff.llvm.llvm-rejects-variant.operand-size-prefix | 741 |
| diff.llvm.llvm-rejects-variant.sal-alias | 852 |
| diff.llvm.llvm-rejects-variant.test-alias | 277 |
| diff.llvm.llvm-rejects-variant.w1-on-w-ignored-form | 21 |
| diff.llvm.llvm-rejects.iced-agrees | 6464 |
| diff.llvm.newer-than-oracles.ace | 1 |
| diff.llvm.newer-than-oracles.avx10.3 | 97 |
| diff.llvm.prefix-before-vector-escape | 3642 |
| diff.llvm.structural.i64-opcode | 15307 |
| diff.llvm.structural.iced-nic-length | 1317 |
| diff.llvm.structural.invalid-lock | 1610 |
| diff.llvm.structural.reserved-encoding | 2221 |
| diff.llvm.structural.unavailable | 20902 |
| diff.llvm.udb | 928 |
| diff.xed.structural.i64-opcode | 15324 |
| diff.xed.structural.iced-nic-length | 53562 |
| diff.xed.structural.invalid-lock | 11743 |
| diff.xed.structural.reserved-encoding | 2683 |
| diff.xed.structural.unavailable | 21001 |
| diff.xed.xed-accepts-rex2-vendor-opcode | 245 |
| diff.xed.xed-lacks-withdrawn-amx | 1 |
| diff.xed.xed-lacks-zhaoxin-selector | 17 |
| diff.xed.xed-padlock-exact-selector | 60 |
| diff.xed.xed-rex2-udb | 234 |
| diff.yaxpeax.newer-than-oracles.ace | 1 |
| diff.yaxpeax.newer-than-oracles.avx10.3 | 97 |
| diff.yaxpeax.oracle-lacks-apx | 79321 |
| diff.yaxpeax.oracle-lacks-isa | 765 |
| diff.yaxpeax.prefix-before-vector-escape | 1650 |
| diff.yaxpeax.structural.i64-opcode | 15324 |
| diff.yaxpeax.structural.iced-nic-length | 53744 |
| diff.yaxpeax.structural.invalid-lock | 11743 |
| diff.yaxpeax.structural.reserved-encoding | 2616 |
| diff.yaxpeax.structural.unavailable | 21121 |
| diff.yaxpeax.udb | 928 |
| diff.yaxpeax.yaxpeax-only-accepts | 113 |
| diff.yaxpeax.yaxpeax-rejects.iced-agrees | 13572 |
| encode.identical | 192460 |
| encode.ok | 466578 |
| encode.refused-structural | 104672 |
| encode.refused.rel8-out-of-range-without-redundant-prefixes | 41 |
| encode.roundtrip-equivalent | 466578 |
| replay.exact | 571291 |
| stream.bytes | 3323357 |
| stream.final-truncated | 2201796 |
| stream.instructions | 378631 |
| stream.need-more | 7152924 |
| stream.nonfinal-early-error | 2228790 |
| stream.nonfinal-exact | 1135893 |
| stream.sequences | 182512 |
| stream.splits | 3505869 |
| varcha.accepted | 571291 |
| varcha.error.Invalid | 426140 |
| varcha.error.Operand | 457 |
| varcha.error.Truncated | 84614 |
| varcha.error.Unsupported | 376378 |
| varcha.unavailable | 104672 |
| xed-vote.llvm.llvm-only-accepts.varcha | 766 |
| xed-vote.llvm.llvm-rejects.iced-agrees.llvm | 75 |
| xed-vote.llvm.llvm-rejects.iced-agrees.varcha | 6389 |
| xed-vote.yaxpeax.yaxpeax-only-accepts.varcha | 113 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.varcha | 13496 |
| xed-vote.yaxpeax.yaxpeax-rejects.iced-agrees.yaxpeax | 76 |
| xed.available.reserved-bf16-sae | 1 |
| xed.available.same | 466899 |
| xed.identity.rmpquery-amd-assignment | 1 |
| xed.identity.same | 466899 |
| xed.operands.address-only-memory | 42 |
| xed.operands.agen-segment | 1351 |
| xed.operands.equal | 434951 |
| xed.operands.gpr32-ignored-w | 341 |
| xed.operands.is4-immediate | 16 |
| xed.operands.lsl-source-width | 109 |
| xed.operands.masked-store-destination | 323 |
| xed.operands.reserved-nop-fields | 1906 |
| xed.operands.segment-source-width | 306 |
| xed.operands.selector-register-width | 216 |
| xed.operands.string-accumulator | 16988 |
| xed.operands.string-io-port | 4355 |
| xed.operands.system-implicit-registers | 24 |
| xed.operands.ud-operand-width | 555 |
| xed.operands.x87-implicit-st0 | 4238 |
| xed.operands.xed-register-block | 9 |
| xed.operands.xlat-table | 1170 |
| xed.profile.force-reserved-nop | 5283 |
| xed.profile.no-sev-es | 5 |

## Reproducers

- `diff.xed` [Some(Unsupported)/reject/len8] bytes `662e6665f3d50090` seed `0xbf2212ee61af1857`
- `diff.xed` [Some(Unsupported)/reject/len5] bytes `f365d50090` seed `0xb21e74de88f3dcaa`
- `diff.xed` [Some(Unsupported)/reject/len4] bytes `f3d50090` seed `0x3e7bd5c287e7b11e`
- `diff.xed` [Some(Unsupported)/reject/len7] bytes `6666f366d50090` seed `0x444d314f584c927f`
- `diff.xed` [Some(Unsupported)/reject/len11] bytes `f326262e65266636d50090` seed `0xef76cbfc719511b6`
- `diff.xed` [Some(Unsupported)/reject/len15] bytes `2667676567f366f2f3f36466d50090` seed `0x1de4f5f08856a3c9`
