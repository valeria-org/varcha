# Static Intel APX coverage

The [pinned Intel XED APX sources](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f) contain 2,460 distinct encoding patterns in six instruction files. Varcha decodes at least one concrete example for every pattern in this revision. The comparison uses the [4,119-record XED stream](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/tests/tests-apx/test-00029/stdout.reference) and seven separately assembled LLVM examples.

| Unit | XED stream | With LLVM examples | In XED metadata |
| --- | ---: | ---: | ---: |
| Instruction classes (`ICLASS`) | 173 | 178 | 178 |
| Operand forms (`IFORM`) | 1,268 | 1,274 | 1,274 |
| Encoding rules (`PATTERN`) | 2,453 | 2,460 | 2,460 |

One XED form can have multiple patterns. One pattern can match multiple operand widths and register choices. The combined examples exercise 1,697 distinct Varcha form IDs. These IDs reflect Varcha's own choices about width and modifiers. They do not have a one-to-one relationship with any XED column.

## Family counts

| Family | Classes | Forms | Patterns | Patterns hit by XED | XED examples | LLVM additions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ADX and BMI | 15 | 92 | 92 | 92 | 92 | 0 |
| CMPccXADD | 16 | 32 | 32 | 32 | 32 | 0 |
| Conditional compare and test | 32 | 320 | 640 | 640 | 1,088 | 0 |
| Conditional transfers and SETcc | 48 | 176 | 320 | 320 | 576 | 0 |
| Explicit MSR | 4 | 6 | 6 | 4 | 4 | 2 |
| KMOV | 4 | 20 | 20 | 20 | 20 | 0 |
| MOVRS | 1 | 2 | 3 | 0 | 0 | 3 |
| Other promoted | 13 | 18 | 25 | 25 | 43 | 0 |
| RAO-INT | 4 | 8 | 8 | 8 | 8 | 0 |
| Scalar integer, shifts and counts | 27 | 586 | 1,300 | 1,300 | 2,244 | 0 |
| Stack and absolute jump | 7 | 7 | 7 | 7 | 7 | 0 |
| Tile transfers | 7 | 7 | 7 | 5 | 5 | 2 |
| Total | 178 | 1,274 | 2,460 | 2,453 | 4,119 | 7 |

The grouping assigns each instruction class to one family. Other promoted instructions include CRC32, MOVBE, MOVDIRI, MOVDIR64B, ENQCMD(S), INVEPT, INVPCID, INVVPID, WRSS and WRUSS. Of the 2,460 patterns, 2,318 are in EVEX map 4, 111 in map 2, 20 in map 1 and four each in maps 3 and 7. Three use REX2 for JMPABS, PUSHP and POPP. General REX2 use with existing legacy instructions is outside this denominator.

## Independent feature check

The checker derives the `APX_NCI_NDD_NF` requirement from the [Intel APX revision 7 instruction tables](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=129) and the selected instruction and fields. It compares each decision with Varcha and then counts the differences from the [XED CPUID labels](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/cpuid-apx-f.xed.txt). A profile with APX enabled and this bit absent is synthetic. [Intel section 3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=42) says Intel processors advertising APX_F also advertise APX_NCI_NDD_NF.

| Requires APX_NCI_NDD_NF | XED label ends in `_N3` | Other XED label |
| --- | ---: | ---: |
| Intel tables require it | 3,274 | 666 |
| Intel tables do not require it | 4 | 175 |

Of the 670 differing examples, 642 are plain `APX_F` scalar promotions. Another eight each are LZCNT, POPCNT and TZCNT. Their tables require the extension even with ND and NF clear. The four differences in the other direction are [POP2 and POP2P](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=319) and [PUSH2 and PUSH2P](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=323). These use the ND field to carry the second register and their tables specify APX_F alone. The conditional ADX and BMI rules follow the selected ND or NF value, as shown for [ADCX](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=134) and [ANDN](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=144).

## Reproduce

Install the matching Varcha Python package in a clean environment. Download the [XED source ZIP](https://github.com/intelxed/xed/archive/65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip) and pass its location to the [standalone checker](../../tools/check_apx_census.py).

```sh
python -I tools/check_apx_census.py xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip
```

The checker pins all six `*isa.xed.txt` files and the XED input and output by a combined SHA-256. It verifies each reference offset against the original bytes. It identifies exactly one pattern using the map, opcode, mandatory prefix, ModRM class, fixed group, W, ND, NF and SCC where applicable. It separately checks the ISA label and expected mnemonic. In the stream 787 patterns appear once and 1,666 appear twice. It verifies instruction boundaries, replay, availability and stable identities across default, strict, APX-disabled and synthetic profiles. The companion [stream checker](../../tools/check_xed.py) compares formatted operands and canonical bytes.

The seven additional byte strings are fixed in the script. Reproduce them with LLVM MC 21.1.0 using `llvm-mc -triple=x86_64 -show-encoding --output-asm-variant=1` on this source.

```asm
.intel_syntax noprefix
movrs r16b, byte ptr [r18]
movrs r16w, word ptr [r18]
movrs r16d, dword ptr [r18]
tileloaddrs tmm3, [r16 + r17]
tileloaddrst1 tmm3, [r16 + r17]
rdmsr r16, 2
wrmsrns 2, r17
```

These checks consume static data. They do not run the instructions, establish processor support, test all reserved fields or exhaust operand combinations, effects and privilege conditions. The pattern discriminator is specific to the pinned examples and does not implement XED's general encoding grammar.
