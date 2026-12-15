# Static Intel APX coverage

The [pinned Intel XED APX sources](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f) contain 2,460 distinct encoding patterns in six instruction files. Varcha decodes at least one concrete example for every pattern in this revision. The comparison uses the [4,119-record XED stream](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/tests/tests-apx/test-00029/stdout.reference) and seven separately assembled LLVM examples.

| Unit | XED stream | With LLVM examples | In XED metadata |
| --- | ---: | ---: | ---: |
| Instruction classes (`ICLASS`) | 173 | 178 | 178 |
| Operand forms (`IFORM`) | 1,268 | 1,274 | 1,274 |
| Encoding rules (`PATTERN`) | 2,453 | 2,460 | 2,460 |

One XED form can have multiple patterns. One pattern can match multiple operand widths and register choices. The combined examples exercise 1,697 distinct Varcha form IDs. These IDs reflect Varcha's own choices about width and modifiers. They do not have a one-to-one relationship with any XED column.

## JMPABS structural decoding

[Intel APX revision 7 §3.1.3.3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=37) specifies a fixed eight-byte absolute target after REX2.M0=0 and opcode A1 in long mode. W=1 or any 66, 67, F0, F2 or F3 prefix causes #UD. The other REX2 payload bits and segment overrides are ignored.

The default decoder retains the complete span and target for these forbidden combinations. W and the forbidden size or repeat prefixes set `INVALID_ENCODING`. LOCK sets `INVALID_LOCK` independently. The prefix bytes remain available for exact replay. A forbidden 67 cannot select a different address width. Strict decoding rejects the encoding and checked emission refuses an unavailable record. A missing target suffix requests the remaining bytes or reports truncation on final input. A layout requiring more than 15 bytes is invalid as soon as the opcode determines its width.

The [structural test](tests/apx_promoted.rs) crosses 128 low-map REX2 payloads with 40 prefix sequences. The 5,120 complete inputs include 512 valid encodings, 128 invalid only because of LOCK and 4,480 with another forbidden field or prefix. The test checks APX-disabled profiles, legacy AAD boundaries, compact summaries, offsets, diagnostics and the eight incomplete target lengths. These checks are independent of the XED pattern count.

## EVEX.B4 with a vector register

[APX](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf) repurposes EVEX P0 bit 3 as B4, the fifth bit of a general-purpose ModRM.rm or SIB base. A vector register in ModRM.rm keeps its fifth bit in EVEX.X, as in AVX-512, so B4 does not select it. Varcha ignores B4 for these registers and keeps the form available. The pinned XED kit agrees: `62 F9 6C 48 58 CB` decodes as `vaddps zmm1, zmm2, zmm3`, the same as without B4, and `62 B9 6C 48 58 CB` as `vaddps zmm1, zmm2, zmm19`. LLVM 21 reads the first as `zmm19` and the second as a mask register. The differential fuzzer records this as `llvm-lacks-apx-evex-form`.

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

## CPUID requirements

For each of the 4,126 examples, the checker compares `Instruction.x86_cpuid()` on the default, strict, APX-disabled and synthetic profiles. The requirements remain the same when availability changes. The five pinned [XED CPUID files](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f) and the `APX_F_AMX_BASE` line of [ace-1/cpuid.xed.txt](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/ace-1/cpuid.xed.txt#L25) give 36 groups for the 31 ISA labels in the examples. Each group requires every test in it to hold. Any one group suffices. That ACE line gives the promoted LDTILECFG and STTILECFG the ACE path of their VEX forms, each with APX_F.

The checker compares the leaf, subleaf, result register, mask, value and comparison operator. It ignores order within and between groups but preserves multiplicity. It applies the 670 N3 corrections above and interprets the XED `avx10_ver1` record as a minimum version. [Intel APX chapter 2](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=18) requires both CPUID.07H.1:EDX[19] and CPUID.24H.0:EBX[7:0] ≥ 1 for AVX10.1. The version field can admit later versions. The 20 [KMOV examples](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=179) also admit the corresponding AVX-512 feature in place of AVX10.1. That feature is AVX512DQ for KMOVB, AVX512F for KMOVW and AVX512BW for KMOVD and KMOVQ. Both alternatives require APX_F.

| CPUID expression structure | Examples |
| --- | ---: |
| One test | 19 |
| Two tests together | 4,005 |
| Three tests together | 80 |
| Two alternatives, with two and three tests respectively | 22 |

The examples cover 28 distinct expressions using 28 different field tests. Counting each example once gives 4,148 groups and 8,379 test occurrences. The check covers the CPUID columns of the APX instruction tables. For example, [promoted CRC32](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=165) lists APX_F alone, [POPCNT](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=205) lists APX_F, POPCNT and APX_NCI_NDD_NF, and [TILELOADDRS and TILELOADDRST1](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=247) list APX_F and AMX-MOVRS. A match does not establish that the processor can run the instruction. [Inherited sensitivities and XCR0 state](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=41) can impose additional conditions.

## Reproduce

Install the matching Varcha Python package in a clean environment. Download the [XED source ZIP](https://github.com/intelxed/xed/archive/65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip) and pass its location to the [standalone checker](../../tools/check_apx_census.py).

```sh
python -I tools/check_apx_census.py xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip
```

The checker pins all six `*isa.xed.txt` files and the XED input and output by a combined SHA-256. A separate digest pins the five `cpuid-apx-f*.xed.txt` inputs. It verifies each reference offset against the original bytes. It identifies exactly one pattern using the map, opcode, mandatory prefix, ModRM class, fixed group, W, ND, NF and SCC where applicable. It separately checks the ISA label and expected mnemonic. In the stream 787 patterns appear once and 1,666 appear twice. It verifies instruction boundaries, replay, availability and stable identities across default, strict, APX-disabled and synthetic profiles. The companion [stream checker](../../tools/check_xed.py) compares formatted operands and canonical bytes.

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
