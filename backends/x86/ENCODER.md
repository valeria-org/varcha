# Canonical x86 encoding

Run the offline comparison from the Varcha root against [valeria-org/iced at eb021de2c929](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel). Only text fixtures are needed. No reference library is linked and no decoded instructions are executed.

```text
cargo test --frozen -p varcha-x86 --all-features --test canonical
cargo run --frozen -p varcha-x86 --features encode --example check_encoder -- ../iced/src/UnitTests/Intel/Decoder
```

Append `--details` to print file and line numbers, source and expected bytes, the reason for each difference and the Varcha output where applicable. A `project-*` entry reports bytes for a **different, explicitly edited input** after requiring rejection of the original. The [example](examples/check_encoder.rs) uses the same mode, initial IP, per-row IP overrides and dialect choices as the [decoder comparison](examples/check_decoder.rs).

## Three independent questions

1. **What did the decoder consume?** Check that the pristine span covers the input and that every supplied constant-offset tuple matches. The ordinary decoder and memory comparisons separately check fixture operands and field positions. The encoder test never uses the pristine span to supply output bytes.
2. **Can this form be constructed?** Call `from_code` with the profile, form ID, modifiers and value operands. No original buffer, mnemonic, next IP or effects are supplied. For IP-relative memory, discard the cached displacement and retain the absolute target. This checks that lengths can change without losing the destination.
3. **Which bytes did it emit?** Call `encode` at the original IP, check exact capacity failure and unchanged output on a short buffer, then compare `encode_fields`, re-decoding and the [reference output](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/encoder/tests/mod.rs#L46-L112). Check form, flow, effects, operands, modifiers and the end-relative position and length of each displacement and immediate. For 1,328 VEX or XOP rows without a logical constant-offset tuple, verify a physical trailing register-selector byte. Five checked MPX encodings lose an ignored 67 prefix and the RIP displacement changes by one. The target stays fixed.

### Pinned results

The six decoder and three memory files contain 101,398 rows. Removing 3,743 `INVALID` and 27 `noencode` rows leaves **97,628 eligible**. An explicit output appears on 20,827 rows and differs from the original on 20,803. The remaining rows use the input bytes as the expected output. Counts below overlap other decoder and memory inventories.

| Mode | Eligible | Explicit | Changed | Checked builds | Exact bytes | Other valid choice | Checked refusal |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 21,359 | 6,723 | 6,722 | 20,976 | 20,960 | 16 | 383 |
| 32 | 21,360 | 6,724 | 6,723 | 20,977 | 20,961 | 16 | 383 |
| 64 | 54,909 | 7,380 | 7,358 | 52,982 | 52,944 | 38 | 1,927 |
| Total | 97,628 | 20,827 | 20,803 | 94,935 | 94,865 | 70 | 2,693 |

The [round-trip checks](examples/check_encoder/roundtrip.rs) constrain every byte in each allowed alternative.

* **48 exact-conversion cases.** On W0 register VCVTDQ2PD, VCVTUDQ2PD, VCVTSI2SD and VCVTUSI2SD the source fits in a double. As in [Intel XED](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx512f/avx512-foundation-isa.xed.txt#L709-L725), EVEX.b selects no active rounding here. Clear it and encode LL as 2 for packed or 0 for scalar. For example, `62 F1 7E 9B E6 D3` becomes `62 F1 7E CB E6 D3`.
* **22 register pairs.** Varcha retains the explicit `ADDR_OVERRIDE` modifier. The register operands use no address calculation. For example, `66 67 4E 00 EC` emits `67 44 00 EC` and iced elects `44 00 EC`. Both encode ADD SPL, R13B.
* **366 exact matches** in the [Knights Corner](KNC.md) dialect drop ignored SSS bits. Only those bits may differ in the raw modifiers and the effective mask, control and eviction settings must match. These rows already count in the exact column.

The [regressions](tests/canonical.rs) cover two corrected cases. Bare 90 keeps its existing implicit-width ID 24720. An explicit 66 90 retains the selected width with ID 73872 in 16-bit code and 41104 in 32- or 64-bit code. REX.W 90 uses ID 139408 and takes precedence over 66. For example, `66 4E 90` now emits `48 90`. The mnemonic remains `nop`. This preserves seven width-specific fixtures without changing `nop(profile)`, PAUSE or the extended XCHG forms. Legacy SIMD emits the address override ahead of the mandatory selector, so MOVUPD uses `67 66 0F 10 08` in all three modes. The original byte span retains redundant prefixes and original ordering.

## Unchecked oracle inputs

Among 2,697 eligible rows using `NoInvalidCheck`, four already pass normal construction. All other 2,693 are recognized but unavailable. For each, the comparison requires an invalid-opcode diagnostic, strict rejection, checked-constructor rejection and encoder failure without mutating the output. It then examines the fixture's proposed encoding independently.

| Family | Still unavailable | Available after an explicit change |
| --- | ---: | ---: |
| AMX | 32 | 31 |
| EVEX | 543 | 438 |
| Forbidden LOCK | 71 | 2 |
| MONTMUL address width | 28 | 0 |
| MPX | 22 | 12 |
| MVEX | 1,234 | 161 |
| Reserved register | 111 | 0 |
| PTWRITE | 0 | 8 |
| Total | 2,041 | 652 |

For **652** entries the test explicitly removes an invalid encoding marker for a reserved field, drops an invalid LOCK from an AMD CR8 transfer, clears reserved MVEX controls or masks off the extra BND register extension as iced did. The new forms must pass ordinary construction and match every expected byte. These comparisons do not increase the count of encodable original inputs. Of the **2,041** still-unavailable outputs, 1,911 keep the source bytes. The other 130 change an MVEX hint (70), a control or debug register prefix (32), a MONTMUL spelling (25) or a prohibited MPX RIP-relative form (3). The checker verifies the exact byte changes and rejects the resulting encodings as well.

### Why each input is refused

The [classifier](examples/check_encoder/refusal.rs) assigns every refused input one structural reason and the checker asserts the counts. Where a one-field repair exists, the repaired bytes must decode as an available instruction. Each rule is an architectural fault or a reserved encoding, so Varcha's checked encoder must refuse it. The original bytes remain available only through exact replay of the decoded record. No refusal called for an encoder change.

| Reason | Still unavailable | Available after an explicit change | Rule |
| --- | ---: | ---: | --- |
| MVEX reserved conversion on memory | 1,164 | 0 | SSS selects a conversion or broadcast the form does not list. Clearing SSS gives a valid form. See [KNC.md](KNC.md). |
| MVEX reserved swizzle on a register | 70 | 0 | As above for the register swizzle table. |
| MVEX ignored rounding selector | 0 | 161 | EH=1 on a register form without rounding control keeps SSS bits the reference clears. |
| EVEX zeroing with a memory destination | 351 | 0 | Stores, down-converting moves, compress and extract. EVEX.z must be 0 for a memory destination (#UD). |
| EVEX destination equal to a source | 192 | 0 | Complex FP16 multiply and multiply-add raise #UD if the destination equals either source. |
| EVEX reserved vector length | 0 | 438 | EVEX.L'L = 3 without rounding control on scalar forms. |
| AMX tile operands not distinct | 32 | 0 | The tile operations require three different tiles (#UD). |
| AMX tile register extension | 0 | 28 | R, X, B or vvvv select a tile above tmm7. |
| AMX memory without SIB | 0 | 3 | Tile loads and stores require a SIB byte. |
| LOCK on MOV CR without the AMD alternative | 62 | 2 | #UD. The two available cases drop LOCK under the AMD CR8 profile. |
| LOCK with a register destination | 9 | 0 | #UD. |
| Reserved control register | 80 | 0 | CR1, CR5–CR7 and CR9–CR15 raise #UD. |
| Reserved debug register | 24 | 0 | DR8–DR15 raise #UD. |
| Reserved segment register field | 7 | 0 | MOV to CS or to segment field 6 or 7. |
| MPX with 16-bit addressing | 16 | 0 | BND operations raise #UD with 16-bit addressing. |
| MPX RIP-relative BNDLDX or BNDSTX | 6 | 0 | Three keep the source bytes. Three are the 67h variants described above. |
| MPX bounds register above BND3 | 0 | 12 | The reference masks the register extension. |
| MONTMUL address size | 28 | 0 | Varcha requires 32-bit addressing, see [VENDOR.md](VENDOR.md). |
| PTWRITE with 66 | 0 | 8 | The operand-size prefix is reserved. |
| Total | 2,041 | 652 | |

The 70 builds with another valid choice are also reviewed. In 48 the reference keeps an EVEX.b with no effect on an exact conversion, and in 22 Varcha keeps an explicit 67 that the record requests. Building the same instructions without that modifier gives the reference bytes. XED and LLVM [side with Varcha on all 70](#apx-avx102-and-the-70-other-choices).

## APX, AVX10.2 and the 70 other choices

iced predates APX, AVX10.2, AVX10.3 and several newer extensions. [The XED and LLVM comparison](OPINFO.md#apx-and-avx102) re-encodes the canonical bytes of all 2,962 APX form IDs, the 258, 258 and 262 AVX10.2 IDs, the 171 AVX10.3 IDs of each mode and the 175 mode and form pairs whose mnemonic iced lacks, a register and a memory representative each where they exist: 8,094 rows, with 36 rows of EVEX SM4 forms only LLVM calls AVX10.2. XED's encoder returns Varcha's bytes for 4,501 and LLVM's for 4,731 of the 6,638 it reads. No difference is a wrong Varcha encoding:

* **Form identity.** A REX2 form ID keeps REX2, and both references drop it when no extended register needs it, byte for byte (1,787 XED and 1,809 LLVM rows). Where a form ID fixes the operand direction, the immediate count form, an alias ModRM.reg or an ignored field, the reference picks another encoding of the same instruction: XED decodes it with the same ICLASS, registers and memory widths and Varcha decodes it, available, to the same listing (770 XED and 60 LLVM rows).
* **Reference encoders.** XED cannot encode EVEX in 16-bit code (878), drops the ZU of IMULZU (56), fails on the register forms of the zero-extending VMOVD and VMOVW (8) and emits PREFETCHWT1 or RDSSPQ bytes for reserved prefetches and NOPs (20). LLVM 21 reads REX2 PUSH and POP with W=0 as PUSHP and POPP (4), ignores a mandatory prefix before REX2 (13), drops 66 from REX2 ENTER, LEAVE and the x87 environment operations (6) and reads Zhaoxin's SM2 as MONTMUL (6).
* **Legacy twin.** 1 XED and 9 LLVM differences repeat the legacy form's.

The same client checks the 70 iced rows with another valid choice, given the output of `check_encoder --details`. Both references read iced's bytes and Varcha's as the same instruction: XED with the same IFORM in all 70, and LLVM with the same record in the 22 address-size rows while it rejects iced's EVEX.b on the 48 exact conversions. Neither encoder emits iced's bytes. Both keep the 67 of the 22 register pairs (XED with the other operand direction for 9) and clear the ignored EVEX.b, as Varcha does, except that XED cannot encode the 16 conversions in 16-bit code.

```sh
cargo run --release -p varcha-x86 --features encode --example check_encoder -- \
    ../iced/src/UnitTests/Intel/Decoder --details > target/a5ref/check_encoder.txt
python3 -I -B tools/check_opinfo_refs.py --varcha target/release/examples/opinfo_refs \
    --xed target/a5ref/xed_opinfo --tablegen target/a5ref/x86-21.json --iced ../iced \
    --encoder-details target/a5ref/check_encoder.txt
```

## Every form

The [per-form round trip](OPINFO.md#every-form-encodes-and-decodes-back) builds every form ID of eleven dialect profiles in all three modes with a register and a memory operand shape: 4,598, 4,597 and 8,222 IDs and 8,127, 8,126 and 14,492 shapes. Each must encode, decode to the same instruction and be canonical: dropping any legacy prefix or REX byte must change the decoded instruction, and a three-byte VEX prefix appears only when the two-byte form cannot express it. All pass. The test found two encoder-only IDs. Validation now rejects the long-mode LOCK form of MOV CR8. The reader now decodes the other, PAUSE with REX2 (0x106390), as [XED reads it](README.md#legacy-selections-and-branches), so it encodes as `F3 D5 00 90` and decodes back. Against the decoder, every XED-witnessed form ID builds except MONTMUL with 16-bit addressing and RMPQUERY outside long mode, which exist only structurally.

The **27 excluded rows** include eight VEX/EVEX gathers with missing VSIB addressing and 19 MVEX cases with a missing mandatory mask. They have separate structural and checked-refusal assertions. The 3,743 negative decoder rows belong to the decoder comparison.

## Code inventory

The [inventory check](examples/check_encoder/inventory.rs) joins `Encoder/OpCodeInfos.txt` and the three `Code.NotDecoded*.txt` lists against the fixture labels. The 4,936 labels describe 1,894 reference mnemonic entries, including non-instruction names.

| Reference entries | Count | Varcha representation |
| --- | ---: | --- |
| With eligible inputs | 4,915 | 4,913 have checked builds. Only [Montmul_16 and Montmul_64](VENDOR.md) are structural throughout. Varcha requires 32-bit addressing for the original MONTMUL. |
| Waiting x87 aliases | 14 | WAIT and a nonwaiting x87 operation, checked as 58 typed sequences including FS, operand-size changes and the old FPU selectors. |
| Popw_CS | 1 | [16-bit early dialect](EARLY.md), `0F`. The reference also constructs `66 0F` in 32-bit code. Varcha does not apply the early dialect there. |
| DeclareByte, DeclareWord, DeclareDword, DeclareQword | 4 | Literal data outside the instruction decoder. |
| Zero_bytes, INVALID | 2 | Empty emission and the invalid sentinel, outside the instruction catalog. |

The construction-only cases follow the settings in the [reference tests](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/encoder/tests/non_decoded_tests.rs). These fixture labels do not imply silicon support or a one-to-one mapping between the two libraries' form IDs.
