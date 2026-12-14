# Comparing x86 vector maps and scalar extensions with the iced fork

The separate comparison workspace includes [check_map38](src/bin/check_map38.rs), [check_evex0f](src/bin/check_evex0f.rs), [check_fp16](src/bin/check_fp16.rs) and [check_map3a](src/bin/check_map3a.rs). Each uses the Rust decoder and instruction information from [valeria-org/iced at eb021de2c929](https://github.com/valeria-org/iced/tree/eb021de2c929), including the fork's own fixture files. The check runs on byte slices without executing the encoded instructions.

Follow the [comparison workspace setup](../README.md#reproduce) to place the sibling repositories beside Varcha and cache the locked dependencies. Run this from the Varcha root.

```sh
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_map38
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_evex0f
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_fp16
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_map3a
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features xop-check --bin check_xop
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features xop-check --bin check_simd0f
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features xop-check --bin check_amx
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features xop-check --bin check_system
```

`map38-check` enables Varcha encoding and iced instruction information for these executables. `xop-check` also enables the iced encoder for the [XOP](../../backends/x86/XOP.md) and [SIMD 0F](../../backends/x86/SIMD0F.md) sweeps. The default `varcha-comparison` timing binary continues to use decoder-only features when run without that flag. The product workspace does not link the fork.

## 0F 38 results

The run on 13 December 2026 matched 693,015 accepted cases in 16-, 32- and 64-bit modes. The check asserts each row's counts. Cases can overlap across sweeps.

The 0F38 sweep excludes [VEX AMX](../../backends/x86/AMX.md). Its separate comparison covers 1,853,440 cases and 24,520 accepted encodings. The 0F3A comparison excludes XOP, which shares the high two ID bits and has its [own comparison](../../backends/x86/XOP.md). The [system comparison](../../backends/x86/FIXED01.md) covers 202,720 fixed-selector, descriptor and transaction cases.

| Source | Inputs considered | Accepted and compared | Varcha forms |
|---|---:|---:|---:|
| InstructionInfo fixtures | 12,473 | 3,168 | 1,262 |
| DecoderTest fixtures for those forms | 20,867 | 20,537 | 1,262 |
| Legacy 66 0F 38 | 19,200 | 4,350 | 73 |
| MMX 0F 38 without a mandatory prefix | 7,980 | 7,980 | 15 |
| Legacy scalar, SHA, AES, GFNI and Key Locker | 34,992 | 8,100 | 64 |
| VEX CMPccXADD | 221,184 | 12,288 | 32 |
| VEX and EVEX fields | 5,996,544 | 323,194 | 1,052 |
| VEX BMI1 and BMI2 | 122,880 | 28,800 | 24 |
| EVEX VSIB fields and address overrides | 1,024,000 | 155,200 | 64 |
| VEX gathers and overlapping registers | 204,800 | 125,440 | 16 |
| Three-byte VEX with bit 6 clear in byte 2 | 49,152 | 3,958 | 283 |

The InstructionInfo pass considers hexadecimal examples from all three mode files and records the reference codes corresponding to accepted Varcha map 0F 38 instructions. The 1,262 Varcha form IDs correspond to 1,265 iced codes. In particular, VEX VBROADCASTSS and VBROADCASTSD have separate register and memory reference codes with different feature requirements. The pass tests the minimum feature set and removes each required feature in turn. It accounts for AVX on VEX FMA, F16C, VAES, VNNI, IFMA and NE-CONVERT forms and AVX512F on EVEX forms. Varcha groups the fork's INVEPT and INVVPID capability checks under VMX. The BMI sweep covers all ModRM bytes for 0F38 F2, F3 and F5–F7, all pp, W and L choices and two vvvv values in three modes. The APX encodings keep their own IDs and are excluded from this overlap.

The [MMX comparison](../../backends/x86/MMX.md) includes the 15 SSSE3 opcodes on this map. The same executable checks 87 additional MMX and mixed MMX/XMM forms on 0F separately. The latter matched 182 InstructionInfo cases, all 581 DecoderTest inputs and 38,836 of 245,784 prefix and ModRM inputs. Their counts are outside the 0F 38 table.

The legacy scalar sweep checks ADCX, ADOX, CRC32, MOVBE, WRSS, WRUSS, INVEPT, INVVPID, INVPCID, MOVDIRI, MOVDIR64B, ENQCMD ENQCMDS and the four RAO-INT operations. It also checks legacy SHA, GFNI, AES and Key Locker in the same opcode range. It varies operand size, mandatory prefixes in both orders, REX, address size and ModRM, including the high byte registers and RIP-relative data. The [CMPccXADD instruction table](https://cdrdv2-public.intel.com/826290/architecture-instruction-set-extensions-programming-reference.pdf#page=88) gives the memory, register and VEX.vvvv operands. The checker exercises all 16 conditions and both operation sizes, normalizing six condition aliases.

The fork predates [legacy MOVRS in Intel XED](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/movrs/movrs-isa.xed.txt#L199-L222). The two legacy sweeps include 412 MOVRS inputs in the input totals. They assert that the fork rejects them and that Varcha reconstructs them. The accepted totals exclude those 412 cases and their four additional Varcha IDs. The independent LLVM check below covers all four sizes.

The DecoderTest pass restricts the fork's example files to those reference codes and default decoder options. All 330 negative cases in this pass were rejected. The standalone decoder example includes an additional valid prefetch case in DecoderTestMisc64. The field sweeps vary opcode, register and memory ModRM samples, VEX and EVEX prefix fields, masks, vector lengths, addressing overrides and redundant legacy prefixes. They include reserved encodings and unsupported operations. A Varcha map 0F 38 acceptance must be valid in iced. Conversely, an iced decode belonging to the recorded set must be accepted in Varcha. Cases outside that intersection do not measure equivalent invalidity or ISA completeness.

The VEX gather sweep uses strict mode to test the destination, index and mask restrictions. The default decoder also preserves identifiable aliasing cases with `available = false`. Overlapping vector registers are compared by number, even when the data vector and VSIB index have different widths. The [focused tests](../../backends/x86/tests/vex38.rs) check both policies.

For each accepted case the executable checks length, mnemonic, explicit register and memory operands, access masks, arithmetic flags and EVEX decorators. Displacements are compared at the effective address width. Conditional accesses count as structural reads or writes. It re-encodes the borrowed instruction and both `exact` and `from_code` reconstructions, then checks that decoding each result preserves the form, modifiers, operands and effects. Canonical encoding may remove redundant prefixes. If the length changes, the checker verifies the adjusted IP-relative displacement and the original absolute target. The comparison does not require byte identity, model implicit registers or compare execution results.

The last sweep covers a compatibility issue found during the review. In 16- and 32-bit modes, `C4 E2 21 00 D3` and `C4 E2 61 00 D3` select the same VPSHUFB operands. In 64-bit mode the first source is XMM11 and XMM3 respectively. This ignored bit applies when the field selects a register. A reserved vvvv field still requires all four encoded bits to be set, as described in [Intel SDM volume 2A, section 2.3.5.6](https://www.scs.stanford.edu/~zyedidia/docs/x86/intel-manual.pdf#page=532).

## VEX 0F mask instructions

`check_map38` reports the VEX 0F mask instructions separately. They comprise 59 Varcha forms and 55 iced codes. Varcha distinguishes register and memory sources for each KMOV width on opcode 90h. The [KMOV instruction table](https://www.felixcloutier.com/x86/kmovw:kmovb:kmovq:kmovd) specifies AVX512DQ for byte, AVX512F for word and AVX512BW for dword and qword moves. In 16- and 32-bit code W still selects qword mask and memory forms. For the F2 GPR forms Varcha follows the fork's decoding of W=1 as KMOVD outside 64-bit mode.

The mask-register operations include KAND, KANDN, KNOT, KOR, KXNOR, KXOR, KADD, KUNPCK, KTEST and KORTEST. Word-width [KADD](https://www.felixcloutier.com/x86/kaddw:kaddb:kaddq:kaddd) and [KTEST](https://www.felixcloutier.com/x86/ktestw:ktestb:ktestq:ktestd) require AVX512DQ. [KUNPCK](https://www.felixcloutier.com/x86/kunpckbw:kunpckwd:kunpckdq) takes the result width in bits, so BW uses 16 and requires AVX512F. WD and DQ use 32 and 64 and require AVX512BW. All two-operand cases require L=0 and reserved vvvv. Three-register operations require L=1 and encode the middle mask in vvvv.

| Source | Inputs considered | Accepted and compared | Varcha forms |
|---|---:|---:|---:|
| InstructionInfo fixtures | 12,473 | 59 | 59 |
| DecoderTest fixtures | 474 | 474 | 59 |
| Two- and three-byte VEX, address and operand sweep | 217,728 | 6,822 | 59 |

With LLVM MC 21.1 on PATH, [the scalar assembly check](../../backends/x86/tests/counterparts.rs) covers 389 examples for 92 IDs across legacy scalar 0F 38, CMPccXADD and KMOV. [The mask arithmetic and test check](../../backends/x86/tests/opmask.rs) adds 936 examples for the other 39 IDs. Both compare typed selection and encoding against LLVM, then assemble the Intel and AT&T renderings and check the resulting bytes.

```sh
cargo test -p varcha-x86 --all-features --test counterparts --test opmask -- --include-ignored --nocapture
```

## EVEX 0F and maps 5 and 6

The additional sweeps follow the same procedure. Each visits every opcode byte, both W values, all four mandatory prefixes and all four LL combinations. ModRM samples distinguish registers, memory, aliases and grouped shifts. The VSIB sweep above separately exercises vector index 4, high index bits, absent bases and mismatched index and data widths.

The overlap checks use `(ALL_FEATURES & !APX) | STRICT_ENCODING` to match the pinned fork's standard EVEX dialect. They count KNC-specific InstructionInfo rows in the input census but exclude them from comparisons. APX-promoted scalar forms on maps 0F, 0F38 and 0F3A use distinct normalized keys. Their LLVM coverage is documented in the [APX inventory](../../backends/x86/README.md#apx-stack-and-conditional-operations).

| Map | Source | Inputs considered | Accepted and compared | Varcha forms |
|---|---|---:|---:|---:|
| 0F | InstructionInfo | 12,473 | 1,932 | 560 |
| 0F | DecoderTest | 12,821 | 12,593 | 560 |
| 0F | Prefix and operand sweep | 9,603,072 | 392,944 | 560 |
| 5 and 6 | InstructionInfo | 12,473 | 638 | 218 |
| 5 and 6 | DecoderTest | 5,287 | 4,960 | 218 |
| 5 and 6 | Prefix and operand sweep | 14,155,776 | 180,988 | 218 |

The sweeps also found 1,560 cases on 0F and 544 on maps 5 and 6 where [Intel APX Table 3.3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=32) allows a high GPR destination via EVEX.R4. The fork rejects these. Separate assertions verify R16–R31, `Profile` on encoding without APX, and unchanged form, operands and effects with APX enabled. Each enabled case must survive reconstruction and re-encoding. These 2,104 cases are outside the accepted counts in the table.

The EVEX 0F counts include 48 conversions from 32-bit integers to f64 for which the fork reports embedded rounding. The [decoder comparison](../../backends/x86/README.md#why-48-integer-to-double-conversions-differ-from-iced) reports these separately. The direct checker verifies the exact-conversion rule while comparing the other fields. All 228 negative 0F fixtures and 327 negative map 5 and 6 fixtures are rejected. The [0F3A guide](../../backends/x86/README.md#immediate-and-register-controls-on-map-0f3a) documents its own feature rules and comparison.
