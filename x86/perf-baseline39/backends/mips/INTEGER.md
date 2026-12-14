# MIPS integer selectors and access masks

Each entry counts distinct, canonical 32-bit instruction selectors **within one profile**. An alternate assembler spelling, a tied-operand shorthand or a byte-order variant does not add a selector. The [offline profile test](tests/integer_profiles.rs) contains explicit field assignments, expected operands and access flags. Both byte orders must decode, format and reconstruct each one. The selectors overlap the larger [GNU signature audit](README.md) and [microMIPS audit](MICRO.md).

| Profile and scope | Selectors | GNU signatures | Additional manual inputs | SDK footprint comparisons in both byte orders |
|---|---:|---:|---:|---:|
| MIPS32r2 delayed integer transfers of control | 23 | 34 | 0 | 134 |
| MIPS64r2 scalar integer computation, HI/LO and GPR data transfers | 103 | 145 | 0 | 572 |
| microMIPS64 5.04 integer additions over microMIPS32 | 45 | 64 | 0 | 256 |
| microMIPS64 6.05 integer additions over microMIPS32 R6 | 54 | 49 | 40 | 276 |

The SDK column counts inputs, each checked as decoded and independently reconstructed. Standard GNU rows use the R2 profiles with the same extra options as the general comparison. Identical words from a single row are collapsed. One assignment per row also runs on the two exact standard presets, another 358 checks. MicroMIPS rows use the exact named presets and two assignments per signature. Repeating them on the two custom feature bundles adds 532 checks. These are subsets of the existing comparison runs.

## Membership and evidence

[MD00087 revision 2.50, Appendix A](https://docs.alexrp.com/mips/mips64_insns_v2_50.pdf#page=397) covers the standard encodings. The register restrictions for [JALR and JALR.HB](https://docs.alexrp.com/mips/mips64_insns_v2_50.pdf#page=202) apply even to a discarded link. The inventory includes JALX under the existing interworking assumption.

- The 23 control transfers comprise eight major-opcode branches, eight REGIMM sign tests including the four link variants, J, JAL, JALX, JR, JR.HB, JALR and JALR.HB. Integer likely branches annul the slot when false. The test validates each slot, rejects a nested branch, moves the pair, checks output capacity before writes, and tests address wrap. It also checks all 4,096 JALR and JALR.HB register assignments across the byte orders, including the 128 unpredictable cases.
- The 103 standard scalar forms include the 32-bit operations available in MIPS64. The enumeration has 17 three-register ALU, conditional-move and MUL forms, 10 immediate forms, 20 shifts and rotates, five byte shuffles and sign extensions, four leading-bit counts, eight bitfield forms, 16 HI/LO operations and 23 GPR data transfers. The transfers include merge loads and stores, LL, LLD, SC and SCD. FP-condition moves and branches, trapping comparisons, system and coprocessor instructions, hints and optional ASEs have separate scopes.

The microMIPS64 lists use [MD00594 revision 5.04, chapter 7](https://docs.alexrp.com/mips/micromips64_insns_v5_04.pdf#page=611) and [revision 6.05, chapter 11](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=455). All of the incremental integer selectors occupy two halfwords. The first halfword comes first in either byte order.

- Both revisions add 36 selectors. These comprise DADD, DADDU, DSUB, DSUBU, DADDIU, 12 doubleword shifts and rotates, DCLO, DCLZ, DSBH, DSHD, six DEXT and DINS forms, LD, SD, LWU, LDP, SDP, LDM, SDM, LLD and SCD.
- The earlier revision adds nine more with DADDI, DMULT, DMULTU, DDIV, DDIVU, LDL, LDR, SDL and SDR.
- R6 adds 18 instead. The eight three-register product and quotient/remainder forms have explicit destinations. The other ten are DAHI, DATI, DAUI, DALIGN, DLSA, DBITSWAP, LDPC, LWUPC, LLDP and SCDP. LLDP/SCDP use the default paired-reservation configuration. Setting XNP disables their checked emission.
- The width differential also contains the six DMFC/DMTC forms for coprocessors 0, 1 and 2. Those bank transfers are outside the integer counts. The same applies to shared-width encodings and optional application-specific extensions.

The diagrams for DSRA32 on [5.04 page 313](https://docs.alexrp.com/mips/micromips64_insns_v5_04.pdf#page=313) and [6.05 page 239](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=239) print a low field of 0x84. That value selects DINSM. Tables 7.13 and 11.14 and [GNU's DSRA32 entry](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/2bc7af1ff7732451b6a7b09462a815c3284f9613/opcodes/micromips-opc.c#L699) support 0x88. The test distinguishes both words and checks all 24,576 doubleword bitfield assignments across releases and byte orders, 16,640 valid and 7,936 invalid. See [the microMIPS source decisions](MICRO.md#independent-assembly-and-conflicting-sources) for DLSA, DALIGN and the R6 signed nine-bit LLD and SCD offsets.

## Access query

With the Rust `info` feature, `standard::effects(&i)` and `micro::effects(&i)` return the same `Access` type for their respective modes. The additive SDK entry points for standard MIPS are `va_mips_standard_effects(view, &out)` with `va_mips_standard_access`, C++ `instruction.mips_standard_effects(out)` and Python `instruction.mips_standard_effects()` returning `MipsStandardAccess`. The microMIPS query remains separate. Queries for the wrong mode return unsupported in C and C++ and no result in Rust or Python.

- `gpr_read` includes address registers and retained bits of merge loads and inserts. `gpr_written` includes implicit links to $31. JALR writes only its explicit destination. Both masks omit constant $0. For example, `jalr $3, $4` reads mask 0x10 and writes 0x08.
- `memory_bits`, `element_bits` and `count` describe the full object, even for partial transfers. Hints have zero data width. `register_mask` names pair and list data registers, including $0. A paired conditional store reads both data registers and potentially writes memory, returning its result only in the first register.
- The masks are potential physical accesses. Instruction modifiers carry HI/LO, conditional, reservation, link and annul semantics. The query preserves the encoded register fields of unpredictable forms. Such forms reject checked emission. Disabled features also retain structural information. For edited inputs, the SDK validates changed operands before returning a footprint. Reconstruct edited Rust instructions with `standard_from_code` or `micro::from_code` before inspecting effects.

## Reproducing the comparisons

```text
cargo test --frozen -p varcha-mips --all-features --test integer_profiles
cargo test --frozen -p varcha-mips --all-features --test integer_profiles -- --ignored
python tools/check_mips.py /path/to/opcodes/mips-opc.c
python tools/check_micromips.py /path/to/opcodes/micromips-opc.c
```

The ignored test needs MIPS-enabled `llc` and `llvm-objcopy` in `LLVM_BIN` or on PATH. LLVM 23.1.5 matched the 252 standard assembly inputs. The test converts branch targets to byte offsets and requests the hardware division encoding. LLVM lacks microMIPS64 assembly here.

The SDK scripts check the installed package against the pinned GNU 2.45 [standard](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/2bc7af1ff7732451b6a7b09462a815c3284f9613/opcodes/mips-opc.c) and [microMIPS](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/2bc7af1ff7732451b6a7b09462a815c3284f9613/opcodes/micromips-opc.c) tables as inert data. The integer comparison uses GNU operand read/write, memory, delayed branch and HI/LO flags. The manuals supply retained destination bits, implicit pairs and lists, R6-only encodings and memory writes for GNU's old SCACHE and INVALIDATE spellings. No instructions under inspection are executed. This evidence does not establish hardware outcomes, an exhaustive rejected-word inventory or coverage of every MIPS extension.
