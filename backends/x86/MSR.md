# Explicit MSR operands in x86-64

Varcha reads and writes **instruction encodings**. It never accesses the registers named in these instructions. The twelve forms below use two explicit operands, a 64-bit data register and an address. The address is a 64-bit register or a 32-bit immediate. Reads write the first operand and read the second. Writes read both. No form changes arithmetic flags.

| Intel operands | Legacy or VEX | APX EVEX | Feature |
| --- | --- | --- | --- |
| `urdmsr data, address` | F2 0F38 F8 /r | F2 map 4 F8 /r | USER_MSR |
| `uwrmsr address, data` | F3 0F38 F8 /r | F3 map 4 F8 /r | USER_MSR |
| `urdmsr data, imm32` | F2 map 7 F8 /0 | F2 map 7 F8 /0 | USER_MSR |
| `uwrmsr imm32, data` | F3 map 7 F8 /0 | F3 map 7 F8 /0 | USER_MSR |
| `rdmsr data, imm32` | F2 map 7 F6 /0 | F2 map 7 F6 /0 | MSR_IMM |
| `wrmsrns imm32, data` | F3 map 7 F6 /0 | F3 map 7 F6 /0 | MSR_IMM |

All forms use ModRM.mod=11. For the register pair, ModRM.r/m is the data register and ModRM.reg is the address register in both directions. The memory encodings of F2/F3 F8 still select ENQCMD and ENQCMDS. Map 7 requires ModRM.reg=000 and carries exactly four immediate bytes. The field is an unsigned bit pattern with no relocation. For VEX and EVEX, L must be zero and the reserved inverted source field must be all ones. EVEX requires U=1, with only V4 set in the last prefix byte. NF, ND, masking and zeroing are unavailable.

## Selecting and editing

`MsrOp::build` selects legacy or VEX for the first 16 registers and APX if either register has index 16–31. `build_evex` forces the APX form. `msr_op` identifies an explicit operation. Both `exact` and `from_code` keep the selected form and reject edits requiring a different one. `select` also accepts `urdmsr`, `uwrmsr`, `rdmsr` and `wrmsrns`. Zero-operand `rdmsr` and `wrmsrns` retain their existing form IDs, implicit registers and independent feature requirements.

```rust
use varcha_core::Operand;
use varcha_x86::{DEFAULT, MsrOp, Register, encode, msr_op};

let args = [Register::RAX.operand(), Operand::Imm(2)];
let i = MsrOp::Urdmsr.build(DEFAULT, &args).unwrap();
assert_eq!(msr_op(&i), Some(MsrOp::Urdmsr));
let mut out = [0; 15];
let n = encode(&i, 0, &mut out).unwrap();
assert_eq!(&out[..n], &[0xc4, 0xe7, 0x7b, 0xf8, 0xc0, 2, 0, 0, 0]);
```

`Profile::extensions_hi` bit 52 selects `USER_MSR` (CPUID.7.1:EDX[15]) and bit 53 selects `MSR_IMM` (CPUID.7.1:ECX[5]). Both are in `SYSTEM_EXTENSIONS`. EVEX additionally requires `APX`. AVX and the optional APX NCI/NDD/NF extension are independent. Named hardware presets gain neither bit automatically. Missing features leave the structural decode available for inspection and prevent checked assembly.

The explicit RDMSR and WRMSRNS forms require CPL 0. For an available form, diagnostics report general protection at CPL 1–3. The user forms have no ring-zero requirement. An available encoding is no guarantee that a given address is accessible. OS controls, permission bitmaps, the contents of the address register, the implemented MSR set, virtualization and enabled APX state are outside the profile. See [Intel instruction set extensions, revision 059, chapter 2](https://cdrdv2-public.intel.com/865891/319433-059-architecture-instruction-set-extensions-programming-reference_2025-0930.pdf#page=106) and [Intel APX revision 7, exception tables 4.22 and 4.23](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=109).

## Reference differences

- [Intel APX §§6.69–70](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=252), the XED [legacy and VEX rules](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/user-msr/user-msr-isa.xed.txt), [APX rules](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/apx-f-user-msr-isa.xed.txt) and [concrete examples](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/tests/tests-apx/test-00029/stdout.reference) place the URDMSR destination in ModRM.r/m. Thus `62 EC 7F 08 F8 C8` reads into r16 using r17. LLVM MC 21.1.0 reverses the register fields and emits a final byte of C1 for that spelling. Varcha follows Intel. Immediate addresses retain all 32 bits, including values that LLVM's assembly parser accepts only with signed spelling.
- The Intel extensions tables show W0 for F6 and F8. XED leaves W unspecified for F6 in both [VEX](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/msr-imm/msr-imm-isa.xed.txt) and [EVEX](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/apx-f-msr-imm-isa.xed.txt). The APX manual lists W as N/A for [RDMSR](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=212) and [WRMSRNS](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=258). Both decoder modes accept F6 with either W value and canonicalize to W0. VEX and EVEX F8 require W0.

## Offline checks

```sh
cargo test -p varcha-x86 --all-features --test msr
cargo test -p varcha-x86 --all-features --test msr llvm_msr -- --ignored --nocapture
```

The first command checks representative bytes for each ID, all 2,560 legal register pairs across forms and directions, prefix boundaries, invalid fields, feature removal, privilege metadata, explicit accesses, editing and text. The optional test assembles 3,328 examples per dialect with LLVM MC. With LLVM 21.1.0, Intel and AT&T each give 2,096 exact matches and 1,232 URDMSR reversals (16 × 15 legacy and 32 × 31 APX unequal pairs). It requires every mismatch to exchange precisely these operands. An LLVM version correcting the entire discrepancy also passes. No test executes any sample bytes.
