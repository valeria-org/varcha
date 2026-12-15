# AVX10 bit matrix and butterfly instructions

The generic x86 profile enables both optional extensions. A custom profile needs the base `AVX10` flag plus the corresponding flag in `Profile::extensions_1`. These features are individually enumerated. Setting a version number alone leaves them disabled. `avx10_version` reports the base AVX10 requirement as `Some(1)`.

| Extension | Option bit | CPUID leaf 24H, subleaf 1 | Instructions |
| --- | ---: | --- | --- |
| `AVX10_BMM` | 60 | ECX[1] | VBMACOR16X16X16, VBMACXOR16X16X16, VBITREV |
| `AVX10_BFLY` | 61 | ECX[7] | VPMLDSABFLYDQ |

The independent conditions agree with the Intel XED [BMM](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-bmm/cpuid.xed.txt) and [BFLY](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-bfly/cpuid.xed.txt) tables.

## Operand access and assembly

`Bmm::MacOr` and `Bmm::MacXor` read and update the destination accumulator, with two more full-width register or register/memory inputs. They require a YMM or ZMM destination. `Bmm::BitReverse` accepts XMM, YMM and ZMM and supports a writemask with merging or zeroing. The formatter uses the [architecture specification's VBITREV spelling](https://x86ecosystem.org/wp-content/uploads/2026/11/ACE_v2_AVX10_3_Specification_public.pdf#page=32). LLVM calls it VBITREVB. `Bmm::build` accepts Intel-order operands, vector width in bits and `EvexOptions`.

`vpmldsabflydq` accepts a destination, second vector, twiddle vector or full-width memory source and an immediate byte. All three vector lengths are valid. The immediate is included when computing the next instruction address for RIP-relative memory. No instruction in these families accepts broadcast or embedded rounding. Only VBITREV permits masking.

[Intel 319433-063, pages 85–87](https://cdrdv2-public.intel.com/932753/319433-063-architecture-instruction-set-extensions-programming-reference.pdf#page=85) describes the source selection in detail. `bfly_control` reports the twiddle selector, source pairing, butterfly direction and the three reserved high bits of the current immediate. Pair selections 0 and 1 consume the old destination, giving an explicit read mask of 15. Pair selections 2 and 3 supply both inputs from the second register, giving 14. The write mask is always 1. No integer arithmetic flags change.

Bits 7–5 are reserved. Keep them clear when choosing a control byte for new code. Varcha preserves all eight bits to represent existing encodings, including the GNU fixtures' `0x7b`. XED accepts an unrestricted imm8. The access model uses the documented low fields and makes no execution guarantee for reserved values.

## Reproduce the comparisons

Use the [LLVM X86 MC directory](https://github.com/llvm/llvm-project/tree/a8d64261bc4d45209be621bd01a4349aa99e50dd/llvm/test/MC/X86) for `VARCHA_LLVM_X86` and [GNU binutils i386 test directory](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/gas/testsuite/gas/i386/) for `VARCHA_BINUTILS_I386`. Tests only read the published expected encodings and disassembly text.

```text
cargo test -p varcha-x86 --all-features --test avx10_matrix -- --include-ignored
```

| Reference files | 32-bit | 64-bit | Distinct form IDs × operand kinds in each mode |
| --- | ---: | ---: | ---: |
| `avx512bmm-{32,64}-intel.s` | 17 | 21 | 7 × 2 |
| `{x86-64-,}avx10-vpmldsabflydq-intel.d` | 15 | 15 | 3 × 2 |

All 68 published examples match normalized Intel text, operands, lengths, exact canonical bytes, typed construction, form-ID reconstruction and feature checks. The register/memory combinations cover the [14 XED BMM patterns](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-bmm/avx10-bmm-isa.xed.txt) and [six BFLY patterns](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-bfly/avx10-bfly-isa.xed.txt). The GNU set contains only one immediate value. Separate local tests exercise edits across all four pair selections, instruction relocation, reserved fields and invalid operands. These are static comparisons and do not test execution on a processor. On 15 December 2026 both reference tests passed on rustbox at `fa653b9`, with the LLVM tree at `a8d64261` now on that host.
