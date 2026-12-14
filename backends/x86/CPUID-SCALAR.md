# Scalar CPUID requirements

[`cpuid::requirements`](src/cpuid.rs) reports known identification fields for an instruction form. The Python equivalent is `Instruction.x86_cpuid()`. Each inner group is a conjunction. Any complete group suffices. `None` leaves the form unclassified. It never certifies that a feature is absent or that a processor can execute the instruction.

For example, VEX ANDN tests CPUID.07H.0:EBX[3] for BMI1. Its VEX prefix alone does not require AVX. The [APX promotion](APX-CENSUS.md) additionally checks APX_F and can require APX_NCI_NDD_NF. Legacy CRC32 tests SSE4.2. The APX table for promoted CRC32 lists APX_F alone. XTEST accepts either HLE or RTM. FCMOVcc and F[U]COMI[P] need both CMOV and the x87 FPU.

The [legacy SIMD and state guide](CPUID-LEGACY.md) covers the second comparison batch, including x87, MMX, SSE, legacy crypto, XOP vectors, FMA4 and additional controls.

The [scalar module](src/cpuid/scalar.rs) covers selected extensions in 16-, 32- and 64-bit code, including legacy integer operations, VEX integer operations, XOP bit manipulation, AMD lightweight profiling, register and memory system operations, and AMD 3DNow!. The instruction ID includes the decoded interpretation. Disabling BMI1 can change TZCNT into BSF, while changing the availability of POPCNT leaves the same POPCNT requirement. The query accepts a recognized but disabled instruction. It does not evaluate operating system configuration, privilege, processor mode constraints or fault behavior.

## Independent comparison

The [checker](../../tools/check_scalar_cpuid.py) selects 58 complete ISA labels and scalar members of four mixed labels from the legacy, VEX and XOP sections of the [pinned XED inventory](XED-INVENTORY.md). The mixed labels are LONGMODE for SYSCALL and SYSRET, SSE for SFENCE, SSE2 for LFENCE, MFENCE and MOVNTI, and SSE42 for CRC32. Separate SHA-256 digests pin the selected XED CPUID declarations and the mode, slot, IFORM, ICLASS, ISA set, chip and bytes of each witness. Expected fields come from these inputs and the documented cases below. The checker ignores Varcha's previously recorded names, IDs, bytes after encoding and comparison results.

| Code width | IFORMs | Witnesses | Direct XED field matches |
| ---: | ---: | ---: | ---: |
| 16 | 255 | 663 | 391 |
| 32 | 255 | 708 | 435 |
| 64 | 353 | 1,687 | 1,370 |
| Total by mode | 863 | 3,058 | 2,196 |

The 3,058 witnesses span 876 mode and decoder-slot pairs. Of these witnesses, 2,879 have a single field, 135 require two fields together, 36 have alternative groups and eight check that the query returns `None`. These counts overlap the decoder inventory. They measure individual examples, without implying exhaustive operand coverage.

### Differences and entries missing from XED

| Witnesses | Evidence for the expected result |
| ---: | --- |
| 175 | The XED 3DNOW label has no field tests. [AMD 21928](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/21928.pdf#page=14) identifies the original operations by CPUID.80000001H:EDX[31]. The 137 original examples include FEMMS. [AMD 22466](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/22466.pdf#page=10) places PI2FW, PF2IW, PFNACC, PFPNACC and PSWAPD in the extended set. Those 38 examples use [EDX[30]](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/31116.pdf#page=388). The two Cyrix reciprocal selectors and unassigned trailing bytes remain unclassified. |
| 393 | AMD XOP TBM uses [CPUID.80000001H:ECX[21]](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf#page=116), including immediate BEXTR. The VEX register-control form uses BMI1. |
| 168 | LLWPCB, SLWPCB, LWPINS and LWPVAL use [AMD's LWP bit](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual.pdf#page=523), CPUID.80000001H:ECX[15]. |
| 14 | CLZERO uses [CPUID.80000008H:EBX[0]](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf#page=115). |
| 46 | XED's PENTIUMREAL label covers 34 CMPXCHG8B, eight RDMSR/WRMSR and four RDTSC examples. Their [CPUID.01H:EDX bits](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=450) are 8, 5 and 4 respectively. |
| 10 | SYSCALL and SYSRET test [CPUID.80000001H:EDX[11]](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=525). XED reports LONGMODE or AMD. Intel and AMD have different mode restrictions. |
| 8 | [LAHF/SAHF's CPUID bit](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=525) is specific to 64-bit code. These eight legacy-mode examples return `None`. |
| 8 | XED groups ENDBR32 and ENDBR64 with CET shadow stacks. Their [CET_IBT bit](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=467) is CPUID.07H.0:EDX[20]. Shadow stack forms retain ECX[7]. |
| 32 | [AMD 22466 Table 2](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/22466.pdf#page=10) includes SFENCE in MMX extensions. Use SSE or MMXExt, including aliases differing in the ignored r/m field. |
| 4 | XED gives XTEST the RTM label. [Intel SDM section 17.3.1.3](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=406) permits HLE or RTM, CPUID.07H.0:EBX[4] or EBX[11]. |
| 4 | XED decodes F3 0F 01 FD as RDPRU. [AMD identifies RMPQUERY](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=482) and specifies CPUID.8000001FH:EAX[6]. The same form is unavailable in legacy modes. Plain RDPRU retains CPUID.80000008H:EBX[4]. |

### Reproduce

Run the [XED inventory check](XED-INVENTORY.md#how-to-reproduce) with `--report xed-inventory`. Use the same [XED ZIP](https://github.com/intelxed/xed/archive/65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip) and matching Varcha Python package. The checker reads the static report and ZIP and executes no witness bytes.

```sh
python -I tools/check_scalar_cpuid.py xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip xed-inventory
cargo test --frozen -p varcha-x86 --no-default-features --test cpuid_scalar
cargo test --frozen -p varcha-x86 --all-features --test cpuid_scalar
```
