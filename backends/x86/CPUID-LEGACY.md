# CPUID for legacy SIMD, x87, state and control, XOP and FMA4

[The classifier](src/cpuid/scalar.rs) uses the resolved instruction form, including operand width, mandatory prefix, ModRM selector and register class. For example, `0F D4 C1` uses the MMX register file and SSE2. With a `66` prefix the XMM variant has the SSE2 column alone. `F3 0F 38 DC` selects LOADIWKEY with register sources and AESENC128KL with a memory source. Those forms have different CPUID requirements.

The query identifies the ISA set. A positive result does not predict whether a particular instruction will execute. The XED fields include some CPUID-reported configuration bits such as OSXSAVE for XSAVE and OSPKE for PKU. They do not model all privilege, control register, XCR0, virtualization or exception conditions.

## Independent comparison

The second batch in [check_scalar_cpuid.py](../../tools/check_scalar_cpuid.py) selects 42 XED labels. It excludes the SFENCE, LFENCE, MFENCE, MOVNTI and CRC32 witnesses already covered by [the first batch](CPUID-SCALAR.md). Two independent SHA-256 checks pin the second batch's field declarations and selected witness metadata from the [XED inventory](XED-INVENTORY.md). No instruction under examination is executed.

| Code width | IFORMs | Witnesses | Direct XED field matches |
| ---: | ---: | ---: | ---: |
| 16 | 1,149 | 2,349 | 971 |
| 32 | 1,149 | 2,350 | 972 |
| 64 | 1,192 | 4,213 | 2,373 |
| Total by mode | 3,490 | 8,912 | 4,316 |

These witnesses span 3,650 mode and decoder-slot pairs. A single field suffices for 8,312 witnesses. Another 347 require two fields together and 16 require three together. The checker verifies two alternatives on 142 inputs, three alternatives on eight and no classification on 87. The direct matches include XED's SSE2MMX and SSSE3MMX conjunctions with MMX, FXSAVE64 with long mode, PTWRITE with Intel PT, and Key Locker wide forms with KL, AESKLE and WIDE_KL.

### Manual distinctions and supplements

| Witnesses | Evidence for the expected result |
| ---: | --- |
| 1,881 + 1,388 | [AMD 43479](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/43479.pdf#page=25) places XOP and FMA4 at CPUID.80000001H:ECX[11] and [16] respectively. XOP includes the VEX-encoded VPERMIL2PS/PD. TBM and LWP have separate bits. |
| 1,013 + 20 | XED's X87 label has no field tests. Use the [on-chip x87 FPU bit](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=449), CPUID.01H:EDX[0], for the x87 forms. Leave FWAIT and obsolete FENI, FDISI and FSETPM aliases unclassified. The bit alone does not establish support for historical operations. FISTTP belongs to SSE3. |
| 142 | [AMD 22466 Table 2](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/22466.pdf#page=10) covers fourteen operations on MMX registers, four prefetch hints and SFENCE. Accept SSE or [MMXExt](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/31116.pdf#page=389), CPUID.01H:EDX[25] or CPUID.80000001H:EDX[22]. The 32 SFENCE witnesses are counted separately in the first batch. |
| 57 + 10 | [AMD APM volume 3, system instruction feature table](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=409) lists SVM as CPUID.80000001H:ECX[2] and INVLPGB/TLBSYNC as CPUID.80000008H:EBX[3]. [VMGEXIT](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=533) also requires SEV-ES, CPUID.8000001FH:EAX[3]. Rust tests cover both repeat prefixes for this last distinction. |
| 8 | [STGI](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=511) and [SKINIT](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=503) admit SVM, SKINIT/DEV or SVM Lock. The CPUID fields are 80000001H:ECX[2], 80000001H:ECX[12] and 8000000AH:EDX[2]. SKINIT's pseudocode omits SVM Lock, but its exception table and [APM volume 2 section 15.31](https://www.sra.uni-hannover.de/Lehre/SS24/V_BSB/doc/amd64_manual_vol2.pdf#page=581) explicitly include that path for both instructions. |
| 6 | [LOADIWKEY](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1264) uses KL, CPUID.07H.0:ECX[23]. XED groups it with [AES Key Locker instructions](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=735) which additionally test AESKLE. |
| 4 + 53 | The ordinary [PREFETCHW column](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=525) is CPUID.80000001H:ECX[8] for `0F 0D /1` memory operands. XED also names /3 PREFETCHW. The other PREFETCH_NOP witnesses return `None`. For AMD's additional long-mode and 3DNow! alternatives, use `cpuid::requirements_for` with `Vendor::Amd` and decode the [AMD forms](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=325) first. Intel PREFETCHWT1 retains its separate bit. |
| 14 | The [VIA and Zhaoxin layouts](VENDOR.md) disagree on XCRYPTCTR. The ordinary query leaves it unclassified. Use `PadLockModel::features` for a known vendor. Shared PadLock operations require their presence and enable bits together. The extra Zhaoxin-specific selectors follow the Zhaoxin layout. |

Forms that predate CPUID have no CPUID test. Use [`generation`](GENERATIONS.md) for the processor generation that introduced a form, from the 8086 to the CPUID instruction itself. A profile with `NO_CPUID_FEATURES` marks every form with a CPUID column unavailable, whatever its feature words select.

ENCLV remains unclassified. An [earlier Intel extension reference](https://www.intel.com/content/dam/develop/external/us/en/documents/architecture-instruction-set-extensions-programming-reference-806695.pdf#page=27) associates the ENCLV leaves with CPUID.12H.0:EAX[5]. [Intel SDM revision 090](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=490) reserves that bit.

## C example

A group number identifies a complete alternative. This example checks the three groups returned for STGI. For arbitrary inputs use a size query and handle `VA_UNSUPPORTED` separately.

```c
#include <varcha.h>

int main(void) {
    const uint8_t bytes[] = {0x0f, 0x01, 0xdc}; /* STGI */
    va_profile p;
    va_cursor cursor = {0};
    va_instruction insn = {0};
    va_x86_cpuid_test fields[3];
    size_t n = 0;
    insn.size = sizeof(insn);
    if (va_default(VA_X86, &p) != VA_OK) return 1;
    if (va_step(p, bytes, sizeof(bytes), 1, &cursor, &insn, &n) != VA_OK) return 2;
    if (va_x86_cpuid(&insn, fields, 3, &n) != VA_OK || n != 3) return 3;
    return fields[0].group != 0 || fields[1].group != 1 || fields[2].group != 2;
}
```

## Reproduce

Use the [same inventory, ZIP and Python package](CPUID-SCALAR.md#reproduce) for both batches.

```sh
python -I tools/check_scalar_cpuid.py xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip xed-inventory
cargo test --frozen -p varcha-x86 --no-default-features --test cpuid_legacy
cargo test --frozen -p varcha-x86 --all-features --test cpuid_legacy
```

## REX2 and legacy requirements

For the supported long-mode integer and control operations with no separate
CPUID column, [REX2](https://kib.kiev.ua/x86docs/Intel/APX/355828-009.pdf#page=23)
requires APX_F, bit 21 of CPUID.(7,1).EDX. This also applies with a zero
REX2 payload. A classified legacy form keeps its other requirements.
For example, ADDPS needs APX_F and SSE. SFENCE needs APX_F plus either
SSE or MMXExt. These are feature tests for a resolved instruction.
They make no claim that a processor exists with every combination of
features. In particular Intel specifies that APX_F implies CMOV. The
query retains CMOV explicitly for synthetic feature snapshots.

The public expression holds five tests across at most three alternatives.
A conjunction with the three alternatives for STGI, SKINIT or AMD's
PREFETCH(W) rules would need six. Those queries return `None`. Unknown
legacy instructions also remain unknown. Records carrying `INVALID_LOCK`
or `INVALID_ENCODING` have no CPUID expression. An unavailable instruction
without those flags can still have a precise requirement.

[The comparison](../../tools/check_rex2_cpuid.py) preserves the legacy
prefixes, converts REX and the map escape to a REX2 payload, and requires
the pinned XED adapter to confirm the same slot and form in long mode.
Counts are source rows and can include redundant prefix spellings.
226 transformations did not retain the same XED identity. Across 1,422
slots the other 14,923 transformations gave the following results.

| Rows | Check |
|---:|---|
| 11,710 | APX_F alone for base long-mode forms |
| 2,924 | APX_F with one inherited conjunction |
| 88 | APX_F on each inherited alternative |
| 49 | Unknown or larger than the five-test limit |
| 97 | [MPX](MPX.md) encodings read as reserved NOPs with REX2 |
| 55 | The XED ALL chip admits VIA PadLock or AMD FEMMS under REX2. Varcha rejects these cross-vendor combinations pending evidence. |

The checker repeats the queries with APX disabled. The
[map-0 ALU sweep](XED-INVENTORY.md#rex2-on-map-0) separately checks the
APX_F column across all 22,400 successes, including extended registers.

```sh
python -I tools/check_rex2_cpuid.py xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip xed-inventory path/to/xed_inventory
```
