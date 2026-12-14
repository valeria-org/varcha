# CPUID for x86 vector, mask and tile encodings

Use [`cpuid::requirements`](src/cpuid.rs) to inspect an instruction on any host. Each alternative lists the direct CPUID tests for the operation. For example, EVEX.256 VADDPS accepts AVX512F with AVX512VL, or AVX10 enabled with a version of at least one. VEX.256 VADDPS uses AVX. Changing only the encoding can change the answer.

The [implementation](src/cpuid/vector.rs) uses the same form selectors as the decoder. The query creates no host dependency and adds no fields to compact instructions. A missing classification returns `None`. A classified but incomplete register snapshot can also give `None` from `Requirements::evaluate`. Register masks, subleaf indices and minimum versions remain visible through [the bindings](../../bindings/README.md).

## Profile behavior

An `AVX10` profile enables the converged AVX-512 families and VEX mask operations, including the AVX-512 part of promoted KMOV. GFNI, VAES, VPCLMULQDQ and APX remain separately selectable. AVX512ER, AVX512PF, 4VNNIW, 4FMAPS and VP2INTERSECT have no such alternative. See [Intel's AVX10 enumeration](https://cdrdv2-public.intel.com/855340/361050-004-intel-avx10.2-spec.pdf#page=20). When testing older feature combinations in isolation, start from `Profile::new` or explicitly remove `AVX10` from `extensions_hi`. The generic profile keeps it enabled.

The [AVX10 additions](AVX-CENSUS.md) have separate controls. For example, a subset of version 2 permits AVX10_V1_AUX as an independent alternative. BMM and VPMLDSABFLYDQ require both the AVX10 enable bit and the corresponding subleaf feature. AMX row operations shared with ACE accept either AMX_AVX512 or ACE with the required version. The direct columns include mirrored AMX fields when the pinned descriptions supply them. Newer proposals in these files may differ from shipped silicon.

The direct tests do not establish OS or firmware configuration, XCR0, extended address-register support or privilege. A Varcha profile describes enabled families and inherited requirements separately. For instance, an AVX-512 profile checks foundation support in addition to the selected subextension. The query also makes no prediction about actual execution of an unavailable or constrained instruction.

## Independent comparison

The [checker](../../tools/check_vector_cpuid.py) selects 156 ISA sets from the [pinned Intel XED inventory](XED-INVENTORY.md) before reading Varcha results. It parses the feature fields as data and compares 75 expressions, including entire alternative groups, over 17,621 active mode and slot combinations and 16,566 distinct mode and IFORM pairs. There are 688 additional slot entries excluded by XED mode restrictions. APX and scalar extensions have [separate](APX-CENSUS.md) [comparisons](CPUID-SCALAR.md). AMD FMA4 and XOP are outside this denominator.

| Mode | Witnesses |
|---|---:|
| 16 | 21,526 |
| 32 | 22,767 |
| 64 | 41,908 |
| Total | 86,201 |

85,561 expressions match XED directly. In 634 cases the expected column follows these Intel instruction tables. The checker pins the original records and witnesses before applying the corrections. The six reviewed [`reserved-bf16-sae`](AVX-CENSUS.md#gaps-and-source-disagreements) witnesses are the EVEX.b register forms of VCVTTBF162IBS and VCVTTBF162IUBS, one per mode. They are unavailable records with an invalid-operand #UD diagnostic and report no CPUID requirement. For exactly those six, the checker verifies that outcome, strict rejection and refused encoding instead of an expression, and it fails if one is missing. They stay in the witness counts above. Before the rule they were among the direct matches, then 85,567. The available witnesses of the same IFORMs keep the comparison.

| Encoding | Cases | Direct feature tests |
|---|---:|---|
| [VEX.128 VPCLMULQDQ](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1527) | 20 | PCLMULQDQ and AVX |
| [EVEX.128/256 BF16](https://cdrdv2-public.intel.com/929355/326018-093-sdm-vol-2c.pdf#page=38) | 156 | BF16 with VL on the AVX-512 path |
| [EVEX.128/256 GFNI](https://cdrdv2-public.intel.com/868140/253666-089-sdm-vol-2a.pdf#page=542) | 158 | GFNI with VL on the AVX-512 path |
| [EVEX VAES](https://cdrdv2-public.intel.com/851055/252046-079-sdm-change-document.pdf#page=203) | 240 | VAES with VL at 128/256 bits or F at 512 bits on the AVX-512 path |
| [EVEX VPCLMULQDQ](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1527) | 60 | VPCLMULQDQ with VL at 128/256 bits or F at 512 bits on the AVX-512 path |

For every witness with an AVX10.1 version alternative, the checker also decodes with AVX10 alone plus any required independent extension, then removes AVX10. For the three crypto families it separately removes their own feature. These comparisons retain APX for extended addresses. All 59,667 enabled and 60,204 disabled decisions must preserve the ISA form. [Offline tests](tests/cpuid_vector.rs) compare compact, summary and full decoding, exercise snapshot evaluation, and check refused encoding with an unchanged buffer.

Run `python -I -B tools/check_vector_cpuid.py XED.zip REPORT` against an installed wheel with the XED source archive and the report directory from `tools/check_xed_inventory.py --report`. The Windows SDK recipe runs this automatically with `--xed-inventory`.
