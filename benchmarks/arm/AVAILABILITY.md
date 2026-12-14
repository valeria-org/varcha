# ARM64 SIMD availability

This record describes a historical A64 comparison before backend isolation. Reproducing the recorded totals requires its original revisions and harness. Use the [active A64 gate](README.md#active-a64-gate) for current builds.

A profile can lack the feature needed to execute a known instruction. The reader now retains the original word, form, operands, modifiers, nominal effects and length, and reports `available = false`. The checked encoder and assembler refuse those forms. A malformed field still gives the same error as in the enabled profile. These tests cover Advanced SIMD arithmetic, lane operations, shared FP/SIMD transfers and vector crypto. The [A64 CRC32 comparison](../../backends/arm/A64-PROFILES.md#crc32-correction) covers that separate feature. A32 and Thumb policies are unchanged.

Run the dedicated [comparison](availability.rs) with a snapshot that already recognizes disabled scalar FP instructions and predates these Advanced SIMD changes. It needs the same core as the current tree. The baseline here includes the conditional data optimization.

```powershell
python -I -B benchmarks/arm/compare.py target/compact45/cond --all-features --asimd-profiles
```

The matrix comprises 40 high bytes, every setting of bits 23 through 10, and two settings of the bottom ten bits. There are ten profiles, including FP16, several subextension combinations and disabled register banks. The fully enabled results must be identical except for the [assigned pair loads with equal destinations](../../backends/arm/A64-PROFILES.md#constrained-transfers). For these 3,072 words the comparison requires an inactive pair, checking shape against the archived reading with only bit 10 of Rt2 toggled. The archived reader returned `Invalid` when the shared bank was enabled and `Unsupported` when disabled. In the nine restricted profiles all other changes require a previous result of `Unsupported`.

| Result | Word and profile pairs |
| --- | ---: |
| Identical on the fully enabled profile | 1,307,648 |
| Identical on restricted profiles | 9,426,934 |
| Retained constrained FP pair loads across all profiles | 30,720 |
| Recovered with the feature disabled | 1,547,226 |
| Invalid for the same reason as the enabled reference | 794,672 |
| Total | 13,107,200 |

The recovered cases include 110,754 vector crypto cases. Each recovered record must match the old enabled result with only the profile and availability changed. The comparison also checks physical SIMD effects, compact read and scan state, expansion, refusal of typed assembly, refusal of checked encoding even after manually setting `available`, and preservation of the output buffer.

This matrix measures changes in the decoder. The [SIMD tests](../../backends/arm/tests/asimd.rs), [FP inventory](../../backends/arm/tests/fp_inventory.rs) and [crypto inventory](../../backends/arm/tests/extension_inventory.rs) supply separate positive and negative checks. Neither the matrix nor the assembly comparisons establish behavior on a particular processor.
