# SVE and SME profile comparisons

The [AARCHMRS inventory](INVENTORY.md) identifies 1,328 instructions in the A64 `sve` subtree and 838 in `sme`. The [simple SVE comparison](SVE-SHARING.md) checks 1,004 of them, with a separate comparison for FEXPA. This comparison checks the other 1,161 records. The three scopes partition instruction records. They sample different numbers of words and profiles.

## ZA.H FADD and FSUB

The VGx2 and VGx4 forms accept either `FEAT_SME_F16F16` or `FEAT_SME_F8F16`. The four Arm records are `fadd_za_zw_2x2_16`, `fadd_za_zw_4x4_16` and their FSUB counterparts. The earlier decoder missed the second path on all 44 witnesses in the inventory. Both paths still require SME2, streaming mode and ZA. Enabling the FP8 path leaves half-precision FMLA and FMOPA and BF16 group arithmetic on their own gates.

| Selected profile | Available | `sme::Info::feature` | `sme::Info::extensions` |
|---|---|---|---|
| SME2 alone or with SME_F8F32 | No | SME2 and SME_F16F16 | 0 |
| SME2 with SME_F8F16 | Yes | SME2 | SME_F8F16 |
| SME2 with SME_F16F16, with or without SME_F8F16 | Yes | SME2 and SME_F16F16 | 0 |

The metadata keeps the original requirement when both routes or neither route are enabled. The C and C++ extended queries and the Python `arm_sme_info` method report the same masks. The [direct tests](tests/sme.rs) check SM and ZA, access masks, the neighboring forms and emission after a caller changes `available`.

The [LLVM MC 21.1.0 check](tests/sme_inventory/late.rs) enumerates four index registers, eight offsets and every aligned Z group. Each operation has 512 VGx2 and 256 VGx4 encodings. This gives 1,536 words per profile. LLVM independently accepts all 4,608 cases with one or both feature paths enabled. The comparison uses explicit typed operands, text and assembled bytes. SME2 alone or with SME_F8F32 rejects all 3,072 remaining cases. Varcha retains those forms as disabled and refuses checked encoding.

## Wider inventory

The [external reader](tests/sve_inventory/later.py) applies twelve fixed operand patterns to the Arm bit diagrams. It keeps LLVM 23.1.5 `+all` witnesses with the corresponding mnemonic or one of its listed aliases. The 13,645 distinct candidates supply 13,355 witnesses, including 3,665 SVE words and 9,690 SME words. Every record has at least one. LLVM decodes a single object again for each configuration, with each address and word checked against the source. The reader pins the source and result digests.

The [37 configurations](tests/scalable_profiles.rs) cover base profiles, SVE2.1 through SVE2.3, SME2.1 through SME2.3, individual optional groups and combined profiles. LLVM and Varcha agree on 494,135 decisions. For the 137,130 enabled cases, Varcha emits the original bytes and reconstructs the decoded operation with the typed API. The other 357,005 retain their decoded form and reject checked construction and emission, even if a caller sets `available`.

These are explicit comparisons between feature sets. For example, LLVM includes BF16 with SME, while Varcha requires BF16 to be selected separately. LLVM's SME FP8 accumulation switches also include FP8, and Varcha's SME_F8F16 includes SME_F8F32. The fixture selects each implied prerequisite explicitly on the other side. The `+sme,+sme-fa64` comparison uses SME, SVE and BF16 in Varcha. It checks which sampled instructions are visible. It does not evaluate whether an arbitrary instruction can execute under a given SVCR value. The comparison does not enumerate every operand, feature combination, preferred alias, lane value or trap.

## Reproduce

Use the external [pinned Instructions.json](INVENTORY.md) as `VARCHA_AARCHMRS`, set `VARCHA_LLVM_ARM23` to LLVM 23.1.5 `llc` with `llvm-objdump` alongside, and make Python and LLVM MC 21.1.0 available on PATH.

```sh
cargo test --frozen -p varcha-arm --all-features --test scalable_profiles -- --ignored
cargo test --frozen -p varcha-arm --all-features --test sme --test sme_inventory -- --include-ignored za_half
```
