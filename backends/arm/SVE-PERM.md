# A64 scalable permutations, vector ADR and bitmasks

[`sve::perm::forms()`](src/sve/perm.rs) enumerates 90 identities across 25 mnemonics. The 86 additions correspond to 36 AARCHMRS records. Four existing destructive SPLICE arrangements retain their codes and gain the SME alternative.

## Construction and edits

Use `Perm::select` with the canonical mnemonic, element width in bits and `Shape`. Use `Perm::of` to recover an identity and `example()` for an editable template on its primary profile. Operand indices are zero-based. Vector and predicate numbers use `sve::z` and `sve::p`. List counts and all immediates use `Operand::Imm`.

```rust
use varcha_arm::{A64, SVE2, sve::{self, perm::{Perm, Shape}}};
use varcha_core::Operand::Imm;

let op = Perm::select("splice", 64, Shape::Constructive).unwrap();
let args = [sve::z(13).unwrap(), sve::p(6).unwrap(), sve::z(31).unwrap(), Imm(2)];
let i = op.assemble(A64.with_options(SVE2), 0, &args).unwrap();
let facts = sve::info(&i).unwrap();
assert_eq!(facts.vector_read, 0x80000001);
assert_eq!(facts.vector_written, 1 << 13);
```

| Operation | Shape | Explicit operands | Feature choices |
| --- | --- | --- | --- |
| ADR | Plain, Sxtw, Uxtw | Zd, Zn, Zm, shift 0–3 | SVE |
| ORR, EOR, AND | Plain | Zd, Zd, mask | SVE or SME |
| DUPM | Plain | Zd, mask | SVE or SME |
| DUP indexed | Plain | Zd, Zn, index | SVE or SME |
| DUPQ | Plain | Zd, Zn, index | SVE2.1 or SME2.1 |
| EXT | Destructive | Zd, Zd, Zm, offset 0–255 | SVE or SME |
| EXT | Constructive | Zd, Zn, 2, offset 0–255 | SVE2 or SME |
| EXTQ | Plain | Zd, Zd, Zm, offset 0–15 | SVE2.1 or SME2.1 |
| SPLICE | Destructive | Zd, Pg, Zd, Zm | SVE or SME |
| SPLICE | Constructive | Zd, Pg, Zn, 2 | SVE2 or SME |
| TBL | Plain | Zd, Zn, 1, Zm | SVE or SME |
| TBL | TablePair | Zd, Zn, 2, Zm | SVE2 or SME |
| TBLQ | Plain | Zd, Zn, 1, Zm | SVE2.1 or SME2.1 |
| TBX, TBXQ | Plain | Zd, Zn, Zm | SVE2 or SME for TBX, SVE2.1 or SME2.1 for TBXQ |
| PMOV | ToPredicate or ToVector | Pd, Zn, portion or Zd, Pn, portion | SVE2.1 or SME2.1 |
| ZIP1/2, UZP1/2, TRN1/2 on Q | Plain | Zd, Zn, Zm | SVE with F64MM or SVE_PERM256 |
| ZIPQ1/2, UZPQ1/2 | Plain | Zd, Zn, Zm | SVE2.1 or SME2.1 |

The SVE2.1 and SME2.1 paths require the matching SVE2 or SME2 option and the corresponding extension. The .2 and .3 options imply .1 within that family. The streaming masks describe alternative profiles. Current streaming state and VL are runtime inputs outside the static decoder.

ADR uses a vector register base and offset. A plain ADR accepts .S or .D lanes. SXTW and UXTW use .D. `address_bits`, `extend` and `immediate_shift` describe the calculation. `Address::None` and absent transfer sizes reflect the lack of a memory access. Relocation leaves these register-relative bytes unchanged.

List membership starts at Zn and wraps modulo 32. The explicit count is fixed. TBX and TBXQ also read the destination for lanes outside the table. [PMOV to vector](https://arm.jonpalmisc.com/latest_aarch64/pmov_z_pi) zeroes the rest of the destination for index zero. Nonzero indices insert into the old destination, which adds Zd to the read mask. [PMOV to predicate](https://arm.jonpalmisc.com/latest_aarch64/pmov_p_zi) replaces the predicate. Use the predicate width for either direction. The mandatory explicit index is below 1, 2, 4 or 8 for B, H, S or D. Rebuild with `assemble` to refresh stored effects after edits.

Indexed [DUP](https://arm.jonpalmisc.com/latest_aarch64/dup_z_zi) takes an element in the first 512 bits, including the Q arrangement. DUPQ selects within 128 bits. Index zero on DUP can print as a scalar MOV. The encoded source is still the corresponding Z register.

## Bitmask identity

The logical immediate uses A64 DecodeBitMasks. The operand is the unsigned lane pattern in its smallest B/H/S/D arrangement. Periods of two and four bits use a repeated byte. Retaining the mask preserves ignored high rotation bits on decoded instructions. Fresh assembly chooses canonical bits. Changing a mask to a different arrangement requires selecting its new identity. Empty, all-one and discontiguous masks that cannot be represented are rejected. [DUPM](https://arm.jonpalmisc.com/latest_aarch64/dupm_z_i) prints as MOV when that spelling would not choose the signed-byte DUP encoding. Disable aliases to see the explicit mnemonic.

## Quadword permutation feature paths

The March 2026 AARCHMRS and LLVM 21.1 references cover the F64MM path. The September 2026 Arm pseudocode for [ZIP](https://arm.jonpalmisc.com/latest_aarch64/zip1_z_zz), [UZP](https://arm.jonpalmisc.com/latest_aarch64/uzp1_z_zz) and [TRN](https://arm.jonpalmisc.com/latest_aarch64/trn1_z_zz) adds FEAT_SVE_PERM256 as an alternative and requires a maximum implemented VL of at least 256 bits. Effective VL must also be at least 256. The newer alternative permits these forms during streaming execution.

`sve::info` reports SVE with F64MM as the primary requirement. `Perm::alternative_extensions()` exposes the optional `ext::SVE_PERM256` bit 61 in `Profile::extensions`, named `sve-perm256`. Combine it with SVE or SVE2. This only enables the six .Q identities. Setting either path asserts an implementation with sufficient maximum VL. Profiles carry no concrete VL. Compare the effective length with `Perm::minimum_vl_bits()` or pass it to the binding's SVE details query. The newer path has internal feature tests and specification evidence. Neither LLVM 21.1 nor the checked LLVM 23.1.5 build offers an independent SVE_PERM256 switch.

## Independent comparison

```sh
cargo test --frozen -p varcha-arm --all-features --test sve_perm
cargo test --frozen -p varcha-arm --all-features --test sve_inventory -- perm:: --ignored --nocapture
```

[Functional tests](tests/sve_perm.rs) exercise every identity and all 8,192 immediate fields per DUPM operation, including the 5,334 distinct canonical masks. [LLVM MC 21.1 tests](tests/sve_inventory/perm.rs) compare 1,560 words across five profiles. Those 7,800 decisions include 5,612 available cases and 2,188 rejected or disabled cases. The full profile reaches every identity. All 8,232 preferred and distinct explicit spellings reassemble to the canonical bytes.

A separate run covers all 32,768 AND, EOR, ORR and DUPM fields. LLVM agreed on 30,720 valid encodings, 2,048 invalid encodings and 37,052 reassemblies. For MOV masks the comparator checks the lane value independently of LLVM's signed decimal or hexadecimal choice. The two samples overlap. Counts are decisions, not distinct instructions. No sample is executed.

The [AARCHMRS audit](../../tools/check_aarchmrs.py) uses Arm AARCHMRS 2026-03_rel build 751. The 36 newly covered records include constructive SPLICE, which is listed alongside destructive SPLICE in the Arm encoding tree. Each record has a matching, available and byte-preserving witness. This verifies selected encodings and static effects, without simulating data-dependent behavior.
