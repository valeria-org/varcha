# Predicated SVE integer arithmetic

Use [`sve::predicated::Arithmetic`](src/sve/predicated.rs) when the operation needs an explicit lane width or shift arrangement. For example, each of these ASR forms takes Z1, P2, Z1 and Z3. The second uses a D shift value for each 64-bit segment of the data vector.

```rust
use varcha_arm::{
    A64, SVE,
    sve::{p, z, predicated::{Arithmetic, Shape}},
};
use varcha_core::{Error, Operand::Imm, Result};

fn example() -> Result<()> {
    let profile = A64.with_options(SVE);
    let args = [z(1)?, p(2)?, z(1)?, z(3)?];
    let regular = Arithmetic::select("asr", 16, Shape::Tied).ok_or(Error::Operand)?;
    let wide = Arithmetic::select("asr", 16, Shape::Wide).ok_or(Error::Operand)?;
    let a = regular.assemble(profile, 0, &args)?;
    let b = wide.assemble(profile, 4, &args)?;
    assert_ne!(a.code, b.code);
    let immediate = Arithmetic::select("asr", 16, Shape::Immediate).ok_or(Error::Operand)?;
    immediate.assemble(profile, 8, &[z(1)?, p(2)?, z(1)?, Imm(16)])?;
    Ok(())
}
```

`Arithmetic::select` uses the case-insensitive canonical mnemonic, the data width in bits and one of the following shapes. The chosen recipe supplies the predicate policy. With the `asm` feature, `assemble` validates the complete tuple. A repeated Zd is mandatory when `tied()` is true.

| Shape | Canonical operands | Form IDs | Independent words |
|---|---|---:|---:|
| `Tied` | Zd, Pg, Zd, Zm, equal data widths | 242 | 748 |
| `Wide` | Zd, Pg, Zd, Zm.D, B/H/S data | 9 | 27 |
| `Immediate` | Zd, Pg, Zd, unsigned shift amount | 36 | 81 |
| `Multiply` | Zd, Pg, Zn, Zm with an accumulator input | 16 | 48 |
| `Independent` | Zd, Pg, Zn, Zm with a write-only destination | 6 | 19 |

- [ASR vectors](https://www.scs.stanford.edu/~zyedidia/arm64/asr_z_p_zz.html) and [ASR wide elements](https://www.scs.stanford.edu/~zyedidia/arm64/asr_z_p_zw.html) both merge inactive lanes. Use P0 through P7. The tied [CLASTA](https://www.scs.stanford.edu/~zyedidia/arm64/clasta_z_p_zz.html) and CLASTB forms instead use `Policy::Filter`, retaining the fallback input.
- Supply actual bit counts. A [left shift](https://www.scs.stanford.edu/~zyedidia/arm64/lsl_z_p_zi.html) takes 0 through width minus one. A [right shift](https://www.scs.stanford.edu/~zyedidia/arm64/asr_z_p_zi.html) takes 1 through width.
- [MLA](https://www.scs.stanford.edu/~zyedidia/arm64/mla_z_p_zzz.html) and MLS accumulate into Zd. [MAD](https://www.scs.stanford.edu/~zyedidia/arm64/mad_z_p_zzz.html) and MSB use Zd as a multiplicand. Supply registers in assembly order. All four instructions read the original destination.
- [HISTCNT](https://www.scs.stanford.edu/~zyedidia/arm64/histcnt_z_p_zz.html) uses `Policy::Zero` and P0 through P7. [SEL](https://www.scs.stanford.edu/~zyedidia/arm64/sel_z_p_zz.html) uses `Policy::Select`, choosing between the two supplied sources with P0 through P15.

Discover forms with `sve::predicated::forms()`. For a representative instruction under its primary profile call `example()`. Recover an existing form using `Arithmetic::of` or `Arithmetic::from_code`. Use `sve::info` to inspect register masks and requirements, including any streaming alternative. Availability does not imply the current runtime streaming state. SPLICE remains in the [permutation catalog](SVE-PERM.md).

## Reproducing the checks

The [independent gate](tests/sve_predicated.rs) takes the operand class from Arm AARCHMRS 2026-03 build 751 names and derives register fields, element widths and shift values from LLVM-checked words. It checks encoding and effects across 923 words, 82 source records and 291 IDs. The 60 ADD, SEL, ADDPT, SUBPT and SUBP words also have earlier discovery paths. Of the 863 newly discoverable words, 707 have the Arm suffix `_z_p_zz_`, 81 use immediate shifts, 27 use wide shifts and 48 are multiply forms.

The Arm probes cover immediate shifts at S and D widths. Eighteen more LLVM MC 21.1.0 examples cover B and H widths. The test requires the disjoint union of those IDs and the 291 Arm-probe IDs to equal the entire 309-form catalog. The counts measure sampled words and forms. They do not establish exhaustive execution semantics.

Use the [typed inventory prerequisites](TYPED.md) for the second command.

```sh
cargo test --frozen -p varcha-arm --no-default-features --features asm --test sve_predicated
cargo test --frozen -p varcha-arm --no-default-features --features asm --test sve_predicated -- llvm_arm23_a64_profiles_predicated_integer --ignored --exact
```
