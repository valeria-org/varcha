# Second inventories of the dialect families

The Knights Corner, PadLock, Cyrix, MPX, 3DNow! and XOP families each have a first inventory built from decoder fixtures, sweeps or vendor references: [KNC](KNC.md), [VENDOR](VENDOR.md), [CYRIX](CYRIX.md), [MPX](MPX.md) and [XOP](XOP.md). This second inventory starts from iced's opcode metadata, so it covers every code iced knows. It also walks Varcha's form IDs in the other direction and adds XED's witnesses where XED has the family.

[check_families](../../benchmarks/comparison/src/bin/check_families.rs) runs three passes.

1. **iced to Varcha.** Every iced `Code` whose `OpCodeInfo` encoding or `CpuidFeature` names a family is built once per supported mode and operand shape from its operand kinds, encoded by iced and decoded back by iced to the same code. Varcha decodes the bytes under the family's dialect profile. It must report an available form of the same family with the same length, mnemonic and explicit operands: registers, memory base, index, scale and displacement, immediates and branch targets. Each code must keep one Varcha form per mode and shape, no form may be reached by two codes in one mode, and every form reached must also be listed by `forms`.
2. **Varcha to iced.** Every form ID of the family's dialect profiles is built as a register and a memory representative, encoded by Varcha and decoded by iced with the family's decoder options. iced must return a code of the same family with the same length, mnemonic and operands.
3. **XED.** Every witness of the XED 3DNOW, XOP, TBM, MPX and VIA_PADLOCK extensions in the [pinned inventory](XED-INVENTORY.md) must decode in both libraries to a member of the family with the full length. XED has no Knights Corner or Cyrix extension. Its XOP extension includes LWP.

Differences outside the [reviewed ledger](FAMILIES.psv), or a count other than the recorded one, fail the client.

| Family | iced codes | Instances | Matched | Varcha forms | Representatives | Matched | XED witnesses | Matched |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Knights Corner | 255 | 407 | 407 | 255 | 407 | 407 | — | — |
| PadLock and GMI | 48 | 96 | 57 | 49 | 99 | 57 | 129 | 125 |
| Cyrix | 42 | 104 | 104 | 42 | 104 | 104 | — | — |
| MPX | 14 | 39 | 39 | 16 | 39 | 39 | 176 | 176 |
| 3DNow! | 25 | 147 | 147 | 25 | 147 | 147 | 175 | 175 |
| XOP, TBM and LWP | 111 | 602 | 602 | 111 | 602 | 602 | 2,442 | 2,442 |
| Total | 495 | 1,395 | 1,356 | 498 | 1,398 | 1,356 | 2,922 | 2,918 |

An instance is one code in one mode with one operand shape. A representative is one Varcha form in one mode with one shape. The Varcha column counts distinct form IDs over all modes. PadLock has one code per address size in iced and one form per address size in Varcha, except MONTMUL, which Varcha keeps at 32-bit addressing, and SM2, which iced lacks. MPX has 16 forms for 14 codes because BNDLDX and BNDSTX record the address width.

## Families

| Family | iced selection | Varcha selection | Profiles |
|---|---|---|---|
| Knights Corner | MVEX encoding or `KNC` | `knc_form` | `KNIGHTS_CORNER` |
| PadLock and GMI | `PADLOCK_ACE`, `PHE`, `PMM`, `RNG`, `GMI` and `UNDOC` | `padlock_info` | generic, 16, 32 and 64 bits |
| Cyrix | the nine `CYRIX_*` values, including the two Cyrix 3DNow! reciprocals | `cyrix_op`, PFRCPV and PFRSQRTV | `CYRIX`, `CYRIX_SMINT_0F7E` or `CYRIX_DMI` as iced's decoder option selects, 16 and 32 bits |
| MPX | `MPX` | `mpx_op` | `MPX`, all modes |
| 3DNow! | `D3NOW` and `D3NOWEXT` | `d3now_op` and FEMMS | generic, all modes |
| XOP | XOP encoding or `XOP`, which adds the VEX VPERMIL2PS and VPERMIL2PD | `is_xop`, VPERMIL2PS and VPERMIL2PD | generic, all modes |

Instances number their registers 1, 2, 3, 5 and 6 by position, use BX+SI, EBX+ESI×2 or RBX+RSI×2 with displacement 12h, and use ZMM3 for a VSIB index. MPX memory uses 32-bit registers in 16-bit code. Immediates are 23h, 1 for the two-bit XOP selector and 1234h. Gathers and scatters that require a mask use k1.

## Reviewed differences

| Category | Count | Reason |
|---|---:|---|
| `padlock-names` | 72 | Varcha names six later PadLock and GMI operations as the Zhaoxin references do: XSHA384, XRNG2, SM3, SM4, MONTMUL2 and XMODEXP. iced calls the same bytes XSHA512_ALT, XSTORE_ALT, CCS_HASH, CCS_ENCRYPT and UNDOC. 36 instances and 36 representatives. |
| `iced-montmul-address` | 3 | iced encodes MONTMUL with 16- and 64-bit addresses but decodes only the 32-bit form. Varcha keeps MONTMUL at 32-bit addressing, as [VENDOR.md](VENDOR.md) records. One instance in each mode. |
| `xed-montmul-address` | 4 | The four XED REP_MONTMUL witnesses with 16-bit addresses decode in Varcha but not in iced, for the same reason. |
| `zhaoxin-sm2` | 6 | Zhaoxin GMI SM2 postdates the pinned iced fork. One representative per address size in each mode. |

[The ledger test](tests/families.rs) decodes each example offline.

## Reproduce

Follow the [comparison workspace setup](../../benchmarks/README.md#reproduce-the-active-comparisons) with the pinned [iced fork](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33). The optional argument is the XED inventory directory. Without it the client reads `target/xed-inventory` if present. Otherwise the XED pass and its ledger row are skipped.

```sh
cargo run --offline --release --manifest-path benchmarks/comparison/Cargo.toml --features generation-check --bin check_families -- target/xed-inventory
```

The client decodes and encodes bytes as data and executes nothing. It takes a few seconds in a release build.
