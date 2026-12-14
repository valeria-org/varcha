# A64 profiles outside SVE and SME

This comparison covers the 2,183 A64 instruction records outside the [base SVE and FEXPA](SVE-SHARING.md) and [other SVE and SME](SCALABLE-PROFILES.md) comparisons. Together the three scopes include at least one profile-enabled word for every one of the 4,349 A64 records in the pinned [Arm inventory](INVENTORY.md). A record can describe many encodings.

## CRC32 correction

The A64 decoder previously returned `Unsupported` for all eight CRC32 and CRC32C operations if the extension was absent. It now retains the original form, GPR operands, effects and bytes with `available = false`. Checked assembly and encoding return `Error::Profile`, even if a caller sets `available` on an instruction from a disabled profile. CRC32 remains independent of the FP register bank. A32 and T32 policy is unchanged.

The [register test](tests/extension_inventory.rs) covers 8 × 32 × 32 × 32 combinations. LLVM MC 21.1.0 reassembles every disabled-profile spelling with `-fp-armv8,+crc`. The test checks the register views, including WZR and XZR, and both feature paths. It reconstructs the bytes through typed assembly on the enabled profile. The ordinary regression tests also cover the compact view and unsupported A32 and T32 variants.

## Inventory and feature decisions

The [fixture reader](tests/a64_inventory/profiles.py) reads the Arm bit diagrams, applies the twelve fixed field patterns and adds the assigned PAN seed used by the inventory check. LLVM 23.1.5 decodes a single object with `+all`. A witness requires the original address and word plus a matching mnemonic or listed alias. Of 25,443 distinct candidates, 22,167 qualify. The reader counts a word only once, including overlap between register and immediate post-index forms. It pins the source and result digests.

| A64 group | Records | Words |
|---|---:|---:|
| SIMD and floating-point processing | 843 | 8,706 |
| Loads and stores | 1,011 | 10,247 |
| Register processing | 151 | 1,614 |
| Immediate processing | 44 | 501 |
| Control and system | 133 | 1,087 |
| Reserved space, UDF | 1 | 12 |

The [64 configurations](tests/a64_profiles.rs) include disabled FP or SIMD, individual optional features, combined SIMD and a broad enabled profile. They describe effective feature sets. For example, LLVM's half matrix switches imply FP16, and Varcha's PAUTH_LR implies PAUTH. We select those prerequisites on the corresponding side. The LLVM flags include `+el3` so SMC and DCPS3 remain visible. Varcha has no EL3 profile switch. This comparison checks static availability and leaves runtime privilege and execution state to the caller.

The reader compares the original words under each configuration. It records both LLVM's ability to print the word and the operation's expected availability. Of 1,418,688 cases, LLVM prints 714,997. Three differences affect interpretation.

* On 1,983 cases, LLVM prints a generic MSR in place of a disabled named operation. The numeric spelling does not enable that operation.
* LLVM prints 1,575 generic SYSP, MRRS or MSRR spellings without the corresponding SYSINSTR128 or SYSREG128 option. The fixture checks the direct Arm feature condition. Only `+all` selects those two options in this matrix.
* The remaining differences concern constrained or unassigned words, including 15,882 cases LLVM can print. The fixture classifies operands separately from feature support.

| Varcha result | Cases |
|---|---:|
| Enabled, identical checked encoding | 695,557 |
| Known, feature disabled | 699,259 |
| Known, constrained and inactive | 23,232 |
| Unallocated MSR immediate, structural and unavailable | 640 |

The full and compact readers must agree, including error classes. For an inactive result the encoder must refuse emission without changing output, including after a caller changes `available`. A feature-only failure requires `Error::Profile`. These checks do not establish complete operand text, aliases, effects or execution behavior.

## Constrained transfers

Varcha retains all 363 constrained transfer witnesses with `available = false`. These include 144 base writeback overlaps, 81 repeated integer pair destinations, 60 exclusive-store status overlaps, 36 repeated atomic operands and the following two groups.

* **36 repeated SIMD destinations.** [LDP](https://www.scs.stanford.edu/~zyedidia/arm64/ldp_fpsimd.html) and [LDNP](https://www.scs.stanford.edu/~zyedidia/arm64/ldnp_fpsimd.html) constrain equal Rt and Rt2. This applies to S, D and Q loads in each addressing mode. Equal sources remain legal for paired FP stores.
* **Six authenticated loads.** [LDRAA and LDRAB](https://www.scs.stanford.edu/~zyedidia/arm64/ldra.html) constrain writeback when Rt equals a non-SP base. SP with XZR remains valid. Matching registers are also permitted without writeback.

The [field sweep](tests/transfer_overlap.rs) checks every word within these two constraints. The 1,572,864 pair words cover three widths, four addressing modes, all 128 displacements, 32 bases and 32 repeated destinations. The 63,488 authenticated words cover both keys, all 1,024 split displacements and 31 non-SP registers. The checks compare full decode with compact read, scan and expansion. They assert the expected operand views, displacement, nominal effects and refusal of checked encoding and assembly. A [separate LLVM MC comparison](tests/pauth_inventory.rs) requires an exact word, matching mnemonic and warning on 28,136 samples, including every displacement. The sweeps overlap the witness matrix. They make no prediction about how particular hardware resolves a constraint.

Use `load::effects` to distinguish constrained operands from a disabled feature. Both may apply to one instruction. For integer transfers the Rust queries derive overlap from the current register operands, including after an edit. `load::resolve_address` rejects an overlap even if the caller changes `available`. The [independent comparison](INVENTORY.md#constrained-operands-in-the-two-inventories) pairs all 363 constrained words with legal register choices and identifies the 176 that also occur in the broad inventory. The reported byte counts and register accesses are nominal. [Replay](../../crates/disasm/tests/arm_constrained.rs) preserves the bytes at the original address. The checked encoder still refuses the instruction if the caller changes `available`.

Allocation-tag stores have different rules. In particular, [STGP](https://www.scs.stanford.edu/~zyedidia/arm64/stgp.html) reads the input before updating its base. The [tagging tests](tests/mte.rs) cover that distinction. The ten unallocated immediate MSR selectors have no PSTATE operation. They decode as `system::UNALLOCATED_PSTATE` with the generic spelling and availability clear on every profile.

## PSTATE selectors

The [selector tests](tests/pstate.rs) exhaust the three op1 bits, three op2 bits and four CRm bits of [MSR immediate](https://www.scs.stanford.edu/~zyedidia/arm64/msr_imm.html). The 1,024 words include the twelve MSR witnesses from the inventory. They divide as follows.

| Assignment | Words | Behavior with all required features |
|---|---:|---|
| Ten named PSTATE fields | 132 | Retain the encoded immediate. ALLINT and PM use one bit each. |
| SMSTART and SMSTOP | 6 | Retain the SM, ZA or SMZA selection. |
| CFINV, XAFLAG and AXFLAG with CRm zero | 3 | Enabled on FLAGM for CFINV and FLAGM2 for all three. |
| The same flag operations with nonzero CRm | 45 | Keep the form and original span. Report `SYSTEM_SBZ` and `available = false`. |
| Unallocated, including the ten generic MSR witnesses | 838 | Decode as `system::UNALLOCATED_PSTATE` with `available = false` and `Flow::Trap`. Print LLVM's generic `msr s0_<op1>_c4_c<CRm>_<op2>, xzr`. Checked encoding returns `Error::Invalid` even after a caller sets `available`. |

The Arm diagrams for [CFINV](https://www.scs.stanford.edu/~zyedidia/arm64/cfinv.html), [XAFLAG](https://www.scs.stanford.edu/~zyedidia/arm64/xaflag.html) and [AXFLAG](https://www.scs.stanford.edu/~zyedidia/arm64/axflag.html) mark all four CRm bits Should-Be-Zero. The [fixture check](tests/a64_inventory/pstate.py) reads the masks from the pinned AARCHMRS records and compares LLVM 23.1.5 disassembly with LLVM MC 21.1.0 on every word. MC warns for precisely those 45 nonzero fields and emits a zero CRm in each case. MC prints the original encoding for the other 979 words. [Exact replay](../../crates/disasm/tests/arm_constrained.rs) keeps the nonzero field. Checked encoding refuses it, even after changing `available`. A fresh typed assembly uses the canonical zero field.

Full and compact decoding, scan summaries, feature availability, checked encoding and typed assembly are checked across fourteen profiles. The reported NZCV effects describe the named operation. The test makes no claim about execution of a noncanonical encoding, access permissions or implementation-defined behavior of TCO on MTE-only processors.

Arm's `<pstatefield>` grammar in the pinned AARCHMRS release lists 13 choices and has no spelling for the remaining selectors. The MSR (immediate) pseudocode ends in UNDEFINED for them. Varcha keeps all 838 structurally under one form ID so a disassembly can show them and replay preserves the bytes. Fresh assembly has no constructor for them. LLVM MC 21.1.0 prints the same generic spelling for exactly these 838 words and re-encodes each unchanged. The [offline check](tests/pstate.rs) compares every one with Varcha's text. The inventory contains the following ten, all from `MSR_SI_pstate`. Each is listed in the [unavailable ledger](UNAVAILABLE.psv). The selector consists of op1 and op2, with CRm carrying the immediate.

| op1 | op2 | CRm | Raw words |
|---:|---:|---|---|
| 1 | 4 | 4 | `d501449f` |
| 2 | 1 | 4, 9 | `d502443f`, `d502493f` |
| 2 | 2 | 5 | `d502455f` |
| 3 | 5 | 13 | `d5034dbf` |
| 5 | 2 | 10 | `d5054a5f` |
| 5 | 5 | 9 | `d50549bf` |
| 6 | 5 | 2 | `d50642bf` |
| 7 | 7 | 14, 15 | `d5074eff`, `d5074fff` |

## Should-Be fields

The [Arm bit diagrams](INVENTORY.md) distinguish parenthesized fields from fixed opcode bits. The decoder keeps the original span and canonical form ID when one of the following fields differs from the specified value. It sets the indicated modifier and clears availability. Reported operands and effects describe the named operation. They do not predict how a particular processor handles a noncanonical word.

| Group | Expected field | Modifier on mismatch | Nearby forms |
|---|---|---|---|
| [SB](https://www.scs.stanford.edu/~zyedidia/arm64/sb.html) | CRm = 0 | `SYSTEM_SBZ` | Ordinary DSB, DMB, ISB and CLREX use the option field. DSB nXS has its own selector. |
| [SMULH](https://www.scs.stanford.edu/~zyedidia/arm64/smulh.html) and [UMULH](https://www.scs.stanford.edu/~zyedidia/arm64/umulh.html) | Ra = 31 | `INTEGER_SBO` | The adjacent long multiplies and MADDPT/MSUBPT use an accumulator. The high forms require o0 = 0. |
| Scalar [FCMP](https://www.scs.stanford.edu/~zyedidia/arm64/fcmp_float.html) and [FCMPE](https://www.scs.stanford.edu/~zyedidia/arm64/fcmpe_float.html) against zero | Rm = 0 | `FP_SBZ` | The two-register forms read Rm. Both forms exclude ftype = 10 and require bits 2–0 to be zero. |

Use [replay](../../crates/disasm/tests/arm_constrained.rs) at the original address to retain the bits. Checked emission rejects the retained instruction even when the caller sets `available`. Fresh typed assembly on a supporting profile emits the specified field. For example, a zero compare takes `Imm(0)` and has just one register input.

The [independent comparison](tests/a64_inventory/should_be.py) validates the fixed, variable and Should-Be masks of 15 records, then checks the spelling and canonical word for 13,072 instructions. It covers all 16 SB words, 768 high multiplies across 12 register patterns, and all 12,288 H, S and D comparisons with zero or a register. LLVM 23.1.5 disassembles the original words. LLVM MC 21.1.0 agrees on the spelling and normalizes all 6,711 field violations when re-emitting them. MC warns for the 15 SB and 744 multiply cases. It clears Rm silently on 5,952 comparisons. The [backend tests](tests/should_be.rs) separately cover all 2,097,152 multiply-high words, including 2,031,616 unavailable inputs. Full decode, compact expansion and scan are checked throughout.

## Apple M1 compiler profile

Use the preset `apple-m1-llvm` in any SDK or `varcha_arm::APPLE_M1_LLVM` in Rust. It models the standard A64 instructions recognized by LLVM 23.1.5 for `--mcpu=apple-m1`. Its scope is instruction availability for compiler output. Runtime privilege, operating system support, chip stepping and hardware-only instructions require separate evidence.

| Group | Enabled in addition to A64 |
|---|---|
| Floating point and SIMD | FP16, RDM, DOTPROD, FCMA, FHM, JSCVT, FRINTTS |
| Crypto and checksums | AES, PMULL, SHA1, SHA256, SHA512, SHA3, CRC32 |
| Integer and memory | FLAGM, FLAGM2, PAUTH, LSE, LOR, LRCPC, LRCPC2 |
| System extensions | SB, UAO, PAN, SSBS, DIT |

The [M1 Max vendor preset](README.md#apple-a64-vendor-profile) remains independent. It selects only AMX and the published Apple register aliases on top of A64. To combine the two profiles, retain the compiler profile's system extensions.

```rust
use varcha_arm::{APPLE_M1_LLVM, APPLE_M1_MAX};

let profile = APPLE_M1_LLVM.with_options(APPLE_M1_LLVM.options | APPLE_M1_MAX.options);
assert_eq!(profile.extensions, APPLE_M1_LLVM.extensions);
```

The [reference check](tests/a64_profiles.rs) uses the same 22,167 unique witnesses as the 64 feature configurations above. LLVM 23.1.5 prints 16,135 on the Apple target. As above, `+el3` retains structural recognition of the EL3 forms. Of the printed words, 251 are constrained or unassigned, 26 fall back to generic MSR, and 25 use generic system-pair spellings. The remaining 15,833 are enabled and round-trip exactly. They cover 1,534 of the 2,183 records. A printed HINT alias is evidence for its encoding only. Availability of the base hint says nothing about an optional execution effect. Separate negative controls cover PTRUE, ADDHA, SMOPA and the vendor AMXSET. The PMCR0 selector keeps its numeric spelling.

The [PSTATE check](tests/a64_inventory/pstate.py) also compares all 1,024 selectors with this CPU target. LLVM names 168 instead of using generic MSR. Of those, 45 violate Should-Be-Zero fields. Two PM and six SMSTART or SMSTOP encodings have the same aliases even on the baseline target with SME disabled. These aliases cannot establish FEAT_EBEP or SME. The profile keeps both features disabled, leaving 115 enabled selectors. These checks overlap the instruction witnesses.

The [shared parity rows](../../consumers/examples/parity.psv) exercise the named preset from Rust, C, C++17 and Python. They include enabled AES and ordered loads, disabled SMOPA and AMXSET, and a numeric system register. The [Python example](../../bindings/python/README.md#aarch64-compiler-and-vendor-profiles) also combines the profiles.

## Reproduce

Use the [pinned Instructions.json](INVENTORY.md) as `VARCHA_AARCHMRS`, set `VARCHA_LLVM_ARM23` to the LLVM 23.1.5 `llc` executable with `llvm-objdump` alongside, and make Python and LLVM MC 21.1.0 available on PATH.

```sh
cargo test --frozen -p varcha --all-features --test parity
cargo test --frozen -p varcha-arm --all-features --test apple
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test a64_profiles -- --ignored
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test pstate --test should_be -- --include-ignored
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test extension_inventory -- --include-ignored
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test transfer_overlap --test pauth_inventory -- --include-ignored
cargo test --frozen -p varcha --features arm,encode,format --test arm_constrained
```
