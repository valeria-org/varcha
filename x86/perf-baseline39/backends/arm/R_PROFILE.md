# Armv8-R AArch32

The `a32-r` and `t32-r` presets select the Arm and Thumb instruction sets of **Armv8-R AArch32, DDI0568A.b, 31 March 2017**. The baseline is the existing AArch32 decoder with the instruction differences in [Part D, Table D1-1](https://kib.kiev.ua/x86docs/ARM/ARMARMv8/DDI0568A_b_armv8_r_supplement.pdf#page=48). [Arm's migration guide, Table 1-2](https://documentation-service.arm.com/static/66682fedd72aaf32efecd580#page=6) independently lists the changes.

| Preset | Rust | Instruction storage | Alignment |
|---|---|---|---|
| `a32-r` | `arm::A32_R` | 32-bit words | 4 bytes |
| `t32-r` | `arm::THUMB_R` | 16-bit halfwords in instruction order | 2 bytes |

Both presets use `extensions_hi` bit 5, `arm::R_PROFILE` or `r-profile`. The usual `big-endian` option changes byte order **within** a word or halfword. This is the representation of the input buffer. It neither models data endianness nor changes state on SETEND. The caller selects the execution state at each entry. Thumb IT state, explicit branch targets, interworking metadata, group movement and alignment checks follow the existing AArch32 rules.

## Instruction differences

* DFB uses A32 `f57ff04c` or Thumb halfwords `f3bf 8f4c`. Both parse as DSB with an editable immediate 12. The R-profile formatter prefers `dfb`, including `dfbeq` in an EQ IT slot. Disable aliases for `dsb #12`. A32 DFB is unconditional. The original A-profile meaning and text are unchanged.
* The R supplement uses the DMB and DSB selector tables in D2.1, pp. 59–65. DSB options 0 and 4 retain their numerical spellings here. Later SSBB and PSSBB aliases would obscure the reserved selectors in this revision.
* The architecture has EL0, EL1 and EL2 with a single Non-secure state. SMC and Thumb DCPS3 are unused. The decoder preserves their names, immediates and original bytes with `available = false`. Checked assembly and encoding reject them. HVC, ERET, DCPS1 and DCPS2 retain their normal forms. No exception entry or privilege check is simulated.
* Banked SP_mon, LR_mon, SPSR_mon, SP_hyp and SPSR_hyp transfers are unavailable. The last two require Monitor mode even though Hyp mode exists. ELR_hyp remains selectable in Hyp mode. See the [register checks on pp. 270 and 272](https://kib.kiev.ua/x86docs/ARM/ARMARMv8/DDI0568A_b_armv8_r_supplement.pdf#page=270). CPS mode operands must identify an implemented mode. SRS excludes Monitor mode. Operand-dependent constraints use the instruction's `available` field.
* The selected revision excludes Armv8.x additions per A1.3.2. SETPAN and SB retain unavailable structure. The later ESB, TSB, CSDB and CLRBHB selector positions retain their numerical NOP-compatible HINT interpretation. Existing optional CRC32 and Armv8.0 cryptography switches remain explicit. Disabled R-profile operations retain their original bytes and operands for replay. Later FP16 arithmetic, BF16, JSCVT, RDM, DOTPROD, FCMA, FHM and I8MM profile options are rejected.

## Interpreting barriers

`arm::r_profile::barrier(&instruction, el, hcr_bsu, implemented)` describes the ordering if the instruction executes. Supply the actual exception level 0–2, the HCR.BSU field 0–3 and a boolean indicating support for this optional selector. The operation retains the original option, reserved flag and implementation-defined flag. In addition it reports the effective shareability domain, access type and exception-level scope.

* EL0 and EL1 barriers order accesses in the same VMID. HCR.BSU can strengthen the domain to at least inner shareable, outer shareable or full system. A DFB here behaves as DSB SY.
* At EL2 a DMB or DSB orders only EL2 accesses. A DFB spans all levels and VMIDs. HCR.BSU has no effect at EL2.
* SY and DFB are mandatory. Other defined options are implementation-defined. Unsupported and reserved selectors get full-system all-access semantics as prescribed by D2.1. Software should avoid relying on this fallback.

For example, the R-specific zero-operand control form constructs the underlying DSB and allows later operand edits.

```rust,ignore
let p = arm::A32_R;
let alias = arm::control32::Op::named(p, "dfb", 0).unwrap();
let i = arm::control32::assemble(p, 0, arm::Condition32::Al, Default::default(), alias, &[])?;
let ordering = arm::r_profile::barrier(&i, 2, 0, true)?;
assert_eq!(ordering.scope, arm::r_profile::Scope::All);
```

The same control form is discoverable with `va_arm_control32_named`, `varcha::arm_control32_named` and `arm_control32_named` in Python. Its construction key includes the option and its arity is zero. Querying the resulting instruction returns the one-operand DSB form. Use `va_arm_r_barrier_query`, C++ `instruction::arm_r_barrier` or Python `Instruction.arm_r_barrier` for context-dependent ordering. The functions take the same three context values. They never read a processor's live state.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "t32-r")
i = v.arm_control32_named(p, "dfb").make(p)
assert i.encode().hex() == "bff34c8f"
assert i.arm_r_barrier(2, 0, True).scope == v.ArmRScope.ALL_LEVELS
assert i.render(aliases=False).text == "dsb #12"
```

## Optional register banks

The presets assume full floating point and Advanced SIMD. The architecture also permits a single-precision-only implementation with a D16 register file. Select that variant by retaining bit 5 and adding `extensions_hi` bit 6, `arm::R_SP_ONLY` or `r-sp-only`. It disables Advanced SIMD, including structure transfers, and rejects cryptography and `NO_FP` combinations. D0–D15 still support doubleword loads, stores and core transfers. Double-precision computation, lists crossing D15, D16–D31, vector duplication and 8/16-bit element transfers are unavailable. Single-precision operations, 32-bit lane transfers and single/half conversion remain available. Use `NO_FP` for the no-bank configuration and `NO_ASIMD` for scalar FP without Advanced SIMD.

The summary sentence in D1.2 on p. 53 conflicts with [A1.3.3](https://kib.kiev.ua/x86docs/ARM/ARMARMv8/DDI0568A_b_armv8_r_supplement.pdf#page=20), [B1.1.1](https://kib.kiev.ua/x86docs/ARM/ARMARMv8/DDI0568A_b_armv8_r_supplement.pdf#page=26) and D1.3 on pp. 54–55. The implementation follows those detailed optional configurations. LLVM 21.1.0 accepts double arithmetic and D16+ registers with `.cpu cortex-r52` and rejects them with the generic `armv8r` triple. This is an instruction profile, with no CPU identification, MPU model, CP15 selector database, permission simulation or guarantee of availability on every core. The generic AArch32 coverage limits still apply. Armv7-R, Armv8-R AArch64 and later R revisions are outside this profile.

## Verification

Run the offline tests and optional LLVM comparison from the workspace.

```text
cargo test -p varcha-arm --all-features --test r_profile
cargo test -p varcha-arm --all-features --test r_profile llvm_r_profile -- --ignored
```

* The manual-based checks cover 32 DMB/DSB selectors across two states and two storage orders, with 3,072 combinations of exception level, HCR.BSU and optional support. They also cover profile legality, IT, alias editing, reserved options, unavailable control forms, banked registers and 14 FP/Advanced SIMD witnesses under full, D16 and no-bank configurations.
* LLVM MC 21.1.0 assembles 364 rows across `armv8r`, `armebv8r`, `thumbv8r` and `thumbebv8r`. These include 256 preferred and explicit barrier spellings, four IT and DFB rows, 20 control examples and 84 floating-point/vector examples. Twelve additional negative examples exercise SMC, double arithmetic and out-of-bank operands with the generic triples. The test only assembles source text.
* LLVM accepts Thumb DCPS3 despite Table D1-1 marking it unused. It also accepts banked operands that require Monitor mode and can print newer aliases in reserved DSB slots. For these cases the supplement determines availability and presentation.
* Independent source identification for the supplement is DDI0568A.b, ID033117, SHA-256 `320367c6ec4c13949fde2153862580d9915510a92410e23652b1fd103f26a0a0`.
