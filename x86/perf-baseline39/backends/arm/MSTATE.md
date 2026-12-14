# Thumb floating-point and vector context

The [mstate module](src/mstate.rs) covers seven instructions in Arm DDI0553B.v. It has a separate catalog from the [vector arithmetic and predication forms](MVE.md). The 90 keys include the two FPSCR keys shared with scalar VFP. These instructions can use Thumb IT state. They cannot occupy VPT slots.

| Instruction | Form keys | Permitted words | Arm reference |
|---|---:|---:|---|
| VMRS, VMSR | 12 | 169 | [C2.4.406–407](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1254) |
| VLDR, VSTR of a system register | 72 | 138,240 | [C2.4.364](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1165) and [C2.4.484](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1419) |
| VLLDM, VLSTM | 4 | 60 | [C2.4.367–368](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1179) |
| VSCCLRM | 2 | 1,632 | [C2.4.470](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1387) |

## Configuration

Use Thumb with `M_PROFILE`. An FP bank means `M_FP`, `M_FP64` or integer `MVE`. These transfers do not require MVE floating arithmetic. MVE implies Armv8.1-M Mainline. Without MVE, set `mve::MAIN` in `extensions_hi` for Armv8.1-M. The key is `v8.1m`. The independent Security Extension bit is `mstate::SECURITY` in `extensions_hi`, exposed as `m-security`. It selects the architecture extension. A decoder cannot infer the current security state, privilege, CP10 permission, active FP context, stack limit or pending lazy preservation.

| Selector | Rust register | Requirements and effects |
|---|---|---|
| 1 | Fpscr | FP bank. Core transfers are also available on Armv8-M. VMRS with Rt 15 writes APSR.NZCV. |
| 2 | FpscrNzcvqc | Armv8.1-M with an FP bank. Only the top five FPSCR bits participate. |
| 12 | Vpr | MVE. Access to the full register requires privilege. |
| 13 | P0 | MVE. Access to the low 16 bits of VPR. |
| 14 | FpcxtNs | Armv8.1-M with Security, Secure state. Core transfers without an FP bank use the register description's NOP behavior. |
| 15 | FpcxtS | Armv8.1-M with Security and an FP bank, Secure state. |

System VLDR and VSTR require Armv8.1-M and an FP bank per their T1 applicability lines. LLVM MC accepts a wider feature configuration for FPCXT in some cases. The profile rules above follow the manual. The [LLVM VMRS/VMSR tests](https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/llvm/test/MC/ARM/thumbv8.1m-vmrs-vmsr.s) exercise separate Security, MVE and scalar FP choices.

Lazy transfers require Security. T1 uses the Armv8-M Mainline encoding and T2 adds the Armv8.1-M requirement. VSCCLRM requires Armv8.1-M and Security. All three are Secure-only and behave as NOPs without a register bank. With a bank, runtime state determines whether they perform an operation. Disabled forms retain their original bytes for replay and report `available = false`. Use checked construction and encoding to require an available form.

## Operands and construction

`mstate::forms()` enumerates the keys. Each `Op` supports `example()`, `from_code`, `of` and checked `assemble`. The returned state advances IT. Relocate a complete IT group together.

- VMRS takes `[Reg(rt), Index(selector)]`. VMSR reverses the order. The APSR alias uses `Reg(vfp::APSR_NZCV)`. The original VFP construction and query functions continue to support FPSCR.
- VLDR and VSTR take `[Index(selector), Mem(address)]`. The 32-bit memory operand has a byte displacement in multiples of four through ±508. Use `Register::memory(load, mode, subtract)` to select offset, pre-indexed or post-indexed addressing and the sign. The sign belongs to the key so even a negative zero survives reconstruction. A post-index displacement applies to writeback, with the original base as the effective address.
- VLLDM and VLSTM take `[Mem(base), Reg(288), Imm(count)]` with the base register and zero width and displacement. The count is 16 for T1 or 32 for T2. It encodes the D0-based list. The frame can be sparse or unused.
- VSCCLRM uses `[Reg(first), Imm(count), Index(12)]`. `Op::CLEAR_D` counts D registers, starting at IDs 288 through 319. `Op::CLEAR_S` counts 32-bit slots, starting at IDs 256 through 287. Above S31 the list must end at a complete D register through D31. A count of zero prints only VPR and retains the encoded first register for exact reconstruction.
- Core transfers using SP or PC, apart from the APSR alias, and memory or lazy transfers based on PC report constrained operands. Encoding rejects them. Invalid VSCCLRM ranges are rejected during decode.

```rust
use varcha_arm::{mstate::{Address, Register, SECURITY}, THUMB, M_PROFILE, MVE};
use varcha_core::{Memory, Operand::Mem, State};

let profile = THUMB.with_options(M_PROFILE | MVE).with_extensions_hi(SECURITY);
let r = Register::FpcxtS;
let op = r.memory(false, Address::Pre, true);
let address = Mem(Memory { base: 13, width: 32, displacement: -4, ..Default::default() });
let (i, _) = op.assemble(profile, 0, State::default(), &[r.operand(), address]).unwrap();
assert_eq!(i.mnemonic, "vstr");
```

C exposes `va_arm_mstate_at`, `va_arm_mstate_make` and `va_arm_mstate_query`. The C++17 equivalents are `arm_mstate_at`, `arm_mstate_make` and `instruction::arm_mstate_info`. Pass IT state in the origin cursor's `a` field. Python provides `arm_mstate_examples()`, `arm_mstate_make`, `ArmMstateRegister` and `Instruction.arm_mstate_info()`. See the [binding tests](../../bindings/python/tests/test_arm_mstate.py) for reconstruction and edit examples.

## Interpreting effects

`mstate::info` reports possible effects for a successful access. FPSCR and VPR masks use architectural field positions. The ordinary instruction flags use the compact VFP masks and include QC for MVE. The context selectors transfer the low 28 FPSCR bits and SFPA. Saving a context can replace FPSCR with FPDSCR_NS. Restoring one can update SFPA and zero FPSCR.NZCV. The masks cover those possible writes. Runtime VPR contents cannot be inferred from a write to VPR. Decoder state tracks syntactic IT and VPT groups only.

Lazy transfers expose a maximum frame span in `memory_bytes`, 136 for T1 or 264 for T2. S0–S15, FPSCR and the VPR slot precede optional S16–S31. T2 may additionally touch the reserved space at offsets 136 through 263. `s_read` and `s_written` describe the [implemented bank](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=2090) S0–S31. They include possible [invalidation](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=2023) on save. D16–D31 in a clear list are ignored by this bank. `simd::effects` maps S masks onto D aliases and reports reads of preserved sibling halves. The API does not simulate interrupted execution, fault order, deferred stores, values of cleared or invalidated registers, or exception handling.

## Verification

Run the [manual field sweep and LLVM comparison](tests/mstate.rs) with LLVM MC on PATH.

```text
cargo test -p varcha-arm --all-features --test mstate -- --include-ignored --nocapture
```

The tests cover all 140,101 permitted words in the selected diagrams, including 29 existing FPSCR core transfers. LLVM MC 21.1.0 matched every little-endian disassembly after normalizing case and whitespace. Text reassembly in each byte order matched 139,858 words exactly. LLVM cannot parse the post-index negative zero it prints in 180 cases, so the comparison uses positive zero for those calls. For 63 additional empty-list encodings LLVM uses the same canonical VPR-only word. Checked typed reconstruction preserves all original bytes in both orders. The negative checks cover 9,243 constrained register assignments and 10,656 invalid list ranges. Counts exclude unrelated selectors, unspecified should-be-zero bit combinations and runtime state. No instruction samples are executed.
