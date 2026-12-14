# Armv8.1-M Low Overhead Branch

Select `THUMB.with_options(M_PROFILE).with_extensions_hi(mve::MAIN)` for Armv8.1-M Mainline. In the bindings the extension name is `v8.1m`. Select `THUMB.with_options(M_PROFILE | MVE)` or `t32-mve` to add tail predication. The latter implies Mainline for these instructions. No scalar or vector floating-point arithmetic option is required.

Arm [DDI0553B.v B3.28](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=137) requires low-overhead branching in Armv8.1-M. The [encoding tables](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=517) distinguish a zero branch-point field for loop instructions from a nonzero field for Branch Future. [`loops::forms()`](src/loops.rs) lists 19 distinct form codes.

| Form | Ordered operands | Immediate control flow |
|---|---|---|
| WLS | LR, Rn, exit | Jump to exit if Rn is zero, else set LR |
| DLS | LR, Rn | Set LR |
| LE | LR, start | Repeat unless on the last iteration |
| LE without a counter | start | Repeat unconditionally |
| WLSTP.8, .16, .32, .64 | LR, Rn, exit | Like WLS, set the tail size when entering the loop |
| DLSTP.8, .16, .32, .64 | LR, Rn | Set LR and the tail size |
| LETP | LR, start | Repeat or disable tail predication on exit |
| LCTP | none | Disable tail predication and invalidate a cached loop |
| BF, BFL | point, target | Request a deferred direct branch, optionally with link |
| BFX, BFLX | point, Rn | Request a deferred exchange, optionally with link |
| BFCSEL | point, target, alternate, condition | Select a deferred target using APSR flags |

Use `Reg(14)` for LR. Rn may be R0 through R12 or LR. A BFCSEL condition is an `Imm` in 0 through 13. Only BF, BFL, BFX, BFLX and LCTP accept IT predication. The BFCSEL selection condition is a separate keyword operand. None of the 19 forms occupies a VPT slot. The adjacent VCTP space remains in [MVE](MVE.md).

## Addresses and relocation

Pass each label as an absolute even `Operand::Target` in the 32-bit address space. The base is the instruction address plus four modulo 2³² with no further alignment. These limits are byte displacements from that base, except for the alternate address.

| Label | Allowed displacement in steps of two |
|---|---|
| WLS or WLSTP exit | 0 through 4094 |
| LE or LETP start | −4094 through 0 |
| Branch Future point | 2 through 30 |
| BF target | −65536 through 65534 |
| BFL target | −262144 through 262142 |
| BFCSEL target | −4096 through 4094 |
| BFCSEL alternate | point plus 2 or point plus 4 |

The low Thumb bit on a direct Branch Future destination is implicit. Register exchanges read the dynamic address from Rn. [Block movement](../../crates/disasm/tests/arm_loops.rs) remaps each internal target, including all three BFCSEL addresses. `Statement::Reference` binds an explicit label at its chosen operand. When a fallback instruction changes width, the alternate address must still be representable. Out-of-range positions fail before writing the destination. No branch widening or instruction synthesis is attempted. Keep each complete IT group together when moving instructions.

## Construction and effects

```rust
use varcha_arm::{loops, THUMB, M_PROFILE, MVE};
use varcha_core::{Operand::{Reg, Target}, State};

let profile = THUMB.with_options(M_PROFILE | MVE);
let (start, _) = loops::Op::Wlstp32.assemble(
    profile, 0, State::default(), &[Reg(14), Reg(2), Target(12)]
).unwrap();
let detail = loops::info(&start).unwrap();
assert_eq!(detail.conditional_gpr_write, 1 << 14);
assert_eq!(detail.ltpsize_write, Some(2));
```

C provides `va_arm_loop_at`, `va_arm_loop_make` and `va_arm_loop_query`. C++17 provides `arm_loop_at`, `arm_loop_make` and `instruction::arm_loop_info`. An LTPSIZE write field of 255 in the ABI means no write. The Python value is `None`. The C and C++ [examples](../../consumers/examples) and [Python binding tests](../../bindings/python/tests/test_arm_loops.py) use the same form codes.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "t32-mve")
form = next(i for i in v.arm_loop_examples().values() if i.mnemonic == "wlstp.32")
i = v.arm_loop_make(p, form.code, v.Operand.reg(14), v.Operand.reg(2), v.Operand.target(12))
assert i.encode().hex() == "22f005c0"
assert i.arm_loop_info().conditional_ltpsize_write
```

`loops::info` reports physical GPR masks, possible conditional writes, use of LTPSIZE and the potential effect on LO_BRANCH_INFO. LTPSIZE values 0 through 3 select 8 through 64 bits. Value 4 disables tail predication. [Loop end](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=718) consults LTPSIZE, which is fixed at four without MVE. [LCTP](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=650) preserves a cached Branch Future request.

[Branch Future](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=141) falls through at the request itself, so its flow is `Next`. If the branch is taken later, BFL may set LR to the point plus four with the Thumb bit, and BFLX to the point plus two with the Thumb bit. The metadata reports these deferred increments in `link_bytes`. The immediate GPR write mask excludes deferred links. `set_bti` reports the exchange request for BTI. The current branch cache can influence BFCSEL and LCTP. The decoder does not simulate CCR.LOB, the execution path, runtime LR or FPSCR contents, exception behavior, or the dynamic effects on later instructions. Single-instruction checks cannot establish that the branch point is an instruction boundary with a suitable fallback or that the loop is correctly paired.

On Mainline without MVE, tail forms retain their identity with `available = false`. [Should-be-zero bits](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=459) set in the source mark `loops::SBZ`. These and constrained register or condition assignments are unavailable and support original replay. Checked assembly and encoding reject them.

## Reproducing the checks

Run these commands from the workspace with LLVM MC 21.1.0 on PATH.

```text
cargo test -p varcha-arm --all-features --test loops
cargo test -p varcha-arm --all-features --release --test loop_inventory -- --ignored
cargo test -p varcha --features arm,asm,relocate --test arm_loops
```

The [independent comparison](tests/loop_inventory.rs) uses 3,206 assembler cases in each byte order, covering all 19 forms, register choices, branch points, conditions and displacement boundaries. It checks normalized little-endian disassembly for 3,209 cases. The three extra cases are LE with and without LR and LETP at displacement zero. LLVM MC 21.1 decodes those encodings but requires a negative displacement in assembly. Arm specifies an unsigned magnitude with no exclusion for zero.

The separate internal sweep visits all 8,388,608 words in the encoding table with `t32-mve`. It requires exact re-encoding for 149,575 loop words, 6,635,940 Branch Future words and 56 VCTP words. The remaining 1,603,037 constrained assignments must expose their diagnostic and reject checked encoding. This sweep checks structural coverage. Only the smaller LLVM comparison supplies an independent assembler and disassembler oracle.
