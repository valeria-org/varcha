# Wide Thumb integer transfers

The [thumb_mem module](src/arm32/thumb_mem.rs) covers Armv8.1-M Mainline and Armv8-A T32. It handles LDR, STR, LDRB, STRB, LDRH, STRH, LDRSB, LDRSH, their unprivileged forms, and LDRD and STRD. It reuses the existing form keys and memory operands. Narrow Thumb, register lists, hints, exclusives and vector transfers have separate decoders. No new profile bit is needed.

| Addressing | Emit-capable keys | Byte offsets |
|---|---:|---|
| Ordinary single-register offset | 16 | −255 to 4095. Subtract and add use separate keys. |
| Pre-indexed and post-indexed | 32 | −255 to 255 with writeback, sign in the key |
| Unprivileged | 8 | 0 to 255, no writeback |
| Base plus register | 8 | Index shifted left by 0 to 3 |
| PC-relative literal | 5 | −4095 to 4095 |
| Paired offset, pre-indexed and post-indexed | 6 | −1020 to 1020 in steps of four |
| Paired literal | 1 | −1020 to 1020 in steps of four |

The 76 keys above include the existing 8 unprivileged and 7 paired keys. The A-profile LDRD literal diagram also identifies two constrained W=1 keys. They retain the raw pre/post-indexed operands and are unavailable for checked emission.

## Typed use

Rust callers can construct a `thumb_mem::Op` with `Kind`, `rt`, optional `rt2` and an `Address`. Call `op.assemble(profile, ip, state)` with the incoming IT state. `Kind::of` recognizes the form key. `thumb_mem::info` validates the operands and reports the recoverable operation, register masks, stack alias, source sign of zero and constraints. `Kind::bytes`, `load` and `signed` give the transfer size, direction and signed-load behavior. `Address::writeback` distinguishes a zero update from an absent update. `thumb_mem::rebuild` checks edits, recomputes effects and produces a source-free instruction.

The C functions are `va_arm_thumb_mem_make` and `va_arm_thumb_mem_query`. C++17 exposes `varcha::arm_thumb_mem_make` and `instruction::arm_thumb_mem_info`. Initialize unused request fields to zero. A literal uses the absolute 32-bit target. For pairs set `rt2` explicitly, including zero for R0. C and C++ source views query the original instruction, so decode the new bytes after manual edits. Python's `arm_thumb_mem_info()` normalizes edited instructions first.

```python
import varcha as v

m = v.Profile.named(v.Target.ARM, "t32-m")
op = v.ArmThumbMemOp(v.ArmThumbMemKind.LDR, 15, v.ArmThumbMemAddress.POST, 13, 4)
i = op.make(m)
assert i.format() == "pop.w {pc}"
assert i.encode().hex() == "5df804fb"
assert i.arm_thumb_mem_info().gpr_written == 0xa000
```

Each GPR mask uses bit n for Rn. Bit 13 is SP and bit 15 is PC. Address inputs include a literal's PC and any register index. The write mask includes the updated base. The memory operand retains the transfer width in bits, including 64 for pairs. The shared per-operand masks still identify the read and written operand slots.

The preferred aliases [PUSH](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=805) and [POP](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=801) apply to the single-register word encodings `STR Rt, [SP, #-4]!` and `LDR Rt, [SP], #4`. Explicit rendering shows the underlying transfer. POP to PC has return flow. Other valid word loads into PC have indirect flow and interworking semantics. A PC load inside IT must occupy its last slot. A complete IT group moves together.

Literal addresses use `Align(IP + 4, 4)` with wrapping 32-bit arithmetic. Relocation recomputes both the sign and the magnitude. Fresh typed assembly chooses addition for zero. Re-encoding a decoded instruction preserves its original subtract-zero. For ordinary single-register displacements the sign belongs to the existing form key. Reconstruct the operation to change that key. For paired or literal displacements, an old nonzero distance edited or moved to zero uses canonical add-zero.

## Constraints

The M-profile rules come from Arm DDI0553B.v [C2.3.7](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=520), [C2.3.2.3–5](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=511), C2.4.78–102 and C2.4.224–236. The [A-profile inventory](INVENTORY.md) uses AARCHMRS 2026-03_rel build 751. The Armv8-A [register offset](https://mikhailarkhipov.github.io/ARM-doc/A32/ldrb_r.html) rules allow R13 where M-profile forbids it.

* M-profile excludes SP as a register offset, subword data register, unprivileged data register or paired data register. Ordinary word transfers can use SP. PC cannot act as the register offset.
* Writeback overlapping a data register, duplicate LDRD destinations and prohibited data registers retain their fields with `available = false` and `constrained = true`. STRD permits equal data registers. The masks describe nominal dependencies only. Checked assembly returns an operand error. Exact source replay remains available.
* A [literal PC load](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=675) requires a word-aligned data address. [M-profile LDRD literal](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=689) additionally requires a word-aligned instruction address. The backend preserves statically misaligned forms as constrained and rejects checked construction or movement with an alignment error. Register-dependent addresses, load values, faults and privilege checks are outside the static model.
* [A-profile LDRD literal](https://mikhailarkhipov.github.io/ARM-doc/A32/ldrd_l.html) specifies constrained behavior for W=1. The M-profile table assigns SG in part of this space and leaves the other PC-writeback slots without a transfer. STRD has no literal form. Unassigned fields remain separate from constrained instructions.
* Where Rt=PC selects a real prefetch hint, the hint decoder takes precedence. T32 pre/post-indexed and unprivileged subword loads with Rt=PC remain constrained loads. The reserved signed-halfword hint space is outside this catalog.

## Checks

The [register inventory](tests/thumb_mem_inventory.rs) partitions 400,384 field combinations across both profiles. It varies every register number, all four index shifts and all pre/post-index and sign selections. Other cases include reserved fields, unrelated instructions, invalid bases and hints.

| Profile and fields | Permitted | Constrained | Other |
|---|---:|---:|---:|
| M single | 108,890 | 24,230 | 17,920 |
| A single | 121,866 | 11,254 | 17,920 |
| M pair | 31,416 | 15,176 | 2,560 |
| A pair | 36,150 | 11,466 | 1,536 |

A separate set of 90,077 distinct words exhausts the immediate and scaled-index fields with representative registers, including the 29 permitted single-register stack aliases. LLVM MC 21.1.0 independently checks disassembly for both profiles in little-endian order and assembly in both byte orders. This gives 180,154 disassemblies and 360,308 reassemblies. The text comparison converts absolute literal targets to LLVM's PC offsets, accounts for LLVM printing the backing transfers of PUSH/POP and ignores whitespace. The samples are never executed.

```sh
cargo test -p varcha-arm --all-features --test thumb_mem --test thumb_mem_inventory -- --include-ignored
```
