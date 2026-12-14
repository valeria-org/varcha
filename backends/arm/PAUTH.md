# A64 pointer authentication

`PAUTH` selects FEAT_PAuth. `PAUTH_LR` adds FEAT_PAuth_LR and implies the base extension. Both options belong to A64. The decoder preserves dedicated encodings on a profile without the extension and sets `available` to false. Checked encoding and assembly then return `Error::Profile`.

The [form catalog](src/pauth/forms.rs) contains 51 dedicated identities. The 14 compatible HINT aliases keep the existing HINT form ID and immediate. Their assigned names print by default. With aliases disabled the printer shows the HINT selector. On a profile without the required feature a compatible HINT remains available and `pauth::info` reports `inactive_hint` with no register effects.

| Encoding group | Dedicated identities | Scope |
|---|---:|---|
| Data processing with registers | 29 | PAC and AUT with register or zero modifier, XPACI, XPACD, PACGA, link-register and three-register implicit forms |
| Data processing with an immediate | 2 | AUTIASPPC, AUTIBSPPC |
| Branch and return | 16 | BRAA, BRAB, BLRAA, BLRAB and Z variants, RETAA, RETAB, ERETAA, ERETAB, immediate and register SPPC returns |
| Load | 4 | LDRAA and LDRAB with offset or pre-indexed writeback |

## Construction and roles

`pauth::forms()` enumerates dedicated encodings. `Form::named(name, writeback)` accepts a case-insensitive spelling and distinguishes the two load modes. `Form::of` and `Form::from_code` recover an existing identity. With the assembly feature, `form.example()` supplies an editable instruction and `form.assemble(profile, ip, operands)` checks the fields. For HINT selectors use `pauth::hints()` and `system::Hint::assemble`.

```rust
use varcha_arm::{A64, PAUTH, pauth::Form};
use varcha_core::{Memory, Operand};

let op = Form::named("ldraa", true).unwrap();
let mem = Memory { base: 33, width: 64, displacement: -16, ..Memory::default() };
let item = op.assemble(A64.with_options(PAUTH), 0x1000,
                       &[Operand::Reg(32), Operand::Mem(mem)]).unwrap();
assert_eq!(item.mnemonic, "ldraa");
```

X0 through X30 have IDs 32 through 62. Encoded register 31 selects XZR for data registers and branch destinations. It selects SP in a base or explicit modifier position for PAC, AUT, PACGA, BRAA, BRAB, BLRAA and BLRAB. [AUTIASPPCR](https://documentation-service.arm.com/static/668bfd0f69e89f01e39c6d32#page=57) and AUTIBSPPCR take an ordinary X register or XZR. The [register return](https://www.scs.stanford.edu/~zyedidia/arm64/retasppcr_reg.html) takes X0 through X30. In that field, 31 selects the separate operand-free RETAA or RETAB. A checked edit to XZR fails instead of changing the selected form.

[LDRAA and LDRAB](https://support.arm.com/documentation/ddi0602/2022-06/Base-Instructions/LDRAA--LDRAB--Load-Register--with-pointer-authentication-) take a 64-bit memory operand with a byte displacement from −4096 through 4088 in steps of eight. Their split sign bit is encoded separately from the other nine bits. Writeback overlap with a non-SP base is constrained unpredictable. The decoder retains the instruction with `available = false` and `load::effects` reports `constrained = true`. The checked encoder and assembler refuse the overlap. SP as base with XZR as destination is valid. Both `load::effects` and `pauth::info` include base reads, base writeback and eight bytes read.

## Labels and movement

[AUTIASPPC and AUTIBSPPC](https://documentation-service.arm.com/static/69402f1f6efc1635355c6f24#page=50) and [RETAASPPC and RETABSPPC](https://www.scs.stanford.edu/~zyedidia/arm64/retasppc_imm.html) carry an absolute modifier address as `Operand::Target`. The latter two have `Flow::Return`. The branch destination comes from X30. The label is a computation input. The assembler subtracts the label from the current instruction address using 64-bit wrapping arithmetic. The unsigned difference must be a multiple of four from 0 through 262140. Moving an individual instruction recomputes this field to keep its label fixed. An out-of-range or misaligned move leaves the output untouched.

PACIASPPC, PACIBSPPC, PACNBIASPPC and PACNBIBSPPC use the address of the instruction itself. They have no displacement to adjust. Moving one changes that input. If a separate instruction refers to that address, it must refer to the corresponding location after movement. Register-supplied values and runtime PACM state cannot be recovered from a standalone instruction.

## Static effects

`pauth::info(&instruction)` returns physical X-register reads and writes for both the dedicated forms and the assigned HINTs. Bit 31 represents SP. XZR contributes no physical register. The common effect masks separately describe explicit operand slots. The pointer operations update their destination in place. PACGA writes a distinct destination. Calls write X30 and set `LINK`. Returns do not write X30. Exception returns also read ELR and SPSR at the selected level and restore NZCV.

[Explicit three-register forms](https://www.scs.stanford.edu/~zyedidia/arm64/pacia171615.html) name X17, X16 and X15 implicitly. The [PACM hint](https://www.scs.stanford.edu/~zyedidia/arm64/pacm.html) can update PSTATE.PACM. On a link-register profile the additional X15, X16 or PC dependency of [PAC](https://www.scs.stanford.edu/~zyedidia/arm64/pacia.html), [AUT](https://www.scs.stanford.edu/~zyedidia/arm64/autia.html) and [RET](https://www.scs.stanford.edu/~zyedidia/arm64/reta.html) variants is conditional. The query separates `gpr_read_if_pacm` and `pc_read_if_pacm` from unconditional accesses. For unavailable dedicated encodings it describes the nominal operation. These static fields do not simulate pointer values, runtime enablement, exception levels, trap outcomes or guarded-stack state.

## Verification

The [AARCHMRS checker](../../tools/check_aarchmrs.py) uses Arm 2026-03_rel build 751. Across the four groups above, the independent examples cover 51 dedicated instruction records and 14 HINT records.

Run `cargo test -p varcha-arm --all-features --test pauth --test pauth_inventory -- --include-ignored --nocapture` with LLVM MC 21.1.0 on PATH. The [optional comparison](tests/pauth_inventory.rs) uses AArch64 with `+pauth,+pauth-lr` and checks 10,830 distinct words. Of these, 9,396 have accepted LLVM mnemonics and exact bytes. Varcha must decode, print, reconstruct through typed assembly and re-encode each one. LLVM must independently assemble that text to the same word. The four label forms use an explicitly checked conversion from the displayed absolute address to LLVM's relative byte offset. LLVM rejects 1,372 more words and warns on 62 non-SP writeback overlaps. Varcha rejects the former and retains the latter as inactive. A [second sweep](A64-PROFILES.md#constrained-transfers) covers all 63,488 writeback overlaps across both keys and every offset.

The [offline tests](tests/pauth.rs) check register classes, reserved operands, profile fallbacks, PACM-dependent accesses, both load modes, all signed offsets, edits and label relocation across zero. The [layout tests](../../crates/disasm/tests/arm_layout.rs) move a signing instruction and its matching AUT or RET to separate new addresses. All four PC-relative modifiers must track the signing address. A forward reference fails before output changes. These are static tests. No instruction bytes are executed.
