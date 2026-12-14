# Legacy MMX and mixed-register forms

The x86 backend handles 102 encoding forms for 87 mnemonics on legacy 0F and 0F 38. The 87 forms on 0F include MMX arithmetic and moves, variable and immediate shifts, MMX/XMM conversions, MASKMOVQ and EMMS. The 15 forms on 0F 38 include horizontal operations, PSHUFB, PMADDUBSW, PMULHRSW, PSIGN and PABS. PALIGNR remains in the separate 0F 3A builder.

## Construction and editing

Enable the `encode` feature for `MmxOp::build`. Register and memory widths come from the operands. A variable shift takes an MM register or memory as the count. An immediate shift takes `Operand::Imm` with a value that fits in one byte.

```rust
use varcha_core::{Operand, Result};
use varcha_x86::{DEFAULT, MmxOp, Register, encode, exact};

fn example() -> Result<()> {
    let a = Register::mm(2)?.operand();
    let b = Register::mm(3)?.operand();
    let shift = MmxOp::Psllw.build(DEFAULT, &[a, Operand::Imm(3)])?;
    let edited = exact(&shift, &[b, Operand::Imm(5)])?;
    let mut out = [0; 15];
    let len = encode(&edited, 0, &mut out)?;
    assert_eq!(&out[..len], &[0x0f, 0x71, 0xf3, 5]);
    Ok(())
}
```

The [shift instruction table](https://www.felixcloutier.com/x86/psllw:pslld:psllq) distinguishes the two count encodings. `exact` keeps the instruction's form. Use the builder again to change a count from a register to an immediate. The same distinction applies to [MOVD and MOVQ](https://www.felixcloutier.com/x86/movd:movq) across general-purpose and MM registers. For a memory-to-MM or MM-to-memory quadword transfer the builder chooses 0F 6F or 0F 7F. An exact rebuild of REX.W 0F 6E or REX.W 0F 7E retains that encoding.

MMX forms have a 64-bit instruction width. Operand widths are recorded independently. PUNPCKLBW, PUNPCKLWD and PUNPCKLDQ read a 32-bit memory source. PINSRW reads a 16-bit memory source. CVTPS2PI and CVTTPS2PI take an XMM register or 64 bits of memory. Their double-precision counterparts take 128 bits of memory. CVTPI2PS reads the old XMM destination to preserve its high half, while CVTPI2PD overwrites it.

[MASKMOVQ](https://www.felixcloutier.com/x86/maskmovq) takes two MM registers in assembly. The decoded record also exposes the destination as operand 0, a 64-bit memory reference to DS:DI, DS:EDI or DS:RDI with an optional segment override. Its structural effects report a possible write and both MM reads. The builder accepts either two registers or the full three-operand record. An explicit destination must match the effective address size, have zero displacement and lack an index. The formatter prints the two-register syntax and any segment or address-size prefix. The mask determines which bytes are actually written.

## Profiles and semantics

These forms require `MMX`. SSE and SSE2 are part of the backend's baseline. The additional [SSSE3 packed operations](https://www.felixcloutier.com/x86/pshufb) require `MMX | SSSE3`. REX2 can extend general-purpose operands and addresses on the 0F map with `APX`. It cannot encode the 0F 38 escape. MM registers remain limited to MM0 through MM7. XMM operands of the mixed forms remain limited to XMM0 through XMM15 in long mode.

The effects record describes explicit operand accesses and integer flags. These operations preserve integer flags. PXOR and PSUB variants with two identical MM register operands report a write independent of the old value. EMMS has no explicit operands. The physical x87 register aliases, tag changes, floating-point exceptions, cache hints and individual masked bytes are outside this model.

The pinned fork reports separate W=1 forms of [PINSRW](https://www.felixcloutier.com/x86/pinsrw), [PEXTRW](https://www.felixcloutier.com/x86/pextrw) and [PMOVMSKB](https://www.felixcloutier.com/x86/pmovmskb). Varcha preserves the wide register operand and distinct form IDs for reconstruction. The meaningful data width remains a word or byte mask. [Ordinary listings](FORMAT.md#register-widths) use GPR32 names. LLVM MC accepts both spellings and canonicalizes these instructions to W=0, so assembling the printed text can lose this prefix.

## Verification

Run the following from the Varcha root. The optional assembler test uses LLVM MC 21.1 on PATH. The separate [comparison workspace](../../benchmarks/comparison/MAP38.md) requires its sibling checkouts and cached dependencies.

```sh
cargo test -p varcha-x86 --all-features --test mmx -- --include-ignored --nocapture
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_map38
```

| Map | Varcha IDs | iced InstructionInfo | iced DecoderTest | Accepted sweep inputs |
|---|---:|---:|---:|---:|
| 0F | 87 | 182 | 581 | 38,836 of 245,784 |
| 0F 38 | 15 | 30 | 105 | 7,980 of 7,980 |

All 686 selected DecoderTest rows in [valeria-org/iced at eb021de2c929](https://github.com/valeria-org/iced/tree/eb021de2c929) matched. The comparison checks register class, memory fields, immediates, explicit accesses, flags, feature requirements on fixtures, and reconstruction through both `exact` and `from_code`. The 0F sweep varies mandatory prefixes, REX, ModRM and address sizes, including encodings assigned to other instruction families. The 0F 38 sweep covers the 15 no-prefix opcodes with register and memory inputs. Its totals are included in the broader 0F 38 comparison.

The LLVM test checks 536 independent assembly examples covering 99 IDs in 16-, 32- and 64-bit modes. It checks typed construction and byte-for-byte reassembly in Intel and AT&T syntax. The remaining three W=1 IDs have direct iced comparisons and dedicated Rust tests. Additional unit tests check invalid ModRM groups, memory restrictions, LOCK diagnostics, missing features, REX2, prefix preservation and changed operands. No test executes decoded instructions.
