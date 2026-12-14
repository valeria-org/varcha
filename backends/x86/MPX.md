# Intel MPX

The legacy opcodes `0F 1A` and `0F 1B` occupy existing NOP slots. Keep the default profile to decode them as reserved hints. To select the MPX interpretation, set `MPX` in `Profile::extensions_hi` (bit 27). This choice assumes MPX is active. Hardware support alone does not establish that the operating system enabled it. The separate F2 BND prefix on near control transfers keeps its existing behavior in both profiles.

```rust
use varcha_x86::{DEFAULT, MPX, MpxOp, Register};

let p = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | MPX);
let b = Register::bnd(1)?.operand();
let i = MpxOp::Bndcl.build(p, &[b, Register::RAX.operand()])?;
let mut out = [0; 15];
let n = varcha_x86::encode(&i, 0, &mut out)?;
assert_eq!(&out[..n], &[0xf3, 0x0f, 0x1a, 0xc8]);
```

The example uses the `encode` feature. The `asm` feature also exposes all seven names through `Mnemonic::Mpx` and `select`. Query an existing instruction with `mpx_op`. Register IDs 341–356 retain the full encoded BND field. Only BND0–3 are architectural. `Register::bits()` reports the physical 128-bit register width. The instruction's `width` gives the size of one bound, 32 or 64 bits.

| Prefix | 0F 1A | 0F 1B |
|---|---|---|
| None | BNDLDX bnd, mib | BNDSTX mib, bnd |
| 66 | BNDMOV bnd, bnd/m | BNDMOV bnd/m, bnd |
| F3 | BNDCL bnd, r/m | BNDMK bnd, m |
| F2 | BNDCU bnd, r/m | BNDCN bnd, r/m |

These are 16 distinct form IDs across both bound widths. Register-only BNDLDX, BNDSTX and BNDMK encodings retain their [documented NOP behavior](https://www.felixcloutier.com/x86/bndmk) with an inactive hint. REX2 is outside this legacy assignment. For mixed mandatory prefixes the last F2 or F3 takes precedence over 66. Exact replay keeps the original bytes. Canonical encoding emits only the effective mandatory prefix, as well as any applicable segment, address-size or register extension. Register-to-register BNDMOV assembly chooses 1A. Decoded instructions and `from_code` preserve both directions.

## Addressing and effects

* [Intel SDM Vol. 1, Appendix E](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=575) specifies BND register numbers and address sizes. Register forms ignore 67. In 64-bit mode REX.W and 67 do not change MPX widths. Memory operands in legacy modes require a 32-bit effective address. The builder supplies 67 in 16-bit code.
* BNDMOV reads its source and writes its destination. Its memory operand holds **two** bounds, so use width 64 in legacy modes and 128 in 64-bit mode. BNDCL, BNDCU and BNDCN read a bound register and either a general register or the address of a memory operand. BNDMK writes a bound register using the base and effective address. In these address-only operands use width 32 or 64 for the single address. They cause no explicit data read at that address.
* [BNDLDX](https://www.felixcloutier.com/x86/bndldx) writes and [BNDSTX](https://www.felixcloutier.com/x86/bndstx) reads a BND register. Their MIB operand has width zero. Its base and displacement participate in address translation. Its index holds a separate pointer value. Hardware ignores the scale field, so the decoder normalizes it to one and checked edits reject scaled pointers. Both missing registers and non-SIB encodings are supported. The [NASM formatter](https://www.nasm.us/doc/nasm04.html) separates the pointer with a comma. The translated bounds-table access is implicit and outside the explicit operand masks.
* All seven instructions leave arithmetic flags unchanged. BNDMOV and the three checks allow RIP-relative operands. The encoder preserves their target across prefix removal, displacement changes and relocation. [Intel XED's MPX recipes](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/mpx/mpx-isa.txt) exclude RIP-relative addressing for BNDMK, BNDLDX and BNDSTX.
* Invalid BND numbers, 16-bit memory addressing and prohibited RIP-relative forms remain visible with `available = false` and an invalid-operand diagnostic. Strict mode rejects them. LOCK is treated as forbidden on all these forms. The [BNDMOV exception text](https://www.felixcloutier.com/x86/bndmov) qualifies LOCK by destination type, but the [LOCK instruction list](https://www.felixcloutier.com/x86/lock) and XED omit a lockable memory store. This case follows the conservative list. The decoder does not model runtime bounds checks or table faults.

## Checks

The [second inventory](FAMILIES.md) covers all 14 iced MPX codes, the 16 Varcha forms and 176 XED witnesses without a difference.

Run from the Varcha root with the [pinned iced fixture tree](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel) alongside the workspace.

```text
cargo test -p varcha-x86 --all-features --test mpx --test selection --test hints
cargo run -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --mpx-effects
```

The [regressions](tests/mpx.rs) include nine byte sequences from the [GNU assembler 2.42 tests](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/binutils-2_42/gas/testsuite/gas/i386/x86-64-mpx.d), plus 36,864 combinations of opcodes, mandatory prefixes, ModRM bytes, modes and REX extension bits. LLVM 21.1's assembler rejects MPX mnemonics. The comparison reads data only.

| Mode | Valid and canonical | Invalid, strict rejection | Unchecked structural match | Unchecked REX difference | Separate effects rows |
|---|---:|---:|---:|---:|---:|
| 16 | 13 | 58 | 8 | 0 | 0 |
| 32 | 13 | 58 | 8 | 0 | 17 |
| 64 | 60 | 68 | 6 | 12 | 17 |
| Total | 86 | 184 | 22 | 12 | 34 |

The four decoder columns account for all 304 MPX rows. The last two decoder columns are rows that iced reports as decoded with `NoInvalidCheck`. All 34 are unavailable under MPX and fail strict decoding. In 12 cases iced drops REX.R or REX.B from a bounds field. Varcha retains the actual reserved number. The checker verifies the disagreement, then compares the remaining fields using iced's masked number. The effects rows independently check explicit access and the fallback interpretation with MPX disabled.
