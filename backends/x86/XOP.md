# AMD XOP

The backend recognizes all 103 XOP forms and 67 mnemonic names in the pinned
iced inventory. AMD describes the [8F escape and VPCMOV operand
ordering](https://naic.nrao.edu/arecibo/phil/software/amd/26568_APM_v4.pdf#page=43),
[trailing bit manipulation](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=145)
and [Lightweight Profiling](https://www.sra.uni-hannover.de/Lehre/SS24/V_BSB/doc/amd64_manual_vol2.pdf#page=458)
in volumes 4, 3 and 2 of the AMD64 Architecture Programmer's Manual.

| Map | Instruction families | 16-bit rows | 32-bit rows | 64-bit rows |
| --- | --- | ---: | ---: | ---: |
| 8 | VPMAC*, VPMAD*, VPCMOV, VPPERM, immediate VPROT*, VPCOM* | 108 | 108 | 180 |
| 9 | VFRCZ*, vector VPROT*, VPSHL*, VPSHA*, VPHADD*, VPHSUB*, TBM bit manipulation, LLWPCB, SLWPCB | 187 | 187 | 378 |
| A | immediate BEXTR, LWPINS, LWPVAL | 15 | 15 | 32 |

## Profiles and operands

* Vector forms require `XOP | AVX` in profile options. AVX2 implies AVX.
  Scalar forms check `TBM` (4) or `LWP` (8) in `Profile::extensions`
  independently. `DEFAULT` includes both. A missing feature leaves the
  instruction decodable with `available = false` and prevents encoding.
* The low five bits of the byte after 8F distinguish POP /0 from XOP.
  A reserved map, opcode, mandatory prefix, group or register field is
  invalid. Strict mode rejects LOCK. The default retains it with
  `INVALID_LOCK`. Scalar W selects 64-bit GPRs only in long mode.
  LWPINS and LWPVAL keep their second operand 32 bits wide.
* In the 8F maps, `is_xop(&i)` identifies vector and scalar forms. The
  high bits of the numeric form ID alone also match 0F3A. VPERMIL2 and
  FMA4 use VEX on 0F3A and stay in that encoding family.
* `Effects` reports explicit operand access and status flags. LWPVAL
  includes the possible conditional read. The profile does not model
  runtime OS enablement, profiling state, floating-point exceptions
  or data-dependent event delivery.

## Assembly and edits

With the `encode` feature, the typed builder selects W from the memory
operand's position and chooses W=0 for register-only vector operations.
An immediate rotate selects map 8. A vector rotate count selects map 9.

```rust
use varcha_core::{Operand, Result};
use varcha_x86::{DEFAULT, Register, Xop, encode};

fn sample() -> Result<()> {
    let dst = Register::xmm(2)?.operand();
    let src = Register::xmm(3)?.operand();
    let i = Xop::VPROTB.build(DEFAULT, &[dst, src, Operand::Imm(7)])?;
    let mut out = [0; 15];
    let n = encode(&i, 0, &mut out)?;
    assert_eq!(out[..n], [0x8f, 0xe8, 0x78, 0xc0, 0xd3, 7]);
    Ok(())
}
```

With `asm`, named scalar selectors include all TBM and LWP names.
`Mnemonic::Bextr` selects XOP for an immediate control operand and keeps
the existing VEX/APX choices for register controls. `exact` and `from_code`
retain the original form including W. Use the typed builder to change
which source can be memory.

The `/is4` register occupies the high nibble of the trailing byte. As
with 0F3A, Varcha includes that physical byte in `Fields.immediate` even
when it contains no literal operand. iced's constant-offset query omits
it in this case. Exact replay preserves ignored bits and redundant
prefixes. Canonical encoding zeroes unused register-selector bits and
drops address-size overrides on register-only XOP forms.

## Verification

Run from the workspace with the sibling
[iced checkout](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33).
The optional LLVM test needs `llvm-mc` on PATH. The checks use instruction
bytes as data.

The [second inventory](FAMILIES.md) builds all 111 iced XOP, TBM and LWP
codes from iced's opcode metadata, walks the 111 Varcha forms back through
iced and decodes all 2,442 XED witnesses. Every case agrees.

```text
cargo test -p varcha-x86 --all-features --test xop -- --include-ignored --nocapture
cargo run -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --xop-effects
```

The checker matches 1,210 decoder rows and 204 InstructionInfo rows
(150 vector, 40 TBM, 14 LWP). LLVM MC 21.1.0 reassembled each of 187
typed examples in Intel and AT&T syntax, covering all 103 form IDs.
Negative tests cover the POP boundary, truncation, invalid fields,
illegal register and memory edits, missing profile features and LOCK.

