# Legacy and VEX map 0F extensions

[Simd0f](src/simd0f.rs) covers 208 form IDs alongside the existing
[packed arithmetic](src/vector.rs), [MMX](MMX.md) and [EVEX](src/map1.rs)
recipes. `is_simd0f(&i)` identifies this group. A single opcode can
select different register classes depending on its prefix and mode.

| Scope | Opcodes after 0F | Pinned decoder rows |
| --- | --- | ---: |
| Immediate shifts, compares, inserts, extracts and shuffles | 71–73, C2, C4–C6 | 668 |
| Integer conversions, mask extraction, MOVD and MOVQ | 2A, 2C, 2D, 50, 6E, 7E, D7 | 540 |
| Partial and duplicate moves, non-temporal transfers, packing, SSE3 arithmetic, SSE4a, MXCSR and fences | 12, 13, 16, 17, 2B, 63, 78, 79, 7C, 7D, AE, C3, D0, D6, E7, F0, F7 | 979 |

## Redundant operand-size prefix

In legacy SSE forms with an assigned F2 or F3 selector, that selector takes precedence over 66 in either order. The same applies to F3 on HRESET, whose ModRM must still be C0. For example, `66 F2 0F 58 D0` and `F2 66 0F 58 D0` both decode as ADDSD. A missing selector assignment such as `66 F2 0F 6F D0` still fails. A decoder retains every prefix in the original bytes and the physical field offsets. The encoder emits the effective selector. These F2/F3 bytes do not imply repetition, HLE or MPX.

This is a structural interpretation. [Intel SDM volume 2A, section 2.1.1](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf#page=32) reserves undocumented uses of 66. Processor behavior can vary.

[Fixed tests](tests/redundant_selectors.rs) cover partial inputs, unavailable profiles, compact and full records, canonical encoding and invalid LOCK. The [XED comparison](../../tools/check_redundant_selectors.py) exercises both orders in 16-, 32- and 64-bit modes, including REX and REX2, register, SIB and displacement forms. The pinned kit recognizes 2,326 inputs and rejects 11,002. The test compares XED form identity and register order with each F2/F3 control. It also checks the installed Python binding's form ID, operands, modifiers, effects, replay and canonical encoding against the matched control. Run it with the adapter from the [XED inventory](XED-INVENTORY.md) or via `tools/package_windows.py --xed-inventory` with its reference inputs.

## Assembly and edits

With the `encode` feature, [typed constructors](src/simd0f/build.rs)
infer width from the operands. Provide operands in Intel order.
`VectorEncoding::Legacy` selects the two-operand shift. Its first
operand is read and written. The VEX shift encodes the destination
in vvvv, the source in ModRM.r/m and the operation in ModRM.reg.

```rust
use varcha_core::{Operand, Result};
use varcha_x86::{DEFAULT, Register, Simd0f, VectorEncoding, encode};

fn sample() -> Result<()> {
    let dst = Register::ymm(2)?.operand();
    let src = Register::ymm(3)?.operand();
    let i = Simd0f::PSRLW.build(
        DEFAULT, VectorEncoding::Vex, &[dst, src, Operand::Imm(9)]
    )?;
    let mut out = [0; 15];
    let n = encode(&i, 0, &mut out)?;
    assert_eq!(out[..n], [0xc5, 0xed, 0x71, 0xd3, 9]);
    Ok(())
}
```

* `MOVQ` and `MOVQ_STORE` describe the XMM/m64 variants.
  `MOVQ_FROM_GPR` and `MOVQ_TO_GPR` select the W=1 GPR/m64 variants.
  `MOVD` and `MOVD_STORE` use the 32-bit equivalents.
* `MASKMOVDQU` accepts two vector registers. A leading explicit memory
  operand can specify the address size of the implicit DI/EDI/RDI write.
  The decoded record retains the memory operand for data flow.
* `EXTRQ_IMM` and `INSERTQ_IMM` take field length followed by bit index.
  Both bytes have independent spans in `Fields`. Use `exact` or
  `from_code` to edit the same form. Runtime results for out-of-range
  bit fields are outside the structural decoder's scope.
* The fence constants choose ModRM E8, F0 and F8. `fence_alias(rm)` selects
  an alternate r/m value in 0 through 7. The IDs preserve all 24 encodings.
  Other AE subgroups have their own meanings and are outside this group.
* The decoder retains the W=1 register spelling in long mode for
  [PINSRW](https://www.felixcloutier.com/x86/pinsrw),
  [PEXTRW](https://www.felixcloutier.com/x86/pextrw) and
  [mask extraction](https://www.felixcloutier.com/x86/pmovmskb).
  Their effective lane widths do not change. The [ordinary listing](FORMAT.md#register-widths)
  uses a GPR32 name, and LLVM canonicalizes these encodings to W=0.
  REX2 can extend legacy GPR and address fields.
  XMM registers remain limited to 0 through 15.

## Profiles and checks

SSE and SSE2 are baseline features. `NO_SSE3` excludes the SSE3 legacy
forms, and the independent `SSE4A` extension (bit 17) enables EXTRQ,
INSERTQ, MOVNTSS and MOVNTSD. The generic `DEFAULT` profile includes
SSE4a. VEX requires AVX, or AVX2 for the 256-bit integer shifts,
PACKSSWB and PMOVMSKB. An unavailable form can be decoded but cannot
be assembled. Structural decoding preserves invalid LOCK with
`INVALID_LOCK`. Strict decoding rejects it.

Run from the workspace with the [pinned iced
checkout](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33)
as a sibling. The optional LLVM test requires `llvm-mc` with APX support.

```text
cargo test -p varcha-x86 --all-features --test simd0f -- --include-ignored --nocapture
cargo run -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --simd0f-effects
```

| Mode | Legacy rows | VEX rows | Matching InstructionInfo rows | Access differences |
| --- | ---: | ---: | ---: | ---: |
| 16 | 123 | 397 | 4 | 0 |
| 32 | 123 | 397 | 4 | 0 |
| 64 | 412 | 735 | 299 | 1 |

All 2,187 decoder rows matched, including checked reconstruction and
canonical bytes. For immediate INSERTQ, iced marks the destination
write-only. The [AMD manual, volume 4, INSERTQ](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/26568.pdf#page=196)
describes the preservation of unselected bits. Varcha records the
possible read of the previous destination and tests this difference
explicitly. Effects do not model MXCSR values or floating-point exceptions.

LLVM MC 21.1.0 reassembled 296 examples per syntax in both Intel and AT&T
notation. Each set contained 262 byte-identical results, 21 fence aliases
and 13 ignored-W normalizations. The tests verify each alternate encoding
against its specific expected bytes.

## Live comparison

The optional [comparison client](../../benchmarks/comparison/src/bin/check_simd0f.rs)
uses the local iced decoder, instruction information and encoder. Follow the
[comparison workspace setup](../../benchmarks/README.md) for sibling
repositories and run from the Varcha root.

```text
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features xop-check --bin check_simd0f
```

| Mode | Samples | Simd0f | Form IDs | Jointly rejected | Neighboring forms | Other iced forms | INSERTQ access differences |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 2,158,592 | 388,384 | 178 | 1,758,072 | 12,136 | 0 | 320 |
| 32 | 2,158,592 | 388,384 | 178 | 1,758,072 | 12,136 | 0 | 320 |
| 64 | 4,444,160 | 820,640 | 208 | 3,579,544 | 43,976 | 0 | 832 |

The 8,761,344 samples cover the 31 opcode bytes above, every ModRM byte,
eight prefix pairs, ordinary mandatory prefixes, selected REX bytes and
three-byte VEX prefixes with both W and L values, all pp values and four
encoded vvvv values. The REX and VEX cases vary address size. A fixed
suffix supplies SIB, displacement and immediate bytes. The sample count
includes repeated encodings and ignored prefix bits. It does not measure
all possible addresses, constants or prefix sequences.

All 1,597,408 Simd0f cases passed strict decoding with all features enabled.
Checks cover boundaries, a one-to-one code mapping per mode, names, registers,
memory widths and addressing, immediate values, constant spans, operand
access and integer flags. The client also checks summaries, exact-form
reconstruction, canonical re-decoding and byte equality with iced's encoder
at IP zero. One sample per form and mode checks availability against iced's
CPU feature requirement. Three separate defined partial-field INSERTQ
controls (`F2 0F 78 D3 10 20`) confirm the same documented access difference
as the 1,472 structural samples. The controls are outside the table counts.

Neighboring forms are instructions that both decoders accept outside the
Simd0f group. Other iced forms are valid instructions outside the selected
legacy/VEX CPU feature set that Varcha rejected. Neither category receives
the full operand or encoding comparison. The client never executes input
bytes.

