# VEX and APX tile instructions

[AmxOp](src/amx.rs) describes 38 tile operations in 64-bit mode. VEX map 2
(`0F 38`) has 30 and VEX map 5 has eight. All require L=0 and W=0.
Use `is_amx(&i)` to classify a decoded instruction. The internal opcode
key is `0xc00 | opcode`. This range shares the top two form ID bits
with EVEX FP16. No earlier form IDs change.

## Assembly and edits

The `encode` feature enables typed construction. The `asm` feature
also exposes all 38 names through `Mnemonic::named` and `select`.
Operands use Intel order.

```rust
use varcha_core::{Error, Operand};
use varcha_x86::{AmxOp, DEFAULT, Register, encode};

fn example() -> Result<(), Error> {
    let dest = Register::tmm(2)?.operand();
    let mut rows = Register::RCX.memory(0, 0);
    rows.index = Register::RDX.id();
    rows.scale = 4;
    let load = AmxOp::Tileloadd.build(DEFAULT, &[dest, Operand::Mem(rows)])?;
    let mut out = [0; 15];
    let n = encode(&load, 0, &mut out)?;
    assert_eq!(&out[..n], &[0xc4, 0xe2, 0x7b, 0x4b, 0x14, 0x91]);
    Ok(())
}
```

* `Register::tmm(n)` accepts indices 0 through 7 and uses IDs 261 through
  268. A tile has runtime
  dimensions, so `Register::bits()` and the tile memory width are zero.
  The configuration record for LDTILECFG and STTILECFG has width 512.
* Tile data transfers always encode a SIB byte. Its base locates the
  first row and its scaled index describes the stride. Omitting the
  index encodes a zero stride. Supplying a PC-relative target
  fails. Configuration records accept ordinary memory, including RIP-relative
  or address-size-overridden EIP-relative operands.
* Three-tile operations accumulate into operand zero. ModRM.reg selects
  that destination, ModRM.r/m the first source, and VEX.vvvv the last
  source. All three tiles must differ under
  [Intel SDM §2.10, AMX-E4](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf#page=101).
  Repeated registers produce an unavailable record with an invalid
  operand and #UD diagnostic in the structural decoder. They fail strict decoding
  and checked assembly. Two-register transpose and conjugation allow
  identical registers.
* The historical T2RPNTLVW instructions write an even/odd tile pair.
  Decoding normalizes the low bit of ModRM.reg to zero. Use the even
  operand in edits and `amx_destination_pair(&i)` to obtain both registers.
  The original byte span retains ignored bits for exact replay.
* Effects describe explicit operands. TILESTORED reads its tile and writes
  memory. LDTILECFG and TILERELEASE also affect implicit tile state.
  Effects do not model implicit resets, row-by-row accesses or partial
  completion of a faulting transfer. No AMX instruction changes RFLAGS.

## Feature selection

These are bits of `Profile::extensions`. All forms require `AMX_TILE`.
Additional bits combine, so TTDPBF16PS requires TILE, BF16 and TRANSPOSE.
`AmxOp::extensions()` returns the complete required mask. Profiles can
recognize instructions with missing features and report `available=false`.
The model does not check operating-system permission, XCR0, the active
tile palette or matrix shape compatibility.

| Bit | Extension | Operations |
| ---: | --- | --- |
| 31 | AMX_TILE | Configuration, release, zero, ordinary tile loads and stores |
| 32 | AMX_INT8 | Four signed and unsigned byte dot products |
| 33 | AMX_BF16 | TDPBF16PS and its transposed variant |
| 34 | AMX_FP16 | TDPFP16PS and its transposed variant |
| 35 | AMX_COMPLEX | TCMMIMFP16PS, TCMMRLFP16PS and historical conjugate or transposed forms |
| 36 | AMX_TF32 | Historical TMMULTF32PS and TTMMULTF32PS |
| 37 | AMX_TRANSPOSE | Historical TTRANSPOSED, transposed arithmetic and T2RPNTLVW pairs |
| 38 | AMX_MOVRS | TILELOADDRS, TILELOADDRST1 and historical RS pair loads |
| 39 | AMX_FP8 | Four FP8 dot products in VEX map 5 |

The broad `DEFAULT` profile includes 21 current and 17 historical
operations. Intel withdrew TRANSPOSE in [revision 059](https://cdrdv2-public.intel.com/865891/319433-059-architecture-instruction-set-extensions-programming-reference_2025-0930.pdf#page=6)
and TF32 in [revision 062](https://cdrdv2-public.intel.com/932753/319433-063-architecture-instruction-set-extensions-programming-reference.pdf#page=7).
Hardware presets omit these two features. Their encodings follow
[revision 058, including the pair rule](https://cdrdv2-public.intel.com/859029/319433-058-architecture-instruction-set-extensions-programming-reference.pdf#page=135)
and the [archived XED definitions](https://github.com/intelxed/xed/blob/dc6bdbe036515c7ef55d3b2d50bafc5232bfe534/datafiles/amx-dmr/amx-dmr-isa.xed.txt).
The [newer XED definitions](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/amx-dmr/amx-dmr-isa.xed.txt)
retain FP8 and MOVRS. EVEX AMX-AVX512 row transfers remain outside this group.

## APX tile memory

The [APX specification](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=187)
and [XED patterns](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/apx-f-amx-isa.xed.txt)
also define seven EVEX encodings. These cover LDTILECFG, STTILECFG,
TILELOADD, TILELOADDT1, TILELOADDRS, TILELOADDRST1 and TILESTORED.
They retain the VEX operation's tile feature requirements and add APX_F.
LDTILECFG and STTILECFG therefore accept AMX-TILE or ACE, as XED's
[ace-1 CPUID records](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/ace-1/cpuid.xed.txt#L25)
also state for the promoted forms.
They require no AVX-512 feature. Disp8 uses byte units, including for
the configuration record. The original form ID remains distinct from
the promoted one.

LLVM 21.1.0 also promotes the eight historical AMX-TRANSPOSE pair loads
(`T2RPNTLVWZ0_EVEX` through `T2RPNTLVWZ1RST1_EVEX`) in EVEX map 2 6E/6F
and map 5 F8/F9, with the same W0, L0, vvvv and P2 restrictions. XED's
kit predates them. Varcha decodes, encodes and selects them like the
other promoted tile loads. See the [LLVM inventory](LLVM-INVENTORY.md).

`AmxOp::build` and the mnemonic selector choose EVEX when a base or
index uses registers 16 through 31. `AmxOp::build_evex` forces that
form even with low registers. A VEX edit that requires a high register
fails checked encoding. Rebuild the instruction to select a wider prefix.
The [address matrix](tests/amx.rs) checks 7,680 expressions across all
fifteen promoted operations, both address sizes, all four SIB scales and
signed displacement boundaries. LLVM MC 21.1 assembled every printed expression
in both Intel and AT&T syntax.

## Reproducible checks

Run from the repository root with the pinned
[iced fork](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33)
in `../iced`. LLVM MC 21.1 on PATH is needed for the ignored formatter
test. Later LLVM versions can omit withdrawn instructions.

```text
cargo test -p varcha-x86 --all-features --test amx -- --include-ignored --nocapture
cargo run -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --map38-effects
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features xop-check --bin check_amx
```

* [AMX tests](tests/amx.rs) check constructors, diagnostics, truncations,
  exact field locations, edits and capacity errors. LLVM independently
  assembles 6,739 cases in each of Intel and AT&T syntax, covering all
  38 forms and every legal three-tile assignment.
* The fork has 30 valid default decoder cases and 18 instruction-info
  cases across 15 forms. These contribute to the map 0F38 totals.
* [The comparison client](../../benchmarks/comparison/src/bin/check_amx.rs)
  varies every VEX R/X/B, W, L, vvvv and ModRM value in those 14
  opcode/prefix pairs. Its 1,835,008 cases yield 6,088 strict matches
  and 1,828,912 mutual rejections. The eight remaining selectors are
  [ACE BSRINIT](ACE.md) assignments that the fork rejects. The comparison
  checks their length and availability with ACE enabled and disabled.
  An additional 18,432 accepted cases
  cover every SIB byte with 32-bit and 64-bit addresses. The client
  compares operands, addressing, displacement fields, feature gates,
  effects and canonical bytes for all 24,520 accepted cases.
  No sampled machine code executes.
