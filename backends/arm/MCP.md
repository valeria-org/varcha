# Thumb Mainline generic coprocessors

The [mcp module](src/mcp.rs) handles 46 Armv8-M Mainline forms. Use `THUMB.with_options(M_PROFILE)` in Rust or the `t32-m` profile in the SDK. [DDI 0553B.v B3.36](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=157) leaves CP0–CP7 to the implementation. For each of those eight slots [CoprocType](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1952) selects the generic encoding by default. Enabling the corresponding `cdecp0` through `cdecp7` option in `extensions_hi` switches that slot to [CDEv1](CDE.md), including CDE's restrictions on reserved fields.

The [data-processing](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=494) and [transfer](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=502) tables also route CP12 and CP13 to this layout. Arm reserves both numbers. Varcha retains those words with `reserved_cp = true` and `available = false` and declines checked emission. CP8–CP11 and CP14–CP15 stay with their existing floating-point, vector and special-register decoders. A-profile system instructions have their own [coprocessor API](src/coprocessor.rs).

Availability describes the Mainline encoding, slot assignment and static field restrictions. Actual hardware may implement fewer coprocessors or support only some selectors. Access permissions, the current security state, acceptance of each operation, internal results and dynamic faults are outside this model.

## Catalog and operand fields

Enumerate `mcp::forms()` or use `Op::new(kind, second, long, address)`. The second encoding adds the suffix `2`. Memory operations also support the suffix `l`. Both versions accept an incoming IT state and reject VPT. `Op::of` and `Op::from_code` recover the same typed form. The key uses CP field 12 as a fixed tag. The chosen coprocessor is always operand zero.

| Kind | Address | Fields after `Index(cp)` | Forms |
|---|---|---|---:|
| [CDP](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=593) | Registers | `Imm(opc1), Index(CRd), Index(CRn << 4 \| CRm), Imm(opc2)` | 2 |
| [MCR](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=738), [MRC](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=755) | Registers | `Imm(opc1), Reg(Rt), Index(CRn << 4 \| CRm), Imm(opc2)` | 4 |
| [MCRR](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=740), [MRRC](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=757) | Registers | `Imm(opc1), Reg(Rt), Reg(Rt2), Index(CRm)` | 4 |
| [LDC](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=657), [STC](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=898) | Offset, Pre, Post | `Index(CRd), Mem(m)` | 24 |
| LDC, STC | Unindexed | `Index(CRd), Mem(m), Imm(option)` | 8 |
| [LDC](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=660) | Literal | `Index(CRd), Mem(m)` | 4 |

The CR selectors and CDP or pair opc1 fields have four bits each. MCR and MRC use a three-bit opc1. Every opc2 has three bits. A packed CRn and CRm consumes one public operand slot and formats as two comma-separated register names.

```rust
use varcha_arm::{M_PROFILE, THUMB, mcp, encode, vfp};
use varcha_core::{Operand::{Imm, Index, Reg}, State};

let form = mcp::Op::new(mcp::Kind::Mrc, false, false, mcp::Address::Registers).unwrap();
let args = [Index(0), Imm(2), Reg(vfp::APSR_NZCV), Index(0x56), Imm(7)];
let (i, _) = form.assemble(THUMB.with_options(M_PROFILE), 0, State::default(), &args).unwrap();
assert_eq!(mcp::info(&i).unwrap().gpr_written, 0);
assert_eq!(i.effects.written, 15);
let mut bytes = [0; 4];
encode(&i, 0, &mut bytes).unwrap();
assert_eq!(bytes, [0x55, 0xee, 0xf6, 0xf0]);
```

## Access and relocation

For CDP the operand masks conservatively mark the coprocessor state as potentially read and written. The CR names alone do not determine internal register accesses. MCR and MCRR read core sources and write the selected coprocessor. MRC and MRRC read from it. MRC with Rt field 15 writes APSR.NZCV. IT conditions can separately read flags. Register transfers using SP or PC in any other role and MRRC with equal destinations are preserved as constrained and unavailable. MCRR permits equal sources.

LDC reads memory into CRd. STC transfers CRd to memory. Width 32 describes each aligned word. The coprocessor determines when to end the sequence, even for long transfers. `mcp::info` reports core register masks including the base and any writeback. Pre and Post both update the base. Offset uses the displaced address without writeback. Unindexed takes a raw option from 0 to 255 and a zero memory displacement.

Ordinary displacements range from −1020 through +1020 bytes in steps of four. Decoded negative zero retains its sign, while construction from a zero displacement chooses positive zero. The only legal PC base is an LDC literal with base 15, zero displacement and an absolute target. Relocation recomputes the signed offset from `Align(ip + 4, 4)` with 32-bit wraparound. Bind a label at operand 2 or use `encode_group` for a complete IT block. Out-of-range and unaligned edits fail before output is written.

## Verification

[LLVM MC 21.1](tests/mcp_inventory.rs) assembled 159,552 distinct words in both byte orders. The set covers 131,072 CDP, MCR and MRC combinations of CRn, CRm and opcode selectors, 12,096 pair cases spanning all legal core pairs and all opcodes, and 16,384 memory cases spanning each displacement sign, option and eight-bit payload. Other selectors vary across the set. Each word matched Varcha decoding, text, typed rebuilding and exact encoding. The test also compares little-endian LLVM disassembly and reassembles the formatted text. A separate test checks one IT group for every form in both byte orders.

The [manual field sweep](tests/mcp.rs) fixes unused selectors and classifies 174,080 words at CP0–CP7, CP12 and CP13. It checks all P, U, D, W and L combinations, both core fields for pairs, each register field for data operations and both T32 versions. The disjoint outcomes are 122,400 available, 8,672 constrained, 32,768 in reserved slots and 10,240 undefined layouts. The reserved bucket includes overlapping register restrictions. Every CP0–CP7 word is also checked with that slot assigned to CDE. The manual and LLVM sets overlap and their totals should remain separate.

```text
cargo test --frozen -p varcha-arm --no-default-features --test mcp
cargo test --frozen -p varcha-arm --all-features --test mcp --test mcp_inventory -- --include-ignored
```

The [C and C++17 consumers](../../consumers/examples/) enumerate all 46 keys. [Python tests](../../bindings/python/tests/test_arm_mcp.py) also cover dialect changes, predicate state, checked edits, label binding, fixups and availability.
