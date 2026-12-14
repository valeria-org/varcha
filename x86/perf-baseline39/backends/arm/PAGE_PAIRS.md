# A64 ADRP and LO12 references

Use an explicit page association when one symbol or source address supplies
both an ADRP and the following ADD or single-register transfer. An ordinary
ADRP remains independent of its neighbors. The layout engine never scans for
a likely consumer.

## Rust

With the `arm` and `asm` features, the existing `page_address` constructor
creates an ADRP and an ADD. Here both initial fields are placeholders.

```rust
use varcha::*;

let label = Label(7);
let [high, low] = arm::page_address(arm::A64, 0, 3, 0).unwrap();
let code = [Statement::Instruction(high), Statement::Instruction(low)];
let blocks = [Block { base: 0xffc, statements: &code }];
let options = Options {
    symbols: &[Symbol { label, address: 0xff8 }],
    ..Default::default()
};
let pairs = [PagePair::new(0, label, 32)];
let mut map = [Mapping::default(); 2];
let mut bytes = [0; 8];
assemble_with_pairs(&blocks, &mut map, &mut bytes, options, &pairs).unwrap();
assert_eq!(bytes, [3,0,0,0xb0, 0x63,0x60,0,0x91]);
assert_eq!(layout_record_count(&blocks, &map), Ok(4));
visit_layout_with_pairs(&blocks, &map, &bytes, options, &pairs, |record| {
    if let Record::Fixup(f) = record {
        assert_eq!((f.label, f.target), (Some(label), 0x1018));
    }
}).unwrap();
```

The first parameter of each association is the ADRP's zero-based statement
index in **all blocks concatenated in input order**. Labels, alignment and
data statements count. The immediate successor must be in the same block.
Both statements must be ordinary instructions, with matching A64 profiles.
Use two constructed instructions or two adjacent four-byte source spans.
A source span and an unrelated constructed placeholder cannot be paired.
The pair list can be in any order and its members must never overlap.

| Constructor | Address before applying the signed byte addend |
| --- | --- |
| `PagePair::new(index, label, addend)` | Final address of a Bind in any block or the absolute value of an imported Symbol |
| `PagePair::absolute(index, address, addend)` | The supplied address even if it equals an instruction's old IP |
| `PagePair::source(index, old_ip, addend)` | New IP of an exact old instruction start in the supplied blocks |

`relocate_with_pairs` accepts a single CodeBlock and caller-owned slots.
Use `CodeBlock::decode_in` followed by `assemble_with_pairs` for several
caller-owned input streams. With `alloc`, `assemble_owned_with_pairs` and
`relocate_owned_with_pairs` allocate the map and packed byte buffer.
For raw relocation the indices count decoded instructions. Imported labels
work here too. `PagePair::address` evaluates an association against the final
map and the same symbols. Pass only the initialized map prefix.

For a single pair without layout, `arm::page::Head::new(high)?.pair(low)?`
checks both templates. Its `address()` reads the existing fields, `scale()`
gives the byte alignment, and `encode(ip, target, out)` rewrites both
instructions transactionally. This small API needs only `encode`.

## Checked fields and movement

The page is always 4096 bytes. Layout computes the full unsigned address
with a checked signed 64-bit addition first. It recomputes the target each
time a branch grows or alignment changes. The displacement in pages from
the **ADRP instruction's page** to the target page must be in
[-1048576, 1048575]. A PC in the last word of a page can have a consumer
on the next page. A displacement that would fit only by wrapping through
zero is rejected.

ADRP must write X0 through X30. Its consumer must use that exact X register
as the source of the addition or memory base. The other register may differ.
The original high field must be page-aligned. Each low template must have a
legal byte offset within one page. The encoder replaces the old fields and
keeps the form, register classes and operands checked by the Arm backend.
The input offset is never implicitly added to the new address.

| Consumer | Required byte alignment | Forms |
| --- | ---: | ---: |
| 64-bit ADD immediate with zero shift and no flag update | 1 | 1 |
| STRB, LDRB, LDRSB to W or X | 1 | 4 |
| STRH, LDRH, LDRSH to W or X | 2 | 4 |
| STR W, LDR W, LDRSW X | 4 | 3 |
| STR X, LDR X | 8 | 2 |
| STR and LDR of B, H, S, D or Q | 1, 2, 4, 8 or 16 | 10 |

Only unsigned-offset immediate loads and stores are included. The low
field encodes the byte offset in bits 11 through 0 of the address, divided
by the datum size. ADD uses the low twelve bits unchanged. Unscaled, indexed,
writeback, pair, literal, scalable and prefetch forms are excluded. Other
relocation kinds, multiple consumers, nonadjacent pairs, GOT and TLS processing,
relaxation into ADR, object parsing and veneer synthesis are outside this API.

## Records and failures

Each mapping has `group_len == 2` and `group_index` zero or one.
A decoded direct branch into the original second member fails. A direct
branch targeting the final interior of the pair also fails, including
constructed or imported targets and expanded branches. An intentional data
address may point into the group. Indirect run-time control transfers and
branches outside the supplied input are unknown to layout.

There are two Part records and two `FieldKind::Instruction` fixups. Each
fixup covers the complete four-byte member in packed output order. Both
targets include the addend. Their bases are the page containing ADRP and
the page containing the resolved address, respectively. `visit_layout`
recovers the numeric result from the bytes without symbolic annotations.
`visit_layout_with_pairs` also checks the supplied bindings and returns the
label, if any, on both fields. Bind definitions retain their original
addresses. `layout_record_count` accepts the initialized map after successful
assembly or a final Capacity result.

Failures report a flat statement index. A missing definition or source is
`Unbound`. Duplicate definitions and overlapping associations are `Overlap`.
An invalid group boundary or control entry is `Context`. A profile mismatch
is `Profile`. Wrong forms and register mismatches are `Operand`. Address
addition overflow or underflow is `Overflow`. Page reach is `Range` at
the high member. An unaligned final datum is `Alignment` at the consumer.
Output is untouched through validation and sizing. The Rust map is scratch
and requires one entry per statement. See the [binding guide](../../bindings/README.md#a64-page-associations)
for hosted buffer semantics.

## Independent comparison

The arithmetic follows Arm's [AAELF64 2025Q1 relocation tables](https://github.com/ARM-software/abi-aa/blob/2025Q1/aaelf64/aaelf64.rst#L1078-L1100)
for codes 275, 277, 278, 284, 285, 286 and 299. This API also requires an
in-range full address, an aligned datum and the explicit grouping policy
above.

The [tests](../../crates/disasm/tests/page_pairs.rs) include offline positive,
negative and capacity cases. The opt-in comparison assembles 24 low forms
with four signed addends and two placements. LLVM MC 21.1.0 produced the
input ELF objects with relocations and an independently assembled reference
using numeric operands. LLD 21.1.0 linked the same objects with relaxation
disabled. All 192 pairs, or 384 instructions, matched byte for byte. Tests
read the resulting bytes as data. No target execution is involved.

```powershell
cargo test --frozen -p varcha --all-features --test page_pairs
$env:LLVM_MC_BIN = Split-Path (Get-Command llvm-mc).Source
$env:LLVM_BIN = Split-Path (Get-Command llvm-objcopy).Source
$env:VARCHA_LLD = (Get-Command ld.lld).Source
cargo test --frozen -p varcha --all-features --test page_pairs -- --ignored
```

Without `VARCHA_LLD` the optional test still checks LLVM MC with
`llvm-objcopy`. The external comparison covers these relocations only.
