# A64 branch veneers

Use these optional policies to reach a distant A64 destination when a
direct branch cannot represent it. Layout emits an inline instruction
sequence at the branch's new address. Each policy **authorizes one scratch
register on every taken indirect path**. Choose it only when that register
can be overwritten at all such destinations.

| Rust BranchPolicy | C and C++17 | Scratch | Indirect landing requirement |
| --- | --- | --- | --- |
| `A64VeneerIp0` | `VA_A64_VENEER_IP0` | X16 | Caller guarantees a legal indirect destination |
| `A64VeneerIp1` | `VA_A64_VENEER_IP1` | X17 | Caller guarantees a legal indirect destination |
| `A64BtiIp0` | `VA_A64_BTI_IP0` | X16 | Explicit compatible BTI instruction in this layout |
| `A64BtiIp1` | `VA_A64_BTI_IP1` | X17 | Explicit compatible BTI instruction in this layout |

Python uses the C spelling without `VA_`. The new policies have stable values
7 through 10 in the order shown. Every instruction in the layout must have
an enabled A64 profile. Existing policies, including `Indirect` and
`RelaxIndirect`, never select an A64 veneer. They retain their existing
range checks. No new CPU feature bit is needed for base A64.

## Example

With Rust features `arm` and `asm`, import a symbol and use an explicit
linking branch. The layout API accepts the same instructions and mappings
as ordinary assembly.

```rust
use varcha::*;

let label = Label(8);
let call = arm::branch(arm::A64, 0, 0, true).unwrap();
let code = [Statement::Reference(call, 0, label)];
let blocks = [Block { base: 0x200000, statements: &code }];
let options = Options {
    branches: BranchPolicy::A64VeneerIp0,
    symbols: &[Symbol { label, address: 0x10001234 }],
};
let mut map = [Mapping::default()];
let mut out = [0; 28];
let n = assemble_with(&blocks, &mut map, &mut out, options).unwrap();
let info = a64_veneer_info(&call, map[0].ip, map[0].expansion).unwrap();
assert_eq!(n, 12);
assert_eq!(info.return_ip, Some(0x20000c));
assert_eq!(info.gpr_written, (1 << 16) | (1 << 30));
assert_eq!(layout_record_count(&blocks, &map), Ok(5));
```

This example assumes the imported address is a valid indirect call target.
Use `relocate_with` or `relocate_owned_with` and the same policy for
decoded blocks. Ordinary translation of original instruction starts, explicit
label bindings and external symbols applies before branch selection.

## Selection and effects

1. Keep a direct instruction while its target fits. Unconditional B and BL
   have signed 26-bit displacements in words. B.cond and BC.cond with AL or
   NV both transfer unconditionally. When out of range they first try B,
   dropping the consistent-branch hint and setting `Mapping.widened`.
2. For a limited-range conditional transfer, try an inverted predicate around
   an ordinary B. This covers B.cond, BC.cond with HBC, CBZ, CBNZ, TBZ, TBNZ
   and CMPBR comparison forms with their feature enabled. When the inverse
   comparison would need an unrepresentable immediate, the original
   comparison jumps over a direct skip. The skip bypasses the transfer on
   the false path. No condition is inverted for AL or NV.
3. For an out-of-range final B or BL, use ADRP and ADD to materialize the
   target, then BR or BLR. The difference between the target page and the
   **actual ADRP page after the guard** must fit signed 21 bits in 4096-byte
   units. The ADD uses the low twelve bits. This body is 12 bytes.
4. If the page difference is out of range, use MOVZ followed by three MOVK
   instructions at shifts 16, 32 and 48 to materialize the absolute address.
   BR or BLR completes the 20-byte body. Reassemble after moving this code
   or changing its destination.

The optional guard adds four or eight bytes. The entire statement occupies
at most 28 bytes. Both address forms consist solely of instructions. No
inline data, literal pool, data-page read, stack slot, separate branch island
or padding is needed. The caller supplies four-byte aligned addresses and
executable storage for the entire result. A false predicate skips all
address construction. Even when the original test reads X16 or X17, the
guard reads its original value before the taken path overwrites it.

On a taken transfer the selected scratch register holds the full destination.
The other IP register, SP and NZCV are preserved. A linking transfer also
writes X30. [BLR](https://www.scs.stanford.edu/~zyedidia/arm64/blr.html)
is the last instruction and sets LR to the first byte after the expansion.
The destination can observe a different return address from the original BL.
On machines using the guarded control stack, BLR remains an indirect call
with the architectural call-record effect. Ordinary
[BR](https://www.scs.stanford.edu/~zyedidia/arm64/br.html)
leaves LR unchanged. These guarantees cover the emitted code up to the
destination. Calls can have further effects in the callee.

Arm's [AAPCS64 linker register rules](https://github.com/ARM-software/abi-aa/blob/2025Q1/aapcs64/aapcs64.rst#L1127-L1132)
identify X16 and X17 as IP0 and IP1. The
[AAELF64 veneer rules](https://github.com/ARM-software/abi-aa/blob/2025Q1/aaelf64/aaelf64.rst#L1216-L1229)
also depend on relocation type, symbol classification and section placement.
Varcha has no such ELF metadata. This opt-in instruction rewrite cannot
establish liveness, call conventions or ELF linker eligibility. In
particular, local conditional branches can have live values in both IP
registers. Keep a direct policy for those cases.

## Indirect entry and diagnostics

A direct target can be unsuitable for indirect entry. The final validation
checks the settled placement before any output write. Generated indirect
transfers into known data, padding, a group interior or the middle of any
mapped statement fail with `Context`. Other direct branches in the input
cannot enter the middle of a generated veneer. Layout leaves ordinary
direct transfers direct when they fit.

The strict BTI policies require a specific, edited instruction at the final
address, also for an imported symbol. An absent destination is `Context`.
For BR through X16 or X17 the branch type is 01, compatible with BTI c, BTI j
or BTI jc. BLR uses 10 and accepts BTI c or BTI jc. The operandless BTI hint
does not qualify. These checks use the
[Arm branch target compatibility rules](https://www.scs.stanford.edu/~zyedidia/arm64/bti.html).
They conservatively exclude implicit PAC landing instructions. No landing
pad is synthesized. See the [SysV ABI for guarded pages](https://github.com/ARM-software/abi-aa/blob/2025Q1/sysvabi64/sysvabi64.rst#L1580-L1599).

Layout cannot observe executable permissions, page guarding, CPU state or
external branches. It assumes plain A64 addresses and never signs pointers,
generates authenticated branches, switches instruction sets, or handles
arbitrary PC-relative data overflow. The caller checks these constraints and
indirect target suitability independently. An invalid profile is `Profile`,
an unaligned instruction or destination is `Alignment`, and an output span
crossing the 64-bit address limit is `Overflow`. Failures identify the
originating flat statement index.

## Inspecting a result

`Mapping.expansion` records `A64PageIp0`, `A64PageIp1`, `A64WideIp0` or
`A64WideIp1` (7 through 10). The selected policy authorizes a scratch
register. The actual expansion identifies whether it was used.
`a64_veneer_info` takes the original instruction, first output IP and
expansion kind. It reports the scratch register number, mask of X registers
written on the taken path, guard and address word counts, branch type and
optional return IP. Its input address can still be a placeholder. Layout
performs the final reach and landing checks.

Each instruction receives one Part. A guard branch receives an unlabeled
Instruction fixup with its own PC as base and its local destination. Each
address-building word receives a four-byte Instruction fixup carrying the
complete destination and any explicit label. ADRP and ADD use the bases of
the [page association](PAGE_PAIRS.md). Each MOVZ or MOVK field uses base
zero. BR and BLR have no encoded address field. There are 5, 7 or 9 records
for the page form and 9, 11 or 13 for the wide form. Use
`layout_record_count` with the initialized map after successful sizing.
The [binding guide](../../bindings/README.md#a64-branch-veneers) covers
the hosted clients.

## Literal loads beyond 1 MiB

A literal LDR, LDRSW or PRFM has a signed 19-bit word offset, so its datum
must lie within 1 MiB of the load. Beyond that, layout replaces the load with
ADRP of the datum's 4 KiB page and the unsigned-offset load of the same kind,
whose offset is the low twelve address bits. When those bits are not a
multiple of the datum size, ADD applies them and the load uses offset zero.
The datum must still be word aligned, as for the literal form, and its page
within 4 GiB of the ADRP's page. Otherwise layout reports `Alignment` or
`Range`.

| Load | Policies | Base | `Mapping.expansion` |
| --- | --- | --- | --- |
| LDR to W or X, LDRSW, except to WZR or XZR | `Direct`, `Indirect`, `RelaxDirect`, `RelaxIndirect` and the four A64 veneer policies | The destination's X register | `A64LiteralPage` (11) |
| LDR to S, D or Q, PRFM, or a zero register | `A64VeneerIp0` and `A64BtiIp0`, or `A64VeneerIp1` and `A64BtiIp1` | X16 or X17 | `A64LiteralIp0` (12) or `A64LiteralIp1` (13) |

A load into a general-purpose register writes only its destination, as the
literal form does, and reads the same datum. The scratch forms also write X16
or X17. `Exact`, `Widen` and `Relax` keep the literal form and report
`Range`. Relocation keeps the datum address of a moved literal load, so code
moved more than 1 MiB away from its literal pool expands the same way. The
strict BTI policies add no requirement here, because no indirect branch is
involved.

Each instruction receives one Part. ADRP and the first low field, the load's
offset or the ADD immediate, each receive an Instruction fixup with the datum
address and its label. Their bases are the page of ADRP and the page of the
datum, as for a [page association](PAGE_PAIRS.md). A final load at offset zero
has no address field. `layout_record_count` therefore gives four records for
two instructions and five for three.

[The literal tests](../../crates/disasm/tests/a64_literals.rs) cover all eight
literal cases (seven forms, PRFM with two hints) under six policies, both
directions, both page reach limits, data aligned only to four bytes, a zero
register destination, record counts and relocation. The opt-in comparison
lays out 114 expansions: the three general-purpose loads under `Direct`,
`A64VeneerIp0` and `A64VeneerIp1`, and the other five under the two veneer
policies, each at six addresses in both directions, up to 2 GiB and 4 GiB
away, with and without a size-aligned datum. LLVM MC 21.1.8 assembled the
same sequences with numeric page and offset operands. LLD 21.1.8 linked
`adrp` with `:lo12:` loads or `add` to the same symbol without relaxation,
through `R_AARCH64_ADR_PREL_PG_HI21`, the `LDST*_ABS_LO12_NC` relocations and
`R_AARCH64_ADD_ABS_LO12_NC`. All 114 matched byte for byte, on rustbox on
15 December 2026. LLD itself never expands a literal load: it reports a
`R_AARCH64_LD_PREL_LO19` overflow.

```sh
cargo test --frozen -p varcha --all-features --test a64_literals
VARCHA_LLD=$(command -v ld.lld) cargo test --frozen -p varcha --all-features --test a64_literals -- --ignored
```

## Independent tests

[The transfer tests](../../crates/disasm/tests/a64_veneer.rs) exercise
scratch and output sizing, strict BTI checks, failures, page boundaries,
stateful groups and movement. The [external comparison](../../crates/disasm/tests/a64_veneer/llvm.rs)
uses 958 branch inputs per configuration. These comprise B and BL, all 32
B.cond and BC.cond selectors, four CBZ and CBNZ forms, 128 TBZ and TBNZ bit
choices, 24 CMPBR register forms and 768 immediate comparisons. The two
scratch choices and two address forms give **3,832 sequences**.
LLVM MC 21.1.0 agrees on all 19,168 instruction words. Register test operands
are representative. This count excludes unrelated register combinations.

LLD 21.1.0 also matched eight explicitly relocated ELF sequences and the
X16 address sequence and BR of its two generated position-independent
branch thunks. LLD places those out of line and uses a separate B or BL.
The Varcha inline call ends in BLR. Tests inspect bytes only.

```powershell
cargo test --frozen -p varcha --all-features --test a64_veneer
$env:LLVM_MC_BIN = Split-Path (Get-Command llvm-mc).Source
$env:VARCHA_LLD = (Get-Command ld.lld).Source
cargo test --frozen -p varcha --all-features --test a64_veneer -- --ignored
```

Without `VARCHA_LLD` the optional comparison uses LLVM MC and
`llvm-objcopy` only. `LLVM_MC_BIN` selects the directory containing
`llvm-mc`. `LLVM_BIN` selects the directory containing `llvm-objcopy`.
Each tool defaults to PATH. No test executes emitted target instructions.
