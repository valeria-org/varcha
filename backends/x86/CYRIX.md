# Cyrix historical dialects

These are opt-in interpretation switches for 16- and 32-bit x86. They
select conflicting legacy opcode maps before dispatching standard SIMD
or x87 forms. They describe families seen across several processors.
Enabling all the switches does not model any one processor.

| High extension word | Bit | Forms | Interpretation |
|---|---:|---:|---|
| `CYRIX_SHR` | 40 | 2 | RDSHR and WRSHR on 0F 36/37, /0 and fixed r/m32 |
| `CYRIX_SMM` | 41 | 7 | SMINT on 0F 38, SVDC, RSDC, SVLDT, RSLDT, SVTS, RSTS |
| `CYRIX_DDI` | 42 | 4 | BB0_RESET, BB1_RESET, CPU_WRITE, CPU_READ |
| `CYRIX_EMMI` | 43 | 12 | Extended MMX on assigned bytes in 0F 50–5E |
| `CYRIX_FPU` | 44 | 12 | FTSTP, FRINT2, FRICHOP, FRINEAR and eight unnamed ESC pairs |
| `CYRIX_DMI` | 45 | 2 | DMINT, RDM |
| `CYRIX_SMINT_0F7E` | 46 | 1 | Earlier SMINT encoding |

`CYRIX` combines bits 40–44. The existing `CYRIX_D3NOW` bit in
`Profile::extensions` independently selects the reciprocal operations.
RDM takes priority over BB0_RESET for 0F 3A. SMINT and RDM consume only
the two opcode bytes, even with more input available. All selector bits
above are rejected for a 64-bit profile. EMMI needs `MMX` for availability
and `NO_X87` suppresses the FPU forms. Disabled prerequisites retain
decoding and block checked construction and encoding. In the absence of
a dialect switch, normal x86 opcode selection applies.

```rust
use varcha_core::{Profile, Target};
use varcha_x86::{CyrixOp, MMX, CYRIX_EMMI, Register, cyrix_effects};
let p = Profile::new(Target::X86, 32)
    .with_options(MMX)
    .with_extensions_hi(CYRIX_EMMI);
let a = Register::mm(1).unwrap().operand();
let b = Register::mm(5).unwrap().operand();
let i = CyrixOp::Paddsiw.build(p, &[a, b]).unwrap();
assert_eq!(cyrix_effects(&i).unwrap().mm_written, 1); // MM0
```

## Encoding and analysis

* `cyrix_op` recovers the exact form, including both SMINT encodings
  and all eight `undoc` pairs. Use `CyrixOp::build` with the encode
  feature to choose an exact variant. `Mnemonic::named` adds 30 names.
  Selection prefers 0F 38 for SMINT when both variants are active, and
  0F 59 for PMULHRW under EMMI. `D3NowOp::Pmulhrw.build` still requests
  0F 0F /r B7. There is no unambiguous `undoc` name for assembly.
* Descriptor transfers use ten bytes in memory, including the selector.
  SVDC and RSDC admit ES through GS. All other descriptor transfers use
  /0. PDISTIB, PMACHRIW and the four PMV instructions require memory.
  Other EMMI forms accept MM registers or 64-bit memory as the source.
* Original bytes remain available for replay. Canonical encoding omits
  redundant operand-size prefixes and checks operand class and width.
  Re-encoding a modern form into an active, conflicting dialect fails
  before output is written. Structural invalid LOCK follows the ordinary
  decoder policy.
* `analyze` reports explicit operand masks and modeled RFLAGS changes.
  `cyrix_effects` supplements this with fixed GPR accesses for CPU_READ
  and CPU_WRITE, implied MM accesses, conditional element writes and
  ST0 and x87 condition-code effects. MM mates are paired by toggling
  index bit zero. `x87_stack` reports FTSTP's pop. For the eight
  unidentified pairs, both specialized queries return `None`. No
  arithmetic, stack or condition-code semantics are inferred for them.
* SMINT and DMINT use trap flow and RDM uses return flow. Privilege
  classification follows the pinned information records. Hardware mode,
  configuration registers, fault priority, management-state contents,
  display buffers and the internal registers are outside these queries.

## Evidence and checks

The [second inventory](FAMILIES.md) builds all 42 iced Cyrix codes, including the two Cyrix 3DNow!
reciprocals, from iced's opcode metadata. All 104 instances and the 104
representatives of the 42 Varcha forms agree.

The [6x86MX manual, pp. 104–105](https://www.ardent-tool.com/CPU/docs/Cyrix/6x86MX/94329.pdf#page=104)
documents the header transfers. The [MediaGX manual, §§3.11 and 4.1.5–6](https://datasheets.chipdb.org/Cyrix/MediaGX/gxmdb_v20.pdf#page=108)
describes the management instructions, display interface and fixed EBX
and EAX uses. [Cyrix Application Note 106, pp. 15–17](https://ftpmirror.your.org/pub/misc/bitsavers/components/cyrix/appnotes/App_Note_106_Software_Customization_for_the_6x86.pdf#page=15)
documents the extended MMX operations and register pairs. The
[NASM reference, A.5.295](https://ulukai.org/ecm/doc/insref.htm) distinguishes
the two SMINT encodings. [EuroAssembler's Cyrix reference](https://www.euroassembler.eu/easource/iic.htm)
also distinguishes RDM from BB0_RESET. For the uncommon ESC opcodes
the exact identity and scoped x87 effects follow the fork's fixtures.

The offline ModRM test checks 20 opcodes in both modes with all 256
ModRM bytes, using one representative SIB and displacement payload.
Of 10,240 cases, 6,272 decode, rebuild and round-trip. The remaining
3,968 reject. Additional tests cover truncation, prefixes, profile
conflicts, checked edits and Intel, NASM and GAS rendering.

The optional comparison reads [the pinned fork's Intel fixtures](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel).
It covers 264 decoder rows, including 140 valid and 124 invalid,
across 40 distinct forms. It compares all valid canonical byte sequences,
operand classes and widths, typed construction and form reconstruction.
It also checks 117 instruction-info rows for explicit accesses,
privilege and flow, plus fixed-register and condition-code information
where modeled. The separate 3DNow! rows are excluded. Run from the
workspace root in PowerShell with a sibling checkout of the fork.

```powershell
$env:VARCHA_ICED_FIXTURES = (Resolve-Path ../iced/src/UnitTests/Intel).Path
cargo test -p varcha-x86 --all-features --test cyrix -- --include-ignored --nocapture
```
