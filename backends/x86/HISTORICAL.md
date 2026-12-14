# Historical x86 dialects

These dialects change the interpretation or availability of legacy opcodes.
Set the relevant bit in `Profile::extensions_hi`. All ten bits are clear in
`DEFAULT` and the named modern CPU profiles. `HISTORICAL` is the union of
these switches. Enabling all of them selects a mix of incompatible eras.
Availability means the selected dialect accepts the instruction. It does
not predict the behavior of a particular chip or stepping.

The ordinary decoder already recognizes the fixed shapes of STOREALL,
CL1INVMB and ALTINST. These three unassigned slots have no competing
interpretation in the current generic map. Without a matching dialect,
the record is unavailable and checked encoding refuses it. Strict decoding
returns `Invalid`. In long mode all three have an invalid-mode diagnostic,
even with the dialect enabled. For overloaded opcodes, the generic map
keeps its existing interpretation until a historical dialect selects another.

| Bit | Rust switch | Opcodes after 0F | Modes | Interpretation |
|---:|---|---|---|---|
| 29 | XBTS | A6, A7 | 16, 32 | XBTS, IBTS |
| 30 | UMOV | 10–13 | 16, 32 | UMOV in both directions |
| 31 | JMPE | B8, 00 /6 | 16, 32 | Direct or indirect IA-32 to IA-64 transition |
| 32 | CMPXCHG486A | A6, A7 | 16, 32 | Early CMPXCHG |
| 33 | UDBG | 0E, 0F | 16, 32, 64 | RD UDBG, WR UDBG, spelled `rdudbg` and `wrudbg` |
| 34 | LOADALL286 | 04, 05 | 16, 32 | STOREALL, LOADALL |
| 35 | LOADALL386 | 07 | 16, 32 | LOADALL |
| 36 | PCOMMIT | AE F8 with mandatory 66 | 16, 32, 64 | Withdrawn PCOMMIT |
| 37 | ALTINST | 3F | 16, 32 | VIA alternate instruction set transition |
| 38 | CL1INVMB | 0A | 16, 32 | Intel SCC message-buffer invalidation |

## Selection, edits and relocation

The 13 `HistoricalOp` values provide `extension()`, a selector `name()` and,
with encoding enabled, `build(profile, bits, modifiers, operands)`. Supply
zero bits for operandless forms. With assembly enabled use
`Mnemonic::Historical(kind)` or discover the same selector by name.
`historical_op(&i)` identifies the selected encoding after decoding.

```rust
use varcha_core::{Operand, Profile, Target};
use varcha_x86::{HistoricalOp, JMPE, encode};

let profile = Profile::new(Target::X86, 32).with_extensions_hi(JMPE);
let jump = HistoricalOp::Jmpe.build(profile, 16, 0, &[Operand::Imm(0xf010)]).unwrap();
let mut out = [0; 15];
let n = encode(&jump, 0x1000, &mut out).unwrap();
assert_eq!(&out[..n], &[0x66, 0x0f, 0xb8, 0x10, 0xf0]);
```

* JMPE B8 carries an unsigned 16- or 32-bit offset from the CS base.
  `Operand::Imm` holds the encoded offset. The field is an immediate and
  relocation preserves its value even when the instruction address changes.
  The ordinary selector takes the mode width for a direct immediate.
  `build` also accepts the other width. The indirect form takes a GPR or
  memory. The decoder does not know CS.base or resolve the aligned IA-64
  destination. See the [Intel IA-64 Application Developer’s Architecture
  Guide, JMPE](https://www.laputan.org/pub/books/ADAG.pdf#page=118).
* XBTS wins if both A6/A7 switches are present, as in the paired iced
  fixtures. In 16/32-bit mode these dialects supersede PadLock, UMOV
  supersedes the SSE moves, and JMPE supersedes POPCNT and 00 /6. UDBG
  supersedes FEMMS and the 3DNow! escape even in long mode. PCOMMIT
  requires F8 in the entire ModRM byte and excludes F2/F3. SFENCE and
  CLFLUSHOPT keep their own forms.
* `cmpxchg486`, `loadall286` and `loadall386` distinguish selectors.
  The decoded mnemonics are `cmpxchg` and `loadall`. NASM formatting
  uses `cmpxchg486`, `loadall286` and `loadall` respectively. Register
  to register UMOV chooses 10/11 by default. Use `from_code` to retain
  either operand direction. Changing the profile cannot silently encode
  a modern form into an occupied historical opcode.
* The original byte span preserves redundant prefixes. The canonical
  encoder drops ignored REX and operand-size prefixes and normalizes
  JMPE prefix order. A historical F2/F3 prefix does not imply HLE.

## Evidence and limits

The [NASM 2.16.03 instruction table](https://github.com/netwide-assembler/nasm/blob/nasm-2.16.03/x86/insns.dat)
corroborates the 386/486 encodings and operand directions. NASM explicitly
allows LOCK on early CMPXCHG memory destinations. The pinned iced opcode
metadata omits that permission. Varcha follows NASM for this case and
rejects LOCK on register destinations in strict mode. The structural
decoder retains the forbidden prefix and marks the instruction unavailable.
The [early 386 reference](https://www.pcjs.org/documents/manuals/intel/80386/ibts_xbts/)
identifies AX/EAX and CL as implicit inputs for IBTS and XBTS. Their
explicit destination access is conservatively read/write as in iced.

[Intel’s SCC specification, §10.1.1](https://www.intel.com/content/dam/www/public/us/en/documents/technology-briefs/intel-labs-single-chip-cloud-architecture-brief.pdf#page=29)
describes CL1INVMB. VIA's [C3 application note](https://www.bitsavers.org/components/viaTechnologies/C3-ais-appnote.pdf#page=12)
calls the EAX-directed transition JMPAI. Varcha uses the iced spelling
`altinst` with indirect flow. Intel [withdrew PCOMMIT](https://www.intel.com/content/www/us/en/developer/articles/technical/deprecate-pcommit-instruction.html).
Its historical bytes follow the [instruction set extensions reference](https://www.intel.com/content/dam/develop/external/us/en/documents/319433-024-697869.pdf#page=1172).

[Intel's 286 LOADALL description](https://docs.pcjs.org/manuals/intel/80286/80286_LOADALL.pdf)
describes a full state restore. The shared effects record covers explicit
operands and ordinary flag summaries. It does not describe full state
images, implicit memory traffic, the separate IA-64 register state or
JMPE's clearing of RF. STOREALL, RDUDbg and WRUDbg use the pinned
[iced dialect metadata](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Encoder/OpCodeInfos.txt).
Their encoding, nominal flow and privilege annotations are compatibility
information. No execution behavior is inferred for those undocumented
operations. The CPL0 requirement for STOREALL, both LOADALL forms, UDBG
and CL1INVMB has no accompanying fault prediction.

## Reproduce the checks

From the Varcha workspace with the pinned iced checkout alongside it, run

```text
cargo test -p varcha-x86 --all-features --test historical --test selection
cargo run -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --details --historical-effects
```

The independent tests cover 16,384 ModRM, address-size, operand-size
and opcode combinations as well as truncation, selector boundaries,
profile changes, checked edits, rendering and canonical encoding.
The offline checker uses the pinned
[iced fixtures](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel)
as data. No instruction bytes are executed.

| Bitness | Historical valid | Modern valid controls | Matched strict invalid | Different strict error | Instruction-info matches |
|---:|---:|---:|---:|---:|---:|
| 16 | 51 | 0 | 0 | 0 | 0 |
| 32 | 51 | 0 | 0 | 0 | 39 |
| 64 | 6 | 24 | 40 | 1 | 3 |

The 173 decoder rows cover 25 historical form IDs plus controls.
The long-mode `0F 04` case in DecoderTest64.txt line 30 reports
`NoMoreBytes` in iced. Varcha retains an unavailable two-byte record
or reports `Invalid` in strict mode. The [suffix comparison](../../benchmarks/comparison/TRUNCATION.md)
tests all 256 possible following bytes. The separate 42 instruction-info rows
check operand access, flags, flow, privilege and profile gating.
