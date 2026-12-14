# Power system instructions and special registers

The `power::system` catalog covers 42 base instruction identities in [Power ISA v3.1C-rc3](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf), revision `99a1cac`. Eleven are Book II storage instructions, 29 are Book III forms and two are shared MFSPR and MTSPR encodings. Each ID retains the fixed opcode bits. The [whole-edition checker](INVENTORY.md) compares names, fixed masks and minimum profile groups independently of these selectors.

## Selecting an instruction

`system::forms()` yields every base operation. `Op::select` is case-insensitive and requires the mandatory dots in `paste.` and `slbfee.`. `Op::of` and `Op::from_code` recover the exact operation. Inspect an example, mnemonic, code or bit allocation with `example()`, `mnemonic()`, `code()` and `encoding()`. Enable `asm` to construct from the decoded operand order.

```rust
use varcha_core::Operand::{Imm, Reg};
use varcha_power::{PPC64, POWER10, system::{self, Op, Privilege, Spr}};

let p = PPC64.with_options(POWER10);
let op = Op::select("mfspr").unwrap();
let i = op.assemble(p, 0, &[Reg(4), Imm(815)]).unwrap();
let tar = Spr::select("tar", false).unwrap();
assert_eq!(i, tar.assemble(p, 0, false, 4).unwrap());
let m = system::info(&i).unwrap();
assert_eq!(m.privilege, Privilege::Problem);
assert_eq!(m.special_read, system::special::TAR);
```

Checked encoding validates operand ranges and classes, profile, fixed fields and derived modifiers. Rebuild with `assemble` when an edit changes derived flags such as ZERO_BASE or READ_LR. Use the rebuilt instruction to refresh effects. The 42 forms have no PC-relative fields. Their bytes and architectural metadata stay the same after relocation to a new aligned address.

## Profile and execution boundaries

The profiles group instructions by ISA edition. They assume the optional facilities of that group. A privileged instruction can be available in the selected architecture. `system::info` reports its nominal access requirement separately. Runtime modes, processor-specific resources, register contents, traps and handler side effects are outside the static query.

| Minimum classic preset | Base forms added |
|---|---|
| `ppc32` | DCBF, DCBST, DCBT, DCBTST, DCBZ, ICBI, WAIT, MFMSR, MTMSR, TLBSYNC, MFSPR, MTSPR |
| `ppc64` | RFID, HRFID, MTMSRD, TLBIE, TLBIEL, SLBMTE, SLBIE, SLBIA, SLBMFEV, SLBMFEE, SLBFEE. |
| `power8` | ICBT, MSGSNDP, MSGCLRP, MSGSND, MSGCLR |
| `power9` | RFSCV, URFID, STOP, COPY, CPABORT, PASTE., SLBSYNC, SLBIEG, SLBIAG, MSGSNDU, MSGCLRU, MSGSYNC |
| `power10` | HASHSTP, HASHCHKP |

The groups are cumulative. The [GNU PowerPC opcode descriptions](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/opcodes/ppc-opc.c) help distinguish revisions of existing operand fields. POWER9 enables DCBF L=3, WAIT WC=1, the modern TLB controls and the implementation-specific L field on SLBMFEV and SLBMFEE. POWER10 adds DCBF L=4 or 6, WAIT WC=2 and PL, PASTE. L=0 and SLBIAG L=1. Older POWER implementations also have historical forms with different operands. The catalog uses the v3.1C operand shapes and leaves earlier dialect-specific meanings unmodeled. The profile does not select a historical SPR map.

## Special-purpose registers

[Book III Table 5.1, pp. 1101–1104](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=1137) defines 124 numbered paths, with 119 assigned reads and 108 assigned writes. The counts include architected no-ops. `system::sprs()` enumerates the entries by ascending number. Use `Spr::from_number` or `Spr::select(name, write)` with a register stem such as `"srr0"`. A register's width describes the Table 5.1 path. A 32-bit read zero-extends to a 64-bit destination. Whether a particular machine implements or enables the path is outside profile selection.

* CTRL uses selector 136 for reads and 152 for writes. TBU uses 269 and 285. A direction with no assigned instruction has no access class. User and privileged paths with distinct spellings keep those names, for example `udscr` and `dscr`.
* The XFX operand reverses the order of the two five-bit halves. Operands and queries always use the natural decimal number. For TAR the binary column of Table 5.1 prints 814. The decimal column, Book I pp. 127 and 128 and GNU `mftar` and `mttar` all specify **815**. The checker verifies and reports the table's specific discrepancy.
* Printing with aliases enabled uses the path's extended mnemonic when defined. The HDSISR alias stem is `hdisr` in Table 5.1. The privileged performance-monitor directions without aliases keep their numbers. With aliases off, MFSPR uses RT, SPR and MTSPR uses SPR, RS. The older MFTB instruction remains a separate encoding.
* Under Book III pp. 1105–1107, MTSPR 158 is a privileged no-op. Both directions of 808–811 are no-ops. They carry no GPR or SPR access. Other unassigned selector/direction pairs retain their operands and length with `available=false`. Such forms have no assigned effects or checked encoding. The architecture leaves some behavior implementation-dependent.
* `spr_read` and `spr_written` identify access to the selected path. Conditional masks and set/clear writes can read its prior contents. `special_read` and `special_written` describe selected implicit state including the aliases in `system::special`. Some numbered registers have no corresponding mask bit. Use the path itself for full selector identification. Read/write classes can vary with architectural state, as for PTCR and the DAWR family. The type reports those alternatives explicitly.

## Control and storage details

* The return instructions select saved state or the LR/CTR pair, restore MSR and use return flow. STOP uses stop flow. WAIT can resume at the next instruction. WC=1 reads reservation state. WC=3 is unavailable. Reserved nonzero PL is reported as an undefined hint and with WC=2 specifies a no-op. The portable encoding keeps implementation-dependent bits 6–7 clear. See Book II p. 1029 and Book III pp. 1085–1089 and 1108–1110.
* Indexed storage uses a single `Memory` operand for RA,RB with scale 1. RA=0 suppresses the base. RB=0 reads r0. Cache-address operands carry width zero because the block size varies. `address_only` distinguishes cache operations and hints from explicit data transfers. Address GPR reads are visible via `integer::effects`. DCBZ writes a block. Dirty cache writeback, hint handling and implementation-dependent cache traffic are outside the operand masks. DCBF L=2, 5 and 7 are unavailable. Other undefined TH hints remain visible. See Book II pp. 991–1004.
* COPY and PASTE. have a 1,024-bit indexed operand. COPY reads memory and writes the copy buffer. CPABORT clears the buffer. PASTE. conditionally writes memory and updates the buffer, reads XER.SO and writes CR0 with LT and GT cleared. L=0 requires privileged state. [Book II p. 1008](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=1044) fixes bit 31 at one despite the variable position in Table E.1. The 128-byte runtime alignment requirement cannot be decided statically.
* HASHSTP and HASHCHKP use the same split negative displacement and mandatory nonzero base as their Book I counterparts. HASHPKEYR is the implicit state in Book III p. 1099. The checked memory operand has width 64 and displacement −512 to −8 in steps of eight.
* The SLB operations use the diagrams on Book III pp. 1160–1171. SLBIA IH=5 has undefined invalidation scope and is unavailable. SLBFEE. writes RT and CR0 with LT and GT cleared on normal completion. SLBMFEV and SLBMFEE retain a third operand L per [p. 1169](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=1205), including the engineering note and GNU examples. Table E.1 marks that bit reserved.
* TLBIE and TLBIEL use RB, RS, RIC, PRS, R. Both require SF=1. Book III pp. 1172–1186 make the effective R value dependent on runtime state. RIC=3 is invalid for TLBIEL. For TLBIE with RIC=3 and PRS=1, p. 1176 excludes both possible effective R values. These two combinations fail validation. Other conditions can depend on RB contents, LPCR or privilege. The state masks cover potential accesses without simulating translation, ordering, inter-thread messages or synchronization.

## Reproducing the checks

The [inventory instructions](INVENTORY.md#reproducing-the-census) cover the separate appendix and SPR tables. The ordinary Rust tests sweep all 2,048 selector/direction combinations, all 42 system IDs, invalid fields, unavailable selectors, endian handling and checked edits. The optional assembler pass uses PowerPC-enabled `llc` and `llvm-objcopy` from `LLVM_BIN`. No test executes decoded instructions.

```sh
cargo test --frozen -p varcha-power --all-features --test system --test system_inventory
cargo test --frozen -p varcha-power --all-features --test system_inventory -- --include-ignored --nocapture
cargo test --frozen -p varcha-power --all-features --test system_gnu -- --include-ignored --nocapture
cargo test --frozen -p varcha --features power,layout --test power_layout
```

LLVM 23.1.5 reassembled 3,368 cases byte for byte. Each byte order has 563 PPC32 and 1,121 POWER10 spellings. The four-profile sweep checks 76 invalid cases, 7,326 structural but unavailable cases and another 452 internal round trips outside the LLVM comparison. Counts include repetition across profiles. LLVM supports the abbreviated SLBIA, SLBMFEV, SLBMFEE and TLBIEL spellings only.

For `system_gnu`, point `VARCHA_BINUTILS_PPC` at a directory containing [power8.d, power9.d and power10.d from GNU binutils 3e4ea664e87c](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/gas/testsuite/gas/ppc/). The 53 system rows include the eight base mnemonics absent from the LLVM test and explicit SLB read controls. In each byte order, 51 match bytes, normalized text and checked re-encoding. GNU's `waitasec` is the earlier spelling of the zero-field WAIT word. The remaining two POWER9 vectors, `7c8f1a64` and `7c8f1a24` in architectural word order, exercise RIC=3 and PRS=1. The test requires rejection per Book III. Together both external checks provide positive encodings for all 42 base identities.
