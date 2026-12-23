# MIPS

The default profile is standard little-endian MIPS32 Release 2. Use MIPS64 for 64-bit registers and addresses. Combine BIG_ENDIAN and R6 through Profile::with_options. MIPS16 selects a separate 32-bit MIPS16e profile and accepts either instruction byte order. It excludes R6. IP and advance count bytes.

Standard forms include integer and floating-point operations, conditional and likely branches, compact branches, memory transfers, reservations, PC-relative data references and selected system and coprocessor instructions. The standard-width inventory below defines the tested profiles, feature assumptions and limits.

The public code generally contains the instruction with variable operand fields zeroed and must be interpreted with the profile. Register IDs 0–31 are architectural GPR numbers. The formatter uses numeric names and avoids pseudoinstructions. Thus a zero word decodes as SLL. Reads and writes are structural operand masks, including writes targeting the discard register. Modifiers describe HI and LO, reservation operations, conditional writes, link and slot behavior. They do not model execution outcomes or exception state.

Carry returned state into the next sequential decode. It binds a pending slot to its origin, profile and expected address. A likely branch marks its slot for annulment on the untaken path. An independent seek uses default state. A single delayed branch can be retargeted with encode, but moving its decoded slot independently is rejected. Use encode_pair to move and validate the two instructions together. Generic movement rejects either member in isolation. Pseudo-direct jumps must remain in the region of the next PC.

With asm, beq and addiu create checked instructions. With encode, changing an operand and encoding into a caller buffer validates it before writing. Run cargo test -p varcha-mips --all-features from the workspace.

The [integer selector inventory](INTEGER.md) checks 23 delayed control forms, 103 scalar computation and data transfer forms and the 45 and 54 microMIPS64 integer additions over the corresponding 32-bit profiles. With `info`, use `standard::effects` for standard-mode architectural GPR and memory masks. The [microMIPS query](MICRO.md) reports the same fields for the halfword stream.

## Standard-width scalar and system forms

The [standard decoder](src/standard.rs) uses separate MIPS32 and MIPS64 interpretations of the pre-R6 and R6 opcode spaces. The tests below use the R2 core as the pre-R6 baseline. Selecting an optional extension overlays those instructions on the core. It does not declare every instruction present on any one CPU.

- The pre-R6 HI/LO multiply-add and subtract forms read and write both halves. The immediate traps, SDBBP, count-leading, byte swap, sign extension and R6 select, bit reversal, alignment and scaled-add forms expose their actual register and immediate fields. LSA and DLSA take a shift from 1 to 4. AUI with a nonzero source uses the tagged code `0x3c000001` to distinguish LUI. DAHI and DATI expose both tied operands. DAUI requires MIPS64 R6 and a nonzero source.
- On pre-R6 CLZ/CLO and their doubleword variants, the redundant destination fields must match. A discrepancy preserves the extra register and sets `UNPREDICTABLE`. The same flag marks an unrestartable JALR or link branch with conflicting source and destination. Exact source replay remains available. Checked assembly and encoding reject those combinations. See [CLZ](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=144) and [JALR](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=248).
- JR.HB and JALR.HB set `HAZARD_BARRIER`. JALX sets `EXCHANGE` for the state change following its slot. Its target is an untagged byte address and callers choose the new decode mode. R6 BAL links and branches. [NAL](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=369) sets `LINK | DELAYED` with sequential flow. A nonzero ignored offset is retained as a raw unsigned immediate. ERET, ERETNC, DERET and WAIT also fail delay and forbidden-slot checks.
- Merge loads read the old register as well as the memory operand. Merge stores write only part of a word or doubleword depending on address and endianness. `PARTIAL` marks both cases and memory width is the maximum transfer width. CACHE, PREF, SYNCI, CACHEE and PREFE use a width-zero memory operand for the address dependency. The masks describe address use without asserting a data load. The [memory module](src/standard/memory.rs) handles legacy 16-bit offsets and signed nine-bit EVA or R6 offsets. `EVA` enables byte, halfword and word loads and stores, their unsigned load variants, hints and the pre-R6 word merges in addition to reservations.
- COP0 transfers use an explicit selector. RDPGPR and WRPGPR name the previous shadow register set. RDHWR uses a separate hardware-register bank with an explicit select field that must be zero before R6. The system forms include DI, EI, TLB probe, read and writes, ERET, DERET and WAIT. The R6 model assumes TLBINV, TLBINVF, DVP, EVP and ERETNC are present. `LLB` (option bit 18, `llb`) enables [ERETNC](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=230) before R6 for Release 5 implementations with Config5.LLB.
- `COP2` (option bit 17, `cop2`) enables application-specific coprocessor transfers, control moves, word and doubleword memory operations, the pre-R6 condition branches, R6 BC2EQZ and BC2NEZ, and a raw COP2 operation. A missing COP2, LLB or EVA requirement leaves a structural result with `available = false` and disallows checked encoding. COP2 and LLB also work in microMIPS. `XPA` (option bit 19, `xpa`) adds MFHC0 and MTHC0 in either standard or microMIPS mode. `TLBINV` (option bit 20, `tlbinv`) adds TLBINV and TLBINVF before R6. The same availability rule covers these two options. R6 reuses the legacy COP2 memory opcodes for compact branches and moves the memory forms into a separate COP2 space with signed 11-bit offsets.
- `standard::Bank::id` and `standard::register` map the six additional banks. The bases for HWR, CP0, CP2, CP2 control, previous-set GPR and CP2 condition are 168, 200, 232, 264, 296 and 328. All have 32 entries except the eight CP2 conditions. For [implementation-defined COP2 selectors](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=330), the CP2 operand denotes the upper five bits of Impl and an unsigned immediate retains the low eleven. MTHC2 reads the previous low half. The raw COP2 operation exposes all 25 function bits. The backend makes no assumptions about its register or memory effects. Privilege, actual coprocessor installation, TLB contents, implicit system state and execution outcomes are outside these masks.

### PC-relative data and movement

[Table A.16](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=527) assigns the six R6 PCREL encodings. `standard::PcRelative::build` accepts a destination register number and absolute data address. ADDIUPC, AUIPC and ALUIPC use a target operand. LWPC, LWUPC and LDPC have a resolved memory operand. LWUPC and LDPC require 64-bit mode. The displacement is relative to the instruction address. LDPC rounds the base down to eight bytes. ALUIPC rounds down to 64 KiB. AUIPC preserves the original low 16 address bits, so moving to an address with different low bits fails. The layout engine preserves these data addresses even if one coincides with moved code. Use an explicit reference to rebind one. See the [movement tests](../../crates/disasm/tests/mips_standard.rs).

For all standard encodings `standard_from_code(profile, ip, code, operands)` checks the exact selected form and returns a detached instruction. In the C API use `va_mips_standard_make`, `va_mips_pc_relative`, `va_mips_bank_id` and `va_mips_bank_register`. C++17 exposes the same names without the `va_` prefix. Python provides `mips_standard_make`, `MipsPcRelative` and `MipsBank`.

```python
from varcha import MipsPcRelative, Profile, Target, mips_standard_make

p = Profile.named(Target.MIPS, "mips64r6")
i = MipsPcRelative.LDPC.build(7, 0xf88, profile=p, ip=0x1004)
assert i.encode().hex() == "f1fffbec"
copy = mips_standard_make(i.code, *i.operands, profile=p, ip=i.ip)
assert copy.encode(0x1008).hex() == "f0fffbec"
```

### Standard-width inventory

The optional [package checker](../../tools/check_mips.py) reads the [GNU binutils 2.45 MIPS opcode file](https://raw.githubusercontent.com/RTEMS/sourceware-mirror-binutils-gdb/2bc7af1ff7732451b6a7b09462a815c3284f9613/opcodes/mips-opc.c) as text. It checks SHA-256 `2c96c53cff741e103c788ce3aa89de2017466777c3ec24c2782d15956189cbd5` after normalizing CRLF. With the Python package and matching library installed, run the following from the source root.

```text
python tools/check_mips.py path/to/opcodes/mips-opc.c --tsv target/mips.tsv
cargo test -p varcha-mips --all-features --test standard
cargo test -p varcha-mips --all-features --test standard_llvm -- --ignored --nocapture
```

The checker starts from all 2,639 non-macro rows and applies GNU [ISA membership and release exclusions](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/2bc7af1ff7732451b6a7b09462a815c3284f9613/include/opcode/mips.h#L925-L955). Vendor processors and other ASE-only rows stay outside the scope. It includes all EVA and applicable EVAR6 signatures separately. It checks operand order, register views, tied fields, offset signs, addresses and typed reconstruction against up to two legal field assignments per signature. Each unique assignment within a row runs in both byte orders. Distinct GNU signatures can use the same word. The optional TSV lists each row, exclusions and sampled words. This pass enables COP2, EVA, FR=1 and pre-R6 paired single.

| Profile | GNU base signatures checked | EVA added | Excluded base signatures | Alternate names | Canonical names | Distinct words | Checks |
|---|---:|---:|---:|---:|---:|---:|---:|
| MIPS32r2 | 429 | 16 | 66 | 49 | 304 | 797 | 1,730 |
| MIPS32r6 | 349 | 14 | 69 | 40 | 282 | 636 | 1,392 |
| MIPS64r2 | 503 | 16 | 66 | 71 | 351 | 909 | 2,026 |
| MIPS64r6 | 430 | 14 | 70 | 60 | 338 | 762 | 1,716 |

All 6,864 comparisons passed across 1,771 profile/signature rows. The 271 exclusions consist of 64 user-defined UDI signatures and two generic COP0/COP1 escape signatures in each profile, plus two paired-single conversions on each R6 profile, DCTR and DCTW on MIPS64r6 and DAUI on MIPS32r6. GNU retains some older labels after the instruction was removed, and the [DAUI format](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=58) requires MIPS64. Alternate spellings include pseudoinstructions, implicit operands and variable shifts. The alias count records differing mnemonic strings. These are row-level checks with selected fields. They cannot establish all operand combinations, hardware support or the complete ISA denominator.

A second pass uses the public presets with one even-register assignment per included row, checking both byte orders. Counts below are per byte order. Disabled instructions must preserve their operands and bytes while rejecting checked encoding and assembly. All 7,088 sample records are recognized, including 624 [FP records](FCSR.md) that require a different register model or paired single. The R5 preset includes the extra ERETNC row with LLB disabled.

| Named profile | Available | Disabled | Unsupported |
|---|---:|---:|---:|
| mips32r2 | 336 | 109 | 0 |
| mips32r2-fp64 | 350 | 95 | 0 |
| mips64r2 | 420 | 99 | 0 |
| mips64r2-fp32 | 406 | 113 | 0 |
| mips32r5-ufr | 336 | 110 | 0 |
| mips32r6 | 330 | 33 | 0 |
| mips32r6-fre | 330 | 33 | 0 |
| mips64r6 | 407 | 37 | 0 |

Separately, [the LLVM test](tests/standard_llvm.rs) uses `LLVM_BIN` with MIPS-enabled llc and llvm-objcopy. LLVM 23.1.5 assembled 524 test statements across the four CPU selections and two byte orders. For each order the counts were 58 MIPS32r2, 59 MIPS32r6, 70 MIPS64r2 and 75 MIPS64r6. Each run enables EVA and disables instruction reordering. Decoding must match the input text after converting absolute targets and default zero selectors to LLVM syntax. Checked reconstruction and LLVM reassembly must match the initial bytes. GNU and [literal ISA checks](tests/standard.rs) cover cases outside the LLVM sample, including pre-R6 BC2 branches, shadow GPRs, arbitrary COP2 selectors and nonzero WAIT payloads.

## MIPS16e on MIPS32

The inventory follows [MD00076 revision 2.50, chapters 3 and 4](https://0x04.net/~mwk/doc/mips/MD00076-2B-MIPS1632-AFP-02.50.pdf#page=36). The 97 distinct encoding IDs comprise 64 single halfwords, the two full-length JAL and JALX formats and 31 EXTEND variants. These include the [EJTAG SDBBP format](https://0x04.net/~mwk/doc/mips/MD00076-2B-MIPS1632-AFP-02.50.pdf#page=129) as a structural trap. There is no separate probe of EJTAG availability. The count excludes the NOP alias, the MIPS32-mode JALX and implementation-defined ASMACRO. MIPS16e2, legacy ENTRY/EXIT and MIPS64-only forms are outside this profile.

Use `MIPS32.with_options(MIPS16)` or add `BIG_ENDIAN`. Each halfword uses the selected byte order and the prefix always comes first. The three-bit register fields denote GPRs 16, 17, 2, 3, 4, 5, 6 and 7. The two MOVE formats can use any GPR on one side. By default `6500` prints as `nop`. Set `no_aliases` to print `move $0, $16`.

The `mips16` module exposes `Form::ALL`, `Form::code(extended)`, `Form::from_code` and `length(first_halfword)`. Short forms occupy the low halfword. EXTEND contributes `0xf000_0000` to the form ID. JAL and JALX have IDs `0x1800_0000` and `0x1c00_0000`. A four-byte instruction needs both halfwords. Reserved extension fields, a repeated prefix or an ineligible suffix fail. Short memory offsets count bytes, halfwords or words according to the access width. The public displacement always counts bytes. Extended memory forms use signed 16-bit byte offsets. Three-operand ADDIU uses a signed 4- or 15-bit constant.

With `asm`, choose `assemble` or `from_code` for the precise form and operand list. The typed helpers include `branch`, `jump`, `register_jump`, `stack` and `with_slot`. They produce checked instructions with no borrowed source span. The top-level `beq` with one zero register and `addiu` select the shortest suitable form. Edited records and layout preserve the chosen width. Rebuild the instruction to change form, including when a relocated target needs an extended field.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_core::Operand::{Reg, Target};
use varcha_mips::{MIPS16, MIPS32, encode_pair, mips16::{self, Form}};

let p = MIPS32.with_options(MIPS16);
let call = mips16::jump(p, 0x1000, 0x2000, false).unwrap();
let [jump, slot] = mips16::with_slot(
    &call, Form::AddiuPc, &[Reg(2), Target(0x1008)]
).unwrap();
let mut out = [0; 6];
encode_pair(&jump, &slot, 0x1004, &mut out).unwrap();
assert_eq!(out, [0, 0x18, 0, 8, 1, 0x0a]);
# }
```

Branches have no delay slot and address signed halfwords from the end of the instruction. JAL and JALX take a word-aligned, untagged target within the 256 MiB region containing the delay slot. Like JR and JALR they require a single short follower. Carry decoder state to enforce its address, profile and width. A control transfer is illegal there. JRC and JALRC have no slot. The PC-relative ADDIU materializes an absolute `Operand::Target`, while PC-relative LW carries `Memory.target`. Their base is the four-byte-aligned instruction address, or the aligned address of the originating jump for a follower. Layout preserves these data addresses even if they coincide with relocated instructions. Use an explicit reference to redirect a data address.

With `info`, `mips16::access` reports GPR masks, T ($24), HI/LO, PC use, link values including the ISA bit, ISA mode selection, stack adjustment and memory bytes transferred on normal completion. The general operand masks still include a write to the discard register. SAVE and RESTORE represent incoming argument mask, frame bytes and saved register mask as three unsigned operands. `Frame::from_instruction` and `Frame::transfers(restore)` expose individual register numbers and byte offsets relative to the original SP in access order. Only SAVE transfers incoming arguments. The short form uses a zero size field for 128 bytes. The extended form can represent zero to 2040 bytes in steps of eight.

After editing a record, use `mips16::checked(&edited, incoming_state)` with the original decoder state. It validates the effective fields, including the slot's origin, and returns a fresh instruction with recomputed effects and the outgoing state. This returned instruction has no source span. Retain the edited source record if layout should map its original bytes. The [C and C++17 bindings](../../bindings/README.md#mips16e) and [Python bindings](../../bindings/python/README.md#mips16e-delay-slots-and-stack-frames) expose typed construction and access details.

### Independent MIPS16e checks

`tests/mips16.rs` checks a separate table of manual masks against all 65,536 possible first halfwords and every suffix of EXTEND 0xf000 in each byte order. It also covers all 2,048 prefix values with representative immediate, shift and frame fields, and checks operand masks across all 97 IDs. Four-byte combinations outside these field sweeps remain sampled.

For an optional external comparison, set `VARCHA_MIPS16_GAS` to [the GNU binutils 2.45 MIPS tests directory at commit 2bc7af1](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/tree/2bc7af1ff7732451b6a7b09462a815c3284f9613/gas/testsuite/gas/mips) and run `cargo test -p varcha-mips --all-features --test mips16_gas -- --ignored`. The test reads the expected disassemblies in `mips16.d`, `mips16e.d`, `mips16e@save-sub.d`, `mips16-extend.d`, `mips16-extend-swap.d` and the first two legal pairs in each of `mips16-pcrel-delay-0.d` and `mips16-pcrel-delay-1.d`. It normalizes register spelling, number bases, register ranges and assembler aliases before checking text, reconstructing typed instructions and comparing exact bytes. The 524 positive rows cover 96 IDs in each byte order. Another 232 rows per order check rejection of 64-bit or legacy forms and isolated prefixes. SDBBP uses the manual and [the GNU opcode mask](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/2bc7af1ff7732451b6a7b09462a815c3284f9613/opcodes/mips16-opc.c#L449-L450).

For the full reference suite, pass `--binutils-mips PATH` to `python tools/references.py`. The path is the same `gas/testsuite/gas/mips` directory. The script checks the seven file hashes with line endings normalized to LF and runs the MIPS16e comparison even when LLVM is unavailable.

## MIPS16e2

The [MIPS16e2 technical reference manual, MD01172 revision 01.00](https://docs.alexrp.com/mips/mips32_mips16e2_v1_00.pdf#page=13), defines the additions. The `mips16e2` preset (`MIPS32E2`) retains the 97 base MIPS16e IDs and adds 42 forms. `mips16e2-mt` (`MIPS32E2_MT`) adds another eight for the optional MT controls. The original `mips16` preset rejects all 50 additions. Custom profiles must combine `MIPS16E2` with `MIPS16` and may add `MIPS16E2_MT`. Both byte orders use the same normalized IDs. The presets assume a MIPS32 target and make no claim about the active privilege level or the availability of individual system registers. MIPS64, EVA, Release 6, microMIPS and the interAptiv MR2 COPYW/UCOPYW ASMACRO instructions are outside these profiles.

| Family | Additional IDs | Operand rules |
|---|---:|---|
| GP-relative arithmetic and memory | 9 | ADDIU uses explicit $28. Byte, halfword and word loads and stores use memory base 28. Offsets are signed 16-bit byte counts. |
| Logical immediates | 4 | LUI, ANDI, ORI and XORI take an unsigned 16-bit constant. |
| Linked and partial word transfers | 6 | LL, SC, LWL, LWR, SWL and SWR use a compact base and a signed 9-bit byte count. |
| Address hints | 2 | CACHE and PREF take a five-bit operation and a memory address of width zero with a signed 9-bit offset. |
| Bit fields | 3 | EXT, INS and zero-source INS use destination, source, position and size. The size is positive and the field fits a 32-bit word. |
| Conditional moves | 8 | MOVZ, MOVN, MOVTZ and MOVTN each have a GPR and a zero-source encoding. T is GPR 24. |
| Synchronization and register access | 6 | EHB, PAUSE, SYNC, RDHWR, MFC0 and MTC0. Use an index for HWR or CP0 and a separate immediate for CP0 select. SYNC always includes its type. |
| Interrupt controls | 4 | DI and EI each support a result register or no operands. |
| MT controls | 8 | DMT, EMT, DVPE and EVPE each support a result register or no operands. |

`mips16::e2::Form::ALL` enumerates the 50 additions. Each code already includes the EXTEND prefix. Use `Form::example` to inspect a form with zero variable fields, `mips16::e2::assemble` with typed operands or `mips16::from_code` to rebuild from decoded fields. The top-level `addiu`, `bit_field` and `reservation` helpers also select the applicable E2 formats. All additions are four bytes, so none may occupy a jump's two-byte delay slot. The existing relative branches, calls and address materialization keep their base MIPS16e rules.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_core::Operand::{Imm, Reg};
use varcha_mips::{MIPS32E2, encode, mips16::{self, e2::{assemble, Form}}};

let field = assemble(MIPS32E2, 2, Form::InsZero,
                     &[Reg(6), Reg(0), Imm(2), Imm(17)]).unwrap();
let mut out = [0; 4];
encode(&field, 2, &mut out).unwrap();
assert_eq!(out, [0x92, 0xf0, 0xc4, 0x30]);
assert_eq!(mips16::access(&field).unwrap().gpr_read, 1 << 6);
# }
```

`mips16::access` reports possible GPR writes and upper bounds on memory transfers. `mips16::e2::detail` adds lower bounds, GPR write conditions, reservation behavior, barriers, address operations and CP0 or HWR access. For partial loads and stores, index `merge_bytes` with the low two bits of the effective address. The byte counts account for endianness ([MD01172 pp. 44–47](https://docs.alexrp.com/mips/mips32_mips16e2_v1_00.pdf#page=44) and [pp. 71–74](https://docs.alexrp.com/mips/mips32_mips16e2_v1_00.pdf#page=71)). SC writes its GPR result on normal completion and stores either zero or four bytes. A cache operation or prefetch reports an address use without assuming a cache-line transfer. Interrupt and MT controls report CP0 Status, VPEControl or MVPControl, with [MT register selectors](https://github.com/torvalds/linux/blob/v6.12/arch/mips/include/asm/mipsmtregs.h#L18-L29) kept separate from the optional GPR result. Runtime access faults and the actual outcome of conditionals and reservations remain unknown.

### Independent MIPS16e2 checks

`tests/mips16e2.rs` sweeps the [EXT and INS diagrams](https://docs.alexrp.com/mips/mips32_mips16e2_v1_00.pdf#page=31) across every compact source, destination, position and end field in both byte orders. The 278,528 cases include 143,616 valid combinations and 134,912 unpredictable fields rejected before construction. Other tests cover all signed nine-bit offsets on eight fixed-operand address forms, all CP0 index and select combinations, prefix splits, reserved fields, slot context and movement across a 32-bit wrap with separate output blocks.

Pass `--binutils-mips16e2 PATH` to `python tools/references.py` for a hash-checked run. For direct Cargo testing, set `VARCHA_MIPS16E2_GAS` to the [GNU binutils 2.45 MIPS tests directory](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/tree/2bc7af1ff7732451b6a7b09462a815c3284f9613/gas/testsuite/gas/mips) and run `cargo test -p varcha-mips --all-features --test mips16e2_gas -- --ignored`. The external comparison reads `mips16e2.d`, `mips16e2-mt.d` and `mips16e2-lui.d`. All 746 rows per order match after normalizing register names, number bases, omitted selects and SYNC aliases. Each row is rebuilt and checked against the exact listed halfwords. The test also rejects those rows under the base profile, rejects the 12 MT-only rows without MT and excludes all 24 vendor forms in `mips16e2-copy.d` per order.

## Standard integer encodings

The [MIPS32](https://docs.alexrp.com/mips/mips32_insns_v6_06.pdf) and [MIPS64](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf) instruction manuals, revision 6.06, define the 24 standard compact forms in Table A.29 of MD00087. These include BC, BALC, six register comparisons, six comparisons against zero, six conditional calls, BOVC, BNVC, JIC and JIALC. The register fields distinguish them from one another and, in the BLEZ and BGTZ opcode spaces, from delayed branches. Bits 2–0 of a compact form ID select register constraints or the indexed jump. Only the displacement is emitted in those bit positions.

Use `compact_branch` with an absolute target and source registers in encoded order. Direct displacements are signed 16, 21 or 26 bits, scaled by four relative to PC + 4. `jump_indexed` takes a signed 16-bit byte offset from a GPR. JIALC permits register 31. Conditional compact calls reject register 31 because restart would observe a different source. These calls always write the link, even when the branch falls through.

Conditional compact branches carry `FORBIDDEN_NEXT`. A fallthrough control transfer or PAUSE is illegal, while an unrelated entry into the successor is possible. `check_fallthrough` checks proposed edges. The standard decoder returns empty delay state after a compact branch. Shared layout checks instruction records at the following address, including across labels. Opaque data, alignment fill and external successors are outside this check.

`bit_field` selects EXT, INS or the appropriate doubleword selector, including DEXTM, DEXTU, DINSM and DINSU. Edits keep the original form ID. Use the constructor again when crossing a field boundary that changes the selector.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_mips::{MIPS32, R6, CompactBranch, compact_branch, standard_from_code};
let p = MIPS32.with_options(R6);
let i = compact_branch(p, 0x1000, CompactBranch::Beqc, &[3, 4], 0x100c)?;
let copy = standard_from_code(p, i.ip, i.code, i.operands())?;
assert_eq!(copy, i);
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

[Integer fixtures](tests/integer.rs) cover release collisions, slot state, reach, edits and masks. [The inventory](tests/integer_inventory.rs) sweeps all register pairs in the eight shared R6 branch opcode spaces, all encoded position and size fields for fixed registers and every R6 LL/SC offset. LLVM 23.1.5 reassembled 63,536 accepted samples in both byte orders combined. Per byte order, the totals are 1,064 for MIPS32r2, 5,232 for MIPS64r2, 10,144 for MIPS32r6 and 15,328 for MIPS64r6. These totals count samples, including boundary values for legacy reservation offsets and BC/BALC. The 64 retained BLEZ/BGTZ register pairs per R6 profile and byte order are outside the compact inventory. The optional assembler command is `cargo test -p varcha-mips --all-features --test integer_inventory -- --ignored --nocapture` with `LLVM_BIN` pointing to MIPS-enabled llc and llvm-objcopy.

## Linked loads and conditional stores

The [reservation implementation](src/atomic.rs) supports standard and microMIPS encodings in both byte orders. Use `reservation` for one data register and `paired_reservation` for two. The pre-R6 EVA forms model the Release 5 extension. Both encodings include the non-reservation EVA transfers and hints described above. MIPS16 excludes EVA.

| Forms | Profile | Transfer | Signed byte displacement |
|---|---|---:|---|
| LL, SC | 32 or 64 | 32 bits | 16 before R6 in standard mode, 12 before R6 in microMIPS, 9 in R6 |
| LLD, SCD | 64 | 64 bits | Same as LL and SC |
| LLE, SCE | 32 or 64 with EVA | 32 bits | 9 |
| LLWP, SCWP | 32 or 64 with R6 | 64 bits | None |
| LLDP, SCDP | 64 with R6 | 128 bits | None |
| LLWPE, SCWPE | 32 or 64 with R6 and EVA | 64 bits | None |

Paired transfers are enabled in R6 unless `XNP` sets Config5.XNP. Earlier profiles reject this option. With XNP set or a required EVA feature absent, the decoder preserves the selected form and reports `available = false`. Checked assembly and encoding return `Error::Profile`. Mode and release still determine the selector. For example, microMIPS32r6 LLWP uses the earlier LWR encoding.

The memory operand spans the full transfer. In a pair, `rt` holds the less significant half and `rd` the more significant half, independent of byte order. Word loads sign-extend each half on MIPS64. The effective address is the base register alone. Paired loads read operand 2 and write operands 0 and 1. Paired stores read both data operands, write the success result to operand 0 and conditionally write operand 2. Thus the operand masks for reads and writes are 4 and 3 for loads, 3 and 5 for stores. All linked loads and conditional stores carry `RESERVATION`. Only stores carry `CONDITIONAL_WRITE`.

The ISA specifies an unpredictable result when a paired load names the same nonzero destination twice. Such words decode with `PAIR_UNPREDICTABLE` and retain their original bytes for replay. Checked construction and encoding reject them with `Error::Operand`. Two zero destinations and repeated store sources are legal. The library does not predict success, check runtime data alignment or track reservation lifetime, address translation or cache state. Code motion remains subject to ordinary delay-slot rules. Keeping the linked load and conditional store in a valid runtime sequence is the caller's responsibility.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_mips::{MIPS32, MICROMIPS, R6, PairedReservation, paired_reservation, encode};

let p = MIPS32.with_options(MICROMIPS | R6);
let ll = paired_reservation(p, 0x1002, PairedReservation::Llwp, 3, 6, 4).unwrap();
let mut out = [0; 4];
encode(&ll, 0x2002, &mut out).unwrap();
assert_eq!(out, [0x64, 0x60, 0x60, 0x10]);
# }
```

### Reservation checks

The [MIPS64 6.06 load diagrams](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=288) and [store diagrams](https://docs.alexrp.com/mips/mips64_insns_v6_06.pdf#page=415) place `rd` in bits 15–11, use bit 6 to select paired operation and reserve bits 10–7. The [microMIPS32 6.05](https://docs.alexrp.com/mips/micromips32_insns_v6_05.pdf#page=235) and [microMIPS64 6.05](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=294) diagrams put `rd` in bits 8–4 and reserve bits 3–0. Their POOL32C summary tables 7.10 and 11.10 leave selectors 1 and 9 unassigned. Varcha follows the individual LLWP and [SCWP](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=376) diagrams for these selectors.

[Focused tests](tests/reservations.rs) cover release collisions, profile gates, typed reconstruction, rejected edits, semantic tokens and group movement. The [inventory](tests/reservation_inventory.rs) checks every register assignment in both byte orders for each applicable width and encoding. Of 1,310,720 paired samples, 1,290,880 re-encode exactly and 19,840 carry the duplicate-destination diagnostic. These counts come from manual-derived tests. LLVM 23.1.5 lacks the paired mnemonics.

The same inventory checks all 512 LLE and SCE displacements for fixed registers across 16,384 samples. LLVM 23.1.5 independently reassembled 12,288 in both byte orders, covering MIPS32r5/r6, MIPS64r5/r6 and microMIPS32r5/r6. The other 4,096 use microMIPS64, unavailable in that assembler. With `LLVM_BIN` set as below, run `cargo test -p varcha-mips --all-features --test reservation_inventory -- --include-ignored --nocapture`.

## microMIPS

Select `MICROMIPS` on MIPS32 or MIPS64, optionally with `BIG_ENDIAN` or `R6`. The pre-R6 integer subset uses the microMIPS encoding introduced with Release 3. `MICROMIPS` conflicts with `MIPS16`. Floating-point profiles work with both standard and microMIPS encodings. Use a halfword-aligned byte IP without the ISA mode bit. The caller selects the profile again when crossing an ISA boundary such as JALX.

The first halfword determines the length. `micro::length` returns 2 when bits 12–10 are 1, 2 or 3 and 4 otherwise. Halfwords are always fetched in instruction order. For example, ADDIU $3, $4, -12 is `64 30 f4 ff` in little endian and `30 64 ff f4` in big endian. Short form IDs place their halfword in bits 31–16. R6 uses low ID bits to distinguish LUI from AUI and branches distinguished by zero, equal or ordered registers. These bits are removed when emitting the displacement or immediate.

| Family | Included |
|---|---|
| Short integer | ADDU16, SUBU16, shifts, logical forms, small immediates, SP adjustment, MOVE and MOVEP, legacy MFHI16 and MFLO16, BREAK16 and SDBBP16 |
| Short transfers | Byte, halfword and word loads and stores, SP and GP relative words, LWM16 and SWM16 register lists |
| Wide integer | Word ALU, fixed and variable shifts and rotates, immediate forms, EXT, INS, SEB, SEH, WSBH, legacy HI/LO, CLZ, CLO and conditional moves, R6 three-register products, division, remainder and conditional selects |
| Wide transfers | Byte, halfword and word operations, LWP/SWP, LWM32/SWM32, LL and SC, R6 paired reservations, EVA transfers and hints, legacy merge transfers and LWXS, ADDIUPC and R6 PCREL |
| Control flow | Short and wide conditional and unconditional branches, register jumps, legacy links and short-slot calls, J, JAL, JALS, JALX, compact R6 zero, overflow, comparison and link branches, JIC and JIALC |
| System and control | CP0/CP2, RDHWR, previous shadow registers, interrupt and TLB operations, WAIT, ERET/ERETNC/DERET, traps and debug, synchronization and cache hints |
| Floating point | POOL32F, POOL32Fxf, FP memory transfers, BC1F/T and R6 BC1EQZC/NEZC. See the register models and families below. |
| 64-bit extensions | Doubleword arithmetic, shifts, rotates, bit fields, DADDI and DADDIU, LD, SD, LWU, LLD/SCD, LDP/SDP and LDM/SDM, legacy merge transfers, R6 products, division, remainder and upper immediates |

Operands use architectural register numbers, byte displacements and absolute targets. LWM16 and SWM16 have one register-mask immediate followed by a memory operand spanning the full transfer. MOVEP writes two explicit destinations and reads two sources. SP updates in ADDIUSP and return-and-adjust instructions are implicit. The structural masks only describe explicit operands. A register jump writing register zero uses the general JALR form with no link effect. Branches with a link are classified as calls, including conditional calls.

Pre-R6 delay state records the address and width of the branch. A slot following a short instruction carries `SLOT_FROM_16`. `SLOT16` and `SLOT32` on a delayed branch and its slot indicate a required slot width. A wrong width or another branch in a pending slot yields `Error::Context`. The four possible branch and slot width combinations occupy 4, 6 or 8 bytes. Compact transfers have no pending slot. `encode_pair` checks both moved instructions before emitting either. PC-relative branches use the following instruction as their base. ADDIUPC and LWPC use the current IP rounded down to a word boundary. R6 `B<cond>C` uses word-scaled offsets as specified in the description on page 136 of the [6.05 manual](https://docs.alexrp.com/mips/micromips32_insns_v6_05.pdf#page=136) and confirmed by LLVM. The corresponding pseudocode on page 137 is inconsistent.

With `asm`, use `micro::li16`, `micro::addu16`, `micro::transfer16`, `micro::branch16`, `micro::compact_branch`, `addiu` and pre-R6 `beq`. For another supported form, pass its decoded code and replacement operands to `micro::from_code`. The explicit form preserves width and checks register classes, displacement scale, immediate mappings and target range.

The [5.04 manual](https://docs.alexrp.com/mips/micromips32_insns_v5_04.pdf#page=124) also excludes LWM16 and SWM16 from delay slots. For R6 atomic offsets, Varcha follows the explicit 9-bit change for LL, SC, LLD and SCD in the [microMIPS64 revision history](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=476). The LLD diagram on page 290 still shows the earlier 12-bit field. This choice affects encodings with offset bit 8 or higher set.

See [microMIPS operand conventions and profile inventory](MICRO.md) for the full selected GNU signatures, independent R6 witnesses, the `micro::multiple` builder, expanded `micro::effects` metadata and bindings. Additional ASEs, including DSP, MSA and MIPS-3D, remain outside this scope. The backend does not track runtime ISA switches, privilege, hardware configuration or exceptions.

### microMIPS checks

The opcode maps and individual encodings come from Volume II-B for [microMIPS32 5.04](https://docs.alexrp.com/mips/micromips32_insns_v5_04.pdf), [microMIPS64 5.04](https://docs.alexrp.com/mips/micromips64_insns_v5_04.pdf), [microMIPS32 6.05](https://docs.alexrp.com/mips/micromips32_insns_v6_05.pdf) and [microMIPS64 6.05](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf). The 64-bit tests follow the DADDU encoding and POOL32S table 11.14, including the 010110 major opcode omitted in the 6.05 major map.

`tests/micro_inventory.rs` sweeps all 65,536 first halfwords in each width and revision profile, including 40,960 wide prefixes that need another two bytes. It checks exact reconstruction for every accepted short instruction and two sampled low halves per wide prefix. The optional assembler comparison uses LLVM 23.1.5 with reordering disabled and converts absolute branch targets to byte offsets.

| Profile | Short words accepted | Short forms | Short words checked by LLVM per byte order | Wide samples checked by LLVM per byte order |
|---|---:|---:|---:|---:|
| microMIPS32 pre-R6 | 20,608 | 39 | 20,576 | 776 |
| microMIPS32 R6 | 20,480 | 35 | 20,448 | 840 |

All 85,280 byte comparisons matched across both byte orders. LLVM lacks standalone JALR16 and JALRC16 spellings and does not support assembling microMIPS64 here. `tests/micro.rs` checks all 32 register choices for both short call forms and fixed 64-bit cases against the manuals. These counts measure the selected encodings, excluding execution behavior and unsupported forms.

Set `LLVM_BIN` as described below and run the external check with

```text
cargo test -p varcha-mips --all-features --test micro_inventory -- --include-ignored --nocapture
```

## Floating point

Standard MIPS32 and MIPS64 start at Release 2. microMIPS starts at Release 3. Both support the recoded Release 6 forms through `R6`. The two instruction sets share register IDs and validation. Each keeps its own form codes and branch offsets.

| Option | Register model or facility |
|---|---|
| Default | Pre-R6 MIPS32 uses 32-bit FPRs with even-odd pairs. MIPS64 and R6 use 64-bit FPRs. |
| `FP32` | Select 32-bit FPRs on either GPR width. Before R6, doubles occupy even-odd pairs. On R6, only S and W formats are available. |
| `FP64` | Select 64-bit FPRs and FR=1. Conflicts with `FP32`. |
| `UFR` | Enable the Release 5 UFR and UNFR control aliases before R6. |
| `FRE` | Enable the R6 FRE and NFRE control aliases. Requires 64-bit FPRs. |
| `PAIRED_SINGLE` | Enable paired-single instructions before R6. Requires FR=1, including explicit `FP64` on MIPS32. |
| `NO_FPU` | Disable FP instructions, FCC-dependent integer moves and PREFX. |

`NO_FPU` and `MIPS16` each exclude the FP register and facility options. Register width is independent of GPR width. See the [MIPS32 register models](https://s3-eu-west-1.amazonaws.com/downloads-mips/documents/MD00082-2B-MIPS32INT-AFP-06.01.pdf#page=84), [MIPS64 register models](https://s3-eu-west-1.amazonaws.com/downloads-mips/documents/MD00083-2B-MIPS64INT-AFP-06.01.pdf#page=86) and [FR selection rules](https://docs.alexrp.com/mips/mips_micromips_nanomips_32_priv.pdf#page=187).

| Register view | IDs | Interpretation |
|---|---|---|
| Word | 32–63 | S or W value in one FPR |
| Double | 64–95 | D, L or PS value in one FR=1 register |
| Pair | 96–126, even only | D value in two adjacent FR=0 registers, starting at an even register |
| Condition | 128–135 | FCC0 through FCC7 before Release 6 |
| Control | 136–167 | Control register number plus 136, where supported |

`fpr(profile, index, bits)` returns a checked register ID. `fp_register(id)` reports the view and architectural index. In the pre-R6 FR=0 model, a double starting at F2 overlaps the word views of F2 and F3. An odd double start remains invalid for a two-register D pair. Operations that require a wide bank, including long-integer conversions, retain FR=1 views with `available = false` when the selected bank cannot execute them. A high-half move names the full double view and MTHC1 reads and writes that operand. For comparison, a PS operand names one 64-bit register with independent single-precision lanes.

| Family | Included |
|---|---|
| Both releases | S/D arithmetic, square root, reciprocal and reciprocal square root, moves and sign operations, CVT between S/D and W/L where supported, explicit rounding to W/L, low and high word moves, control-register moves, LWC1, LDC1, SWC1 and SDC1 |
| MIPS64 and microMIPS64 | DMFC1 and DMTC1 |
| Pre-R6 | All 16 C.cond predicates for S/D, BC1F/T, standard BC1FL/TL, MOVF/T, MOVZ/N on FPRs, FCC-dependent integer MOVF/T, four-register multiply-add/subtract variants |
| Pre-R6 indexed transfers | LWXC1, LDXC1, SWXC1, SDXC1, PREFX and FR=1 LUXC1 and SUXC1 |
| Pre-R6 paired single | ADD, SUB, MUL, ABS, NEG, MOV, MOVF/T, MOVZ/N, 16 C.cond predicates, MADD, MSUB, NMADD, NMSUB, PLL, PLU, PUL, PUU, ALNV, CVT.PS.S and CVT.S.PL/PU |
| Release 6 | CMP predicates 0–15, 17–19 and 25–27 for S/D, standard BC1EQZ/NEZ, microMIPS BC1EQZC/NEZC, SEL, SELEQZ, SELNEZ, MADDF, MSUBF, CLASS, RINT, MIN, MAX, MINA and MAXA |

An indexed memory operand contains both GPR numbers, including an explicit index of zero, with scale one. PREFX uses an immediate hint and a width-zero address. For LUXC1 and SUXC1 the processor ignores the low three address bits. The memory operand records the encoded address expression.

### Conditions, control registers and movement

A pre-R6 compare writes the explicit FCC operand. A branch or conditional move reads it. `effects.read` and `effects.written` use bit n for FCCn. `fcc` and `fcc_index` convert between architectural numbers and IDs. `fp_condition` returns the explicit selector. PS compares and MOVF/T.PS require an even selector and access two consecutive FCCs. The latter can retain individual lanes and therefore read the old destination. R6 comparisons write an ordinary FPR. BC1EQZ/NEZ and BC1EQZC/NEZC consume its low bit, represented with a Word view.

Standard FP branches are delayed and use word-scaled displacements. microMIPS uses signed 16-bit halfword offsets from IP + 4. BC1F and BC1T accept a two-byte or four-byte delay slot. BC1EQZC and BC1NEZC are compact, with no pending slot. The decoder uses POOL32I major 010000 from [microMIPS64 6.05, Table 11.13](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=461), as confirmed by LLVM. The individual diagram on page 143 prints 010001, a short prefix.

`fp_control(id)` returns an `FpControl` with `name()`, `index()` and `id()`. CFC1 and CTC1 print the encoded selector numerically. FIR (0) is read-only. FEXR (26), FENR (28) and FCSR (31) permit both directions. FCCR (25) is available before R6. UFR (1) and FRE (5) permit reads and writes under the corresponding options. UNFR (4) and NFRE (6) allow writes only. All four aliases require GPR zero when written. See the [CFC1](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=172) and [CTC1](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=192) descriptions. A control write does not change the decoder profile. Callers must select the appropriate model when switching modes.

`fp_effects` expands explicit operands into GPR, backing FPR, control-selector and FCC read/write masks. It includes both halves of a register pair, both indexed address registers and pre-R6 FCC access through FCCR and FCSR. GPR zero contributes no bit. Conditional writes describe the taken path. The separate [FCSR query](FCSR.md) reports physical field masks, rounding dependencies and potential IEEE exception classes. Dynamic trap settings, numerical results, NaN propagation and privilege checks remain external. Vendor extensions and the MIPS-3D ASE remain outside this subset.

With `asm`, use `fp_binary`, `fp_convert`, `fp_compare`, `fp_transfer` and `fp_branch` with architectural register indices. Predicate numbers follow the selected release and branch targets are absolute. For all supported forms use `fp_from_code(profile, ip, code, operands)` with typed operand IDs to reconstruct an instruction outside a delay slot. Use `encode_pair` when moving an existing delayed group.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_mips::{MIPS32, MICROMIPS, FP64, FpBinary, FpFormat, fp_binary, encode};

let profile = MIPS32.with_options(MICROMIPS | FP64);
let add = fp_binary(profile, 0x1002, FpBinary::Add, FpFormat::Double, 2, 4, 6).unwrap();
let mut bytes = [0; 4];
encode(&add, add.ip, &mut bytes).unwrap();
assert_eq!(bytes, [0xc4, 0x54, 0x30, 0x11]);
# }
```

### microMIPS floating-point checks

The [5.04 POOL32F and POOL32Fxf tables](https://docs.alexrp.com/mips/micromips64_insns_v5_04.pdf#page=614) and [6.05 tables](https://docs.alexrp.com/mips/micromips64_insns_v6_05.pdf#page=459) define the two selector spaces. `tests/micro_fp.rs` checks literal LLVM encodings in both byte orders and manual examples for DMFC1 and DMTC1, indexed transfers and negated predicates. The paired-single tests compare 23 corresponding standard and microMIPS words, checked against the [standard](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/master/opcodes/mips-opc.c) and [microMIPS](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/master/opcodes/micromips-opc.c) binutils opcode definitions. Separate tests cover all 16 PS predicates, alias availability, register masks, tokens, branch range and delay-group movement.

`tests/micro/floating.rs` visits 131,560 candidate words per profile. It tests every low halfword for POOL32F prefixes 0x54c4 and 0x57fd, all control selectors with GPR 0 or 2, both branch opcodes at five offsets and selected memory operands. The table counts enabled words and distinct enabled form codes in this sample. Another 38,066 unavailable records retain their field views and reject checked emission. Every enabled word must re-encode exactly. With `asm` it must also reconstruct from typed operands.

| microMIPS profile | Enabled words | Forms | LLVM words per byte order | LLVM forms |
|---|---:|---:|---:|---:|
| 32r3 FR=0 | 10,588 | 101 | 10,524 | 99 |
| 32r5 FR=1 with UFR | 18,434 | 115 | 9,926 | 91 |
| 64 pre-R6 FR=0 | 10,590 | 103 | — | — |
| 64 pre-R6 FR=1 with UFR and PS | 29,472 | 155 | — | — |
| 32r6 FR=1 with FRE | 4,950 | 124 | 4,180 | 112 |
| 64r6 FR=1 with FRE | 4,954 | 126 | — | — |
| 32r6 S/W only | 2,626 | 57 | — | — |
| 64r6 S/W only | 2,626 | 57 | — | — |

The optional `micro_inventory` command above also checks these floating-point forms. LLVM 23.1.5 matched 49,260 additional words across both byte orders. LLVM lacks microMIPS64 and PS assembly here. The comparison excludes LDXC1 and SDXC1, selected pre-R6 FR=1 operations rejected by LLVM, negated CMP predicates and two odd-register R6 rounding cases that issue warnings. The ordinary census still tests these encodings.

### Standard floating-point checks

`tests/fp.rs` contains 64 hand-selected LLVM encodings tested in both byte orders. `tests/fp_inventory.rs` checks 147,792 candidate words per profile, varying COP1 format and function fields with selected registers, COP1X functions, integer conditional moves and memory offsets. The table counts enabled words and distinct enabled form codes within that sample. The same sweep checks 5,261 additional unavailable FP records.

| Profile | Enabled words | Forms |
|---|---:|---:|
| MIPS32r2 FR=0 | 7,240 | 103 |
| MIPS32r2 FR=1 | 8,335 | 117 |
| MIPS64r2 FR=1 | 8,431 | 119 |
| MIPS32r6 FR=1 | 14,946 | 124 |
| MIPS64r6 FR=1 | 15,042 | 126 |

LLVM 23.1.5 independently assembled 52,263 accepted profile and word combinations to identical little-endian bytes. The external comparison excludes three PREFX samples and 1,728 samples with six negated comparison predicates missing from that assembler. The [independent tests](tests/independent.rs) check their assignments and the reserved predicate holes against [Table 3.9 of the R6 ISA manual](https://www.ece.lsu.edu/ee4720/doc/mips32-r6-2a.pdf#page=137). The external check uses the LLVM integrated assembler with instruction reordering disabled. It converts absolute branch targets to the byte offsets expected by LLVM. This comparison checks accepted encodings and operand text. The counts do not measure unsupported instructions or execution semantics.

To reproduce the optional check, set `LLVM_BIN` to a directory containing MIPS-enabled `llc` and `llvm-objcopy`, or put both tools on PATH. The test passes assembly and objects through pipes. Ordinary tests and builds have no LLVM dependency.

```text
cargo test -p varcha-mips --all-features --test fp_inventory -- --include-ignored --nocapture
```

## Benchmarks

On `rustbox` (23 December 2026, P-core 3 `nice -20`), across `mips32r2-le`, `mips64r6-le`, `micromips32r6-le` and `mips16e2-le` with delay-slot state threaded: `varcha-compact` runs in `3.97–33.98` ns/insn (**0.724×** `yaxpeax-mips` on `mips32r2-le`, `3.97` vs `5.48` ns) and `varcha-record+print` runs in `29.60–127.84` ns/insn (**0.533×** `yaxpeax-mips`, **0.07–0.39×** Capstone 6 `iter`, **0.09–0.29×** LLVM 21). See [benchmarks/isa/README.md](../../benchmarks/isa/README.md#pinned-p-core-results-rustbox-23-december-2026).
