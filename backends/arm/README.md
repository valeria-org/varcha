# Varcha Arm

The backend supports A64 (`A64`, little-endian, four-byte-aligned addresses, `State::default()`), A32 (`A32`, `A32_R`, four-byte-aligned, LE or `BIG_ENDIAN`), and Thumb (`THUMB`, `THUMB_R`, M-profile Mainline/Baseline, MVE and CDE; two-byte-aligned, LE or `BIG_ENDIAN`, with sequential `ITSTATE`/`VPTSTATE` in `State`). Profile word masks are separated in [`opt`](src/opt.rs), [`ext`](src/ext.rs) and [`ext_1`](src/ext_1.rs).

See the [AArch32 implementation notes](A32-T32.md) and the append-only [AArch32 form-ID lock](FORMS32.psv) alongside the A64 [`FORMS.psv`](FORMS.psv) and [`EFFECTS.psv`](EFFECTS.psv) locks.

The [independent inventory](INVENTORY.md) compares A64 records from Arm against examples accepted by LLVM. It identifies missing instruction families separately from the family-specific checks below.

## Compact decoding

Construct one `CompactDecoder` per profile. Its `read` method returns a borrowed instruction and the outgoing state. Use `scan` with the same starting state and a byte position when only a summary is needed. Earlier views remain valid as long as their decoder and bytes do. Each [view occupies 40 bytes](../../benchmarks/arm/word/README.md) on 64-bit hosts (`Span::Two` for narrow Thumb16 and `Span::Four` for four-byte A64/A32/wide-T32). Owned 32-byte `arm::Inst` records expose `mode()` (`64`, `32` or `16`) and `len()` (`2` for narrow Thumb-16, `4` otherwise), and work across A64, A32, T32 and Thumb-16 through `varcha::arm_effects`, `NativeRecord` (`format`/`format_into`, preserving `#-0` negative-zero offsets in `format_inst_legacy`), `va_arm_decode`/`va_arm_inst_*`, C++17 `arm::*`, and Python `ArmInst` (whose `len` property reflects `2` vs `4`). `varcha::arm::Assembler`, C++17 `varcha::arm::assembler` and Python `ArmAssembler` also accept A32, T32 and M-profile presets (`b`, `bl`, `b_cond`, `nop`, `branch32`, `thumb16`, `thumb16_branch`, `adr32`, `emit` and `literal`, including automatic narrow-to-wide Thumb relaxation). With `asm` enabled, `select` and `select_with` cover A32 (`mode == 32`) and T32/Thumb-16 (`mode == 16`, including M-profile and R-profile presets) across branches (including `b.eq`/`beq` spellings), traps, hints/barriers, scalar ALU (preserving Thumb NZCV semantics outside `IT`, with optional `.n`/`.w` width suffixes), media/multiply/divide/bitfield/saturation/extend, scalar/pair/block/unprivileged transfers (including literal `Operand::Target`), prefetch hints, atomics/exclusives, status registers, crypto/CRC32, VFP scalar/transfers, and Armv8.1-M loops/FP context. `Addressing::PreIndex` and `Addressing::PostIndex` select base-updating forms (`Addressing::Index` returns `Error::Operand`). The four-byte input can be unaligned in host memory. The instruction address still requires four-byte alignment. On failure, keep the same input position, address and state for a retry.

```rust
use varcha_arm::{A64, CompactDecoder};
use varcha_core::State;

let decoder = CompactDecoder::new(A64).unwrap();
let bytes = [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6];
let (first, next) = decoder.scan(&bytes, 0, State::default(), 0, true).unwrap();
let (member, after) = decoder.read(&bytes[first.len..], first.advance, next, true).unwrap();
assert_eq!(member.mnemonic(), "ret");
assert_eq!(member.ip(), 4);
assert_eq!(after, State::default());
```

For common A64 integer, branch and memory layouts, full decoding and scanning share a validated form selector. Operand extraction and effect analysis can wait until the caller asks for them. Some extensions retain their existing operand-dependent validation and may replay the saved bytes when expanding. Keep the result of `expand()` for repeated editing or analysis. See the [paired comparison](../../benchmarks/arm/README.md) for measurements and verification.

For [A64 scalar, CRC and system register effects](SCALAR64.md), use `scalar64::info` to distinguish W and X operands, stack and zero registers and implicit link writes. Use `scalar64::info_with_nzcv` for the chosen source, flag result or branch flow when the incoming flags are known.

## Effects

[`audit::audit`](src/audit.rs) reports for any A64 instruction which public query describes its register, memory, NZCV, FP status, predicate and matrix effects, or why a category stays unknown. The [effects ledger](EFFECTS.md) applies it to every form ID.

## Supported instructions

- A64 covers direct, indirect, compare and bit-test branches, ADR and ADRP, move-wide instructions, immediate and shifted-register arithmetic and logic, SBFM, BFM, UBFM, EXTR, register shifts, division, multiply-add and subtract, carry arithmetic, common hints and traps, literal loads, immediate scalar transfers and pairs. SVE and SVE2 add scalable integer, floating-point, predicate and transfer families.

The A64 atomic and ordered transfers, floating-point and Advanced SIMD inventory, crypto extensions and system subset are below. This structural decoder does not validate every architectural restriction, model privileged execution or infer implicit system state.

## A64 scalar integer forms

The [integer module](src/integer.rs) enumerates 159 forms with `integer::forms()`. It includes UDF, bit and byte reversals, leading-bit counts, arithmetic with an extended source, conditional select and compare, widening and high multiplies, [CSSC](https://www.scs.stanford.edu/~zyedidia/arm64/abs.html) counting, absolute value and min/max operations, and [FlagM](https://www.scs.stanford.edu/~zyedidia/arm64/rmif.html) status updates. The [typed assembly guide](TYPED.md) covers address formation, exception immediates, move-wide instructions, logical masks, bitfield operations, arithmetic and shifts.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, integer::Form, encode};
use varcha_core::Operand::{Reg, Imm};

let movk = Form::from_code(0xf280_0000).unwrap();
let i = movk.assemble(A64, 0, &[Reg(32), Imm(65535), Imm(48)], None).unwrap();
assert!(i.bytes.is_empty());
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [0xe0, 0xff, 0xff, 0xf2]); // MOVK X0, #65535, LSL #48
# }
```

`Form::assemble` takes an operand slice and an optional condition. Supply a condition from 0 to 15 only for conditional selects and comparisons. Signed and unsigned min/max immediates have distinct types and ranges. `CSSC`, `FLAGM` and `FLAGM2` gate optional operations. FlagM2 includes FlagM. [AXFLAG](https://www.scs.stanford.edu/~zyedidia/arm64/axflag.html) and [XAFLAG](https://www.scs.stanford.edu/~zyedidia/arm64/xaflag.html) have distinct NZCV dependencies. RMIF writes only selected bits. The [tests](tests/integer.rs) include 23,961 distinct words reassembled by LLVM MC 21.1.0.

`CPA` enables checked pointer arithmetic. [ADDPT](https://www.scs.stanford.edu/~zyedidia/arm64/addpt.html) and [SUBPT](https://www.scs.stanford.edu/~zyedidia/arm64/subpt.html) accept SP in the destination and base positions. The offset register accepts XZR. Pass the LSL amount as a fourth operand from 0 to 7, including zero when the shift is omitted in text. [MADDPT](https://www.scs.stanford.edu/~zyedidia/arm64/maddpt.html) and [MSUBPT](https://www.scs.stanford.edu/~zyedidia/arm64/msubpt.html) take four X registers with XZR permitted in any position.

### Aliases and hints

`system::Hint::from_immediate` covers all 128 selectors. `Hint::of` recovers the selector from a decoded record. `Hint::spelling` reports the assigned spelling for 32 selectors. The underlying [HINT](https://www.scs.stanford.edu/~zyedidia/arm64/hint.html) operation can behave as a NOP depending on the processor. A named hint does not establish support for its extension. Implicit dependencies of optional operations in hint space remain open. Dedicated NOP, YIELD, WFE, WFI, SEV and SEVL IDs remain stable.

Default formatting recognizes [BTI](https://www.scs.stanford.edu/~zyedidia/arm64/bti.html), other named hints, SSBB and PSSBB, shift and multiply aliases, and conditional aliases such as [CSET](https://www.scs.stanford.edu/~zyedidia/arm64/cset_csinc.html). Conditional aliases invert the condition, excluding AL and NV. [MOVN](https://www.scs.stanford.edu/~zyedidia/arm64/mov_movn.html) and [MOVZ](https://www.scs.stanford.edu/~zyedidia/arm64/mov_movz.html) retain explicit spellings where the MOV alias would lose an encoding choice. Set `no_aliases` to see the underlying operation. [The LLVM comparison](tests/aliases.rs) checks preferred and explicit readings of 856 words. LLVM 21 verifies 1,707 spellings. [LLVM 23](tests/arm23.rs) covers both spellings of the five newer Armv9.7 hints. A separate set compares the preferred spelling of 3,430 scalar arithmetic and logical words with LLVM 21 and reassembles both readings. Aliases retain the original form ID and operand indices.

## A64 branch construction

`branch64::forms()` enumerates 51 branch forms. Register IDs 0–31 select W registers and 32–63 select X registers, with the last in each bank denoting the zero register. Direct branches take an absolute target. Only B.cond and [BC.cond](https://documentation-service.arm.com/static/69402e206efc1635355c3bb2#page=96) take a separate condition. BC.cond uses `HBC` and carries a branch prediction hint. AL and NV report an unconditional transfer.

The 36 [CMPBR encodings](https://sourceware.org/pipermail/binutils/2025-April/140564.html) require `CMPBR`. They compare two registers, or a register and an unsigned six-bit constant, without reading or setting NZCV. Byte and halfword comparisons use W register IDs. The target lies between −1,024 and +1,020 bytes from the instruction in steps of four. On a profile without the extension, decoding still preserves the fields and reports `available == false`. Checked assembly and re-encoding require the extension.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, CMPBR, branch64, encode};
use varcha_core::Operand::Imm;
let p = A64.with_options(CMPBR);
let i = branch64::compare(p, 0x1000, "cbge", 32, Imm(64), 0x1008).unwrap();
assert_eq!(i.mnemonic, "cbgt");
let mut bytes = [0; 4];
encode(&i, i.ip, &mut bytes).unwrap();
assert_eq!(bytes, [0x40, 0x80, 0x1f, 0xf5]);
# }
```

`compare` handles aliases by interchanging registers or adjusting a constant. For immediates, GE and HS accept 1 through 64, LE and LS accept −1 through 62. Use `Operand::Signed(-1)` for −1. With direct expansion enabled, layout inverts the comparison and follows it with an unconditional branch. When the inverse needs an immediate outside 0 through 63, the original branch selects the final transfer and an intervening jump skips it on fallthrough. Neither sequence changes flags or uses a temporary register.

The [LLVM comparison](tests/branch64.rs) reassembles every signed nine-bit displacement for each of the 36 forms, plus 80 HBC samples. The [layout comparison](../../crates/disasm/tests/arm_layout/llvm.rs) checks 806 expansions, including all 64 immediates in both widths and the three-instruction boundary cases.

## A64 base integer transfers

The `load` module covers 209 fixed-bit identities across 115 AARCHMRS records. It handles LDR and STR, byte and halfword transfers, LDRSB, LDRSH and LDRSW with signed or unsigned offsets, pre- and post-indexing and register offsets. It also handles LDUR and STUR variants, LDTR and STTR unprivileged accesses, literal loads, LDP and STP, LDPSW, LDNP and STNP, PRFM and PRFUM. These forms work independently of the floating-point register bank.

`load::Op::single`, `pair` and `literal` select a form. `load::Op::of` preserves an existing form. Pass an explicit data register or hint, a second register for pairs, then memory to `op.assemble`. Use the usual Arm register IDs. Memory width counts bits per element. A sign-extending word load into X registers has width 32. Displacements count bytes. Register offsets preserve the extension and the S bit in the form ID, even for an explicit shift by zero. Literal transfers use an absolute target and a displacement of −1,048,576 to 1,048,572 bytes from the instruction address in multiples of four.

`load::effects` reports physical GPR dependencies, writeback and total bytes transferred. Bit 31 denotes SP. Zero-register reads and discarded writes are omitted. Prefetch hints carry an immediate and a width-zero memory operand. They read address registers and transfer no architectural data. Optional cache hints retain their numeric spelling. [RPRFM](https://www.scs.stanford.edu/~zyedidia/arm64/rprfm_reg.html) occupies the register-offset hint space when both high bits of Rt are set. `load::Op::RPRFM` takes a six-bit operation, an X register holding range metadata and base-only memory. The encoding is legal as a no-op without `ext::RPRFM`. The decoder always preserves its spelling. Enable the extension for address and metadata dependencies in `load::effects`. Use the separate [LSUI catalog](LSUI.md) for unprivileged pairs, exclusives and atomic updates. For STGP see the separate memory tagging catalog and `mte::info`. The [pointer authentication catalog](PAUTH.md) covers LDRAA and LDRAB, as well as dedicated data operations, branches, returns and link-register forms. Their register and memory effects are available through `pauth::info`. Both loads also support `load::effects`. For scalar GPR transfers and pairs, writeback that overlaps a data register and repeated load destinations retain their bytes. The instruction is unavailable and `load::effects` sets `constrained`. Replay remains possible. Checked emission and construction reject these operands. Encoded register 31 can denote SP as a base and ZR as a data register without a writeback conflict. [The register sweep](tests/load.rs) covers 649,216 assignments, including 31,414 constrained cases. See Arm's rules for [writeback](https://arm.jonpalmisc.com/latest_aarch64/str_imm_gen) and [pair loads](https://arm.jonpalmisc.com/latest_aarch64/ldp_gen).

`load::effects` also covers standard fixed-width FP/SIMD transfers and structures. Use `simd::effects` for the separate vector masks. For [equal pair destinations and authenticated-load writeback overlaps](A64-PROFILES.md#constrained-transfers), the decoder reports `available = false` with `constrained = true` in the transfer effects. These accesses describe the nominal instruction. Replay preserves the original bytes and checked emission refuses the overlap.

#### Transfer addresses

`load::resolve_address(&i, base, index)` takes optional raw register values from before an A64 transfer. An [indexed transfer](https://www.scs.stanford.edu/~zyedidia/arm64/ldr_reg_gen.html) extends W or X and applies the encoded scale. Zero registers contribute zero. A Wn or Xn index aliasing the base can reuse that value. Supplying inconsistent bits or omitting a required value gives `Error::Context`. A [literal load](https://www.scs.stanford.edu/~zyedidia/arm64/ldr_lit_gen.html) uses its absolute target with no input registers. A [pair](https://www.scs.stanford.edu/~zyedidia/arm64/ldp_gen.html) reports its first byte. [Pre-indexing](https://www.scs.stanford.edu/~zyedidia/arm64/ldr_imm_gen.html) returns the adjusted value for both the address and writeback. Post-indexing uses the old address and writes the adjusted value. Arithmetic wraps at 64 bits.

For [FP/SIMD register offsets](https://www.scs.stanford.edu/~zyedidia/arm64/ldr_reg_fpsimd.html), the scaled form uses the operand size, up to 16 bytes for a Q register. A [multiple-register transfer](https://www.scs.stanford.edu/~zyedidia/arm64/ld1_advsimd_mult.html) can span up to 64 bytes. A [lane transfer](https://www.scs.stanford.edu/~zyedidia/arm64/ld2_advsimd_sngl.html) or [replicate load](https://www.scs.stanford.edu/~zyedidia/arm64/ld4r_advsimd.html) transfers one element per register. The memory operand of a structure carries the total width. Its immediate post-increment equals the byte count. A register post-increment takes the unscaled X register value through `index`, including when that value is zero.

The queries also cover 512 single-base extension forms in `atomic`, `ordered`, `lsui`, `rcw` and `fpatomic`. These catalogs retain their own builders, ordering, access checks and conditional write metadata. `load::effects` reports each direction's nominal byte span. A [store-exclusive](https://www.scs.stanford.edu/~zyedidia/arm64/stxr.html) can fail without writing. [Compare-and-swap](https://www.scs.stanford.edu/~zyedidia/arm64/cas.html) and [Read-Check-Write](https://www.scs.stanford.edu/~zyedidia/arm64/rcwcas.html) may read and write the same span. A [non-returning FP atomic update](https://www.scs.stanford.edu/~zyedidia/arm64/stfadd.html) still reads the old memory value. Use the family query for the conditions under which an update can take effect.

This is a nominal address. The query checks neither faults nor runtime address translation. A prefetch hint does not guarantee a transaction. RPRFM without its extension, [authenticated loads](https://www.scs.stanford.edu/~zyedidia/arm64/ldra.html), tag operations and multi-base memory operations return `Error::Unsupported`. In particular, a raw base value does not supply the result of pointer authentication. For covered operations, constrained operands or a disabled feature give `Error::Profile`.

[The address tests](tests/load_address.rs) exercise every template. With `python tools/references.py --llvm --unicorn-arm`, LLVM MC 21.1.0 assembles 796 integer instructions across 191 base forms and 2,226 FP/SIMD instructions across 487 form codes. The latter include 1,616 structure transfers, including wrapping lists, selected lanes and replicated elements. Unicorn 2.1.4 read and write hooks record every data access. The checker compares the first address, contiguous span, direction and updated SP or X1. The input assembly also provides expected FP/SIMD and GPR masks. The typed FP/SIMD builder must emit identical bytes. These software observations exclude hints, guarded stores, LS64, faults and checks of actual data values.

The [extension checks](tests/extended_address.rs) use [independent assembly inputs](tests/load_address/extensions.py) and the same commands. LLVM MC 21.1.0 verifies 1,100 words across 509 form codes. A Unicorn 2.1.4 MAX subset covers 476 cases across 225 atomic forms. Matching loads establish reservations before exclusive stores. The checker verifies Unicorn's internal comparison read separately from each successful architectural store. The three LSCP forms use the [LLVM 23 oracle](tests/arm23.rs) across all 98,304 register combinations, including 2,048 constrained overlaps. These checks do not model contention, permission faults, RCW checks or failed exclusives.

`tests/load_inventory.rs` sweeps four field combinations across the 202 base forms and 159 reserved selectors. Run `cargo test -p varcha-arm --features asm,format,info,relocate --test load_inventory -- --include-ignored` with LLVM MC 21.1.0 to check 808 accepted words, 636 rejected words and exact reassembly. A separate sweep matches normalized LLVM spelling, disassembly bytes and reassembly on all 65,536 RPRFM encodings. The compiler tests are static and do not model execution permissions or cache behavior.

`load::forms()` returns the complete transfer catalog. `Op::example` returns a fresh editable instruction at IP zero with the right register classes, element width and memory scale. `Op::from_code` validates fixed bits. Use `Op::assemble` to check new operands against the selected form.

## A64 block transfers and guarded stores

[LD64B](https://www.scs.stanford.edu/~zyedidia/arm64/ld64b.html) and [ST64B](https://www.scs.stanford.edu/~zyedidia/arm64/st64b.html) select a group of eight X registers with the first data register. Its number must be even and at most 22. Supply a 512-bit memory operand with no offset. `load::effects` reports all eight physical registers, the base and the 64-byte access. [ST64BV](https://www.scs.stanford.edu/~zyedidia/arm64/st64bv.html) and [ST64BV0](https://www.scs.stanford.edu/~zyedidia/arm64/st64bv0.html) take a status register before the group. ST64BV0 reads ACCDATA_EL1 for the low 32 bits of the first element. The GPR mask still includes the source of the upper 32 bits.

Use `load::Op::extensions` to get the required feature. The [LS64 levels](https://www.df.lth.se/~getz/ARM/SysReg/AArch64-id_aa64isar1_el1.html) in `Profile::extensions` are `ext::LS64`, `ext::LS64_V` and `ext::LS64_ACCDATA` in increasing order. The latter two enable ST64BV and ST64BV0 respectively. Each higher level includes the earlier operations.

`ext::GCS` enables [GCSSTR](https://www.scs.stanford.edu/~zyedidia/arm64/gcsstr.html) and [GCSSTTR](https://www.scs.stanford.edu/~zyedidia/arm64/gcssttr.html). The latter carries `UNPRIVILEGED`. Both use a 64-bit memory operand with base only. Actual exception levels, trap controls, memory type and address support are outside this static analysis.

The [LLVM comparison](tests/load_inventory.rs) covers 27,392 valid words and 42,240 invalid group starts. It checks every base, data and status field for these six selectors.

## A64 memory copy and set

The [MOPS catalog](src/mops.rs) describes 44 operations with three stages each. Each stage has its own form ID and four-byte encoding. A copy takes `[Xd]!, [Xs]!, Xn!`. SET and SETG take `[Xd]!, Xn!, Xs`. SETGO takes `[Xd]!, Xn!`. All count operands use byte units. The D and S addresses are base-only memory operands with width zero because a stage's transfer size is dynamic. The low byte of Xs supplies the fill on SET and SETG.

| Family | Forms | Profile requirement | Behavior |
|---|---:|---|---|
| [CPYF](https://www.scs.stanford.edu/~zyedidia/arm64/cpyfp.html) | 48 | `ext::MOPS` | Always copies forward. |
| [CPY](https://www.scs.stanford.edu/~zyedidia/arm64/cpyp.html) | 48 | `ext::MOPS` | Direction may depend on overlap. |
| [SET](https://www.scs.stanford.edu/~zyedidia/arm64/setp.html) | 12 | `ext::MOPS` | Fills bytes. XZR is a valid zero fill. |
| [SETG](https://www.scs.stanford.edu/~zyedidia/arm64/setgp.html) | 12 | `ext::MOPS` and `MTE` | Fills bytes and sets one allocation tag per 16-byte granule from the destination address. |
| [SETGO](https://support.arm.com/documentation/111108/2025-12/Base-Instructions?lang=en) | 12 | `ext::MOPS_GO` and `MTE` | Stores allocation tags only. This is a separately selected Future Architecture Technologies family. |

`Profile::extensions` holds `ext::MOPS` and `ext::MOPS_GO`, discovered as `mops` and `mops-go`. The latter also enables MOPS. Select `MTE` or `MTE2` explicitly in `Profile::options` for either tagged family. The two words allow separate feature filtering even though [Arm's FEAT_MOPS_GO](https://documentation-service.arm.com/static/69402e206efc1635355c3bb2#page=180) implies both dependencies on a processor. `Form::extensions()` and `Form::options()` give the minimum bits. Generic A64 decodes with `available = false` and preserves the bytes. A disabled form cannot be constructed or re-encoded.

### Working with stages

`mops::Form::new` takes the operation, stage, optional read access and write access. Copy families have independent read and write settings for unprivileged and non-temporal requests. The other families have just the write setting. Use `Form::named`, `Form::from_code`, `Form::of` or `mops::forms()` to look up an encoding. `Form::example` returns editable operands on a supporting profile. `Form::assemble` takes explicit operands in assembly order with X-register IDs starting at 32. The `build` and `sequence` methods take architectural register numbers.

```rust
# #[cfg(feature = "asm")]
# fn groups() -> varcha_core::Result<()> {
use varcha_arm::{A64, encode_group, ext, mops::{Form, Registers}};

let p = A64.with_extensions(ext::MOPS);
let start = Form::named("cpyfp").unwrap();
let regs = Registers { destination: 0, count: 2, source: Some(1) };
let group = start.sequence(p, 0x1000, regs)?;
let mut bytes = [0; 12];
encode_group(&group, 0x2000, &mut bytes)?;
assert_eq!(bytes, [0x40,4,1,0x19, 0x40,4,0x41,0x19, 0x40,4,0x81,0x19]);
# Ok(())
# }
# #[cfg(feature = "asm")]
# groups().unwrap();
```

Single-word decode stays stateless so an isolated main or epilogue remains inspectable. `mops::decode_group` reads three consecutive words. To validate a mixed stream, start with `mops::Sequence::default()`, retain the result of `advance` on each instruction and call `finish` at the end. `next` reports the expected address and form while a triplet is open. The sequence check requires matching registers, access options, operation, profile and consecutive source addresses in prologue, main, epilogue order. This conservative movement rule preserves the restartable sequence recommended by Arm. Execution checks depend on runtime state.

The [layout tests](../../crates/disasm/tests/mops_layout.rs) move all 44 sequence types as indivisible groups. An individual stage can be encoded at its own address. `check_move` rejects isolated movement. Use `encode_group` for relocation, including capacity checks and byte-free templates. Make the same register edits in all three stages. `mops::group_len` reports three on a prologue, zero on unrelated instructions and a context error for detached continuations.

Use the prologue as the entry to a triplet. Layout rejects direct branches and calls into the main stage or epilogue with `Error::Context` at the offending transfer. This applies both to implicit relocation of old instruction addresses and to final targets after symbol resolution, alignment and branch expansion. Forming a data address inside the triplet remains valid. These checks cover known direct targets. Dynamic destinations of indirect branches remain the caller’s responsibility.

### Register and memory effects

`mops::info` reports the nominal register roles, data read, data write, tag write and transfer granule. A stage may transfer zero bytes. The masks in `Instruction::effects` refer to operand contents. For a copy the destination memory is written, source memory is read and count is read and written. Base-register reads and writeback are in the separate GPR masks. XZR contributes no physical register bit. On normal completion, `gpr_written` covers both implementation options. Remove `option_b_only` to obtain the writes for option A. Main and epilogue update only the count under option A.

The prologue sets C according to the implementation option. Direction-selecting CPY can also set N. The remaining flags are cleared. Main and epilogue consume those state bits. The model omits runtime sizes, faults, access checks, restart handling and the actual copy direction. Overlapping explicit registers and XZR writeback are [constrained](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html) to an undefined instruction or a no-op on base MOPS. Such words retain their structure with `constrained = true` and `available = false`. Use the same conservative register checks on SETGO. XZR as a fill value remains valid.

AARCHMRS marks all five unused Rs bits in `memset_go` as Should-Be-One. The 372 noncanonical selector combinations keep their two-operand form and original span, set `MOPS_SBO` and `constrained`, and reject checked encoding. Fresh construction restores the all-ones field. Reserved size and stage combinations are rejected outright.

### Independent checks

Arm AARCHMRS 2026-03_rel build 751 supplies 120 `memcms` and 12 `memset_go` records. [Offline tests](tests/mops.rs) check 132,096 register assignments over representative forms, movement, stream boundaries and edits. The twelve SETGO byte witnesses come from [LLVM commit 603ba84](https://github.com/llvm/llvm-project/blob/603ba84fb4e24cc474eff3688ec3a5a7136fc832/llvm/test/MC/AArch64/arm-mops-go.s) with independent [operand diagnostics](https://github.com/llvm/llvm-project/blob/603ba84fb4e24cc474eff3688ec3a5a7136fc832/llvm/test/MC/AArch64/arm-mops-go-diagnostics.s). LLVM MC 21.1.0 predates SETGO.

With LLVM MC 21.1.0 on PATH run `cargo test -p varcha-arm --features asm,format,info,relocate --test mops_inventory -- --ignored --nocapture`. The [assembly-first comparison](tests/mops_inventory.rs) covers 3,744 stages in 1,248 complete sequences and all 120 older forms. It verifies both data-endianness triples, disassembly, exact reassembly and group movement. LLVM rejects 368 reserved patterns and 360 overlaps. It accepts all 120 additional XZR count probes. The backend preserves those constrained encodings for inspection and rejects checked construction.

## A64 memory tagging

The [mte module](src/mte.rs) implements all 25 standalone MTE records in Arm AARCHMRS 2026-03. Generic A64 decodes structurally and preserves the original bytes with `available = false`. Use `A64.with_options(MTE)` for the first 22 forms or `A64.with_options(MTE2)` for all 25. Checked construction and encoding require the corresponding feature. These options work independently of the FP and SIMD banks. MTE3 adds no standalone encoding here. The joint MOPS and MOPS_GO families, GCS, checked pointer arithmetic and system registers are outside this catalog.

| Minimum feature | Forms | Operations and operand roles |
|---|---:|---|
| MTE | 6 | ADDG and SUBG take an unsigned byte offset from 0 to 1008 in multiples of 16, followed by a tag increment from 0 to 15. IRG, GMI, SUBP and SUBPS have three register operands. The optional [IRG](https://www.scs.stanford.edu/~zyedidia/arm64/irg.html) exclusion operand defaults to XZR. [SUBPS](https://www.scs.stanford.edu/~zyedidia/arm64/subps.html) writes NZCV and prefers CMPP when the destination is XZR. Explicit formatting includes both omitted XZR operands. |
| MTE | 13 | [LDG](https://www.scs.stanford.edu/~zyedidia/arm64/ldg.html) merges a tag into the destination register. STG, STZG, ST2G and STZ2G support offset, pre-index and post-index addresses. Their source can be SP. Displacements are multiples of 16 from −4096 to +4080. |
| MTE | 3 | [STGP](https://www.scs.stanford.edu/~zyedidia/arm64/stgp.html) stores two X registers and the tag of the effective address. The same three address modes use multiples of 16 from −1024 to +1008. Transfer register 31 denotes XZR. |
| MTE2 | 3 | [LDGM](https://www.scs.stanford.edu/~zyedidia/arm64/ldgm.html) and [STGM](https://www.scs.stanford.edu/~zyedidia/arm64/stgm.html) transfer packed tags over a block defined by GMID_EL1.BS. [STZGM](https://www.scs.stanford.edu/~zyedidia/arm64/stzgm.html) repeats the low four source bits while zeroing a block defined by DCZID_EL0.BS. These base-only transfers are undefined at EL0. |

`mte::forms()` enumerates `Op` values. `Op::of` and `Op::from_code` preserve the form key and address mode. For example, `mte::Op::Stgp(mte::Address::PreIndex)` has key `0x69800000`. Pass `Reg(32)`, `Reg(33)` and `Mem(op.memory(SP, 32)?)` to `op.assemble` to construct `stgp x0, x1, [sp, #32]!` with bytes `e0 07 81 69`. All 25 forms are position-independent.

`mte::info` validates the operand shape even for unavailable forms. It reports physical register masks including SP at bit 31 and omitting XZR. It identifies the source of the allocation tag, block size, ordinary data writes, privilege requirement and use of GCR_EL1.Exclude. One tag granule describes 16 data bytes. `granules()` returns `None` for runtime block sizes. `written_bytes()` excludes tag storage and returns `None` only for STZGM. Memory width counts ordinary bits per element, with 64 for each STGP element, 128 for STZG, 256 for STZ2G and zero for tag-only or dynamic transfers. A zero width can still carry a tag read or write. The model describes static accesses without evaluating registers, tag values, cache behavior, privilege checks or faults.

The [LLVM MC 21.1 comparison](tests/mte_inventory.rs) uses 9,130 assembly inputs, covering every immediate value, every address mode and SP and XZR roles. It checks instruction bytes on both data-endianness triples, disassembly, typed reconstruction and reassembly of both spellings. LLVM accepts STGP writeback overlap in the assembler but its [shared pair decoder](https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/llvm/lib/Target/AArch64/Disassembler/AArch64Disassembler.cpp#L1213-L1219) warns on 86 such samples. The test verifies the exact warning positions. Arm's STGP pseudocode reads both sources before updating the base and lacks the overlap constraint of [STP](https://www.scs.stanford.edu/~zyedidia/arm64/stp_gen.html). Varcha accepts these STGP words.

Use `mte::resolve_address(&i, base, bs)` for the 19 memory forms. Supply the original Xn or SP. The result gives the first covered data address, tag granule count, ordinary bytes written and optional writeback register and value. For example, `stgp x0, x1, [sp, #32]!` with SP at `0x1000` covers one tag and writes 16 data bytes at `0x1020`. It writes `0x1020` back to SP.

* Omit the block field with `None` for fixed transfers. [LDG](https://www.scs.stanford.edu/~zyedidia/arm64/ldg.html) rounds down after adding the signed displacement. Fixed [tag stores](https://www.scs.stanford.edu/~zyedidia/arm64/stg.html) require 16-byte alignment, including those without a data write. Post-indexed forms address the original base.
* Supply `Some(bs)` for the block operations. [GMID_EL1.BS](https://df.lth.se/~getz/ARM/SysReg/AArch64-gmid_el1.html) ranges from 2 to 6 for LDGM and STGM. [DCZID_EL0.BS](https://df.lth.se/~getz/ARM/SysReg/AArch64-dczid_el0.html) ranges from 2 to 9 for STZGM. The block contains `4 << bs` bytes and starts at the base rounded down to that boundary.
* A missing or extraneous block field returns `Error::Context`. Invalid field values return `Error::Range` and disabled transfers return `Error::Profile`. The calculation uses wrapping 64-bit arithmetic on the supplied pointer. It does not translate addresses, read tags, or predict privilege, SP alignment or access faults.

The LLVM comparison also checks nominal addresses, writeback and both spans from 7,058 memory assembly inputs. The separate [QEMU check](tests/mte_address.rs) measures writeback and changes to a 2 KiB data window on all 19 forms. It observed ten data writes, including an STGP source overlapping its base and STZGM aligned to a 64-byte block. This checks ordinary data only. It makes no claim about tag-storage contents or hardware behavior.

Run the optional [guest](tests/mte_address/qemu.py) with Python, LLVM MC and LLD 21.1.0, and QEMU 11.1.0 `qemu-system-aarch64` on PATH. It uses TCG on the Arm virt machine with MTE enabled, no attached disk or network and no semihosting. The normal reference suite skips this probe.

```sh
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test mte_address -- --ignored qemu_mte_addresses
```

Reserved nonzero bulk displacement fields are rejected on all 1,533 probes. The parenthesized op3 bits in [ADDG](https://www.scs.stanford.edu/~zyedidia/arm64/addg.html) and SUBG are Should-Be-Zero. The six nonzero combinations across these operations retain their original bytes, set `MTE_SBZ` and `info.constrained`, and are unavailable for checked encoding. Fresh construction clears the field. The [internal tests](tests/mte.rs) also check 247,808 register assignments and effect masks. Run `cargo test -p varcha-arm --features asm,format,info,relocate --test mte --test mte_inventory -- --include-ignored --nocapture`.

## A64 floating-point atomics

The `lsfe` extension (`ext::LSFE`, bit 24 of `Profile::extensions`) enables [FEAT_LSFE](https://documentation-service.arm.com/static/69402e206efc1635355c3bb2#page=156). It requires the FP register bank. Combining it with `NO_FP` returns a profile error. `NO_ASIMD` is permitted. The FP16, BF16 and integer LSE options can stay off. Without LSFE, recognized forms retain their structure with `available = false` and checked encoding returns a profile error.

`fpatomic::forms()` exposes 120 forms. Add, maximum, minimum, maximum number and minimum number each operate on BF16, FP16, FP32 or FP64. The first two precisions share the H register view. The others use S and D. All forms atomically read and update memory. The 80 returning forms support relaxed, acquire, release and acquire-release order. The 40 non-returning forms support relaxed and release order.

[LDFADD](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85#page=1600) returns the old value even with destination register 31. Stores such as [STBFADD](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85#page=1941) have a separate selector and fixed Rt field. In the typed builder use `Some(31)` for a return to V31 and `None` for no return. Only base register number 31 denotes SP.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, encode, ext, fpatomic::{self, Access, Form, Operation, Precision}};

let profile = A64.with_extensions(ext::LSFE);
let form = Form { operation: Operation::Add, precision: Precision::F16,
                  access: Access::LoadAcquire };
let i = form.assemble(profile, 0, 0, Some(31), 2).unwrap();
assert_eq!(fpatomic::info(&i).unwrap().v_written, 1 << 31);
let mut out = [0; 4];
encode(&i, 0x1000, &mut out).unwrap();
assert_eq!(out, [0x5f, 0, 0xa0, 0x7c]); // ldfadda h0, h31, [x2]
# }
```

`fpatomic::assemble` also accepts explicit operands, with a base-only Xn or SP memory operand of the element width. `fpatomic::info` rechecks edited operands and reports register masks, tag-check request and FP state effects. The old value replaces the scalar destination and clears the rest of Vt. `simd::effects` exposes the same physical registers. [MemAtomicFP](<https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_A64_xml_A_profile_2026-03_96-2026-03_rel/xhtml/shared_pseudocode.html#func_MemAtomicFP_4>) uses local FPCR controls with AH clear, DN set and FZ combined with FIZ. The operation preserves FPCR, cumulative FPSR exceptions and NZCV, and suppresses floating-point exception traps. The decoder does not evaluate arithmetic, memory ordering, runtime access checks or faults.

The [optional cross-checks](tests/fpatomic_inventory.rs) compare LLVM MC 21.1.0 disassembly and reassembly of 204,800 words. Returning forms cover every Rs/Rt combination at X11 and SP. Stores cover every Rs/Rn combination. A separate 8,192-word matrix varies size, acquire, release, return selector, operation and Rt. It checks 2,600 assigned and 5,592 reserved words under three feature configurations. The [pinned LLVM listings](https://github.com/llvm/llvm-project/tree/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64/LSFE) supply 240 examples across ten files. For all checks put `llvm-mc` on PATH and set `VARCHA_LLVM_AARCH64` to `llvm/test/MC/AArch64` in the checkout.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test fpatomic --test fpatomic_inventory -- --include-ignored
```

## A64 exclusive, ordered and atomic transfers

These are 237 fixed-bit forms with 176 base mnemonics. The inventory follows the Loads and Stores diagrams in the [Arm A64 encoding index](https://www.scs.stanford.edu/~zyedidia/arm64/encodingindex.html), revision 2026-03. Generic A64 recognizes all these structures. Optional forms have `available = false` until enabled. The umbrella profile `a64-atomics` enables all five options. They are independent of FP and Advanced SIMD.

| Minimum option | Forms | Integer operations |
|---|---:|---|
| Baseline | 32 | LDXR, LDAXR, STXR, STLXR, LDAR and STLR in four sizes. LDXP, LDAXP, STXP and STLXP in two pair sizes |
| `LOR` | 8 | LDLAR and STLLR limited ordering region transfers |
| `LRCPC` | 4 | [LDAPR](https://www.scs.stanford.edu/~zyedidia/arm64/ldapr.html) without writeback |
| `LRCPC2` | 13 | [LDAPUR](https://www.scs.stanford.edu/~zyedidia/arm64/ldapur_gen.html), STLUR, LDAPURSB, LDAPURSH and LDAPURSW. Also enables LRCPC |
| `LSE` | 168 | [CAS](https://www.scs.stanford.edu/~zyedidia/arm64/cas.html), [CASP](https://www.scs.stanford.edu/~zyedidia/arm64/casp.html), SWP, LDADD, LDCLR, LDEOR, LDSET, LDSMAX, LDSMIN, LDUMAX and LDUMIN across the four ordering variants |
| `LSE128` | 12 | [SWPP](https://www.scs.stanford.edu/~zyedidia/arm64/swpp.html), LDCLRP and LDSETP across the four ordering variants. Also enables LSE |

With `asm`, `atomic::forms()` enumerates all 237 combinations in the table. Use `Form::from_code` to look one up by its canonical code. Each `Form::example()` returns an editable instruction with disjoint operands and a sufficient profile. The catalog order can change. Identify a form by its code or by its operation, encoded order, memory element width and count. The [catalog tests](tests/atomic_catalog.rs) check both keys, encoding, availability and disjoint operands.

Use `atomic::form(&i)` for the typed operation, order and size, and `atomic::info(&i)` for the element size and count, minimum option, conditional write and overlap checks. In C use `va_arm_atomic_query`. C++ and Python expose `arm_atomic_info`. All can inspect disabled instructions. The encoded order and effective order can differ. For example, [LDADDAL](https://www.scs.stanford.edu/~zyedidia/arm64/ldadd.html) writing XZR loses acquire but retains release. The STADD family of aliases requires the encoded acquire bit to be clear. Set `no_aliases` to print the underlying three-operand instruction.

Zero destinations retain the load ordering on LDAR, LDAXR, LDAXP, LDLAR, LDAPR and LDAPUR, including their byte, halfword and signed variants where applicable. This follows the [Arm ARM issue D24800 in 102105_M.a_03_en, pages 117–122](https://documentation-service.arm.com/static/69aac74fe79f9a1d642aa91f?token=#page=117) and the A64 instruction pseudocode for [LDAR](https://www.scs.stanford.edu/~zyedidia/arm64/ldar.html), [LDAXP](https://arm.jonpalmisc.com/latest_aarch64/ldaxp) and [LDAPUR](https://arm.jonpalmisc.com/latest_aarch64/ldapur_gen). For A64 [CAS](https://arm.jonpalmisc.com/latest_aarch64/cas), the comparison register Rs receives the old value. For [SWP](https://arm.jonpalmisc.com/latest_aarch64/swp) and arithmetic updates the destination is Rt. These single-register atomic updates still suppress acquire when that register is zero. Release is unaffected. The [ordering tests](tests/atomic.rs) check load and update families separately.

The explicit operand masks retain the zero-register slot, even when an alias hides it. In CAS and CASP the comparison registers and memory are both read and potentially written. On comparison failure the old value can be written back. An exclusive load establishes a reservation and an exclusive store tests it and writes W status. The memory width is per element, as for LDP and STP. CASP exposes both even-starting pairs, including each implied second register. LSE128 instead reads and replaces two separately selected X registers.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, LSE, atomic::{self, Form, Operation, Order, Size}, encode};
use varcha_core::{Memory, Operand::{Mem, Reg}};

let op = Form { operation: Operation::CompareSwap, order: Order::Release, size: Size::PairWord };
let address = Mem(Memory { base: varcha_arm::SP, width: 32, ..Memory::default() });
let i = atomic::assemble(A64.with_options(LSE), 0, op,
                         &[Reg(4), Reg(5), Reg(2), Reg(3), address]).unwrap();
let mut out = [0; 4];
encode(&i, 0x2000, &mut out).unwrap();
assert_eq!(out, [0xe2, 0xff, 0x24, 0x08]); // caspl w4, w5, w2, w3, [sp]
# }
```

The decoder preserves structurally recognizable [STXP overlaps](https://www.scs.stanford.edu/~zyedidia/arm64/stxp.html), [duplicate LDXP destinations](https://www.scs.stanford.edu/~zyedidia/arm64/ldxp.html), LSE128 duplicate registers and Should-Be-One violations as constrained and unavailable. `ATOMIC_SBO` marks a clear parenthesized bit in Rs or Rt2, following [Arm ARM C2.2.1](https://www.cs.princeton.edu/courses/archive/spr22/cos217/reading/ArmArchitectureReferenceManual.pdf#page=158). Replay preserves the original bytes. Checked encoding rejects these cases. To obtain canonical fixed bits, construct a new instruction from the form and legal operands. Odd CASP pair starts, CAS and CASP with a reserved Rt2 selector, and XZR in LSE128 have no supported decoding.

The [independent inventory](tests/atomic_inventory.rs) compares LLVM MC 21.1.0 disassembly and reassembly with Varcha. It checks four register settings per form and 160 additional discarded results, for 1,108 distinct words. Reassembling the underlying spelling for 64 store aliases brings the first assembly check to 1,172. A second check covers all 512 signed offsets on each of 13 unscaled forms. It compares all 6,656 valid words in both directions. The rejection check requires an LLVM invalid-encoding diagnostic on each of 744 reserved CAS or CASP selectors, 256 odd pair starts, 24 forbidden zero registers and 1,536 unallocated unscaled words. No case is skipped. [Fixed examples and edit tests](tests/atomic.rs) check operand effects, order, alias tokens, truncation and unchanged output on errors. These checks do not measure execution or prove memory ordering.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test atomic --test atomic_inventory -- --include-ignored --nocapture
```

See `load::Op` for LS64 and [LSUI](LSUI.md) for the unprivileged encodings. Runtime alignment, memory attributes, monitor state and pair atomicity are outside these static checks.

## Unprivileged transfers with LSUI

`ext::LSUI` enables 64 forms of unprivileged atomic updates, exclusives and pair transfers. Q pairs also require FP. Select a form with `lsui::Form::atomic` or `lsui::Form::pair`, or enumerate `lsui::forms()`. The [LSUI guide](LSUI.md) covers ordering, operand roles, preferred aliases, constraints and independent checks.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, SP, encode, ext, lsui::{Form, Operation, Order, Size, info}};
use varcha_core::{Memory, Operand::{Mem, Reg}};
let p = A64.with_extensions(ext::LSUI);
let form = Form::atomic(Operation::Add, Order::Release, Size::Word).unwrap();
let m = Mem(Memory { base: SP, width: 32, ..Memory::default() });
let i = form.assemble(p, 0, &[Reg(2), Reg(3), m]).unwrap();
assert_eq!(info(&i).unwrap().gpr_written, 1 << 3);
let mut out = [0; 4];
encode(&i, 0x400, &mut out).unwrap();
assert_eq!(out, [0xe3, 0x07, 0x62, 0x19]); // ldtaddl w2, w3, [sp]
# }
```

## Ordered transfers with LRCPC3 and LSCP

`ext::LRCPC3` enables the first 24 entries of `ordered::forms()` and the earlier LRCPC and LRCPC2 operations. The 24 new forms cover [LDIAPP](https://www.scs.stanford.edu/~zyedidia/arm64/ldiapp.html) and [STILP](https://www.scs.stanford.edu/~zyedidia/arm64/stilp.html), writeback on [LDAPR](https://www.scs.stanford.edu/~zyedidia/arm64/ldapr.html) and [STLR](https://www.scs.stanford.edu/~zyedidia/arm64/stlr.html), unscaled [LDAPUR](https://www.scs.stanford.edu/~zyedidia/arm64/ldapur_fpsimd.html) and [STLUR](https://www.scs.stanford.edu/~zyedidia/arm64/stlur_fpsimd.html) in the FP register bank, and [LDAP1](https://www.scs.stanford.edu/~zyedidia/arm64/ldap1_advsimd_sngl.html) and [STL1](https://www.scs.stanford.edu/~zyedidia/arm64/stl1_advsimd_sngl.html) for a single D lane. The unscaled displacement ranges from −256 through 255 bytes. Writeback advances after a load or decrements before a store by the whole transfer size.

`ext::LSCP` independently enables the 64-bit register pairs [LDAP](https://arm.jonpalmisc.com/latest_aarch64/ldap_gen), [LDAPP](https://arm.jonpalmisc.com/latest_aarch64/ldapp_gen) and [STLP](https://arm.jonpalmisc.com/latest_aarch64/stlp_gen). These have acquire, RCpc acquire and release ordering respectively. None writes back. Use `Form::extensions()` to select the required profile bit for an example.

The assigned names for [STSHH](https://arm.jonpalmisc.com/latest_aarch64/stshh), [SHUH](https://arm.jonpalmisc.com/latest_aarch64/shuh) and [STCPH](https://arm.jonpalmisc.com/latest_aarch64/stcph) follow the same policy as the other HINT selectors. The underlying instructions are legal even on processors that treat them as no-ops. Use `no_aliases` to see selectors 48 through 52.

`ordered::info` reports matching encoded and effective orders even when a load destination is WZR or XZR. Physical masks include writeback, SP, and the unchanged half of a vector on lane loads. The transfer requests tag checking on writeback or a non-SP base. Equal pair destinations and writeback overlaps with a data register remain visible with `available` clear. Assembly rejects them.

The [LDAP](https://arm.jonpalmisc.com/latest_aarch64/ldap_gen), [LDAPP](https://arm.jonpalmisc.com/latest_aarch64/ldapp_gen) and [LDIAPP](https://arm.jonpalmisc.com/latest_aarch64/ldiapp) operation pseudocode requests ordering unconditionally. LDAP uses the acquire descriptor. LDAPP and LDIAPP use the RCpc descriptor. Two discarded destinations still constitute a duplicate load destination, so the order describes the nominal request of a constrained form.

[Register tests](tests/ordered.rs) cover all 266,240 LRCPC3 and 98,304 LSCP register combinations including overlaps. The [LLVM comparison](tests/load_inventory.rs) matches the spelling of 39,936 samples with `+rcpc3`. LLVM accepts 630 constrained cases. All 39,306 other words must reassemble exactly through both typed construction and LLVM.

The [LLVM 23 tests](tests/arm23.rs) use `VARCHA_LLVM_ARM23` pointing to `llc`. They check all 98,304 LSCP readings including 2,048 constrained load overlaps, all five new hint spellings and their underlying HINT forms, and 11,160 SETGO encodings across 12 stages. See the [LLVM Armv9.7 memory tests](https://github.com/llvm/llvm-project/blob/db883809348f472bc5f16f29015581e4e2978af1/llvm/test/MC/AArch64/armv9.7a-memsys.s).

## A64 Read-Check-Write

`rcw::forms()` lists 64 forms for atomic updates of translation table entries. CAS, CLR, SET and SWP each have ordinary and soft-check (RCWS) variants, 64-bit and paired 128-bit accesses, and four encoded orderings. [Arm's RCWCAS](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85#page=714) and [RCWCASP](<https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_A64_xml_A_profile_2026-03_96-2026-03_rel/xhtml/rcwcasp.html>) describe the register and feature constraints. Select `ext::THE` in `Profile::extensions` and add `ext::D128` for pairs. A profile containing both recognizes both widths. At execution time `IsD128Enabled(PSTATE.EL)` must be false for singles and true for pairs. This dynamic state is outside the profile.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, encode, ext, rcw::{self, Form, Operation, Order}};

let profile = A64.with_extensions(ext::THE | ext::D128);
let form = Form { operation: Operation::CompareSwap, order: Order::AcqRel,
                  pair: true, soft: false };
let i = form.assemble(profile, 0, 30, 4, 31).unwrap();
assert_eq!(rcw::info(&i).unwrap().gpr_written, 1 << 30);
let mut out = [0; 4];
encode(&i, 0x2000, &mut out).unwrap();
assert_eq!(out, [0xe4, 0x0f, 0xfe, 0x19]); // rcwcaspal x30, xzr, x4, x5, [sp]
# }
```

`Form::assemble` takes the two data register numbers in assembly order followed by the base. For CASP pass the even starts of each pair. The explicit operand builder `rcw::assemble` takes all four data registers for CASP and two for every other form. Memory width is 64 per element. [Paired CLR](<https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_A64_xml_A_profile_2026-03_96-2026-03_rel/xhtml/rcwclrp.html>), SET and SWP read and replace two independently selected registers. XZR is reserved here. Equal registers are constrained unpredictable and remain inspectable with `available = false`. Checked assembly and encoding reject them. Missing features also preserve structural decoding.

`rcw::info` rechecks the current operands. It reports register masks (bit 31 for SP, no bit for XZR), element count, tag-check request, required extensions, possible conditional write and overlap. Discarding the scalar result in XZR suppresses acquire ordering. This result is the first data register for CAS and the second for CLR, SET and SWP. Release ordering is unaffected.

On normal completion [MemAtomicRCW](<https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_A64_xml_A_profile_2026-03_96-2026-03_rel/xhtml/shared_pseudocode.html#func_MemAtomicRCW_5>) sets NZCV to `1010` on a failed compare. Otherwise [RCWCheck](<https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_A64_xml_A_profile_2026-03_96-2026-03_rel/xhtml/shared_pseudocode.html#func_RCWCheck_4>) clears N and V, sets Z on hard-check failure and clears C on soft-check failure. A failed operation may still write back the prior value. The static effects distinguish constant flags from data-dependent outputs. Runtime masks, address translation, alignment, faults and tag-check outcomes are outside these tests.

The [LLVM comparison](tests/rcw_inventory.rs) uses all 1,024 encoded data-register combinations per form at both X11 and SP. LLVM MC 21.1.0 disassembles and reassembles 115,760 words, including 1,488 constrained overlaps that Varcha declines to emit. LLVM diagnoses the other 15,312 words as invalid. The same test compares 64 encodings with all four THE and D128 feature combinations. Another check uses the 128 positive RCW examples in [LLVM's Armv8.9-A THE listing](https://github.com/llvm/llvm-project/blob/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64/armv8.9a-the.s). Set `VARCHA_LLVM_AARCH64` to the checkout's `llvm/test/MC/AArch64` directory and put `llvm-mc` on PATH to include the optional comparisons.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test rcw --test rcw_inventory -- --include-ignored
```

## Crypto and checksums

These features are opt-in. The A64 selectors follow the [Advanced SIMD instruction index](https://www.scs.stanford.edu/~zyedidia/arm64/fpsimdindex.html), including [PMULL and PMULL2](https://www.scs.stanford.edu/~zyedidia/arm64/pmull_advsimd.html).

| Option | A64 |
|---|---|
| `AES` | AESE, AESD, AESMC, AESIMC |
| `PMULL` | PMULL and PMULL2 on 64-bit inputs |
| `SHA1` | SHA1C, SHA1M, SHA1P, SHA1H, SHA1SU0, SHA1SU1 |
| `SHA256` | SHA256H, SHA256H2, SHA256SU0, SHA256SU1 |
| `SHA512` | SHA512H, SHA512H2, SHA512SU0, SHA512SU1 |
| `SHA3` | EOR3, BCAX, RAX1, XAR |
| `SM3` | SM3SS1, SM3TT1A/B, SM3TT2A/B, SM3PARTW1/2 |
| `SM4` | SM4E, SM4EKEY |
| `CRC32` | CRC32 and CRC32C with B, H, W and X inputs |

`CRYPTO` combines AES, PMULL, SHA1 and SHA256. `CRYPTO_EXT` adds SHA512, SHA3, SM3 and SM4. CRC32 is a separate integer option, usable even with `NO_FP`. The polynomial byte multiply remains part of base A64 SIMD. Recognized A64 vector crypto and [CRC32 operations](A64-PROFILES.md#crc32-correction) retain their operands and effects with `available = false` if the required option is missing. Checked assembly and encoding then return `Error::Profile`. Use `crypto::operation` to identify a decoded selector and `crypto::assemble` to construct it.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, AES, FpView, crypto, encode, simd};
let a = simd::reg(FpView::V16B, 0).unwrap();
let b = simd::reg(FpView::V16B, 1).unwrap();
let i = crypto::assemble(A64.with_options(AES), 0, crypto::AESE, &[a,b]).unwrap();
let e = simd::effects(&i).unwrap();
assert_eq!((e.vector_read, e.vector_written), (3, 1));
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [0x20, 0x48, 0x28, 0x4e]);
# }
```

## System operations

`system::forms()` enumerates 36 A64 form IDs. Each has a checked constructor and a sample with its required profile. The profile keeps `arm::ext` bits in `extensions`. `WFXT` enables [WFET](https://www.scs.stanford.edu/~zyedidia/arm64/wfet.html) and [WFIT](https://www.scs.stanford.edu/~zyedidia/arm64/wfit.html). `SB` enables the [speculation barrier](https://www.scs.stanford.edu/~zyedidia/arm64/sb.html). `XS` enables the four [DSB nXS](https://www.scs.stanford.edu/~zyedidia/arm64/dsb.html) options 2, 6, 10 and 14.

`SYSREG128` enables [MRRS](https://www.scs.stanford.edu/~zyedidia/arm64/mrrs.html) and [MSRR](https://www.scs.stanford.edu/~zyedidia/arm64/msrr.html). The register pair starts at an even register and includes its successor. `SYSINSTR128` enables [SYSP](https://www.scs.stanford.edu/~zyedidia/arm64/sysp.html), with an additional XZR, XZR case that prints without either register. The selector operands are op1, the packed CRn and CRm index, and op2. These checks cover encoding shape. Register existence and privilege checks require separate runtime information.

`ext::S1POE2` enables TCHANGEF and TCHANGEB with a destination X register and either an X register or a seven-bit immediate. `ext::TEV` enables TENTER with a seven-bit immediate and TEXIT. All six forms have a final immediate for the optional NB hint. Supply 0 to omit it or 1 to print `nb`. Use `Form::nb_index` to locate that operand. Nonzero should-be-zero fields set `SYSTEM_SBZ` and clear availability. The model describes explicit GPR effects and exception entry or return flow. Runtime TIndex permissions, PSTATE and implicit register transfers remain outside the check. The [TIndex tests](tests/system64.rs) and [LLVM 23 comparison](tests/arm23.rs) check 20,738 canonical words and 186 malformed samples against the Arm diagrams and [LLVM TEV](https://github.com/llvm/llvm-project/blob/db883809348f472bc5f16f29015581e4e2978af1/llvm/test/MC/AArch64/arm-tev.s) and [POE2](https://github.com/llvm/llvm-project/blob/db883809348f472bc5f16f29015581e4e2978af1/llvm/test/MC/AArch64/arm-poe2.s) spellings.

See [Should-Be fields](A64-PROFILES.md#should-be-fields) for SB with a nonzero CRm (`SYSTEM_SBZ`), SMULH or UMULH with Ra other than 31 (`INTEGER_SBO`), and FCMP or FCMPE against zero with nonzero Rm (`FP_SBZ`). These instructions remain readable and replayable with availability cleared. Fresh assembly uses the canonical fields.

For [MSR immediate](https://www.scs.stanford.edu/~zyedidia/arm64/msr_imm.html), `Form::field` identifies the first operand and `Form::field_name` gives its name. UAO, PAN, SSBS and DIT use their respective extension bits. ALLINT and PM require NMI and EBEP respectively and accept values 0 or 1. Other fields preserve all four CRm bits. TCO requires MTE or MTE2 in `options`. Streaming-state and flag operations have separate catalogs. The [PSTATE matrix](A64-PROFILES.md#pstate-selectors) covers all 1,024 selectors. CFINV, XAFLAG and AXFLAG with nonzero CRm keep the same form code and nominal NZCV effects, set `SYSTEM_SBZ` and clear availability. The other 838 selectors have no PSTATE field and are UNDEFINED. They decode as `system::UNALLOCATED_PSTATE` with operands op1, CRm, op2 and XZR, `Flow::Trap` and availability clear, and print as `msr s0_<op1>_c4_c<CRm>_<op2>, xzr`. Checked encoding returns `Error::Invalid`. The [system tests](tests/system64.rs) reassemble 4,809 words with LLVM MC 21.1.0, including 4,352 SYSP encodings across all CRn and CRm combinations for fixed op1 and op2.

A64 supports CLREX, DMB, DSB and ISB. `system::barrier` builds a memory or synchronization barrier with a four-bit architectural option. A64 also supports HINT, DCPS1–3, ERET, DRPS, MRS, MSR including immediate SPSel and DAIFSet/Clr, SYS, SYSL and SYSP. See the [direction-sensitive register inventory](SYSTEM_REGISTERS.md) for all 1,511 assigned register selectors. Use `system::operations()` for [444 named selectors](SYSTEM_OPS.md). The numeric forms retain the remaining fields. The [other A64 aliases](A64-ALIASES.md) have independent examples.

The [MRS encoding](https://www.scs.stanford.edu/~zyedidia/arm64/mrs.html) places the 16-bit system register specifier in bits 20–5. MRS and MSR use that value directly as the register ID, in the range 0x8000–0xffff. `system::Register::new` packs op0, op1, CRn, CRm and op2. Use `system::Register::from_id`, `fields` and `name` to inspect it. `system::transfer` builds either direction of a register transfer. Access to NZCV is reflected in the flag masks. Unallocated system fields retain their generic spelling. Hardware availability, privilege, cache and TLB state, special behavior of extension-defined hints and the complete named register catalog are outside this model.

## Apple A64 vendor profile

`APPLE_M1_MAX` is A64 with `APPLE_M1_SYS` (bit 24) and `APPLE_AMX` (bit 25). The shared preset name is `apple-m1-max`. Both options are A64-only. This preset selects a vendor vocabulary and matrix instruction set. Standard Arm extensions remain individually selectable. It makes no prediction about other Apple chips, privilege, operating system support or the AMX enable state.

For standard compiler output, select [`apple-m1-llvm`](A64-PROFILES.md#apple-m1-compiler-profile). It tracks LLVM 23.1.5's Apple M1 A64 features and leaves both vendor options clear. In Rust, use `APPLE_M1_LLVM.with_options(APPLE_M1_LLVM.options | APPLE_M1_MAX.options)` to combine both sets.

### Register names

`APPLE_M1_SYS` selects 55 aliases for implementation-defined MRS and MSR selectors. It changes no operand IDs, access masks or encoding bits. For example, `00 f0 39 d5` prints as `mrs x0, pmcr0_el1`. Generic A64 or formatting with `no_aliases` yields `mrs x0, s3_1_c15_c0_0`. Use `system::Register::name_for(profile, read)` and `system::Register::from_name(profile, read, name)` to resolve names in either direction under the selected profile. `apple::register(alias)` provides a case-insensitive lookup independent of direction. `apple::M1_REGISTERS` lists 47 selectors with both MRS and MSR aliases. `apple::M1_MRS_REGISTERS` lists eight with only MRS aliases.

| Selectors | Evidence |
|---|---|
| 19 performance counters, control, status and event registers | [Apple XNU counter accesses](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/monotonic_arm64.c), [XNU event selection](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/kpc.c) and [Linux M1 PMU names](https://github.com/torvalds/linux/blob/v6.18/arch/arm64/include/asm/apple_m1_pmu.h). PMC8 and PMC9 use CRm 9 and 10. |
| 4 interrupt request, status and control registers | [XNU IPIs](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/machine_routines.c) and the [Linux Apple interrupt driver](https://github.com/torvalds/linux/blob/v6.18/drivers/irqchip/irq-apple-aic.c#L166-L188) |
| 17 HID and EHID selectors, 2 AMX selectors, SIQ_CFG_EL1, ACC_CFG and CYC_OVRD | [Asahi m1n1 definitions](https://github.com/AsahiLinux/m1n1/blob/main/src/cpu_regs.h) used in [T6001 initialization](https://github.com/AsahiLinux/m1n1/blob/main/src/chickens.c), including the union of [Firestorm](https://github.com/AsahiLinux/m1n1/blob/main/src/chickens/firestorm.c) and [Icestorm](https://github.com/AsahiLinux/m1n1/blob/main/src/chickens/icestorm.c) paths |
| 9 core and cache error selectors, ACC_OVRD | [XNU xnu-7195.81.3 register encodings](https://github.com/apple-oss-distributions/xnu/blob/e890dd3c5b68b2b8f7c726c8812e74cc347cb0ba/pexpert/pexpert/arm64/apple_arm64_regs.h#L188-L248) and [m1n1 register encodings](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/cpu_regs.h#L502-L544). Direction and CPU scope are detailed below. |

#### M1 Max error and sleep register names

The [m1n1 CPU table](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/chickens.c#L136-L141) maps both T6001 Firestorm and T6001 Icestorm to [the M1 feature set](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/chickens.c#L69-L80). Varcha offers the union of their names. A register name identifies a selector and direction. It does not imply access permission on the running core.

| Name | Supported spelling | Source |
|---|---|---|
| `lsu_err_sts`, `fed_err_sts`, `mmu_err_sts` and their `e_` variants | MRS | [XNU error reporting](https://github.com/apple-oss-distributions/xnu/blob/e890dd3c5b68b2b8f7c726c8812e74cc347cb0ba/osfmk/arm64/sleh.c#L367-L381) and [m1n1 exception handling](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/exception.c#L227-L245) select the plain names on performance cores (Firestorm) and the `e_` names on efficiency cores (Icestorm). The MMU path uses the M1 fast IPI feature. |
| `l2c_err_adr`, `l2c_err_inf` | MRS | The same two exception handlers read both selectors on either core type. |
| `l2c_err_sts` | MRS and MSR | Both handlers read the status. The [m1n1 status write](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/exception.c#L227-L233) is conditional on the Apple system registers being unlocked, which its M1 feature set specifies. |
| `acc_ovrd` | MRS and MSR | [XNU deep sleep](https://github.com/apple-oss-distributions/xnu/blob/e890dd3c5b68b2b8f7c726c8812e74cc347cb0ba/osfmk/arm64/machine_routines_asm.s#L750-L766) and the [m1n1 global sleep path](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/utils.c#L249-L258) both use it in both directions. The [m1n1 reg_mask helper](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/utils.h#L284-L294) reads then writes. |

For example, `mrs x3, e_fed_err_sts` has the generic spelling `mrs x3, s3_4_c15_c0_2`. The reverse transfer prints `msr s3_4_c15_c0_2, x3` even under `APPLE_M1_MAX`. A checked MSR name lookup for `e_fed_err_sts` returns `Error::Operand`. Encoding the numeric selector is still supported. This distinction reflects available evidence and makes no assertion that a write must fault.

The [LSU_ERR_CTL use](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/chickens/hurricane_zephyr.c#L21) is for another CPU family. The [AGTCNTRDIR setup](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/chickens.c#L260-L265) requires a counter redirection feature absent from the M1 feature set. These selectors stay numeric here.

### Apple matrix coprocessor

The [Arm reserved encoding table](https://support.arm.com/documentation/ddi0602/2022-09/Index-by-Encoding/Reserved) leaves the AMX range unallocated. Generic A64 retains the known structures with `available = false`. Use `APPLE_AMX` to enable checked construction and encoding. The matrix banks are independent of Advanced SIMD, so `NO_FP` and `NO_ASIMD` do not disable AMX.

The instruction layout follows [Pete Cawley's M1 Max observations](https://github.com/corsix/amx/blob/main/README.md), the [AMX opcode assignments](https://github.com/corsix/amx/blob/main/aarch64.md) and [Dougall Johnson's public findings](https://gist.github.com/dougallj/7a75a3be1ec69ca550e7c36dc75e0d6f). These are empirical sources. Varcha uses lower-case names prefixed with `amx`.

* The 22 register forms cover LDX, LDY, STX, STY, LDZ, STZ, LDZI, STZI, EXTRX, EXTRY, FMA64, FMS64, FMA32, FMS32, MAC16, FMA16, FMS16, VECINT, VECFP, MATINT, MATFP and GENLUT. Each reads one packed X-register descriptor. Register 31 means XZR. The descriptor can select further modes, including horizontal and vertical extraction.
* Selector 17 has two [nullary forms](https://github.com/corsix/amx/blob/main/setclr.md). SET initializes the three banks and CLR invalidates them. No padding or surrounding instructions are synthesized.
* `apple::operation(&i)` identifies a form regardless of availability. Its `effects()` describes possible [matrix bank and memory dependencies](https://github.com/corsix/amx/blob/main/Instructions.md). A partial write does not by itself imply an input read. The common instruction effects retain the explicit descriptor operand. Register indices, arithmetic masks and memory addresses inside the descriptor are runtime values.
* `apple::transfer(&i, xt_value)` resolves the eight [memory forms](https://github.com/corsix/amx/blob/main/ldst.md) from a supplied value without accessing memory. XZR always supplies zero. An M1 transfer spans 64 bytes or an adjacent pair of 128 bytes total. The latter requires 128-byte alignment in hardware. The helper preserves the encoded address even when misaligned. LDZI and STZI select one half of a Z pair and always transfer 64 bytes. Later-chip multiple-load modes are outside this model.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{APPLE_M1_MAX, apple::{self, AmxOp}, encode, system};
let p = APPLE_M1_MAX;
let sys = apple::register("pmcr0_el1").unwrap();
let read = system::transfer(p, 0, true, sys, 0).unwrap();
let load = apple::assemble(p, 4, AmxOp::Ldx, Some(3)).unwrap();
let mut out = [0; 4];
encode(&read, 0, &mut out).unwrap();
assert_eq!(out, [0, 0xf0, 0x39, 0xd5]);
let t = apple::transfer(&load, 0x4700_0000_0000_4080).unwrap();
assert_eq!((t.address, t.bytes, t.first, t.second), (0x4080, 128, 7, Some(0)));
# }
```

In C the profile-aware query is `va_arm_system_register_for`. Use `va_arm_amx_effects` and `va_arm_amx_transfer` for instruction details. C++ exposes the same names without the `va_` prefix. Python accepts `profile=` in `ArmSystemRegister.from_id` and `from_fields`. Instructions expose `arm_amx_effects()` and `arm_amx_transfer(xt_value)`.

The [Apple tests](tests/apple.rs) examine all 1,024 words in the candidate block. The 706 recognized words comprise 22 selectors times 32 X-register indices plus SET and CLR. All 706 reconstruct exactly. The other 318 remain unsupported. The [optional LLVM check](tests/extension_inventory.rs) matched 110 MRS and MSR encodings against LLVM MC 21.1.0 targeting `apple-m1` using independent generic selector spellings. The direction checks cover 102 named transfers and eight numeric MSR spellings. LLVM verifies fields in both directions. It does not validate alias names, AMX semantics or hardware access permissions. No tests execute the target instructions.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test apple
cargo test -p varcha-arm --features asm,format,info,relocate --test extension_inventory -- --ignored llvm_apple --nocapture
```

## A64 scalable vectors

Select `SVE` for the base subset or `SVE2` (option bit 31) for both subsets. Either conflicts with `NO_FP` and `NO_ASIMD`. The implementation follows the [Arm A64 encoding index](https://finkmartin.com/aarch64/encodingindex.html) and its [SVE instruction descriptions](https://finkmartin.com/aarch64/sveindex.html). Profiles express the instruction set only. No CPU, execution state or runtime vector length is inferred.

Earlier builds returned `Unsupported` for the 24 immediate LD2/3/4 and ST2/3/4 forms when SVE was disabled. The decoder now recognizes those and the other supported SVE structures as `available = false` on a profile lacking their feature. This preserves boundaries, operands, source bytes, printing and metadata for offline inspection. Checked construction and encoding reject disabled forms with `Error::Profile`. Decode again with the required option before editing. Unimplemented or reserved selectors still fail to decode.

| Minimum option | Included families |
|---|---|
| `SVE` | Predicate creation and testing, predicate boolean operations and breaks, WHILELT/LE/LO/LS, integer comparisons, FFR access, INDEX, ADDVL, ADDPL, RDVL, element counts and increments |
| `SVE` | Predicated and unpredicated integer operations, shifts, multiply and accumulate, reductions, SDOT/UDOT, ZIP/UZP/TRN, REV, SEL, COMPACT, LAST and conditional LAST, selected copies, unpack and insertion |
| `SVE` | Contiguous LD1/ST1 including extending loads and narrowing stores, LDNT1/STNT1 and interleaved LD2–4/ST2–4 with scalar-register or immediate index. LDFF1, LDNF1 and whole Z/P LDR/STR |
| `SVE` | Gather LD1 and LDFF1, scatter ST1. Scalar base plus vector offsets, or vector bases plus a byte displacement |
| `SVE2` | Non-temporal gather LDNT1 and scatter STNT1 with vector bases plus a 64-bit scalar offset |
| `SVE2` | Additional WHILE conditions, MATCH/NMATCH, histogram operations, widening and narrowing arithmetic, saturating and rounding shifts, carry operations, complex integer multiply-accumulate, CDOT, pairwise and halving operations, EOR3, BCAX, XAR and bit selection |
| `SVE` | H/S/D floating-point arithmetic, fused multiply-add, conversion, rounding, reciprocal and square root, comparisons, reductions, complex arithmetic, indexed elements, FEXPA, FTSSEL, FTSMUL, FTMAD, FCPY and FDUP |
| `SVE2` | Floating-point pairwise arithmetic, FCVTLT, FCVTNT, FCVTX, FCVTXNT, FLOGB and widening FMLALB/T and FMLSLB/T |
| `SVE` and `BF16` | BFCVT, [BFCVTNT](https://www.scs.stanford.edu/~zyedidia/arm64/bfcvtnt_z_p_z.html), BFDOT, BFMLALB/T and BFMMLA |
| `SVE` and `F32MM` or `F64MM` | Non-widening [FMMLA](https://www.scs.stanford.edu/~zyedidia/arm64/fmmla_z_zzz.html) with the matching single- or double-precision option |

`Info::options` and `Info::extensions` give the minimum primary option and extension masks. SVE2 satisfies SVE for every form. Set `SVE2` and `ext::SVE2P1` for SVE2.1. SVE2.3 includes SVE2.2, which includes SVE2.1. The revision bits alone do not enable SVE2. Where Arm permits an alternative SME path, `streaming_options` and `streaming_extensions` give its masks. For example, single-predicate WHILEGE accepts SVE2 or SME. The [base SVE feature comparison](SVE-SHARING.md) checks 1,004 instruction records on five profiles. A zero `streaming_options` means no alternative gate. These masks do not model execution controls or the current streaming mode. [FEXPA](SVE-SHARING.md#streaming-fexpa) accepts SME2 with `ext::SSVE_FEXPA` as an alternative to SVE. The two matrix options occupy bits 32 and 33. Each requires explicit SVE or SVE2. BF16 alone remains valid for Advanced SIMD. The scalable H arithmetic and complex forms follow their SVE gates independently of the Advanced SIMD FP16 and FCMA switches.

Use [`sve::info`](src/sve.rs) for scalable instruction effects, including scalar reductions. Register IDs are 96–127 for Z and 128–143 for P. Some governing fields accept only P0–P7. The per-operand element widths describe views of the same register bank. Zero denotes an unsuffixed or non-vector operand. `Policy` distinguishes merge, zero, explicit selection and filtering. The masks include tied reads, partial writes, wrapping lists, address bases and indices. Scalar FP views map to the corresponding backing Z register. GPR bit 31 denotes SP. Predicate flag updates write N, Z and C and clear V as in [PTEST](https://www.scs.stanford.edu/~zyedidia/arm64/ptest_p_p.html).

All forms carry `SCALABLE`. Destructive arithmetic retains both explicit copies of a tied register and rejects mismatched edits. Immediate-pattern fields use the raw 5-bit pattern, including 31 for ALL. Counts retain their multiplier from 1 through 16. Integer arithmetic, CPY and DUP immediate operands retain the unshifted field, with `Info::immediate_shift` of 0 or 8. Immediate shifts of vector data carry the actual bit count and complex rotations use degrees.

Floating-point immediates store the exact IEEE-754 element bits. Construct them with `sve::fp_constant` and recover the value with `fp_immediate`. The chosen form checks its allowed constants. [FCPY](https://www.scs.stanford.edu/~zyedidia/arm64/fcpy_z_p_i.html) and [FDUP](https://www.scs.stanford.edu/~zyedidia/arm64/fdup_z_i.html) each accept the 256 expanded floating-point constants. FMOV of positive zero uses integer CPY or DUP, preserving the signed zero-valued integer operand. Floating-point comparisons write a predicate and leave NZCV unchanged. The effects model omits FPCR controls, FPSR exceptions and runtime rounding.

Indexed forms carry the vector and its lane number in separate operands. The index selects an element or pair within each 128-bit segment. [Indexed FCMLA](https://www.scs.stanford.edu/~zyedidia/arm64/fcmla_z_zzzi.html) uses a complex pair index. For FCADD and FCMLA the fifth operand holds the rotation in degrees. It has no lane width, so `Info::element_bits` remains a four-entry array.

For register-index transfers, `INDEXED` is set and `Memory.scale` is the index multiplier in bytes. For VL-scaled immediate transfers, `Memory.displacement` retains the printed `mul vl` multiplier. `Memory.width` holds the in-memory element size in bits or zero for whole-register transfers. `Info::byte_offset(vl_bits, displacement)` resolves a `mul vl` displacement, accounting for extending loads, narrowing stores, register groups and predicate lengths. For example, [LD1W](https://finkmartin.com/aarch64/ld1w_z_p_bi.html) into D lanes with VL of 512 bits transfers at most 32 bytes per register. A multiplier of -2 therefore means -64 bytes. VL must be a multiple of 128 in the range 128–2048 bits.

`Info::transfer_bytes(vl_bits)` sums the data bytes for all lanes before predication and faults. For contiguous data transfers it equals the maximum span returned by `Info::footprint(vl_bits)`. Gather and scatter lanes may overlap or be far apart, so their footprint returns `None`. Transfer size counts repeated addresses separately and excludes gaps. For example, a 512-bit vector of eight D lanes gathering halfwords from eight addresses has a maximum transfer size of 16 bytes.

| `sve::Address` | Memory operand and interpretation |
|---|---|
| `VectorOffset` | [Scalar base plus vector](https://www.scs.stanford.edu/~zyedidia/arm64/ld1w_z_p_bz.html). Base is Xn or SP. Index is Zm. Apply `Info::extend` to the low 32 bits of each lane for UXTW or SXTW. A full 64-bit offset uses `Extend::None`. Then multiply by `Memory.scale` |
| `VectorBase` | [Vector plus immediate](https://www.scs.stanford.edu/~zyedidia/arm64/ld1w_z_p_ai.html). Base is Zn. Displacement is in bytes, from zero to 31 times the memory element size in multiples of that size |
| `VectorScalar` | [Vector plus scalar](https://www.scs.stanford.edu/~zyedidia/arm64/stnt1w_z_p_ar.html). Base is Zn. Index is Xm or XZR with scale 1. XZR remains explicit in the operand even when omitted in text |

`Info::address_bits` describes the Z address lane width. Vector bases in S lanes are zero-extended. A D-lane index with UXTW or SXTW only uses its low word. `signed_load` describes extension of the loaded data independently of index extension. `non_temporal` records the hint on both contiguous and vector-address transfers. Effects include Z and X address registers. A [first-fault gather](https://www.scs.stanford.edu/~zyedidia/arm64/ldff1sh_z_p_bz.html) can signal a fault on the first active lane. Later suppressed accesses can affect FFR and preserve old destination data.

[LDFF1](https://finkmartin.com/aarch64/ldff1w_z_p_br.html) and [LDNF1](https://finkmartin.com/aarch64/ldnf1b_z_p_bi.html) can retain destination data after a suppressed access. Their effects conservatively include the old Z register and both read and write access to FFR. The query makes no prediction of active lanes, exceptions or fault order.

```rust
# #[cfg(feature="asm")]
# fn example() -> varcha_core::Result<()> {
use varcha_arm::{A64, SVE2, sve::{self, Element}};
let profile = A64.with_options(SVE2);
let add = sve::assemble(profile, 0, Element::S.add_merge(),
    &[sve::z(7)?, sve::p(5)?, sve::z(7)?, sve::z(10)?])?;
assert_eq!(sve::info(&add).unwrap().predicate_read, 1 << 5);
let mut out = [0; 4];
varcha_arm::encode(&add, 4, &mut out)?;
assert_eq!(out, [0x47, 0x15, 0x80, 0x04]);
# Ok(())
# }
```

`Element` supplies constructors for common loop operations and floating-point forms, including `Element::S.fcvt_from(Element::D)` and `Element::H.fcmla_indexed()`. Select the destination or source lane width for `Element::gather` or `Element::scatter`, then pass the memory width and `sve::VectorAddress` mode. Gather additionally checks the signed-load and first-fault selections. [Typed tests](tests/sve_gather.rs) cover all 185 address arrangements, including 64 first-fault loads among 140 gathers and 45 scatter stores.

`sve::Op::of` and `sve::Op::from_code` cover the supported subset with checked assembly. Standalone instructions in this subset have no PC-relative operands.

### SVE integer multiply, widening and narrowing

[`sve::intx`](src/sve/intx.rs) covers nine groups from the A64 `sve` section of Arm AARCHMRS 2026-03. Each of the 206 `Instructions.json` records in the table has a decoded witness. The catalog contains 441 form identities with 130 distinct mnemonics. The 102 additional records account for 124 identities. Other encoding groups such as predicated integer arithmetic, quadword permutations and LUT instructions are outside this count.

| AARCHMRS group | Records | Identities | Added identities |
|---|---:|---:|---:|
| `sve_intx_by_indexed_elem` | 71 | 71 | 71 |
| `sve_intx_muladd_unpred` | 24 | 67 | 3 |
| `sve_intx_dot2` and `sve_intx_dot2_by_indexed_elem` | 4 | 4 | 4 |
| `sve_abal` | 2 | 6 | 6 |
| `sve_intx_cons_widening` | 30 | 84 | 2 |
| `sve_intx_constructive` | 15 | 44 | 15 |
| `sve_intx_acc` | 18 | 60 | 8 |
| `sve_intx_narrowing` | 42 | 105 | 15 |

Use `intx::forms()` to enumerate the arrangements or `Integer::named` to choose a mnemonic, destination width, first input width and indexed status. For example, SDOT into S lanes accepts four bytes or two halfwords per dot product. `Integer::example` returns a template with the minimum primary profile. `Integer::build` accepts register numbers and checked optional arguments. At the operand level, `sve::assemble` with `Integer::op` accepts the same sequence returned by decode.

```rust
# #[cfg(feature="asm")]
# fn example() -> varcha_core::Result<()> {
use varcha_arm::{A64, SVE2, sve::{self, intx::{Arguments, Integer}}};
let mul = Integer::named("smullb", 64, 32, true).unwrap();
let args = Arguments { zd: 0, zn: 1, zm: Some(15), index: Some(3), ..Default::default() };
let i = mul.build(A64.with_options(SVE2), 0, args)?;
let mut out = [0; 4];
varcha_arm::encode(&i, 8, &mut out)?;
assert_eq!(out, [0x20, 0xc8, 0xff, 0x44]);
assert_eq!(sve::info(&i).unwrap().vector_read, 0x8002);
# Ok(())
# }
```

Indices count elements, complex pairs or dot-product groups within each 128-bit segment. In the example the lane uses bits 20 and 11. Zm is restricted to Z0–Z15. Most H and S arrangements use Z0–Z7. Decode supplies the bracketed index separately after Zm. Complex indexed operations add a fifth operand for rotation in degrees. CADD and SQCADD take 90 or 270 degrees, with the destination repeated as their first input. The assembler checks this tie. For [SQCVTN](https://www.scs.stanford.edu/~zyedidia/arm64/sqcvtn_z_mz2.html) and related pair forms the operand sequence is Zd, even Zn, fixed count 2 and a shift when present. Both Zn and Zn+1 contribute to `vector_read`. [SQRSHRN](https://www.scs.stanford.edu/~zyedidia/arm64/sqrshrn_z_mz2.html) and the other paired right shifts accept 1 through the destination width in bits.

The profile gates follow `Instructions.json` and `Features.json`. Ordinary SVE and SVE2 forms in these groups also accept SME. The exceptions and extra requirements are as follows.

| Forms | Primary profile | Streaming alternative |
|---|---|---|
| Two-way SDOT/UDOT into S, paired rounding shifts into H and paired conversions into H | SVE2 with SVE2P1 | SME2 |
| Two-way SDOT/UDOT into H, SABAL/UABAL, paired rounding shifts into B and paired non-rounding shifts | SVE2 with SVE2P3 | SME2 with SME2P3 |
| USDOT and indexed SUDOT | SVE with I8MM | SME with I8MM |
| SMMLA, USMMLA and UMMLA | SVE with I8MM | None modeled |
| [128-bit PMULLB/T](https://www.scs.stanford.edu/~zyedidia/arm64/pmullb_z_zz.html) | SVE2 with SVE_PMULL128 | SME2 with SSVE_AES and SVE_PMULL128 |
| [BDEP](https://www.scs.stanford.edu/~zyedidia/arm64/bdep_z_zz.html), BEXT and BGRP | SVE2 with SVE_BITPERM | SME2 with SSVE_BITPERM |

SVE_PMULL128 implies SVE_AES. SSVE_AES and SSVE_BITPERM imply SME2P1 when SME2 is selected. With SVE2, SSVE_BITPERM also enables SVE_BITPERM. The scalable PMULL requirement is separate from the Advanced SIMD PMULL flag. The alternatives describe instruction availability. They do not model execution controls, FA64, runtime streaming mode or vector length.

[Independent comparisons](tests/sve_intx_inventory.rs) check every setting of bits 23–10 in the selected regions with five settings of bits 9–0. Among 125,440 words LLVM MC 21.1.0 matched 73,043 disassemblies and 50,189 rejections. An additional 2,208 SVE2.3 words decode as unavailable on that profile. LLVM 23.1.5 reassembled all of them. Twelve profile configurations also matched 5,292 availability decisions across the catalog. LLVM 21 models polynomial multiplication and AES together, so [direct tests](tests/sve_intx.rs) check the separate gates. Independent assembly sources span the 105 earlier additions with 1,266 instructions on LLVM 21, and all 124 additions with 2,826 instructions on LLVM 23. Each input also checks preferred and alias-free reassembly. No instructions are executed.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test sve_intx
cargo test -p varcha-arm --features asm,format,info,relocate --test sve_intx_inventory -- --ignored llvm_sve_intx
# Set VARCHA_LLVM_ARM23 to the LLVM 23 llc executable for this check.
cargo test -p varcha-arm --features asm,format,info,relocate --test sve_intx_inventory -- --ignored llvm_arm23_sve_intx
```

### Predicated integer arithmetic

[`sve::predicated::forms()`](SVE-PREDICATED.md) enumerates 309 arrangements. Select by mnemonic, data width and operand shape. The shape distinguishes equal-width and wide shift vectors, immediates, multiply operations and independent sources.

### Predicated unary instructions

`sve::unary::forms()` enumerates 301 arrangements. Choose a mnemonic, destination width, source width and inactive-lane policy with `Unary::select`. Merging reads the old destination, zeroing overwrites it and COMPACT and EXPAND use a filter. The [unary register tests](tests/sve_unary.rs) exercise every arrangement. The [LLVM 21 comparison](tests/sve_inventory/unary.rs) checks 756 words each with SVE, SME, SVE2.1, SVE2.2 and SME2.2. The [LLVM 23 assembly check](tests/arm23.rs) covers four operand sets for each of the 301 arrangements.

```rust
# #[cfg(feature="asm")]
# fn demo() -> varcha_core::Result<()> {
use varcha_arm::{A64, SVE2, ext, sve::{Policy, unary::Unary}};
let p = A64.with_options(SVE2).with_extensions(ext::SVE2P2);
let op = Unary::select("fcvt", 16, 64, Policy::Zero).unwrap();
let i = op.assemble(p, 0, 3, 2, 30)?;
assert_eq!(i.mnemonic, "fcvt");
# Ok(())
# }
```

### SVE table lookup, cryptographic transforms and arithmetic

`sve::extra::forms()` includes 24 table and cryptographic identities plus 120 arrangements for quad reductions, pointer operations, predicate counts, comparisons and pairwise arithmetic. An `Op` supplies an editable `example()` with the primary profile. For [CTERMEQ](https://arm.jonpalmisc.com/latest_aarch64/ctermeq_rr) and CTERMNE the input flag is C, and the output flags are N and V. Signed saturating count forms with a W input require the same register number for the X result.

The group operand of [indexed AESE](https://arm.jonpalmisc.com/latest_aarch64/aese_mz_zzi) gives the first register. Repeat it as the tied source. A pair starts on an even number and a group of four on a multiple of four. The Q segment index is a separate immediate in 0 through 3. Short vectors can ignore its high bits during execution. Assembly preserves the selected bits. LUT table pairs can start anywhere, including Z31. The access masks include the whole group.

| Family | Primary requirements | Streaming alternative |
|---|---|---|
| AESMC, AESIMC and single-register AESE and AESD | SVE2 and SVE_AES | SME2, SVE_AES and SSVE_AES |
| Multi-register AES, PMULL and PMLAL | SVE2 and SVE_AES2 | SME2, SVE_AES2 and SSVE_AES |
| SM4E and SM4EKEY | SVE2 and SVE_SM4 | None modeled |
| RAX1 | SVE2 and SVE_SHA3 | SME2.1 and SVE_SHA3 |
| LUTI2 and LUTI4 | SVE2 and LUT | SME2 and LUT |
| LUTI6 byte | SVE2.3 | None modeled |
| LUTI6 halfword | SVE2.3 | SME2.3 |

SVE_AES2 implies SVE_PMULL128 and SVE_AES. Feature masks address the instruction, independently of the current vector length. Compare `sve::Info::minimum_vl` to the effective length in bits. The [single-register halfword LUTI4](https://arm.jonpalmisc.com/latest_aarch64/luti4_z_zz) and [byte LUTI6](https://arm.jonpalmisc.com/latest_aarch64/luti6_z_zzz) need at least 256 bits. [Halfword LUTI6](https://arm.jonpalmisc.com/latest_aarch64/luti6_z_z2zz) needs at least 512. The assembler cannot predict the runtime VL.

The [selector comparison](tests/sve_extra_inventory.rs) checks 19,200 words with LLVM 21.1.0 and reassembles all 9,320 recognized forms of those words with LLVM 23.1.5. [Arithmetic assembly](tests/arm23.rs) covers 480 more samples. [Local tests](tests/sve_extra.rs) check register masks, disabled forms, tied operands, segment ranges and length thresholds.

### SVE permutations and logical immediates

[`sve::perm::forms()`](SVE-PERM.md) enumerates 90 arrangements, including constructive EXT and SPLICE, indexed DUP, vector ADR, packed predicates and logical masks. Use `Perm::select` with the base mnemonic, element width and operand shape. The guide covers explicit list counts, wrapping sources, tied operands, MOV aliases and the 256-bit VL requirement for ZIP, UZP and TRN on quadwords.

### SVE floating-point selectors

[`sve::fp::forms()`](src/sve/fp.rs) covers 330 normalized layouts and 105 mnemonics. The [FP guide](SVE-FP.md) explains the 174 Arm records, dual feature paths, register pairs, fixed-width reductions, indexed operands and independent LLVM checks. This catalog adds 104 layouts to the original selector set. It shares the six merging top conversions with the unary API.

```rust
# fn main() -> varcha_core::Result<()> {
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, SVE2, FP8FMA, sve::fp};
let p = A64.with_options(SVE2 | FP8FMA);
let form = fp::Form::from_code(0x6420_c000).unwrap();
assert_eq!(form.describe().lanes, 16);
let i = form.assemble(p, 0, &[31, 30, 7, 15])?;
let mut out = [0; 4];
varcha_arm::encode(&i, 4, &mut out)?;
assert_eq!(out, [0xdf, 0xcf, 0x3f, 0x64]);
# }
# Ok(())
# }
```

### SVE loads, stores and prefetches

[`sve::mem::forms()`](src/sve/mem.rs) enumerates 427 transfer identities across 89 mnemonics. These cover the 355 A64 `sve` records starting with LD, ST or PRF in Arm AARCHMRS 2026-03. A single record can describe multiple identities, for example UXTW and SXTW indices. This scope excludes separately classified SME and other extension groups. The 82 additional records account for 90 identities.

| Transfer | Identities added | Selection and size |
|---|---:|---|
| [LD1R](https://www.scs.stanford.edu/~zyedidia/arm64/ld1rb_z_p_bi.html) | 16 | `Transfer::replicate` checks the destination lane, memory width and signed extension. One scalar of 1, 2, 4 or 8 bytes supplies all lanes. |
| LD1RQ and [LD1RO](https://www.scs.stanford.edu/~zyedidia/arm64/ld1rob_z_p_bi.html) | 16 | `replicate_block` selects 16 or 32 source bytes. LD1RO requires F64MM and VL of at least 256 bits. |
| [PRFB/H/W/D](https://www.scs.stanford.edu/~zyedidia/arm64/prfd_i_p_bi.html) | 36 | `prefetch` accepts a scalar or vector base with the specified index or displacement. All 16 raw hints are preserved. |
| SVE2.1 LD1W/D and ST1W/D with Q lanes | 8 | `quad_lanes` loads or stores 4 or 8 bytes per 128-bit lane. |
| SVE2.1 [LD1Q](https://www.scs.stanford.edu/~zyedidia/arm64/ld1q_z_p_ar.html) and [ST1Q](https://www.scs.stanford.edu/~zyedidia/arm64/st1q_z_p_ar.html) | 2 | `quad_vector` uses even D address lanes and one scalar byte offset. Pass XZR for an omitted offset. |
| SVE2.1 [LD2–4Q](https://www.scs.stanford.edu/~zyedidia/arm64/ld2q_z_p_br.html) and ST2–4Q | 12 | `quad_list` accepts a group length of 2–4. The list wraps modulo 32. SME2.1 is an alternative gate. |

`Transfer::named` selects by mnemonic and `Shape`. Use `Transfer::example` for an editable template or `Transfer::of` to reuse a decoded form. Pass register IDs to `memory` and register numbers to `build`. The latter inserts fixed list counts. For whole P or Z transfers omit the governing predicate. For a prefetch, supply the four-bit hint instead of a destination number.

```rust
# #[cfg(feature="asm")]
# fn example() -> varcha_core::Result<()> {
use varcha_arm::{A64, SP, SVE2, ext, sve::{self, mem::Transfer}};
let p = A64.with_options(SVE2).with_extensions(ext::SVE2P1);
let load = Transfer::quad_list(4, false, false)?;
let address = load.memory(SP, None, -32)?;
let i = load.build(p, 0, 30, Some(7), address)?;
let m = sve::info(&i).unwrap();
assert_eq!(m.vector_written, 0xc0000003);
assert_eq!(m.footprint(384), Some(192));
assert_eq!(m.byte_offset(384, -32), Some(-1536));
# Ok(())
# }
```

Replicating loads report their fixed source size in `replicate_bytes`. Immediate forms use `Address::Immediate` and a displacement in bytes. Scalar LD1R uses an unsigned six-bit multiple of the memory size. LD1RQ and LD1RO use signed four-bit multiples of the block size. At VL 128 the LD1RO size queries return `None`. Prefetches read the predicate and address registers. They transfer zero architectural data bytes and have no contiguous footprint. The raw hint is in `Info::prefetch`. Preferred text uses named hints when defined. Alias-free text uses a number.

[The independent memory sweep](tests/sve_memory_inventory.rs) uses all settings of bits 23–10 and three low fields under each of the eight SVE memory high bytes. LLVM MC 21.1.0 and Varcha agreed on 393,216 decisions with `+sve2p1,+f64mm`, including 95,328 rejected words. Each of the 297,888 accepted words matched LLVM text modulo whitespace and reconstructed with the same effects and bytes at a new address. Separate assembly inputs cover the 90 added identities with 632 instructions including every prefetch hint. LLVM MC 21.1.0 and LLVM 23.1.5 via llc each assembled 1,264 preferred and explicit spellings back to the original words. LLVM MC also agreed on 2,528 profile decisions. [Direct tests](tests/sve_memory.rs) cover construction, edits, address masks and alternate SME gates. None of these comparisons executes the instructions.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test sve_memory
cargo test -p varcha-arm --features asm,format,info,relocate --test sve_memory_inventory -- --ignored llvm_sve_memory
# Set VARCHA_LLVM_ARM23 to the LLVM 23 llc executable for this check.
cargo test -p varcha-arm --features asm,format,info,relocate --test sve_memory_inventory -- --ignored llvm_arm23_sve_memory
```

### Original selector checks

The following original selector counts exclude MOVPRFX, streaming instructions and the 90 transfer and 124 integer identities added in the separate sweeps. The reserved-word sample now uses 0x44040000 in place of 0x44440000, which is an SVE2.3 SDOT.

[Selector tests](tests/sve_inventory.rs) vary bits 23–10 under 16 high bytes and nine low-field combinations. The accepted forms yielded 1,348 base SVE identities with 286 names, 608 SVE2 identities with 190 names, nine SVE plus BF16 identities with six names and two precision-specific FMMLA identities. The union has 1,967 supported arrangements and 468 distinct base mnemonics. Arrangements include element widths and addressing modes. The selector and mixed-operand sweeps compare words accepted by this backend. The independent FP and vector-address sweeps and explicit fixtures check acceptance separately.

| LLVM MC 21.1.0 check | Disassemblies | Assemblies including alternate spellings |
|---|---:|---:|
| Boundary and interior register samples per recognized identity | 5,843 | 6,095 |
| Recognized subset of 65,536 deterministic mixed-operand samples | 35,218 | 35,871 |
| Independently selected integer and transfer assembly examples | 55 | 59 |
| Independently selected gather and scatter assembly examples | 21 | 21 |
| Independently selected FP assembly examples | 41 | 45 |
| All expanded FCPY and FDUP constants at H/S/D precision | 1,536 | 3,072 |

Each suite also checks the base-only LLVM feature gate and reconstructs bytes after moving the instruction. Eight LLVM feature configurations matched all 46,744 availability decisions for the 5,843 selector samples. A separate set of 224 reserved words failed in both decoders.

For high bytes `0x84`, `0x85`, `0xc4`, `0xc5`, `0xe4` and `0xe5`, the vector-address test checks all settings of bits 23–10 with low fields `0x041` and `0x3ff`. It identifies gathers and scatters by Z registers in LLVM load/store addresses. All 94,720 matching words agreed in text and were re-encoded after movement. Both decoders rejected 52,672 words. LLVM assigned 49,216 more to other families, including prefetch hints. The test only checks that those are excluded from gather/scatter.

For high bytes `0x64` and `0x65`, LLVM and Varcha agreed on 131,072 acceptance decisions across every setting of bits 23–10 and four settings of the low ten bits. All 61,016 accepted words matched LLVM disassembly and re-encoded exactly. This comparison uses `+sve2,+bf16,+f32mm,+f64mm` with LLVM MC 21.1.0. Other revisions and feature sets can assign additional forms. Samples may overlap. [Direct tests](tests/sve.rs) and [FP examples](tests/sve_float.rs) check register effects, scalable addressing, truncation, semantic operand links and rejected edits. These tests do not execute the instructions.

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test sve --test sve_float --test sve_gather --test sve_inventory -- --include-ignored --nocapture --test-threads=1
```

## A64 streaming mode and SME

The [Arm SME instruction descriptions](https://www.scs.stanford.edu/~zyedidia/arm64/mortlachindex.html) and [Arm shared pseudocode](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html) determine encoding fields, required extensions and changes to streaming state. The profile models supported features independently of the current thread. A generic A64 decoder previously returned Unsupported for these matrix words. It now preserves each covered form with `available = false` when a required feature is absent. This allows structural inspection and replay. Checked assembly and encoding require the right profile. All the options below are A64-only and conflict with `NO_FP` and `NO_ASIMD`.

| Minimum options | Tested form IDs | Coverage |
|---|---:|---|
| `SME` (bit 34) | 77 | SMSTART, SMSTOP, RDSVL, ADDSVL, ADDSPL, outer products, ADDHA/ADDVA, tile ZERO, single-slice MOVA, LD1/ST1, LDR/STR ZA, REVD, SCLAMP/UCLAMP, PSEL |
| `SME2` (bit 35) | 743 | Includes base SME separately. Adds outer products, ZA array arithmetic, dot products, multiply-accumulate, multi-vector MOVA, ZT0, grouped Z operations, predicate counters, consecutive and strided group transfers |
| `SME_I16I64` (bit 36) plus SME or SME2 | 10 base and 58 SME2 | Integer 64-bit ZA accumulation, including ADDHA/ADDVA and array ADD/SUB |
| `SME_F64F64` (bit 37) plus SME or SME2 | 2 base and 16 SME2 | Floating-point 64-bit ZA accumulation |
| `SME_B16B16` (bit 38) plus SME2 | 18 | Non-widening BF16 accumulation in ZA. Also enables SVE_B16B16 |
| `SVE_B16B16` (bit 39) plus SME2 | 18 | Group BFCLAMP, BFMAX, BFMIN and numeric variants |
| `SVE_BFSCALE` (bit 40) plus SME2 | 8 | Group BFMUL and BFSCALE |
| `SME_F16F16` (bit 41) plus SME2 | 20 | Non-widening FP16 accumulation in ZA and widening FCVT/FCVTL |

SME2 satisfies SME. Selecting an optional extension alone does not turn on the required base architecture. The two SVE options may also accompany SVE2, which alone cannot enable the SME2 group forms. For example, [64-bit SDOT](https://www.scs.stanford.edu/~zyedidia/arm64/sdot_za_zzi.html) requires SME_I16I64 and [64-bit FMLA](https://www.scs.stanford.edu/~zyedidia/arm64/fmla_za_zzi.html) requires SME_F64F64. Some LLVM 21 MC examples accept these with SME2 alone. Varcha follows Arm's additional feature checks.

For [half-precision ZA FADD and FSUB](SCALABLE-PROFILES.md), SME2 plus `ext::SME_F8F16` also suffices. The metadata reports that route when enabled without `SME_F16F16`. Both still require SM and ZA at execution.

### Execution state

`sme::info` accepts decoded and assembled instructions carrying the `MATRIX` modifier, including disabled forms. Its `state_required` mask uses SM = 1 and ZA_ENABLED = 2. A profile enables checked encoding. Use `Info::transition(incoming)` separately to test the current SVCR bits. A64 decoding always uses the default stream state.

| Required bits | Instructions |
|---:|---|
| 0 | SMSTART/SMSTOP and streaming vector length operations |
| 1 | Streaming Z and predicate operations, PN-governed group transfers and Z-pair table LUTI6 |
| 2 | Tile-mask or ZT0 ZERO, whole-row ZA transfers, ZT0 loads, stores and scalar MOVT |
| 3 | ZA arithmetic, tile-slice transfers, MOVA, MOVAZ, slice ZERO, vector MOVT and all ZT0 lookups |

The transition helper rejects missing required bits and unknown input bits. For a successful instruction, the new state is `(incoming & !state_written) | state_value`. Setting an already-set bit has no reset effect. A change to SM clears Z, P and FFR. Under Arm’s [SetPSTATE_SM and ResetSVEState](https://arm.jonpalmisc.com/latest_aarch64/shared_pseudocode#func_ResetSVEState_0), `fpsr_reset()` returns the replacement value `0x0800009f` (QC and all six cumulative exception flags set). `fpmr_reset()` returns zero, applicable where FPMR exists. FPCR is preserved by this reset. Both methods return `None` when SM stays the same, including ZA-only changes. This describes the mode switch alone. An arithmetic instruction can still update FPSR independently. A transition into ZA-enabled state zeroes ZA and, on SME2, ZT0. Disabling ZA makes those registers arbitrary. The returned flags describe these conditional changes separately from the operand masks. System-register names include SVCR, SMCR, SMPRI, SMPRIMAP, SMIDR, ID_AA64SMFR0 and TPIDR2. General MRS/MSR instructions retain their system forms. A write to SVCR from a register needs the runtime value to derive a new state.

### Construction and effects

```rust
# #[cfg(feature="asm")]
# fn example() -> varcha_core::Result<()> {
use varcha_arm::{A64, SME, sme, sve};
use varcha_core::Operand::Imm;
let profile = A64.with_options(SME);
let start = sme::assemble(profile, 0, sme::Op::SMSTART, &[Imm(3)])?;
let active = sme::info(&start).unwrap().transition(0)?;
assert_eq!(active.fpsr_reset(), Some(0x0800_009f));
assert_eq!(sme::info(&start).unwrap().transition(active.state)?.fpsr_reset(), None);
let op = sme::Op::from_code(0xa080_0000);
let mac = sme::assemble(profile, 4, op, &[
    sme::tile(0)?, sve::p(0)?, sve::p(1)?, sve::z(2)?, sve::z(3)?
])?;
let effect = sme::info(&mac).unwrap();
assert_eq!(effect.transition(active.state)?.state, 3);
assert_eq!(effect.za_written, 0x1111);
let mut out = [0; 4];
varcha_arm::encode(&mac, 8, &mut out)?;
assert_eq!(out, [0x40, 0x20, 0x83, 0xa0]);
# Ok(())
# }
```

Shared SVE2.1 and SME2 forms retain the `MATRIX` modifier and use the SME query and assembly interfaces. These include PEXT, PTRUE, CNTP, WHILE, clamps and contiguous group transfers. If SVE2 with SVE2P1, SVE2P2 or SVE2P3 is selected, `sme::info` reports `options = SVE2`, `extensions = SVE2P1` and no required streaming state. This route accepts VL in multiples of 128 bits through 2048. The SME2 route requires SM and a power-of-two SVL. [The shared comparison](tests/shared_sve.rs) checks 3,218 encodings under each profile, including all 1,024 paired PEXT encodings.

Use `sme::Op::of` to preserve an existing form or `from_code` with its operand fields cleared. State selectors 1, 2 and 3 select SM, ZA and both. ZERO takes an eight-bit D-tile mask. A single bit in `za_read` or `za_written` denotes one Q tile. For instance ZA0.S aliases Q tiles 0, 4, 8 and 12. A W-indexed array access can reach any tile, so its mask covers all 16. Partial writes count as writes. Inactive lanes retained by merging predicates count as reads.

- IDs 672–687 represent numbered tiles. `sme::ZA` and `sme::ZT0` identify whole storage. A slice takes a tile, W12–W15 and the first offset. Use [`sme::tiles::Form::select`](SME-TILES.md) to choose the orientation, range count, element size and transfer direction.
- In [ZA array arithmetic](SME-ARRAY.md) the matrix is implicit. Select one of 328 arrangements with `sme::array::Arithmetic::select` or iterate `sme::array::forms()`. Operands hold W8–W11, first offset, the source registers and, where needed, a lane. `za_bits`, `za_slices` and `vgx` describe the arrangement. A wrapping list records its first register and the resulting read mask may include both Z31 and Z0. Group size, alignment and tied operands are checked.
- PN counters alias P registers. The paired P destination of PEXT or WHILE uses its first register. [PEXT](https://arm.jonpalmisc.com/latest_aarch64/pext_pp_rr) permits any first register, including P15 followed by P0. VLx2 and VLx4 use immediate 2 and 4. WHILE writes N, Z and C and clears V.
- For a group transfer, `stride` describes register spacing. The addresses are contiguous. `transfer_bytes(svl_bits)` gives the maximum footprint before predication. The supported SVL values are 128, 256, 512, 1024 and 2048 bits. ZT0 always occupies 64 bytes. `byte_offset` converts a scaled displacement to bytes with overflow checking. A ZA row's displacement must equal its slice offset.

[MOVPRFX](https://www.scs.stanford.edu/~zyedidia/arm64/movprfx_z_p_z.html) uses the SVE API for both predicated and unpredicated forms. Its feature field reports SVE. SME also enables this encoding for streaming use. The [checked pairing API](MOVPRFX.md) distinguishes compatible, rejected and unverified consumers and can emit an adjacent pair atomically. Single-instruction encoding and relocation keep their existing behavior.

The [grouped transfer catalog](SME-TRANSFER.md) covers 128 load and store forms with an explicit register count and stride. Use `sme::transfer::forms()` for discovery, including the consecutive groups shared with SVE2.1.

The [outer-product catalog](MOP4.md) adds 136 quarter-tile forms, 13 structured sparse forms and two predicated FP8 FMOPA forms. These require SME2 plus bits in `Profile::extensions`. Check `sme::Info::extensions` alongside `options`. The catalog also includes the 34 earlier predicated outer products.

The [later matrix and grouped-vector forms](SME-GROUPS.md) add 130 IDs covering MOVAZ, slice ZERO, LUTI2/4/6, vector MOVT, grouped FMUL, FAMIN/MAX, FSCALE and FP8 conversions and ZA products. The tile-mask ZERO operand above is specific to the earlier form. Slice ZERO takes a W register and first slice offset. Check `Info::minimum_svl()` separately from SVCR and the feature profile.

This scope excludes general validation of the streaming legality of other A64 instructions, full SVE2.1 and SME2.1 or later profiles, runtime exceptions, privilege checks, and data-dependent FP status or lane values.

### Independent comparisons

The [fixture test](tests/sme_inventory.rs) uses [LLVM's AArch64 MC data at 3623fe6](https://github.com/llvm/llvm-project/tree/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64). Set `VARCHA_LLVM_AARCH64` to that directory containing SME and SME2. It reads positive CHECK-INST and CHECK-ENCODING pairs in 50 SME files and 117 SME2 files. Diagnostic, directive, feature, streaming-mode, FA64 and MPAM files are outside this comparison. All 10,380 rows matched after case and whitespace normalization. A mnemonic-only SMSTART check uses the complete spelling from smstart.s. The 6,397 distinct words include 806 matrix form IDs, 18 MRS/MSR rows and eight uses of the same MOVPRFX word.

For the original SME and SME2 profile, LLVM MC 21.1.0 independently matched 2,908 selector samples across 970 matrix form IDs and 146 mnemonics. Reassembling the preferred and distinct alias-free spellings produced 3,082 matching words. A separate bounded comparison of eight high bytes classified 1,036,288 words, matching all 276,899 accepted spellings and 759,389 rejections. Varcha retains 26,017 of those rejections as disabled forms, including 6,896 later outer products. A further nine MOVPRFX cases assemble with suitable followers. The [direct tests](tests/sme.rs) exercise state, effects, operand links, profile restrictions and rejected edits. These sets overlap. They do not execute the instructions or measure a complete architectural denominator. For the command below also supply the `SME2p1`, `SME2p2`, `SME2p3`, `FP8_SME2` directories and LLVM 23 `llc` described in [the fixture guide](SME-GROUPS.md).

```sh
cargo test -p varcha-arm --features asm,format,info,relocate --test sme --test outer --test sme_late --test sme_inventory -- --include-ignored --nocapture --test-threads=1
```

## A64 floating point and Advanced SIMD

Use `simd::fp_controls` for a [shared view of FPCR, FPMR and possible FPSR updates](FP-CONTROLS.md) across ordinary scalar FP and fixed-width SIMD FP operations. An exception mask of `Some(0)` excludes cumulative updates. `None` leaves the mask unresolved. `simd::fp_controls_with_nzcv` resolves scalar comparison predicates.

For fixed-width BF16 products and complex arithmetic, `simd::fp_bf16` and `simd::fp_complex` give [per-result input masks](FP-PRODUCTS.md). A lane mask distinguishes pairs, broadcasts, matrix rows and columns, and rotations even when physical registers overlap.

For fixed-width FP arithmetic, estimates, reductions and comparisons, `simd::fp_arithmetic` reports [lane dependencies, possible cumulative exceptions and conditional scalar merges](FP-ARITHMETIC.md). For example, scalar `fcmeq s0, s1, s2` may preserve upper bits from V2 when FPCR.NEP is effective. The compare-against-zero form has no such dependency.

For fixed-width FP conversions, rounding and widening products, `simd::fp_conversion` reports the [lane ranges, rounding rule and possible cumulative exceptions](FP-CONVERSION.md). Unconditional register reads and FPCR-controlled upper-lane merges are separate.

```rust
use varcha_arm::{A64, decode, simd::{self, FpRounding}};
use varcha_core::State;

let raw = [0x20, 0x68, 0x61, 0x7e]; // FCVTXN S0, D1
let i = decode(A64, &raw, 0, State::default(), true).unwrap().0;
let s = simd::fp_conversion(&i).unwrap();
assert!(s.status.available);
assert_eq!(s.rounding, FpRounding::Odd);
assert_eq!(s.registers.vector_read, 1 << 1);
assert_eq!(s.status.merge_operand, Some(0));
```

For fixed-width integer saturation use `simd::saturation`. Its [lane and FPSR.QC metadata](SATURATION.md) distinguishes accumulation from low-half preservation and identifies operations that cannot set the sticky bit for the encoded shifts or register choices.

```rust
use varcha_arm::{A64, decode, simd};
use varcha_core::State;

let raw = [0x20, 0x38, 0x72, 0x4f]; // SQDMLAL2 V0.4S, V1.8H, V2.H[7]
let i = decode(A64, &raw, 0, State::default(), true).unwrap().0;
let s = simd::saturation(&i).unwrap();
assert!(s.available && s.accumulator);
assert_eq!((s.source_start, s.lanes, s.indexed_lane), (4, 4, Some(7)));
assert_eq!(s.fpsr_may_set, simd::FPSR_QC);
```

[Scalar assembly and data dependencies](SCALAR-FP.md) cover H, S and D arithmetic and conversions, high FMOV, condition-aware FCSEL and FCCMP/E, and exact immediate constants. Recognized scalar forms keep their operands and bytes when the feature is disabled. Checked emission requires an enabled form.

The default A64 profile enables scalar floating point and Advanced SIMD. Add `FP16` for half-precision arithmetic. Basic conversions between H and S or D are available in the base profile. `NO_ASIMD` disables SIMD data processing and structures while keeping scalar FP and shared register transfers. `NO_FP` disables both and the shared transfers. SVE, vector extensions and crypto conflict with either exclusion. FP16, JSCVT and FRINTTS conflict with NO_FP. These exclusions apply only to A64.

When an Advanced SIMD feature is off, a recognized instruction keeps its bytes, operands and register effects with `available = false`. This also applies to lane operations and structure transfers, and to shared register transfers under `NO_FP`. Checked assembly and encoding return `Error::Profile`. Reserved fields still fail structural validation. See [the profile checks](tests/asimd.rs) and the [ten-profile comparison](../../benchmarks/arm/AVAILABILITY.md).

The inventory follows the [A64 encoding index](https://www.scs.stanford.edu/~zyedidia/arm64/encodingindex.html) and its [SIMD and floating-point instruction pages](https://www.scs.stanford.edu/~zyedidia/arm64/fpsimdindex.html).

| Family | Included |
|---|---|
| Scalar FP | Single-source arithmetic and rounding, precision changes, binary and fused arithmetic, min/max, comparison, conditional comparison and selection, immediate moves, moves between register banks, conversion to and from integers and fixed point |
| SIMD three-register | Integer and FP arithmetic, logic, comparisons, multiply-accumulate, pairwise and saturating operations, widening and high-half narrowing, polynomial byte multiplies |
| SIMD two-register and across lanes | Reversal, count, absolute value and negation, comparisons against zero, estimates, conversion, rounding, integer and FP reductions |
| SIMD shifts and rearrangement | Variable and immediate shifts, widening, narrowing, shifts with accumulation or insertion, UZP, TRN, ZIP, EXT, TBL, TBX |
| Scalar SIMD | Integer and FP arithmetic, saturating operations, shifts, comparisons, reductions, estimates, conversions and fixed-point scaling |
| By-element | Integer and FP multiply, accumulate, subtract, widening, saturating and rounding forms with explicit lane operands |
| SIMD copies and immediates | DUP, INS, SMOV, UMOV, scalar DUP from a lane, MOVI, MVNI, ORR, BIC and vector FMOV immediates |
| FP register transfers | Literal loads, immediate and register offsets, scalar and Q loads and stores, unscaled and writeback forms, pair and non-temporal pair transfers |
| SIMD structures | LD1–4 and ST1–4 lists and individual lanes, LD1R–4R replication, with base, immediate post-index and register post-index forms |
| `RDM`, `DOTPROD` | SQRDMLAH/SQRDMLSH and signed/unsigned dot products including by-element forms |
| `BF16`, `I8MM` | BFCVT, BFCVTN, BFDOT, BFMMLA, BFMLALB/T, mixed-sign dot products, SMMLA, UMMLA and USMMLA |
| `FCMA`, `FHM` | FCADD and FCMLA with rotation, widening FP16 multiply-add/subtract. Half-precision complex operations also require FP16 |
| `FRINTTS`, `JSCVT` | FRINT32X/Z and FRINT64X/Z, FJCVTZS with Z written and N, C and V cleared |

The Armv8.6-A reference configuration selects the listed extensions explicitly. The newer optional forms below have a separate inventory. Scalable vectors, SME and AArch32 FP and SIMD have their own sections above. The backend does not simulate execution permissions, floating-point results, FPSR exceptions or saturation flags.

Use `FpView::S.reg(5)` for S5 or `FpView::V4S.reg(5)` for V5.4S. Each view has a 32-register range starting at `192 + 32 * (view as u16)`. The `fp_register` helper returns the view and backing V register index. The index identifies overlapping views. `lanes()` and `element_bits()` describe each view. Lane copies use the destination and source as operands 0 and 1, then an immediate index in operand 2. A lane-to-lane insertion has the destination index first and the source index in operand 3.

FMOV immediate operands hold the exact IEEE-754 element bits. `fp_immediate` returns the numerical value. Shifted MOVI, MVNI, ORR and BIC immediates expose an eight-bit literal and a separate shift amount. Doubleword MOVI exposes the expanded byte mask. A fixed-point conversion carries the fractional bit count in operand 2. The condition helper also covers FCSEL and FCCMP/E. Comparisons write NZCV, and conditional forms read the flags their condition uses. Read masks include destinations whose other lanes survive an edit, accumulators and bitwise selectors.

Use `simd::assemble` with a named selector such as `simd::SDOT4S`, a fixed form from `simd::Op::from_code`, or `simd::Op::of` on a decoded instruction to preserve predicates and ignored bits. By-element operations take the lane after the three registers, followed by a rotation in degrees for FCMLA. A TBL or TBX source list is a first V register and count. Structure transfers use the first register, count, memory operand and optional lane. The memory width covers the entire transfer in bits. Register post-index uses scale one. `simd::effects` expands lists across V31 to V0, includes address registers and writeback, and returns separate backing-register read and write masks. AArch32 crypto masks use one bit per D register.

### A64 SIMD builders in the SDKs

The C functions `va_arm_simd_make` and `va_arm_crypto_make` correspond to `arm_simd_make` and `arm_crypto_make` in C++17 and Python. Both take a profile, instruction address, fixed form ID and typed operands. For a decoded instruction, use its `code` field and its operands in decode order. Use `va_arm_fp_register`, C++ `arm_fp_register` or Python `ArmFpView.reg` for the register views. See the [Python examples](../../bindings/python/README.md#a64-simd-arithmetic-transfers-and-crypto) and [C](../../consumers/examples/client.c) and [C++17](../../consumers/examples/client.cpp) callers.

* The SIMD builder accepts arithmetic, by-element forms, table lookups, structure lists, FP register transfers and vector crypto. A literal memory operand carries an absolute target. Supplying a new IP to the encoder recalculates the relative offset.
* The crypto builder also handles GPR CRC32 and CRC32C. In Rust, `crypto::Op::from_code` recognizes exactly the 41 fixed A64 IDs. An instruction word with nonzero operand fields fails that lookup.
* Assembly checks the feature set, operand count, register views, lane ranges and addressing. Failure leaves the output untouched. The result has an empty source span. DUP and INS use canonical unused bits. To retain ignored bits, encode the original decoded instruction. For a scalar FP condition use `arm_fp_assemble`.

The [SDK tests](../../bindings/python/tests/test_arm_simd_make.py) include a wrapping list, lane and shifted register forms, PC-relative rebasing, wrong register and feature cases, checked crypto lanes and both ignored copy fields. The [crypto inventory](tests/extension_inventory.rs) tests every fixed ID and rejects each individual operand bit added to an ID.

The [typed inventory](../../tools/check_aarchmrs.py) uses `--all-words --typed` with the pinned Arm inventory and LLVM 23.1.5. Of the eligible witnesses, the Python and C path rebuilt 5,886 SIMD words across 573 records and 1,278 form IDs. These include 3,366 arithmetic and 2,520 transfer words. A further 469 crypto words span 40 records, including 373 vector and 96 GPR checksum words. All reproduce their bytes, operands and metadata. The extra PMULL2 case appears in the SDK tests. These totals describe selected witnesses. Operand combinations extend beyond the sample.

### A64 mixed precision and packed lookups

The [mixed form catalog](src/simd/mixed.rs) follows the [Arm A64 SIMD&FP instruction diagrams](https://developer.arm.com/documentation/ddi0602/latest/SIMD-FP-Instructions). These are independent instruction selectors for A64. They do not model hardware feature dependencies. A missing operation bit leaves the form inspectable with `available` clear. Assembly requires the matching profile. All twelve selectors conflict with `NO_FP`. Only `FPRCVT` can be used with `NO_ASIMD`. The [scalar H conversions](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtns_sisd.html) and the vector forms below do not require a separate `FP16` selector.

| Option | Fixed IDs | Coverage |
|---|---:|---|
| `FPRCVT` | 48 | FCVTNS/U, FCVTPS/U, FCVTMS/U, FCVTZS/U, FCVTAS/U, SCVTF and UCVTF with unequal integer and floating-point sizes, both operands in V registers |
| `LUT` | 4 | [LUTI2](https://www.scs.stanford.edu/~zyedidia/arm64/luti2_advsimd.html) and [LUTI4](https://www.scs.stanford.edu/~zyedidia/arm64/luti4_advsimd.html) with byte or halfword results |
| `FAMINMAX` | 10 | FAMAX and FAMIN on 4H, 8H, 2S, 4S and 2D |
| `FP8` | 17 | [FSCALE](https://www.scs.stanford.edu/~zyedidia/arm64/fscale_advsimd.html), F1CVTL, F2CVTL, BF1CVTL, BF2CVTL, FP8 FCVTN and applicable high-half variants |
| `FP8DOT2`, `FP8DOT4` | 4 each | FDOT to FP16 or FP32, full vector and by-element |
| `FP8FMA` | 12 | FMLALB/T and FMLALLBB/BT/TB/TT, full vector and by-element |
| `F8F16MM`, `F8F32MM` | 1 each | FMMLA with FP8 sources and FP16 or FP32 accumulation |
| `ext::F16F32DOT` | 4 | [FDOT vector](https://arm.jonpalmisc.com/latest_aarch64/fdot_advsimd_fp16fp32) and [by element](https://arm.jonpalmisc.com/latest_aarch64/fdot_advsimd_elt_fp16fp32) with FP16 sources |
| `ext::F16MM`, `ext::F16F32MM` | 1 each | FMMLA with FP16 sources and [FP16](https://arm.jonpalmisc.com/latest_aarch64/fmmla_advsimd_fp16fp16) or [FP32](https://arm.jonpalmisc.com/latest_aarch64/fmmla_advsimd_fp16fp32) accumulation |

`Form::of` recovers the selector from a decoded instruction. `Form::destination` distinguishes replacement, accumulation, preservation of the low 64 bits by FCVTN2 and potential scalar merging according to FPCR. The register masks conservatively include old Rd for all three kinds of read-modify-write. `uses_fpcr()` and `uses_fpmr()` indicate control-register inputs. `Form::fpmr_read()` returns the consulted FPMR fields and scale subfields. FSCALE uses FPCR alone. The [FP8 formats and scaling factors](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/part-1-introduction-to-arm-fp8-8-bit-floating-point-formats) for conversions and arithmetic depend on FPMR.

For generic construction, a lookup takes Rd, the first table register, a fixed list count, the index register in the Q view and a segment immediate. Only LUTI4 with halfword results uses two consecutive table registers. The list can wrap at V31. Indexed arithmetic uses Rd, Rn, Vm and an immediate. Vm uses V8H for FP16 FDOT and V16B for FP8. The FP16 index selects a pair numbered 0–3 in V0–V31. [Byte indices](https://www.scs.stanford.edu/~zyedidia/arm64/fmlalb_advsimd_elem.html) select lanes 0–15 of V0–V7. FP8 FDOT pairs select 0–7 of V0–V15. FDOT groups of four select 0–3 of V0–V31.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A64, LUT, FpView::V8H, encode, simd::mixed::{Form, Operation, Registers}};
let form = Form::select(Operation::Luti4, V8H, V8H, false).unwrap();
let i = form.assemble(A64.with_options(LUT), 0x1000,
    Registers::Lookup { d: 5, first: 31, indices: 16, segment: 3 }).unwrap();
let mut out = [0; 4];
encode(&i, 0x2000, &mut out).unwrap();
assert_eq!(out, [0xe5, 0x73, 0x50, 0x4e]);
# }
```

The [independent comparisons](tests/mixed_inventory.rs) check 10,680 words against LLVM MC 21.1.0, including reserved fields and all byte, pair, group and table segment choices. All 8,136 accepted words match normalized text and exact reassembly with the corresponding LLVM feature and `-fullfp16`. All 2,544 other probes fail decoding. These 101 fixed IDs cover 82 AARCHMRS 2026-03_rel build 751 records. Six more IDs cover four FP16 records. The [LLVM 23 tests](tests/arm23.rs) verify all 393,216 words of those six forms. `Form::options()` returns the required option mask and `Form::extensions()` the extension mask. Counts describe separate, overlapping checks.

```text
cargo test -p varcha-arm --features asm,format,info,relocate --test mixed
cargo test -p varcha-arm --features asm,format,info,relocate --test mixed_inventory llvm_mixed_precision_and_table_fields -- --ignored
```

With `VARCHA_LLVM_AARCH64` set to the [pinned LLVM MC directory](https://github.com/llvm/llvm-project/tree/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64) containing `armv9.6a-fcvt.s` and `FP8/`, run `cargo test -p varcha-arm --features asm,format,info,relocate --test mixed_inventory llvm_arm_files_mixed -- --ignored`. This checks 153 distinct words across 93 form IDs from eight files. The scalar assembly file omits SCVTF and UCVTF, covered separately by the field comparison. FP16-input FDOT and FMMLA, and scalable or matrix-register versions of these extensions, are outside this catalog.

### Coverage checks

Counts below are distinct Varcha form codes from `tests/fp_inventory.rs`. Widths and register arrangements can select different forms. Mnemonics count decoded base operations before display aliases. Some names occur in multiple rows.

| Group | A64 forms | A64 with FP16 forms | All listed FP/SIMD extensions and crypto | Extended mnemonics |
|---|---:|---:|---:|---:|
| Scalar FP including upper-lane FMOV | 140 | 208 | 218 | 48 |
| Advanced SIMD including scalar forms | 1,389 | 1,563 | 1,689 | 309 |
| Register and structure transfers | 487 | 487 | 487 | 20 |
| Combined | 2,016 | 2,258 | 2,394 | 342 |

The census varies every combination of bits 23–10 over 40 selected high bytes, with representative low registers and four extra low-field variants for scalar FP. It includes vector crypto and excludes integer CRC and system encodings. With all listed extensions, Varcha accepted 309,852 of 720,896 candidates. Every accepted word encoded back exactly, and each form was rebuilt with the typed API. LLVM MC 21.1.0 reassembled the text of 309,661 samples byte for byte and cleared architecturally ignored bits in 51 [DUP](https://www.scs.stanford.edu/~zyedidia/arm64/dup_advsimd_gen.html) and 140 [INS](https://www.scs.stanford.edu/~zyedidia/arm64/ins_advsimd_elt.html) samples. Varcha retains those bits in `COPY_UNUSED`.

The independent decoder check fixes bits 9–0 to 0x20 and sweeps 24 high bytes with all combinations of bits 23–10. LLVM and Varcha agreed on 393,216 accept/reject decisions, including 104,466 valid encodings. `tests/extension_inventory.rs` adds 164 LLVM assembly checks covering all 41 A64 crypto/CRC selectors with four register patterns. It also checks 98,304 A64 MRS, MSR, SYS and SYSL spellings covering every op0 value from 1 to 3, every remaining selector and both directions with fixed Rt. This measures structural encoding and text round trips. It cannot establish hardware validity of generic system fields, complete ISA coverage or execution semantics.

`tests/fp.rs` adds 99 individually selected LLVM assembly examples, plus checks for conditions, profile gates, register classes, read/write masks, edited operands and relocated literal targets. Normal builds and tests require no external assembler. To rerun the independent assembly check with an AArch64-capable `llvm-mc` on PATH, run the following command at the workspace root.

```text
cargo test -p varcha-arm --features asm,format,info,relocate --test fp_inventory --test extension_inventory -- --include-ignored --nocapture
```

## Operand and movement rules

`BranchPolicy::Direct` can extend A64 [B.cond](https://www.scs.stanford.edu/~zyedidia/arm64/b_cond.html), CBZ/CBNZ and [TBZ/TBNZ](https://www.scs.stanford.edu/~zyedidia/arm64/tbz.html). An inverted test skips an unconditional B. The original operands and status inputs survive. AL and NV have no inverse. The last transfer must still fit a signed 26-bit word displacement.

The [layout tests](../../crates/disasm/tests/arm_layout.rs) check both range endpoints, movement across blocks, invalid alignment and every A64 bit number and register. With LLVM MC 21.1.0, [independent assembly](../../crates/disasm/tests/arm_layout/llvm.rs) checked all 4,238 A64 pairs. To reproduce, run `cargo test --frozen -p varcha --features arm,layout --test arm_layout -- --include-ignored`.

Form codes identify fixed instruction bits within a profile. The condition helper reads the predicate. Flags use N=8, Z=4, C=2 and V=1. Operand read and write masks describe the operation when executed. `WRITEBACK` marks a base update, `POST_INDEX` the address mode and `LINK` the return address update.

A64 register IDs 0–30 represent W registers and 32–62 represent X registers. WZR, XZR, SP and WSP have distinct constants. SVE interleaved structure operands contain the first Z register (96–127), group count, governing predicate register (128–135) and an address.

A64 logical immediates expose the expanded 32-bit or 64-bit mask as operand 2. Encoding preserves ignored rotation bits for an unchanged mask. A new mask must consist of a rotated run of ones repeated at a power-of-two interval. The bitfield forms expose immr and imms as operands 2 and 3. Formatting selects aliases such as TST, MOV, LSL, UBFX, BFC, SXTW and ROR while the instruction retains its base mnemonic and original operands.

Use the returned state for the next sequential decode. Retrying after a short input retains the original state. Literal memory operands use absolute targets.

With asm enabled, branch(A64, 0x1000, 0x2000, true) constructs a BL. The page_address constructor takes a profile, instruction address, X register number and full destination and returns an explicit ADRP plus ADD pair. Retarget such a pair together. The [A64 page association guide](PAGE_PAIRS.md) shows how to bind an ADRP and its ADD or unsigned-offset transfer to one label, absolute address or relocated source with a signed byte addend. The library never infers a pairing between arbitrary instructions. Unreachable targets return Range. Only the [explicit A64 branch policies](VENEERS.md) permit a long transfer through X16 or X17. These instruction-only veneers use no literal pools.

Run cargo test -p varcha-arm --features asm,format,info,relocate. Examples in tests/native.rs and tests/masks.rs use Arm instruction bytes checked with LLVM MC 21.1.0, including SVE. Deterministic word sweeps check internal decode and encode agreement separately. The mask tests enumerate every N, immr and imms combination at both register widths.

## Benchmarks

On `rustbox` (ABI 10, 22–23 December 2026, P-core 3 `nice -20`):
- **A64 (Gate C5 Pass):** `compact` `2.80–28.09` ns (`0.502–0.875×` fARM64; `r32` 3-run median max `0.872×`), `record` `2.80–28.01` ns (`0.489–0.861×` fARM64; `r32` max `0.858×`), `record+print` `23.48–83.51` ns (`0.532–0.830×` `farm+print`, `r32` max `0.822×`; `0.140–0.281×` LLVM 21, `0.06–0.20×` Capstone 6 `336.89–499.11` ns). See [benchmarks/arm/c5/README.md](../../benchmarks/arm/c5/README.md#current-standing-on-rustbox).
- **A32 / T32:** `compact` `11.92–49.59` ns (**0.354–0.821×** `yaxpeax-arm`: **0.821×** `a32-mixed`, **0.354×** `t32-mixed`, **0.430×** `t32-thumb16`); `record+print` `38.88–186.29` ns (**0.427–0.675×** `yaxpeax-arm`, **0.10–0.41×** Capstone 6 `iter`, **0.15–0.53×** LLVM 21). See [benchmarks/isa/README.md](../../benchmarks/isa/README.md#pinned-p-core-results-rustbox-23-december-2026).
