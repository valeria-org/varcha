# Varcha Arm

Use A64, A32 or THUMB profiles. A64 is the default. IP is a byte address aligned to four bytes for A64 and A32, or two bytes for Thumb. A32 and Thumb accept BIG_ENDIAN for big-endian instruction words or halfwords. A64 instructions always use little-endian order. M_PROFILE restricts Thumb interworking and permits DSP or [MVE](MVE.md). SVE and SVE2 apply only to A64.

[Armv8-R AArch32](R_PROFILE.md) adds the `a32-r` and `t32-r` presets, optional single-precision D16, profile-specific control and banked register restrictions, and a DFB alias with context-dependent barrier metadata.

The [independent inventory](INVENTORY.md) compares A32, T32 and A64 records from Arm with examples accepted by LLVM. It identifies missing instruction families separately from the family-specific checks below.

## Supported instructions

- A64 covers direct, indirect, compare and bit-test branches, ADR and ADRP, move-wide instructions, immediate and shifted-register arithmetic and logic, SBFM, BFM, UBFM, EXTR, register shifts, division, multiply-add and subtract, carry arithmetic, common hints and traps, literal loads, immediate scalar transfers and pairs. SVE and SVE2 add scalable integer, floating-point, predicate and transfer families.
- A32 includes predicated data processing and branches, integer multiply and divide, bitfields, extensions, address generation, loads, stores, register lists, hints and traps.
- Thumb includes IT, narrow integer operations, wide shifted data processing, [modified and plain immediates](#wide-thumb-immediates), register and immediate transfers, register lists, branches, MOVW/MOVT, hints and traps. [MVE](MVE.md) covers 846 form keys, including vector arithmetic, reductions, gather and scatter, and VPT groups. [Loop control](LOOPS.md), [custom coprocessors](CDE.md), [status transfers](STATUS32.md) and [floating-point context](MSTATE.md) have separate catalogs. See also the [Mainline examples](MAINLINE.md), [Thumb-2 arithmetic](THUMB_WIDE.md) and [Mainline coprocessors](MCP.md). The [wide Thumb transfer guide](THUMB_MEM.md) covers typed addressing, stack aliases and constrained inputs. The [A32 and T32 alias comparison](ALIASES32.md) includes all 319 A-profile alias records.
- A32 and Thumb include scalar VFP arithmetic, conversion, comparison, rounding, register moves, memory transfers and status access. See the [AArch32 FP profiles](#aarch32-scalar-floating-point) for the Mainline options.
- [MRS and MSR](STATUS32.md) cover A-profile PSR fields, banked registers, A32 rotated immediates and Mainline special registers. Use `status::forms(profile)` to enumerate the selectors.
- A-profile A32 and Thumb also support [Advanced SIMD register and immediate data processing](#aarch32-advanced-simd-data-processing), including optional FP16, complex arithmetic, dot products and matrix products.
- [Advanced SIMD structure transfers](#aarch32-advanced-simd-structure-transfers) cover whole-register lists, individual lanes and load replication on A-profile A32 and Thumb.

The A64 atomic and ordered transfers, floating-point and Advanced SIMD inventory, crypto extensions and system subset are below. This structural decoder does not validate every architectural restriction, model privileged execution or infer implicit system state.

## A64 scalar integer forms

The [integer module](src/integer.rs) enumerates 74 forms with `integer::forms()`. It includes UDF, bit and byte reversals, leading-bit counts, arithmetic with an extended source, conditional select and compare, widening and high multiplies, [CSSC](https://www.scs.stanford.edu/~zyedidia/arm64/abs.html) counting, absolute value and min/max operations, and [FlagM](https://www.scs.stanford.edu/~zyedidia/arm64/rmif.html) status updates. This catalog covers the new subset. Other integer groups such as immediate arithmetic have separate paths.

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

`tests/load_inventory.rs` sweeps four field combinations across the 202 base forms and 159 reserved selectors. Run `cargo test -p varcha-arm --all-features --test load_inventory -- --include-ignored` with LLVM MC 21.1.0 to check 808 accepted words, 636 rejected words and exact reassembly. A separate sweep matches normalized LLVM spelling, disassembly bytes and reassembly on all 65,536 RPRFM encodings. The compiler tests are static and do not model execution permissions or cache behavior.

`load::forms()` returns the complete transfer catalog. `Op::example` returns a fresh editable instruction at IP zero with the right register classes, element width and memory scale. `Op::from_code` validates fixed bits. Use `Op::assemble` to check new operands against the selected form.

## A64 block transfers and guarded stores

[LD64B](https://www.scs.stanford.edu/~zyedidia/arm64/ld64b.html) and [ST64B](https://www.scs.stanford.edu/~zyedidia/arm64/st64b.html) select a group of eight X registers with the first data register. Its number must be even and at most 22. Supply a 512-bit memory operand with no offset. `load::effects` reports all eight physical registers, the base and the 64-byte access. [ST64BV](https://www.scs.stanford.edu/~zyedidia/arm64/st64bv.html) and [ST64BV0](https://www.scs.stanford.edu/~zyedidia/arm64/st64bv0.html) take a status register before the group. ST64BV0 reads ACCDATA_EL1 for the low 32 bits of the first element. The GPR mask still includes the source of the upper 32 bits.

Use `load::Op::extension` to get the required feature. The [LS64 levels](https://www.df.lth.se/~getz/ARM/SysReg/AArch64-id_aa64isar1_el1.html) in `Profile::extensions` are `ext::LS64`, `ext::LS64_V` and `ext::LS64_ACCDATA` in increasing order. The latter two enable ST64BV and ST64BV0 respectively. Each higher level includes the earlier operations.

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

`Profile::extensions` holds `ext::MOPS` and `ext::MOPS_GO`, discovered as `mops` and `mops-go`. The latter also enables MOPS. Select `MTE` or `MTE2` explicitly in `Profile::options` for either tagged family. The two words allow separate feature filtering even though [Arm's FEAT_MOPS_GO](https://documentation-service.arm.com/static/69402e206efc1635355c3bb2#page=180) implies both dependencies on a processor. `Form::extension()` and `Form::option()` give the minimum bits. Generic A64 decodes with `available = false` and preserves the bytes. A disabled form cannot be constructed or re-encoded.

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

### Register and memory effects

`mops::info` reports the nominal register roles, data read, data write, tag write and transfer granule. A stage may transfer zero bytes. The masks in `Instruction::effects` refer to operand contents. For a copy the destination memory is written, source memory is read and count is read and written. Base-register reads and writeback are in the separate GPR masks. XZR contributes no physical register bit. On normal completion, `gpr_written` covers both implementation options. Remove `option_b_only` to obtain the writes for option A. Main and epilogue update only the count under option A.

The prologue sets C according to the implementation option. Direction-selecting CPY can also set N. The remaining flags are cleared. Main and epilogue consume those state bits. The model omits runtime sizes, faults, access checks, restart handling and the actual copy direction. Overlapping explicit registers and XZR writeback are [constrained](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html) to an undefined instruction or a no-op on base MOPS. Such words retain their structure with `constrained = true` and `available = false`. Use the same conservative register checks on SETGO. XZR as a fill value remains valid.

AARCHMRS marks all five unused Rs bits in `memset_go` as Should-Be-One. The 372 noncanonical selector combinations keep their two-operand form and original span, set `MOPS_SBO` and `constrained`, and reject checked encoding. Fresh construction restores the all-ones field. Reserved size and stage combinations are rejected outright.

### Independent checks

Arm AARCHMRS 2026-03_rel build 751 supplies 120 `memcms` and 12 `memset_go` records. [Offline tests](tests/mops.rs) check 132,096 register assignments over representative forms, movement, stream boundaries and edits. The twelve SETGO byte witnesses come from [LLVM commit 603ba84](https://github.com/llvm/llvm-project/blob/603ba84fb4e24cc474eff3688ec3a5a7136fc832/llvm/test/MC/AArch64/arm-mops-go.s) with independent [operand diagnostics](https://github.com/llvm/llvm-project/blob/603ba84fb4e24cc474eff3688ec3a5a7136fc832/llvm/test/MC/AArch64/arm-mops-go-diagnostics.s). LLVM MC 21.1.0 predates SETGO.

With LLVM MC 21.1.0 on PATH run `cargo test -p varcha-arm --all-features --test mops_inventory -- --ignored --nocapture`. The [assembly-first comparison](tests/mops_inventory.rs) covers 3,744 stages in 1,248 complete sequences and all 120 older forms. It verifies both data-endianness triples, disassembly, exact reassembly and group movement. LLVM rejects 368 reserved patterns and 360 overlaps. It accepts all 120 additional XZR count probes. The backend preserves those constrained encodings for inspection and rejects checked construction.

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

Reserved nonzero bulk displacement fields are rejected on all 1,533 probes. The parenthesized op3 bits in [ADDG](https://www.scs.stanford.edu/~zyedidia/arm64/addg.html) and SUBG are Should-Be-Zero. The six nonzero combinations across these operations retain their original bytes, set `MTE_SBZ` and `info.constrained`, and are unavailable for checked encoding. Fresh construction clears the field. The [internal tests](tests/mte.rs) also check 247,808 register assignments and effect masks. Run `cargo test -p varcha-arm --all-features --test mte --test mte_inventory -- --include-ignored --nocapture`.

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
cargo test -p varcha-arm --all-features --test fpatomic --test fpatomic_inventory -- --include-ignored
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
cargo test -p varcha-arm --all-features --test atomic --test atomic_inventory -- --include-ignored --nocapture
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

`ext::LSCP` independently enables the 64-bit register pairs [LDAP](https://arm.jonpalmisc.com/latest_aarch64/ldap_gen), [LDAPP](https://arm.jonpalmisc.com/latest_aarch64/ldapp_gen) and [STLP](https://arm.jonpalmisc.com/latest_aarch64/stlp_gen). These have acquire, RCpc acquire and release ordering respectively. None writes back. Use `Form::extension()` to select the required profile bit for an example.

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
cargo test -p varcha-arm --all-features --test rcw --test rcw_inventory -- --include-ignored
```

## Wide Thumb immediates

Use `thumb_imm::FORMS` to enumerate 33 wide forms. Each entry supplies an `Op` and a mnemonic. The operation's code is also its form key. Pass a register followed by an unsigned constant for a move or comparison. Other arithmetic operations take destination, source and constant. ADR takes a destination and an absolute target. Supply the incoming IT state to `thumb_imm::assemble`. A single predicated instruction cannot move outside its group.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{THUMB, encode, thumb_imm::{self, Op}};
use varcha_core::{Operand::{Imm, Reg}, State};

let i = thumb_imm::assemble(THUMB, 0x1002, State::default(), Op::And,
    &[Reg(2), Reg(3), Imm(0x8080_8080)]).unwrap();
let mut bytes = [0; 4];
encode(&i, 0x1002, &mut bytes).unwrap();
assert_eq!(bytes, [0x03, 0xf0, 0x80, 0x32]);
# }
```

- [Modified constants](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/shared_pseudocode.html) use a byte, byte replication or a rotated eight-bit field with an implicit high bit. Logical flag-setting operations preserve C for a byte or replication and assign the expanded high bit to C for rotation. ADC and SBC read C. The A-profile decoder retains all three replicated zero encodings. Fresh construction selects an ordinary zero.
- [ADDW and SUBW](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/add_i.html) use unsigned twelve-bit constants. MOVW and MOVT use unsigned sixteen-bit constants. MOVT reads the old destination. The [Mainline M-profile rules](https://community.arm.com/cfs-file/__key/communityserver-discussions-components-files/471/DDI0553B_5F00_y_5F00_armv8m_5F00_arm.pdf#page=473) exclude the three replicated zeros and restrict R13. The SP-based forms of ADD and SUB permit an SP destination.
- [ADR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/adr.html) uses the word-aligned value of PC+4 and an offset from −4095 through +4095. Both signs of zero share one form. An unchanged negative zero survives encoding. A new zero is positive. Layout retains data targets unless the caller supplies a label. Outside IT, widening can promote a narrow ADR when its unsigned scaled field cannot reach the data or would lose low bits. Branch alignment remains mandatory.

The [tests](tests/thumb_imm.rs) exercise every modified immediate, both signs of all 4,096 ADR offsets in both byte orders and each form in IT. Run `cargo test --frozen -p varcha-arm --all-features --test thumb_imm -- --include-ignored` with LLVM MC 21.1.0. It assembles 262,059 examples, including all 4,093 distinct modified constants on 28 operations, both plain arithmetic operations, MOVW and MOVT and all 8,191 signed ADR offsets. The checker converts ADR targets to offsets for LLVM. The other cases use the formatter directly. Register choices are fixed for the assembly comparison.

## A32 and Thumb exclusive and ordered transfers

The A32 and Thumb profiles follow Armv8-A [DDI 0597, March 2024](https://support.arm.com/documentation/ddi0597/2024-03/Base-Instructions). Each has 22 forms. LDREX, STREX, LDAEX and STLEX support byte, halfword, word and doubleword transfers. LDA and STL support byte, halfword and word. The Thumb `M_PROFILE` option selects [Armv8-M Mainline restrictions](https://community.arm.com/cfs-file/__key/communityserver-discussions-components-files/471/DDI0553B_5F00_y_5F00_armv8m_5F00_arm.pdf#page=924) for this family. It permits 18 forms, keeps doubleword encodings unavailable, and permits SP only as a base. The M-profile TT instruction space remains separate. These checks do not model Armv8-M Baseline IT support, earlier architecture revisions or the deprecated SWP and SWPB instructions.

Use the same `atomic::form`, `atomic::info` and `atomic::assemble` entry points as for A64. `Form::code_for(profile)` returns the mode-specific form ID. `recondition` applies an A32 predicate. `atomic::assemble_thumb` consumes the incoming IT state and returns the state for the next instruction. An IT slot can only move with its complete group. Scalar transfers cannot occupy a VPT slot. Thumb LDREX and STREX support offsets from 0 to 1,020 bytes in multiples of four. The other forms have no encoded displacement.

Doubleword transfers use a 64-bit memory operand and two 32-bit registers. [A32 LDREXD](https://mikhailarkhipov.github.io/ARM-doc/A32/ldrexd.html) and its related forms imply the second register. Valid pairs start at an even register through R12. Thumb encodes both registers separately. The [store status](https://support.arm.com/documentation/ddi0597/2024-03/Base-Instructions/STLEXD--Store-Release-Exclusive-Doubleword-?lang=en) cannot share a register with the base or either source. Thumb stores may use a repeated source, but loads need distinct destinations.

The [register checks](tests/atomic32.rs) cover every doubleword transfer register combination for the four A-profile operations. Of 8,704 A32 inputs, 2,758 are available, 5,402 retain constrained structure, and 544 starting at R15 have no representable successor and return an error. Of 139,264 Thumb inputs, 88,620 are available and 50,644 are constrained. These are internal checks against the register rules. The same tests cover invalid edits, truncated halfwords, M-profile restrictions and complete IT groups.

The [LLVM MC 21.1.0 comparison](tests/atomic32_inventory.rs) uses three register sets and every condition, including unconditional execution. It also checks all 256 offsets for each Thumb word-exclusive transfer. Each byte order has 990 A32, 1,502 Thumb A-profile and 1,322 Thumb M-profile transfers. The Thumb checks include an additional 924 and 756 single-slot IT prefixes respectively. Every sample is rebuilt using typed assembly and reassembled with LLVM. LLVM disassembly also matches the little-endian words. The big-endian check uses the assembler only because this LLVM MC version reads the disassembler input as little-endian under both Arm triples.

```sh
cargo test -p varcha-arm --all-features --test atomic32 --test atomic32_inventory -- --include-ignored --nocapture
```

## AArch32 scalar floating point

The [VFP module](src/vfp.rs) supports scalar F16, F32 and F64 multiply, add, subtract, divide, negated products, fused and non-fused accumulation, absolute value, negate, square root, comparisons including zero, conditional selection, numeric min/max, rounding, register and immediate moves, precision changes, integer and fixed-point conversions. It includes VMOVX, VINS, VCVTB/VCVTT, VJCVT, core-register and lane moves, VDUP from a core register, VMRS/VMSR, VLDR/VSTR, VLDM/VSTM, stack aliases and F{LD,ST}M*X.

| Profile or option | Assumption for these instructions |
|---|---|
| A32 or Thumb A-profile | Armv8-A FP and a full D32 bank. `NO_FP` disables the bank. `NO_ASIMD` disables VDUP and byte/halfword lane transfers. |
| `FP16` | Enables full half-precision operations. Conversions between a halfword and a single or double already exist in the base FP instruction set. |
| `BF16`, `JSCVT` | Independent A-profile options for BF16 narrowing and JavaScript conversion. |
| Thumb `M_PROFILE` | Mainline with optional FP disabled. `M_FP` (bit 46) selects scalar single precision. `M_FP64` (bit 47) adds double precision and implies `M_FP`. Both have a D16 bank. D-register transfers are available with single precision too. Add `FP16` for full half arithmetic. |
| Thumb `M_PROFILE \| MVE` | [Integer MVE](https://documentation-service.arm.com/static/628fb812b334256d9ea8ae0c#page=122) enables register-bank transfers, including Q lane moves. Scalar arithmetic still requires an FP option. DSP alone does not grant FP access. |

Unavailable operations retain their operands and effects with `available = false` and return `Error::Profile` on checked encoding. Invalid fields and forbidden predicates fail decoding. A32 conditional instructions and T32 IT members use the normal predicate state. The [VSEL](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab#page=637) condition selects an operand using APSR, so it remains part of the mnemonic. A-profile full FP16, [VJCVT](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vjcvt.html) and the unconditional FE encodings reject predicates. The same conservative IT restriction applies on M-profile. BF16 narrowing and ordinary halfword conversions have their own rules.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A32, Condition32, encode, vfp::{self, Precision::F32, Scalar}};
use varcha_core::Operand::Reg;
let add = F32.scalar(Scalar::Add).unwrap();
let ops = [0, 4, 1].map(|n| Reg(F32.reg(n).unwrap()));
let i = vfp::assemble(A32, 0, Condition32::Al, add, &ops).unwrap();
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [0x20, 0x0a, 0x32, 0xee]);
# }
```

- `vfp::Op::of` recovers the selector, including precision, signedness and rounding. `vfp::assemble_thumb` accepts the incoming IT state. The base mnemonic is separate from the printed suffixes. Operands hold register IDs for S0–S31 (256–287), D0–D31 (288–319) and Q0–Q15 (160–175). F16 operands name S registers. The lane index is the final immediate. In-place fixed-point conversions require identical source and destination and an explicit fractional count. A VMOV immediate holds the expanded IEEE bits. `fp_immediate` recovers its value.
- `simd::effects` resolves overlapping S and Q operands into D masks, including surviving register halves and entire lists. The compact masks `vfp::FPSCR_NZCV`, `FPSCR_CONTROL` and `FPSCR_EXCEPTIONS` separate FP state from APSR. Comparison writes FP condition flags. VMRS to `vfp::APSR_NZCV` (register 704) copies them into APSR. FP control and cumulative exception masks are conservative groups. System operands are explicit selectors of type `Index`. A-profile covers FPSID, FPSCR, FPEXC and MVFR0–2 reads, and [the architecturally defined writes](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vmsr.html), including the ignored FPSID write. M-profile models only FPSCR here.
- VLDR/VSTR have a register and a memory operand. Literal loads use base 15, zero displacement and an absolute target, relative to PC+8 in A32 or aligned PC+4 in Thumb with 32-bit wrap. Exact encoding retains negative zero from input bytes. A new construction uses positive zero. [Register lists](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vldm.html) carry a memory operand, first register and count. Displacement locates the lowest-addressed transfer and width counts transferred bits. `vfp::writeback` includes the additional four-byte skip in the [legacy padded format](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/fstmx.html). PC-based A32 lists cannot move. Thumb PC stores are excluded.

The [LLVM MC 21.1.0 check](tests/vfp_inventory.rs) assembles independent source first, decodes every word, reconstructs the operands through the Rust builder, and reassembles the rendered text. The 4,336 A-profile cases cover 240 keys per execution state in both byte orders. Mainline adds 1,982 cases across five option sets in both byte orders. With scalar FP or MVE, these include [FLDMDBX and FLDMIAX](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=643) and [FSTMDBX and FSTMIAX](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=645). These deprecated transfers reserve a padding word beyond the register payload. The [offline checks](tests/vfp.rs) cover all 3,072 immediate and 6,144 literal encodings across those A-profile configurations, along with status effects, truncation, invalid edits and group movement. Run `cargo test -p varcha-arm --all-features --test vfp --test vfp_inventory -- --include-ignored --nocapture`.

The AARCHMRS 2026-03_rel build 751 inventory in `tools/check_aarchmrs.py` has 187 matching VFP-related records in each state with FP16, BF16 and JSCVT selected. These are witness counts. Several records allow multiple signedness, list or lane combinations. This scope excludes general vector arithmetic, VPT predication for these transfers, earlier VFP vector modes, M-profile context registers, exact dynamic FP exceptions and runtime privilege or trap checks.

## AArch32 Advanced SIMD data processing

The `neon` module covers the A-profile A32 and T32 data-processing encodings. It treats D0–D31, Q0–Q15 and S0–S31 as overlapping views. A Q operand starts at an even D register. The A32 U bit moves to bit 28 of the T32 encoding for the main register and immediate classes. The newer coprocessor-space forms keep the same bit positions. The decoder handles either byte order and never interprets these A-profile forms as MVE. For example, `22 ff 44 08` in little-endian Thumb selects Advanced SIMD VSUB.I32 in A-profile, or the pre-existing MVE form with `M_PROFILE | MVE`.

| Required options beyond A-profile | Operations in this group |
|---|---|
| None | Same-length, widening, narrowing and pairwise integer arithmetic, shifts, comparisons, multiply, polynomial byte products, logic, modified immediates, duplication, extraction, table lookup, permutations, F32 arithmetic, estimates, rounding and conversion, F16/F32 width conversion |
| `FP16` | F16 arithmetic, comparisons, estimates, integral rounding and integer or fixed-point conversion |
| `RDM` | Saturating rounding doubling multiply-add and subtract high, including by-element forms |
| `DOTPROD` | VSDOT and VUDOT, vector and by-element |
| `I8MM` | VSMMLA, VUMMLA, VUSMMLA, VUSDOT and VSUDOT |
| `BF16` | VCVT.BF16.F32, VFMAB, VFMAT, VDOT and VMMLA |
| `FHM` | Widening VFMAL and VFMSL. The D destination takes S inputs. The Q destination takes D inputs. |
| `FCMA` | VCADD and VCMLA with explicit rotations. F16 also needs `FP16`. |

With missing features, `NO_FP` or `NO_ASIMD`, the decoder keeps these forms with `available == false`. Checked encoding and assembly return `Error::Profile`. Combining a vector-only extension with either disable flag is a profile error. `FP16` and `BF16` also have scalar uses. The [crypto](#crypto-and-checksums) module separately owns AES, SHA and VMULL.P64. A32 vector data processing is unconditional. `neon::Op::allows_it` identifies the T32 subset permitted in an IT block. Moving a member requires moving the complete group.

Enumerate the 1,048 A-profile data processing selectors with `neon::forms()`. Each `op.example(profile)` supplies editable operands and reports profile availability. The catalog covers 131 base mnemonics. Of these selectors 172 need optional features and 853 permit Thumb IT. The [catalog tests](tests/neon_catalog.rs) check both states and byte orders. LLVM MC separately reassembles the 4,192 examples and 1,706 permitted IT members.

Use `neon::Integer::Add.op(neon::View::Q, 32)` to select VADD.I32 and `neon::View::Q.reg(n)` to construct a checked register number. `neon::Op::of` and `from_code` preserve the form across operand edits. `op.code(profile)` converts the key between A32 and T32. Pass the selector and operands to `neon::assemble`, or supply the incoming IT state to `neon::assemble_thumb`. `op.spelling()` returns the mnemonic and suffix before aliases. `op.feature()` returns the additional option bits.

- Vector scalar lanes follow their source register as a separate unsigned immediate. [VCMLA by element](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vcmla_s.html) takes the rotation in degrees after the lane. The F32 pair fills its D register and has index zero. VEXT uses bytes. [VTBL and VTBX](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vtbl.html) take destination, first table register, register count and index register. Lists extending past D31 are rejected as unpredictable.
- VMOVL, shifting VSHLL and maximum-width VSHLL have distinct selectors. Shift counts and fractional bits are positive magnitudes where a right shift is encoded. `neon::Constant` selects a canonical modified immediate from its expanded element value, before VMVN or VBIC complement it. A decoded key retains its original immediate class, even for repeated encodings of zero. VMOV.F32 uses an IEEE bit pattern and `fp_immediate` recovers the numeric value. VORR with equal inputs prints the VMOV alias by default.
- `simd::effects` includes the D-register masks for tables, both sides of permutations, [narrow FHM inputs](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vfmal_s.html) and destructive accumulators. `neon::undefined_registers` identifies arbitrary results for aliased [VZIP](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vzip.html), VUZP, VTRN and VSWP. Saturating forms read and may set `neon::FPSCR_QC`, a separate status bit from integer APSR.Q. FPSCR transfers include this bit. FP control and sticky exception masks are conservative. BF16 VDOT and VMMLA do not update exception status.

Run `cargo test -p varcha-arm --all-features --test neon --test neon_inventory -- --include-ignored --nocapture`. The [LLVM MC 21.1.0 comparison](tests/neon_inventory.rs) probes 5,968 selector combinations in each state and byte order. It checks 3,512 vector examples per configuration across 1,048 distinct form keys and 131 base mnemonics. The 14,048 accepted examples pass typed reconstruction and reassembly of the printed text. This count excludes crypto. Each configuration records 20 exact LLVM disassembly results with out-of-range table lists that Varcha rejects. LLVM also accepts some F16 [VCVT fixed-point](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vcvt_xs.html) counts above 16. The probe set excludes those combinations and the [offline tests](tests/neon.rs) check rejection and all 63,488 modified-immediate combinations across the four configurations.

The AARCHMRS 2026-03_rel build 751 cross-check covers 321 vector data-processing records per execution state. Each has a matching LLVM mnemonic and exact reconstructed word. The 281 principal and 40 coprocessor-space records include FHM with LLVM `+fp16fml`, the B/T suffix on VFMA.BF16 and valid half-width fixed-point samples. Record counts overlap the separate selector sweep. This scope excludes full MVE coverage, per-lane value simulation, dynamic exception behavior and privilege or trap checks.

## AArch32 Advanced SIMD structure transfers

The [structure module](src/structure.rs) supports A32 and T32 VLD1–VLD4 and VST1–VST4 in either byte order. The base A-profile options enable them. With `NO_FP` or `NO_ASIMD`, the instructions decode with `available == false` and retain their metadata. Checked construction and encoding require the vector bank. M-profile is excluded. A32 has no condition field here. T32 accepts an incoming IT state and follows the normal group movement rules.

| Kind | Constructor | Memory traffic |
|---|---|---|
| `Multiple` | `structure::Op::multiple` | Eight bytes per listed D register. [VLD2 with four registers](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vld2_m.html) has two fields and two registers per field. |
| `Lane` | `structure::Op::lane` | One element per field. [Lane loads](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vld4_1.html) preserve the other lanes, so the register list is both read and written. |
| `Replicate` | `structure::Op::replicate` | Load one element per field and fill all lanes. [VLD1 replication](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vld1_a.html) can fill two D registers from one memory element. |

Use `structure::Op::from_code` or `Op::of` to preserve a selector. The key fixes direction, list geometry, element width, alignment and post-index mode. It clears Rn, Dd and lane. Rm is 15 for no update, 13 for immediate writeback or zero as a placeholder for any register post-index. `op.code(profile)` converts between A32 and T32 keys. Pass the selector and operands to `structure::assemble` or `assemble_thumb`.

1. The first operand is D0–D31, IDs 288–319. Operand 1 is the D register count. `structure::info` reports the list stride in D registers and the physical register mask. A list ending beyond D31 is invalid.
2. Operand 2 is memory. `op.memory(base, index)` fills in the width and update. The effective address is the original base. The width is the complete transfer size in bits. `Update::Immediate` sets `WRITEBACK | POST_INDEX` and records the byte increment in the displacement. `Update::Register` also sets `INDEXED`, uses scale one and accepts R0–R12 or LR. A base of PC is invalid. The metadata reports `alignment_bits` as printed, with zero for no annotation. The [VLD4 replicate encoding](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/vld4_a.html) distinguishes 64-bit and 128-bit alignment for 32-bit elements.
3. Lane forms take the lane number in operand 3. Other forms stop after memory. `simd::effects` includes the D-register masks, address and update register reads, and base writeback. It does not evaluate dynamic alignment faults or the values transferred.

For example, little-endian A32 `e0 8b a1 f4` and Thumb `a1 f9 e0 8b` both render as `vld4.32 {d8[1], d10[1], d12[1], d14[1]}, [r1:128], r0`. The selectors are `0xf4a00b60` and `0xf9a00b60`. Both read and write D mask `0x5500`, read R1 and R0, and write R1. The transfer consumes 16 bytes.

Run `cargo test -p varcha-arm --all-features --test structure --test neon_inventory -- --include-ignored --nocapture`. The [LLVM MC 21.1.0 comparison](tests/neon_inventory.rs) checks all type, size, lane and alignment fields with both load/store directions, all three Rm roles and two choices of register bank. Per state and byte order 3,060 of 6,144 probes match an exact LLVM encoding. The 1,320 whole-register, 1,488 lane and 252 replicate examples per configuration also match the disassembly text and reassemble to the original bytes. [Offline tests](tests/structure.rs) cover all starting D registers for 978 typed selectors, every base and Rm pair, predication, edits and operand token links. The separate AARCHMRS 2026-03_rel build 751 inventory matched all 132 structure records per state.

## AArch32 hints, state and exceptions

`control32::Op::all(profile)` lists A32 or T32 encodings. For assembly select a spelling with `Op::named(profile, name, arity)`. The arity distinguishes CPSIE and CPSID with an additional mode operand. The mask is a three-bit A, I, F value with A in bit two. SETEND takes zero for little endian or one for big endian. SETPAN accepts one bit. These operations describe a request to change state. Instruction byte order, privilege and execution state remain caller inputs.

The wide hint space retains all 256 selectors. Assigned hints include ESB, TSB CSYNC, CSDB, CLRBHB and DBG. Unassigned hints retain their numeric selector. Narrow forms include SEVL and HLT. ERET and the nonzero Thumb SUBS PC, LR, #imm8 forms mark exception return and restored flags. BXJ is an indirect interworking transfer. HVC, SMC and HLT report trap flow. Profiles select forms, with no simulation of exception routing or debug state.

The [control comparison](tests/control32.rs) checks 403 A32 and 675 T32 assembler inputs in each byte order, including all wide hints. It tests condition and IT restrictions separately. The [ESB](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/esb.html), [CPS](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/cps.html), [SETEND](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/setend.html), [SETPAN](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/setpan.html), [ERET](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/eret.html) and [HVC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/hvc.html) references give the encoding and state constraints.

Mainline has 35 control forms. [Mainline tests](tests/mainline_control.rs) reassemble 43,181 inputs in each byte order using LLVM MC 21.1.0 with DSP, Security, RAS and PACBTI. The 42,880 control assignments below also include four PACBTI-family hints. Testing the other 252 hint selectors, 48 barrier options and CLREX completes the comparison. The Mainline-specific forms follow [Arm DDI0553B.v](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=531). The catalog exposes the availability of each form and flags those that act as hints without an optional feature.

- [Wide hints](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=515) have different assignments on M-profile. The slots for A-profile SEVL, TSB CSYNC and CLRBHB are numeric `hint.w` instructions with no effect. Arm [permits predication of ESB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=642). LLVM MC 21.1.0 rejects `esbeq` inside IT. Varcha follows the manual here. Without Armv8.1-M the form is dormant. Actual synchronization depends on implementation-specific error support.
- CLREX has no operands. DMB, DSB and ISB take a four-bit option. M-profile [DMB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=636) and [DSB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=637) print reserved values numerically, preserving them for reassembly. The full-system option is 15. DSB options 0 and 4 select [SSBB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=895) and [PSSBB](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=802), which reject IT context.
- [SG](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=849) executes unconditionally even inside IT. It still consumes a slot. Without `m-security` it has no effect. BXNS and BLXNS require the Security Extension. Of the [target tests](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=969), TT and TTT work in the base profile and TTA and TTAT require Security.
- [CLRM](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=598) needs `v8.1m` or MVE. Pass a nonempty immediate mask using bits 0–12 for R0–R12, 14 for LR and 15 for APSR. The status mask covers NZCVQ and adds GE when DSP or MVE is enabled.
- [PAC, PACBTI and PACG](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=784), AUT, AUTG, BTI and BXAUT use the PACBTI extension. Without it, BTI, PAC, PACBTI and AUT act as hints, while PACG, AUTG and BXAUT are unavailable. Runtime key selection, privilege, security state and authentication outcomes remain outside the instruction record.

## AArch32 system transfers

`coprocessor::Op::ALL` includes 13 CP14 and CP15 forms per execution state. Each form has an editable `example`. A32 takes an explicit condition. For Thumb pass `Condition32::Al` with incoming IT state. The API preserves system selectors even when a particular processor's system-register map is unknown. Implemented-register and privilege checks remain external.

| Form | Ordered operands | Effect |
|---|---|---|
| [MCR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/mcr.html), [MRC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/mrc.html) | Index for CP number, immediate opc1, GPR, index containing `CRn << 4 \| CRm`, immediate opc2 | Operand zero identifies the system side. MRC with Rt = 15 writes `vfp::APSR_NZCV` and sets the NZCV write mask. |
| [MCRR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/mcrr.html), [MRRC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/mrrc.html) | CP index, immediate opc1, two GPRs, CRm index | Both GPRs participate. MRRC destinations must differ. |
| [LDC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/ldc_i.html), [STC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/stc.html) | Index 14, index 5, 32-bit memory, optional eight-bit immediate | Operand one is the debug register. The memory displacement uses bytes. Unindexed forms store the option separately. |

[Literal LDC](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/ldc_l.html) records a target relative to the aligned architectural PC. Encoding at another address preserves the target with a signed, word-scaled displacement of up to 1,020 bytes in either direction. A32 unindexed PC-relative LDC has no displacement to adjust and cannot move. Source bytes retain the sign on zero offsets. Fresh instructions use positive zero.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A32, Condition32, coprocessor::{Op, assemble}, encode};
use varcha_core::{Operand::{Imm, Index, Reg}, State};

let i = assemble(A32, 0, Condition32::Ne, State::default(), Op::Mcr,
                 &[Index(14), Imm(2), Reg(3), Index(0x45), Imm(6)]).unwrap();
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [0xd5, 0x3e, 0x44, 0x1e]);
# }
```

The [independent comparison](tests/coprocessor.rs) reassembles 4,674 A32 and 4,418 T32 examples per byte order with LLVM MC. It covers both offset signs, every option value and opcode selector ranges on fixed registers. It also checks rejected register combinations, cross-profile selection, edits and movement. A matching encoding does not establish that the addressed system operation exists.

## AArch32 prefetch hints and PC arithmetic

The [prefetch module](src/arm32/prefetch.rs) supports PLD, PLDW and PLI on A32, Thumb A-profile and [Thumb M-profile Mainline](https://documentation-service.arm.com/static/60e6f8573d73a34b640e0cee#page=754) (C2.4.139–143). These profiles require no new option. A32 hints are unconditional. Thumb allows IT predicates and rejects VPT. Use `Op { hint, address }.assemble(profile, ip)` or `assemble_thumb(profile, ip, state)` for a Thumb IT member. The instruction's address is a zero-width memory operand without read, write or writeback effects. `prefetch::info` reports the operation, the register read mask (PC is bit 15) and any encoded negative zero. A hint makes no guarantee about cache behavior or architectural memory accesses.

| Hint operand | Encoding and editing rules |
|---|---|
| `Address::Immediate` | R0–R14 plus a signed displacement. A32 accepts −4095 through +4095. Thumb accepts −255 through +4095. Both signs share a form key. Newly assembled zero is positive. Decoded negative zero retains its sign. |
| `Address::Literal` | PLD or PLI with an absolute 32-bit target. The signed distance of up to 4095 bytes is measured from PC+8 in A32 or aligned PC+4 in Thumb, modulo 2³². A Thumb PC base selects the literal before other offset fields are interpreted. PLDW with PC fails the fixed-bit check for [PLD literal](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/pld_l.html), even where LLVM accepts a spelling. |
| `Address::Register` | `INDEXED` distinguishes R0 from an absent index. The optional shift kind and amount occupy operands 1 and 2. A32 permits `SUBTRACT_INDEX` and every immediate [shift or rotate](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/pld_r.html). ROR with count zero denotes RRX and reads carry. Thumb accepts positive LSL by 0–3. The index cannot be PC or, on M-profile, SP. A32 PLD and PLI can use PC as the base, in which case relocation requires runtime knowledge and returns `Error::Context`. |

For example, little-endian A32 `60 f0 52 f7` is `pld [r2, -r0, rrx]` (key `0xf750f000`, GPR mask 5). Thumb `1f f8 20 f0` at 0x1002 is `pld [pc, #-32]` (key `0xf81ff000`, target 0x0fe4). The A-profile inventory has 10 A32 and 11 T32 records. A32 [PLI immediate and literal](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/pli_i.html) share the A1 diagram. Each execution state has eight normalized keys.

`adr32(profile, ip, condition, rd, target)` accepts R0–R14 and an absolute address representable by one rotated immediate added to or subtracted from PC+8. Use `thumb_imm::assemble` with `Op::Adr` for the wide Thumb form. [Arm's preferred spelling](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/adr.html) uses ADR except for an all-zero subtract payload. Explicit printing (`no_aliases`) uses ADD or SUB with PC, or ADDW or SUBW for wide Thumb. This reproduces the operations LLVM disassembles for the A32 inventory words `92 24 4f 92` and `92 24 8f 92`. Exact encoding preserves redundant A32 rotations. Fresh assembly can choose a shorter rotation for the same value.

Run `cargo test -p varcha-arm --all-features --test prefetch --test prefetch_inventory -- --include-ignored --nocapture`. The [LLVM MC 21.1.0 comparison](tests/prefetch_inventory.rs) checks assembly, canonical operand text, exact encoding, typed construction and reassembly for 4,556 A32, 519 Thumb A-profile and 459 Thumb Mainline hints in each byte order. LLVM needs `+mp` to assemble PLDW on Mainline. Additional comparisons cover 504 complete single-slot IT groups across the two Thumb profiles and both byte orders, plus 20 explicit PC arithmetic examples. [Internal checks](tests/prefetch.rs) cover 199,680 immediate hint encodings and 32,768 ADR payloads including collisions at the Thumb PC base, wraparound and redundant rotations.

## A32 and Thumb integer instructions

The [A32 encoding index](https://mikhailarkhipov.github.io/ARM-doc/A32/a32_encindex.html) and [Thumb encoding index](https://mikhailarkhipov.github.io/ARM-doc/A32/t32_encindex.html) give the encoding families. The profiles accept common Armv8-A integer operations, including divide. They do not model per-core optional features, every deprecated SP or PC combination or each M-profile revision.

| Family | Coverage |
|---|---|
| A32 data processing | All 16 classic ALU opcodes, rotated literals, immediate and register-controlled shifts, ADR, MOVW and MOVT |
| A32 integer | MUL, MLA, MLS, UMAAL, signed and unsigned long multiply and accumulate, SDIV, UDIV, CLZ, RBIT, byte reversals, SBFX, UBFX, BFI, BFC, byte and halfword extensions with optional rotation and addition |
| A32 transfers | Word, byte, halfword, signed and doubleword loads and corresponding stores, literals, register offsets with optional shift, pre- and post-indexing, four LDM/STM modes including User registers and exception return, stack aliases, RFE/SRS and unprivileged loads and stores |
| Narrow Thumb | Low-register ALU and shifts, selected high-register forms, SP adjustment, ADR, register and SP-relative memory, extension and reversal, STM/LDM, PUSH/POP, CBZ/CBNZ, branches, IT, hints and traps |
| Wide Thumb | Shifted logical and arithmetic forms including register shifts, tests and aliases, MOVW/MOVT, multiply and divide, extend, reverse, CLZ, bitfields, B.W including conditional branches, BL/BLX, byte, halfword, signed and word transfers, LDM/STM, RFE/SRS, LDRD/STRD, unprivileged loads and stores, TBB/TBH |
| Both states | 36 parallel byte/halfword add, subtract and exchange forms, SEL, scalar QADD/QSUB/QDADD/QDSUB, PKHBT/PKHTB, SSAT/USAT and halfword variants, halfword and dual products, high-word multiply, USAD8/USADA8 and UDF |

Both profiles omit large parts of system, synchronization and vector instruction space. Wide Thumb still lacks most immediate ALU forms. A32 excludes most explicit uses of PC as a source and exception returns through data-processing instructions. Some constrained-unpredictable combinations are rejected outright.

`vfp::forms()` enumerates 240 selectors. Use `Op::example` with the requested profile to inspect operand shapes and availability, `Op::code` to obtain the execution-state-specific key and `vfp::assemble_thumb` to retain an incoming IT predicate. Named Thumb presets `t32-m-fp` and `t32-m-fp64` select the two Mainline profiles with FP. The separate `mve` and `dsp` options combine with these profiles.

### AArch32 media and DSP

The [media operations](src/media/forms.rs) have 115 A32 and 123 wide Thumb form keys. The extra eight Thumb keys identify register shifts with and without S. A32 shifts use the existing Operand2 representation. Narrow Thumb and classic A32 flag-setting products retain their original APIs.

Use `media::Op::of(&ins)` for the operation behind a form key, or `media::Op::named` with a lowercase mnemonic without condition or width suffixes. With `asm`, pass typed `media::Args` in assembly order. A non-AL predicate on Thumb builds one member requiring a preceding IT. Use `in_it` for the exact incoming state from a longer group. Move the complete group with `encode_group`.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A32, Condition32, Shift32, encode, media::{Args, Op, Q}};
let sat = Op::named("ssat").unwrap();
let args = Args::Saturate(1, 7, 2, Shift32::Asr, 32);
let i = sat.assemble(A32, 0, Condition32::Al, args).unwrap();
assert_eq!(i.effects.written, Q);
let mut out = [0; 4];
encode(&i, 0, &mut out).unwrap();
assert_eq!(out, [0x52, 0x10, 0xa6, 0xe6]);
# }
```

- Saturation operands carry the architectural width. SSAT/USAT keep the shift kind and amount in slots 3 and 4 even for the implicit LSL #0. [ASR #32](https://mikhailarkhipov.github.io/ARM-doc/A32/ssat.html) is A32-only for these operations because a zero ASR field selects the halfword form in Thumb. Packing uses only a shift amount in slot 3. PKHTB allows ASR #32 in both states. Extensions expose rotation in bits and bitfields expose low bit and width.
- `media::Q` is bit 4 of the compact status mask. Potential sticky Q updates read and write it. This conservative classification covers saturating scalar operations and selected overflow-reporting products, including [SMUAD but excluding SMUSD](https://documentation-service.arm.com/static/61efd5522b845d1c28eb3d77#page=144). `media::GE` occupies bits 5–8 in ascending byte order. Ordinary parallel operations such as [SADD16](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab#page=302) write GE, SEL reads GE, and halving or [packed saturating](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab#page=278) operations leave both masks alone. Predicate reads are additional. Long accumulates read and write both destination registers.
- A32 and Thumb A-profile assume Armv8-A including DSP. Thumb `M_PROFILE` models Mainline without optional DSP here. Its 33 base operations remain enabled and 90 DSP operations decode with `available = false` and fail checked assembly and encoding. `M_PROFILE | MVE` includes [the DSP extension](https://documentation-service.arm.com/static/606dac635e70d934bc69d71d#page=176). `M_PROFILE | DSP` selects DSP without MVE, as supported on a [Cortex-M33 with the DSP option](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Technical_Introduction_to_Cortex-M23_and_Cortex-M33.pdf#page=7). The named profiles are `t32-m`, `t32-dsp` and `t32-mve`. These forms reject PC and reject SP on M-profile. Distinct long-product destinations and matching duplicated reverse/CLZ source fields are required. UDF uses an unconditional 16-bit payload and trap flow.

The [reference check](tests/media_inventory.rs) uses LLVM MC 21.1.0, three register and immediate patterns and all 15 predicate choices where permitted. Each byte order has 5,133 A32, 5,493 Thumb A-profile, 1,443 Thumb Mainline, 5,493 Thumb Cortex-M33 with DSP and 5,493 Thumb Cortex-M55 cases plus 16,716 IT prefixes. All 46,110 emitted instructions reassemble to the same bytes. The little-endian A32, Thumb A-profile and Mainline triples also match LLVM disassembly text. The [offline checks](tests/media.rs) exercise status masks, reserved fields, both byte orders, edited operands and group movement. Run `cargo test -p varcha-arm --all-features --test media --test media_inventory -- --include-ignored --nocapture`.

The independent `tools/check_aarchmrs.py` inventory uses AARCHMRS 2026-03_rel build 751 with LLVM witnesses. All 88 A32 media records matched the saved inventory, including separate ASR and LSL records for SSAT and USAT. A witness per record does not cover every register combination, execution behavior or hardware revision.

### Construction and editing

With `asm` enabled, construct a predicated A32 operation using `A32Data`. The two optional registers follow the shape of the instruction. Tests omit `rd` and set flags. MOV and MVN omit `rn`. The example builds `andseq r1, r2, r3, ror r4` and changes its condition.

```rust
# #[cfg(feature = "asm")]
# {
use varcha_arm::{A32, A32Data, A32Op, A32Rhs, Condition32, Shift32, recondition};
let op = A32Data {
    op: A32Op::And,
    set_flags: true,
    rd: Some(1),
    rn: Some(2),
    rhs: A32Rhs::ByRegister(3, Shift32::Ror, 4),
};
let eq = op.assemble(A32, 0x1000, Condition32::Eq).unwrap();
let ge = recondition(&eq, Condition32::Ge).unwrap();
assert_ne!(eq.effects.read, ge.effects.read);
# }
```

`recondition` rebuilds the decoded effects and flow for an A32 predicate. After any manual operand edit, encode and decode again to refresh effects. The encoder checks all edited operands before writing. Absolute ADR and literal targets move relative to PC plus eight in A32 and aligned PC plus four in Thumb. A32 ADR can change between addition and subtraction when moved. CBZ and CBNZ only reach forward by an even displacement from 0 through 126 bytes from Thumb PC.

* A shifted operand appends a kind immediate (0 LSL, 1 LSR, 2 ASR, 3 ROR) and a count operand. Unshifted forms omit both. Counts are architectural, including LSR and ASR by 32. ROR with immediate zero denotes RRX and reads C. Register shifts that update C also read it since a zero count preserves carry. Narrow Thumb shifts expose their count directly. Flag-setting narrow operations suppress implicit writes inside IT, while explicit tests still write flags.
* `INDEXED` distinguishes a memory index of R0 from an absent index. `SUBTRACT_INDEX` subtracts the shifted register. Register lists use an immediate bit per architectural register. A writeback list operation marks its explicit base as written. Stack aliases use a single list operand and implicit SP. LDRD and STRD expose both registers followed by a 64-bit memory operand.
* Shifted MOV renders as a shift mnemonic. The instruction retains the base operation. A32 logical immediate carry is recorded in `set` or `cleared` for nonzero rotations, and stays unchanged at rotation zero.

### Register lists, return state and adjacent transfers

The [Armv8-A A32](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/a32_encindex.html) and [Thumb](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/t32_encindex.html) rules here use the December 2024 AArch32 ISA reference. `transfer::Op` supplies typed inputs with `asm`. Call `assemble(profile, ip, condition)` for A32 or `assemble_thumb(profile, ip, state)` for Thumb. The latter returns the instruction and next IT state.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_arm::{THUMB, transfer::{self, Address, ListOp, Op, Width}};
let push = Op::List {
    op: ListOp::Store,
    address: Address::DecrementBefore,
    base: 13,
    registers: 0x4003,
    writeback: true,
    width: Width::Auto,
};
let (i, _) = push.assemble_thumb(THUMB, 0x1000, Default::default())?;
let details = transfer::info(&i).unwrap();
assert_eq!((i.mnemonic, i.advance), ("push", 2));
assert_eq!((details.gpr_read, details.writeback), (0x6003, -12));
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

* `Width::Auto` selects a narrow list if possible. `Narrow` and `Wide` request an exact width. Wide Thumb LDM and STM require at least two registers. The single-register wide stack encodings use ordinary LDR or STR. Narrow LDM suppresses writeback when the base is loaded. On narrow STM and A32 STM with writeback, an overlapping base above the lowest register stores an architecturally UNKNOWN word. The `unknown_store` mask identifies that word. Empty lists, PC bases and constrained writeback overlaps on wide Thumb or A32 loads are rejected.
* `transfer::info` reports byte count, signed first-address offset and signed base update for register lists, RFE and SRS. Register n uses bit n. Current-mode masks include the implicit stack pointer of PUSH and POP. The [User-bank LDM](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/ldm_u.html) and [STM](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/stm_u.html) use a current-mode base and separate User-register masks. The two banks can share physical registers. These forms require S=1 and W=0, carry `USER_BANK` and print a trailing caret. STM can store the architectural PC value. Moving such a store is rejected.
* [LDM with exception return](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/ldm_e.html) loads PC and restores CPSR from SPSR. [RFE](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/rfe.html) restores both from memory. Both set `EXCEPTION_RETURN`, mark NZCV written and report return flow. [SRS](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/srs.html) stores LR and SPSR using the indicated mode's SP. It sets `BANKED_SP` and identifies that mode through `banked_sp`. RFE and SRS are unconditional in A32. Thumb RFE and other PC writes must end an IT block. A32 supports all four address orders, Thumb only IA and DB. M-profile RFE and SRS and unassigned or Hyp destination modes on SRS decode as unavailable. Current privilege, security state, illegal exception returns and system traps are outside the profile.
* `Op::Pair` uses byte offsets. Thumb supports independent registers, offset, pre-indexed and post-indexed forms, and multiples of four through ±1,020 bytes. A32 requires an even/odd pair, with register or immediate offsets through ±255 bytes. `PairLiteral` takes an absolute address. A decoded negative zero survives re-encoding with its source bytes. Fresh construction uses positive zero. LDRT, LDRBT, LDRHT, LDRSBT, LDRSHT, STRT, STRBT and STRHT carry `UNPRIVILEGED`. A32 has post-indexed immediate or register offsets, Thumb has an unsigned byte offset without writeback.
* [TBB and TBH](https://fooptrvoid.github.io/arm-mra-2024-12-isa-aarch32/tbb.html) report indirect flow. `transfer::table_target(&i, entry)` resolves the address from an unsigned byte or halfword supplied by the caller. The target is Thumb PC plus twice the entry, wrapping to 32 bits. Repositioning the instruction alone or in an IT group is rejected because table entries can depend on the old address.
* C uses `va_arm_transfer_query` and `va_arm_table_target` on the original instruction. C++ and Python expose `arm_transfer_info` and `arm_table_target`. An absent banked SP is UINT8_MAX in C and C++, and None in Python. Python revalidates edits before querying. Changing encoding class, register bank or writeback policy requires constructing the new form.

The [transfer tests](tests/transfer.rs) sweep all 65,536 register lists at R3 for five encodings. Of 327,680 candidates, 167,905 decoded and re-encoded. This is an internal field test. The [independent comparison](tests/transfer_inventory.rs) uses LLVM MC 21.1.0 to disassemble and reassemble 1,366 A32, 5,834 Thumb A-profile and 5,714 Thumb Armv8-M Mainline samples, plus 1,232 IT prefixes. It reassembles the same inputs for the three big-endian triples. These samples cover 74, 38 and 30 distinct form codes respectively, including previously supported forms. The Thumb sweeps include every encoded immediate on the eight unprivileged operations and every nonduplicate signed doubleword offset for both directions and all three index modes. The comparison excludes negative zero, PC-relative literals and runtime execution.

```sh
cargo test -p varcha-arm --all-features --test transfer --test transfer_inventory -- --include-ignored --nocapture
```

### A32 and Thumb checks

Where permitted, PC can supply the input to an A32 arithmetic operation or the base of an indexed transfer. A PC read as data or as a base with a register offset depends on the instruction address. Moving it returns `Context`, including inside an IT group. An immediate PC-relative address with a known target can be rebased within reach. These tests cover both instruction byte orders. See the [immediate shift](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/and_r.html), [register-controlled shift](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/and_rr.html) and [LDR](https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ISA_AArch32_xml_A_profile_2025-09_96-2025-09_ASL1/xhtml/ldr_r.html) operand rules.

[Fixed examples](tests/a32.rs) cover 47 A32 and 29 Thumb instructions assembled with LLVM MC 21.1.0, checked again with big-endian word or halfword order. They also check predicate state, writeback, carry, invalid combinations, edited operands and relocation. The [A-profile inventory](tests/a32_inventory.rs) accepts and exactly re-encodes 58,277 of the 59,392 short candidates at a word-aligned address, with 84 form codes and 63 base mnemonics. The [Thumb halfword atlas](THUMB16.md) covers all 65,536 prefixes, including the 6,144 wide starts, across A-profile, Armv8-M Baseline and Armv8.1-M Mainline. It documents checked construction and the independent LLVM comparison.

With `llvm-mc` on PATH the optional inventory also reassembles Varcha's text and compares bytes. LLVM MC 21.1.0 matched 10,080 A32 shifted operations across all ordinary predicates, 480 A32 transfers, 560 wide Thumb shifted operations and 38,400 narrow Thumb operations including all HLT immediates. The 49,520 checks cover selected operand combinations and do not establish complete ISA coverage or runtime behavior.

```sh
cargo test -p varcha-arm --all-features --test a32_inventory -- --include-ignored --nocapture
```

## Crypto and checksums

These features are opt-in. The A64 selectors follow the [Advanced SIMD instruction index](https://www.scs.stanford.edu/~zyedidia/arm64/fpsimdindex.html), including [PMULL and PMULL2](https://www.scs.stanford.edu/~zyedidia/arm64/pmull_advsimd.html). The AArch32 encodings follow the Armv8-A A32 and T32 tables for [AESE](https://mikhailarkhipov.github.io/ARM-doc/A32/aese.html), [CRC32](https://mikhailarkhipov.github.io/ARM-doc/A32/crc32.html) and related instructions. M-profile Thumb excludes these options.

| Option | A64 | A32 and Thumb |
|---|---|---|
| `AES` | AESE, AESD, AESMC, AESIMC | Same four with Q operands |
| `PMULL` | PMULL and PMULL2 on 64-bit inputs | VMULL.P64 |
| `SHA1` | SHA1C, SHA1M, SHA1P, SHA1H, SHA1SU0, SHA1SU1 | All six |
| `SHA2` | SHA256H, SHA256H2, SHA256SU0, SHA256SU1 | All four |
| `SHA512` | SHA512H, SHA512H2, SHA512SU0, SHA512SU1 | — |
| `SHA3` | EOR3, BCAX, RAX1, XAR | — |
| `SM3` | SM3SS1, SM3TT1A/B, SM3TT2A/B, SM3PARTW1/2 | — |
| `SM4` | SM4E, SM4EKEY | — |
| `CRC32` | CRC32 and CRC32C with B, H, W and X inputs | B, H and W inputs |

`CRYPTO` combines AES, PMULL, SHA1 and SHA2. `CRYPTO_EXT` adds SHA512, SHA3, SM3 and SM4. CRC32 is a separate integer option, usable even with `NO_FP`. The polynomial byte multiply remains part of base A64 SIMD. Use `crypto::operation` to identify a decoded selector and `crypto::assemble` to construct it. `crypto::q32` names AArch32 Q0–Q15 with IDs 160–175. VMULL.P64 also takes two D registers using `FpView::D`. The Thumb crypto and CRC forms reject active IT state.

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

For [MSR immediate](https://www.scs.stanford.edu/~zyedidia/arm64/msr_imm.html), `Form::field` identifies the first operand and `Form::field_name` gives its name. UAO, PAN, SSBS and DIT use their respective extension bits. ALLINT and PM require NMI and EBEP respectively and accept values 0 or 1. Other fields preserve all four CRm bits. TCO requires MTE or MTE2 in `options`. Streaming-state and flag operations have separate catalogs. The [system tests](tests/system64.rs) reassemble 4,809 words with LLVM MC 21.1.0, including 4,352 SYSP encodings across all CRn and CRm combinations for fixed op1 and op2.

All three modes support CLREX, DMB, DSB and ISB. `system::barrier` builds a memory or synchronization barrier with a four-bit architectural option. Thumb barriers can carry an IT predicate. A64 also supports HINT, DCPS1–3, ERET, DRPS, MRS, MSR including immediate SPSel and DAIFSet/Clr, SYS, SYSL and SYSP. See the [direction-sensitive register inventory](SYSTEM_REGISTERS.md) for all 1,511 assigned register selectors. Use `system::operations()` for [444 named selectors](SYSTEM_OPS.md). The numeric forms retain the remaining fields. The [other A64 aliases](A64-ALIASES.md) have independent examples.

The [MRS encoding](https://www.scs.stanford.edu/~zyedidia/arm64/mrs.html) places the 16-bit system register specifier in bits 20–5. MRS and MSR use that value directly as the register ID, in the range 0x8000–0xffff. `system::Register::new` packs op0, op1, CRn, CRm and op2. Use `system::Register::from_id`, `fields` and `name` to inspect it. `system::transfer` builds either direction of a register transfer. Access to NZCV is reflected in the flag masks. Unallocated system fields retain their generic spelling. Hardware availability, privilege, cache and TLB state, special behavior of extension-defined hints and the complete named register catalog are outside this model.

## Apple A64 vendor profile

`APPLE_M1_MAX` is A64 with `APPLE_M1_SYS` (bit 24) and `APPLE_AMX` (bit 25). The shared preset name is `apple-m1-max`. Both options are A64-only. This preset selects a vendor vocabulary and matrix instruction set. Standard Arm extensions remain individually selectable. It makes no prediction about other Apple chips, privilege, operating system support or the AMX enable state.

### Register names

`APPLE_M1_SYS` selects 45 aliases for implementation-defined MRS and MSR selectors. It changes no operand IDs, access masks or encoding bits. For example, `00 f0 39 d5` prints as `mrs x0, pmcr0_el1`. Generic A64 or formatting with `no_aliases` yields `mrs x0, s3_1_c15_c0_0`. Use `system::Register::name_for(profile, read)` to resolve names and `apple::register(alias)` to look them up case-insensitively. `apple::M1_REGISTERS` lists the complete inventory. Aliases identify selectors in either direction. A name alone gives no assurance that reading or writing it on a particular core is permitted.

| Selectors | Evidence |
|---|---|
| 19 performance counters, control, status and event registers | [Apple XNU counter accesses](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/monotonic_arm64.c), [XNU event selection](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/kpc.c) and [Linux M1 PMU names](https://github.com/torvalds/linux/blob/v6.18/arch/arm64/include/asm/apple_m1_pmu.h). PMC8 and PMC9 use CRm 9 and 10. |
| 4 interrupt request, status and control registers | [XNU IPIs](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/machine_routines.c) and the [Linux Apple interrupt driver](https://github.com/torvalds/linux/blob/v6.18/drivers/irqchip/irq-apple-aic.c#L166-L188) |
| 17 HID and EHID selectors, 2 AMX selectors, SIQ_CFG_EL1, ACC_CFG and CYC_OVRD | [Asahi m1n1 definitions](https://github.com/AsahiLinux/m1n1/blob/main/src/cpu_regs.h) used in [T6001 initialization](https://github.com/AsahiLinux/m1n1/blob/main/src/chickens.c), including the union of [Firestorm](https://github.com/AsahiLinux/m1n1/blob/main/src/chickens/firestorm.c) and [Icestorm](https://github.com/AsahiLinux/m1n1/blob/main/src/chickens/icestorm.c) paths |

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

The [Apple tests](tests/apple.rs) examine all 1,024 words in the candidate block. The 706 recognized words comprise 22 selectors times 32 X-register indices plus SET and CLR. All 706 reconstruct exactly. The other 318 remain unsupported. The [optional LLVM check](tests/extension_inventory.rs) matched 90 MRS and MSR encodings against LLVM MC 21.1.0 targeting `apple-m1` using independent generic selector spellings. This verifies fields in both directions. It does not validate alias names, AMX semantics or hardware access permissions. No tests execute the target instructions.

```sh
cargo test -p varcha-arm --all-features --test apple
cargo test -p varcha-arm --all-features --test extension_inventory -- --ignored llvm_apple --nocapture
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

`Info::feature` and `Info::extensions` give the minimum primary option and extension masks. SVE2 satisfies SVE for every form. Set `SVE2` and `ext::SVE2P1` for SVE2.1. SVE2.3 includes SVE2.2, which includes SVE2.1. The revision bits alone do not enable SVE2. Where Arm permits an alternative SME path for a transfer, `streaming_feature` and `streaming_extensions` give its masks. A zero `streaming_feature` means no alternative gate. These masks do not model execution controls or the current streaming mode. The two matrix options occupy bits 32 and 33. Each requires explicit SVE or SVE2. BF16 alone remains valid for Advanced SIMD. The scalable H arithmetic and complex forms follow their SVE gates independently of the Advanced SIMD FP16 and FCMA switches.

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
cargo test -p varcha-arm --all-features --test sve_intx
cargo test -p varcha-arm --all-features --test sve_intx_inventory -- --ignored llvm_sve_intx
# Set VARCHA_LLVM_ARM23 to the LLVM 23 llc executable for this check.
cargo test -p varcha-arm --all-features --test sve_intx_inventory -- --ignored llvm_arm23_sve_intx
```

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
cargo test -p varcha-arm --all-features --test sve_memory
cargo test -p varcha-arm --all-features --test sve_memory_inventory -- --ignored llvm_sve_memory
# Set VARCHA_LLVM_ARM23 to the LLVM 23 llc executable for this check.
cargo test -p varcha-arm --all-features --test sve_memory_inventory -- --ignored llvm_arm23_sve_memory
```

### Original selector checks

The following original selector counts exclude MOVPRFX, streaming instructions and the 90 transfer and 124 integer identities added in the separate sweeps. The reserved-word sample now uses 0x44040000 in place of 0x44440000, which is an SVE2.3 SDOT.

[Selector tests](tests/sve_inventory.rs) vary bits 23–10 under 16 high bytes and nine low-field combinations. The accepted forms yielded 1,348 base SVE identities with 286 names, 608 SVE2 identities with 190 names, nine SVE plus BF16 identities with six names and two precision-specific FMMLA identities. The union has 1,967 supported arrangements and 468 distinct base mnemonics. Arrangements include element widths and addressing modes. The selector and mixed-operand sweeps compare words accepted by this backend. The independent FP and vector-address sweeps and hand-written fixtures check acceptance separately.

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
cargo test -p varcha-arm --all-features --test sve --test sve_float --test sve_gather --test sve_inventory -- --include-ignored --nocapture --test-threads=1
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

### Execution state

`sme::info` accepts decoded and assembled instructions carrying the `MATRIX` modifier, including disabled forms. Its `state_required` mask uses SM = 1 and ZA_ENABLED = 2. A profile enables checked encoding. Use `Info::transition(incoming)` separately to test the current SVCR bits. A64 decoding always uses the default stream state.

| Required bits | Instructions |
|---:|---|
| 0 | SMSTART/SMSTOP and streaming vector length operations |
| 1 | Streaming Z and predicate operations, PN-governed group transfers and Z-pair table LUTI6 |
| 2 | Tile-mask or ZT0 ZERO, whole-row ZA transfers, ZT0 loads, stores and scalar MOVT |
| 3 | ZA arithmetic, tile-slice transfers, MOVA, MOVAZ, slice ZERO, vector MOVT and all ZT0 lookups |

The transition helper rejects missing required bits and unknown input bits. For a successful instruction, the new state is `(incoming & !state_written) | state_value`. Setting an already-set bit has no reset effect. A change to SM clears Z, P and FFR and resets FP state. A transition into ZA-enabled state zeroes ZA and, on SME2, ZT0. Disabling ZA makes those registers arbitrary. The returned flags describe these conditional changes separately from the operand masks. System-register names include SVCR, SMCR, SMPRI, SMPRIMAP, SMIDR, ID_AA64SMFR0 and TPIDR2. General MRS/MSR instructions retain their system forms. A write to SVCR from a register needs the runtime value to derive a new state.

### Construction and effects

```rust
# #[cfg(feature="asm")]
# fn example() -> varcha_core::Result<()> {
use varcha_arm::{A64, SME, sme, sve};
use varcha_core::Operand::Imm;
let profile = A64.with_options(SME);
let start = sme::assemble(profile, 0, sme::Op::SMSTART, &[Imm(3)])?;
let active = sme::info(&start).unwrap().transition(0)?;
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

Shared SVE2.1 and SME2 forms retain the `MATRIX` modifier and use the SME query and assembly interfaces. These include PEXT, PTRUE, CNTP, WHILE, clamps and contiguous group transfers. If SVE2 with SVE2P1, SVE2P2 or SVE2P3 is selected, `sme::info` reports `feature = SVE2`, `extensions = SVE2P1` and no required streaming state. This route accepts VL in multiples of 128 bits through 2048. The SME2 route requires SM and a power-of-two SVL. [The shared comparison](tests/shared_sve.rs) checks 3,218 encodings under each profile, including all 1,024 paired PEXT encodings.

Use `sme::Op::of` to preserve an existing form or `from_code` with its operand fields cleared. State selectors 1, 2 and 3 select SM, ZA and both. ZERO takes an eight-bit D-tile mask. A single bit in `za_read` or `za_written` denotes one Q tile. For instance ZA0.S aliases Q tiles 0, 4, 8 and 12. A W-indexed array access can reach any tile, so its mask covers all 16. Partial writes count as writes. Inactive lanes retained by merging predicates count as reads.

- IDs 672–687 represent numbered tiles. `sme::ZA` and `sme::ZT0` identify whole storage. A slice takes a tile, W12–W15 and the first offset. The form fixes orientation, range count and element size.
- In ZA array arithmetic the matrix is implicit. Operands hold W8–W11, first offset, the source registers and, where needed, a lane. `za_bits`, `za_slices` and `vgx` describe the arrangement. A wrapping list records its first register and the resulting read mask may include both Z31 and Z0. Group size, alignment and tied operands are checked.
- PN counters alias P registers. The paired P destination of PEXT or WHILE uses its first register. [PEXT](https://arm.jonpalmisc.com/latest_aarch64/pext_pp_rr) permits any first register, including P15 followed by P0. VLx2 and VLx4 use immediate 2 and 4. WHILE writes N, Z and C and clears V.
- For a group transfer, `stride` describes register spacing. The addresses are contiguous. `transfer_bytes(svl_bits)` gives the maximum footprint before predication. The supported SVL values are 128, 256, 512, 1024 and 2048 bits. ZT0 always occupies 64 bytes. `byte_offset` converts a scaled displacement to bytes with overflow checking. A ZA row's displacement must equal its slice offset.

[MOVPRFX](https://www.scs.stanford.edu/~zyedidia/arm64/movprfx_z_p_z.html) uses the SVE API for both predicated and unpredicated forms. Its feature field reports SVE. SME also enables this encoding for streaming use. Preserve the adjacent destructive operation and the architectural restrictions on destination, predicate and element size. The single-instruction encoder does not validate or relocate a prefix pair as a unit.

The [outer-product catalog](MOP4.md) adds 136 quarter-tile forms, 13 structured sparse forms and two predicated FP8 FMOPA forms. These require SME2 plus bits in `Profile::extensions`. Check `sme::Info::extensions` alongside `feature`. The catalog also includes the 34 earlier predicated outer products.

The [later matrix and grouped-vector forms](SME-GROUPS.md) add 130 IDs covering MOVAZ, slice ZERO, LUTI2/4/6, vector MOVT, grouped FMUL, FAMIN/MAX, FSCALE and FP8 conversions and ZA products. The tile-mask ZERO operand above is specific to the earlier form. Slice ZERO takes a W register and first slice offset. Check `Info::minimum_svl()` separately from SVCR and the feature profile.

This scope excludes general validation of the streaming legality of other A64 instructions, full SVE2.1 and SME2.1 or later profiles, runtime exceptions, privilege checks, and data-dependent FP status or lane values.

### Independent comparisons

The [fixture test](tests/sme_inventory.rs) uses [LLVM's AArch64 MC data at 3623fe6](https://github.com/llvm/llvm-project/tree/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64). Set `VARCHA_LLVM_AARCH64` to that directory containing SME and SME2. It reads positive CHECK-INST and CHECK-ENCODING pairs in 50 SME files and 117 SME2 files. Diagnostic, directive, feature, streaming-mode, FA64 and MPAM files are outside this comparison. All 10,380 rows matched after case and whitespace normalization. A mnemonic-only SMSTART check uses the complete spelling from smstart.s. The 6,397 distinct words include 806 matrix form IDs, 18 MRS/MSR rows and eight uses of the same MOVPRFX word.

For the original SME and SME2 profile, LLVM MC 21.1.0 independently matched 2,908 selector samples across 970 matrix form IDs and 146 mnemonics. Reassembling the preferred and distinct alias-free spellings produced 3,082 matching words. A separate bounded comparison of eight high bytes classified 1,036,288 words, matching all 276,899 accepted spellings and 759,389 rejections. Varcha retains 26,017 of those rejections as disabled forms, including 6,896 later outer products. A further nine MOVPRFX cases assemble with suitable followers. The [direct tests](tests/sme.rs) exercise state, effects, operand links, profile restrictions and rejected edits. These sets overlap. They do not execute the instructions or measure a complete architectural denominator. For the command below also supply the `SME2p1`, `SME2p2`, `SME2p3`, `FP8_SME2` directories and LLVM 23 `llc` described in [the fixture guide](SME-GROUPS.md).

```sh
cargo test -p varcha-arm --all-features --test sme --test outer --test sme_late --test sme_inventory -- --include-ignored --nocapture --test-threads=1
```

## A64 floating point and Advanced SIMD

The default A64 profile enables scalar floating point and Advanced SIMD. Add `FP16` for half-precision arithmetic. Basic conversions between H and S or D are available in the base profile. `NO_ASIMD` disables SIMD data processing and structures while keeping scalar FP and shared register transfers. `NO_FP` disables both and the shared transfers. SVE, vector extensions and crypto conflict with either exclusion. FP16, JSCVT and FRINTTS conflict with NO_FP. These exclusions apply only to A64.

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

`Form::of` recovers the selector from a decoded instruction. `Form::destination` distinguishes replacement, accumulation, preservation of the low 64 bits by FCVTN2 and potential scalar merging according to FPCR. The register masks conservatively include old Rd for all three kinds of read-modify-write. `uses_fpcr()` and `uses_fpmr()` indicate control-register inputs. FSCALE uses FPCR alone. The [FP8 formats and scaling factors](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/part-1-introduction-to-arm-fp8-8-bit-floating-point-formats) for conversions and arithmetic depend on FPMR.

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

The [independent comparisons](tests/mixed_inventory.rs) check 10,680 words against LLVM MC 21.1.0, including reserved fields and all byte, pair, group and table segment choices. All 8,136 accepted words match normalized text and exact reassembly with the corresponding LLVM feature and `-fullfp16`. All 2,544 other probes fail decoding. These 101 fixed IDs cover 82 AARCHMRS 2026-03_rel build 751 records. Six more IDs cover four FP16 records. The [LLVM 23 tests](tests/arm23.rs) verify all 393,216 words of those six forms. `Form::feature()` returns the required option mask and `Form::extension()` the extension mask. Counts describe separate, overlapping checks.

```text
cargo test -p varcha-arm --all-features --test mixed
cargo test -p varcha-arm --all-features --test mixed_inventory llvm_mixed_precision_and_table_fields -- --ignored
```

With `VARCHA_LLVM_AARCH64` set to the [pinned LLVM MC directory](https://github.com/llvm/llvm-project/tree/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64) containing `armv9.6a-fcvt.s` and `FP8/`, run `cargo test -p varcha-arm --all-features --test mixed_inventory llvm_arm_files_mixed -- --ignored`. This checks 153 distinct words across 93 form IDs from eight files. The scalar assembly file omits SCVTF and UCVTF, covered separately by the field comparison. FP16-input FDOT and FMMLA, and scalable or matrix-register versions of these extensions, are outside this catalog.

### Coverage checks

Counts below are distinct Varcha form codes from `tests/fp_inventory.rs`. Widths and register arrangements can select different forms. Mnemonics count decoded base operations before display aliases. Some names occur in multiple rows.

| Group | A64 forms | A64 with FP16 forms | All listed FP/SIMD extensions and crypto | Extended mnemonics |
|---|---:|---:|---:|---:|
| Scalar FP including upper-lane FMOV | 140 | 208 | 218 | 48 |
| Advanced SIMD including scalar forms | 1,389 | 1,563 | 1,689 | 309 |
| Register and structure transfers | 487 | 487 | 487 | 20 |
| Combined | 2,016 | 2,258 | 2,394 | 342 |

The census varies every combination of bits 23–10 over 40 selected high bytes, with representative low registers and four extra low-field variants for scalar FP. It includes vector crypto and excludes integer CRC and system encodings. With all listed extensions, Varcha accepted 309,852 of 720,896 candidates. Every accepted word encoded back exactly, and each form was rebuilt with the typed API. LLVM MC 21.1.0 reassembled the text of 309,661 samples byte for byte and cleared architecturally ignored bits in 51 [DUP](https://www.scs.stanford.edu/~zyedidia/arm64/dup_advsimd_gen.html) and 140 [INS](https://www.scs.stanford.edu/~zyedidia/arm64/ins_advsimd_elt.html) samples. Varcha retains those bits in `COPY_UNUSED`.

The independent decoder check fixes bits 9–0 to 0x20 and sweeps 24 high bytes with all combinations of bits 23–10. LLVM and Varcha agreed on 393,216 accept/reject decisions, including 104,466 valid encodings. `tests/extension_inventory.rs` adds 332 LLVM assembly checks covering all 41 A64 and 21 each A32 and Thumb crypto/CRC selectors with four register patterns. It also checks 98,304 A64 MRS, MSR, SYS and SYSL spellings covering every op0 value from 1 to 3, every remaining selector and both directions with fixed Rt. This measures structural encoding and text round trips. It cannot establish hardware validity of generic system fields, complete ISA coverage or execution semantics.

`tests/fp.rs` adds 99 individually selected LLVM assembly examples, plus checks for conditions, profile gates, register classes, read/write masks, edited operands and relocated literal targets. Normal builds and tests require no external assembler. To rerun the independent assembly check with an AArch64-capable `llvm-mc` on PATH, run the following command at the workspace root.

```text
cargo test -p varcha-arm --all-features --test fp_inventory --test extension_inventory -- --include-ignored --nocapture
```

## Operand and movement rules

The facade widens standalone Thumb B and conditional B to B.W when needed. `BranchPolicy::Direct` can extend A64 [B.cond](https://www.scs.stanford.edu/~zyedidia/arm64/b_cond.html), CBZ/CBNZ and [TBZ/TBNZ](https://www.scs.stanford.edu/~zyedidia/arm64/tbz.html), plus Thumb conditional B.W and CBZ/CBNZ. An inverted test skips a B or B.W. The original operands and status inputs survive. AL and NV have no inverse. Neither IT nor VPST permits expansion inside the group. The last transfer must still fit a signed 26-bit word displacement on A64 or a signed 24-bit halfword displacement from PC on Thumb.

The [layout tests](../../crates/disasm/tests/arm_layout.rs) check both range endpoints, movement across blocks, invalid alignment, predicate groups and every A64 bit number and register. With LLVM MC 21.1.0, [independent assembly](../../crates/disasm/tests/arm_layout/llvm.rs) checked all 4,238 A64 pairs and 180 Thumb examples across A and M profiles in both byte orders. To reproduce, run `cargo test --frozen -p varcha --features arm,layout --test arm_layout -- --include-ignored`.

Form codes identify fixed instruction bits within a profile. IT uses 0xbf01 to distinguish it from NOP. The condition helper reads the predicate, and vector_then identifies the active Then or Else arm of a VPT or VPST group. Flags use N=8, Z=4, C=2 and V=1. Operand read and write masks describe the operation when executed. WRITEBACK marks a base update, POST_INDEX the address mode, LINK the return address update and INTERWORK an execution-state transition.

A64 register IDs 0–30 represent W registers and 32–62 represent X registers. WZR, XZR, SP and WSP have distinct constants. SVE interleaved structure operands contain the first Z register (96–127), group count, governing predicate register (128–135) and an address. A32 and Thumb use register numbers 0–15 and MVE Q registers 160–167.

A64 logical immediates expose the expanded 32-bit or 64-bit mask as operand 2. Encoding preserves ignored rotation bits for an unchanged mask. A new mask must consist of a rotated run of ones repeated at a power-of-two interval. The bitfield forms expose immr and imms as operands 2 and 3. Formatting selects aliases such as TST, MOV, LSL, UBFX, BFC, SXTW and ROR while the instruction retains its base mnemonic and original operands.

Use the returned state for the next sequential decode. Retrying after a short input retains the original state. A seek outside the group starts with default state. Preserve an IT, VPT or VPST group with encode_group, which validates the complete ordered sequence into scratch space before committing. A single predicated member cannot move independently. Literal memory operands use absolute targets. A32 logical-immediate edits retain the rotation class because it can affect carry.

With asm enabled, branch(A64, 0x1000, 0x2000, true) constructs a BL. The page_address constructor takes a profile, instruction address, X register number and full destination and returns an explicit ADRP plus ADD pair. Retarget such a pair together. The [A64 page association guide](PAGE_PAIRS.md) shows how to bind an ADRP and its ADD or unsigned-offset transfer to one label, absolute address or relocated source with a signed byte addend. The library never infers a pairing between arbitrary instructions. Unreachable targets return Range. Only the [explicit A64 branch policies](VENEERS.md) permit a long transfer through X16 or X17. These instruction-only veneers use no literal pools.

Run cargo test -p varcha-arm --all-features. Examples in tests/native.rs and tests/masks.rs use Arm instruction bytes checked with LLVM MC 21.1.0, including SVE and MVE. Deterministic word sweeps check internal decode and encode agreement separately. The mask tests enumerate every N, immr and imms combination at both register widths.
