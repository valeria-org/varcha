# A64 typed assembly and inventory

Use a checked family constructor when creating a new instruction. The input is a profile, instruction address and typed operands, plus a form identifier or a family-specific selector. A successful construction has no source bytes. Its operands describe the underlying instruction even when the formatter prefers an alias. Checked encoding validates register classes, the profile, placement and immediate ranges before emitting bytes.

## Selecting a mnemonic

Use [`arm::select`](src/select.rs) in Rust, `va_arm_select` in C, `varcha::arm::select` in C++17 or `arm_select` in Python. These entry points take a profile, instruction address, case-insensitive ASCII name, typed operands and an optional condition field. Use the same explicit operand lists as the 159 integer and 51 branch forms. `b` with no condition is an unconditional branch. Supply the condition separately to request a conditional branch. Absolute destinations use a target operand. Integers used for ordinary immediates have no address semantics.

`nop` and `ret` accept no operands. The latter uses X30. For `add`, `adds`, `sub`, `subs`, `cmp` and `cmn` a final register requests an unshifted register operation, and a final unsigned immediate requests the actual value including any implied shift. These shortcuts use the same validated constructors as the exact form API.

A five-operand 32-bit ADD or SUB can have two distinct meanings. For example, W0, W1, W2, 0, 1 can select LSL by one bit or UXTB followed by LSL by one bit. Both pass the integer operand checks. Selection reports `Context` and leaves the output unchanged. Choose the [integer form](src/integer.rs) with the intended interpretation explicitly. The same issue applies to ADDS and SUBS.

The [independent inventory comparison](tests/typed_inventory.rs) exercises 1,750 integer examples and 585 branches. It rebuilt 1,722 integer instructions and every branch by mnemonic. For the other 28 requests the checker constructs both legal forms and requires the ambiguity error. Exact-form assembly succeeds on all of them.

### Scalar integer aliases

The selector accepts [scalar aliases](src/select/alias.rs) in assembly operand order and returns the underlying form. Its register roles, flags and encoded condition match decoding those four bytes. Formatting may prefer a different spelling of the same word.

**MOV produces one instruction.** Use two registers of the same width, or a destination and the full immediate value. A register copy uses ORR with a zero source. Copies to or from SP or WSP use ADD with zero, where register 31 denotes the stack pointer. Mixing a zero register and a stack pointer fails.

An immediate first tries MOVZ, then MOVN, then ORR with a logical bitmask. For example, `mov w1, #0xffffffff` uses MOVN and `mov x1, #0xffffffff` uses ORR. XZR and WZR permit only the wide forms. SP and WSP permit only ORR, even when a wide form could encode the value in an ordinary register. Use `Imm` for an unsigned bit pattern or `Signed` for a signed value. For a W register, `Imm(0xffffffff)` and `Signed(-1)` agree. `Imm(u64::MAX)` returns `Range`. For larger constants that require multiple instructions, select MOVZ or MOVN and the necessary MOVK operations explicitly.

| Alias | Typed operands |
| --- | --- |
| CMP, CMN | Register and register or unsigned immediate. For an explicit shift or extension, append kind and amount to the two registers. Overlapping W forms return `Context` as for SUBS or ADDS. |
| TST | Register and a logical mask, or two registers with optional shift kind and amount |
| NEG, NEGS, MVN | Two registers with optional shift kind and amount |
| NGC, NGCS, REV64, CMPP | Two registers. REV64 requires X registers. CMPP requires MTE. |
| MUL, MNEG, SMULL, SMNEGL, UMULL, UMNEGL | Destination and two sources. Long forms take X, W, W. |
| CSET, CSETM, CINC, CINV, CNEG | Destination only for CSET and CSETM. Otherwise add one source. Supply condition 0 through 13 separately. The underlying form uses the inverse. |
| LSL, LSR, ASR, ROR | Destination, source and a register or unsigned shift less than the register width |
| BFI, BFXIL, SBFIZ, UBFIZ, SBFX, UBFX, BFC | Destination, source, least significant bit and width. Omit the source for BFC. The field must be nonempty and fit. |
| SXTB, SXTH, SXTW, UXTB, UXTH | Destination and a W source. SXTW requires an X destination. UXTB and UXTH require W destinations. |

[Independent alias checks](A64-ALIASES.md#typed-alias-selection) compare source operands directly with LLVM encodings.

### Fixed-width SIMD

The [SIMD selector](src/select/vector.rs) uses register views to distinguish operations with the same spelling. For example, ADD accepts three X registers, three scalar D registers or three matching vector views such as V16B. For ordinary GPR AND, ANDS, BIC, BICS, ORR, ORN, EOR and EON, three registers select LSL by zero.

```rust
use varcha_arm::{A64, FpView::V4S, select, simd::reg};
use varcha_core::Operand::{Imm, Reg};
let d = reg(V4S, 1)?;
let n = reg(V4S, 2)?;
let m = reg(V4S, 3)?;
let sum = select(A64, 0, "fadd", &[d, n, m], None)?;
let copy = select(A64, 4, "mov", &[d, Reg(2), Imm(2)], None)?;
assert_eq!(copy.mnemonic, "ins"); // MOV V1.S[2], W2
assert_eq!(sum.mnemonic, "fadd");
# Ok::<(), varcha_core::Error>(())
```

- Arithmetic, widening, narrowing, shifts, reductions, permutations and mixed-precision operations take explicit views in operand order. A by-element operation places the lane after the registers. FCMLA appends its rotation in degrees.
- For a lane use the full V16B, V8H, V4S or V2D view. INS and its MOV alias take destination, source, destination lane and optionally source lane. DUP from a vector and extraction to a GPR take the source lane last. A whole-vector MOV uses two V8B or two V16B registers.
- MOVI, MVNI and logical immediates use an unsigned byte and an optional shift where the arrangement allows it. MOVI on D or V2D takes the expanded 64-bit mask with each byte equal to zero or 255. Vector FMOV takes the raw element bits, as returned by the corresponding scalar constant helper.
- An omitted shift means LSL by zero. MOVI or MVNI on V2S or V4S with shift 8 or 16 can encode LSL or MSL and returns `Context`. Name the intended constant instead: a single immediate above 255 is the shifted value, before the inversion of MVNI or BIC, and at most one encoding gives it, because LSL leaves the low byte clear and MSL sets it. For example, `Imm(0x1200)` selects `movi v1.2s, #0x12, lsl #8` and `Imm(0x12ff)` selects `movi v1.2s, #0x12, msl #8`. The same applies to 4H, 8H and the logical immediates, which have LSL only. The exact form still works: `simd::Op::from_code(0x0f00_0400)` and `simd::Op::from_code(0x0f00_c400)` select the LSL and MSL variants of MOVI Vn.2S. These are form codes with variable fields cleared.
- Structure loads and stores take the first vector register, list length, memory and optional lane. For this family the memory width is the **total transferred bits**. LD1R on V4S reads one 32-bit value. A full single-register LD1 on V4S reads 128 bits. Post-indexed operations require a checked exact form so the selector cannot add writeback implicitly.
- PMULL and PMULL2 take V8H with V8B or V16B inputs for byte products. For 64-bit inputs, use V1Q with V1D or V2D inputs and enable PMULL. The [crypto catalog](src/crypto.rs) checks those two forms.

The [reconstruction test](tests/selector_simd.rs) identifies 6,937 corroborated words by the `_asisd` and `_asimd` substrings of the pinned Arm record names. Using the decoded operands, 5,815 words reconstruct by name across 595 distinct records and 1,501 form IDs. It verifies both exact choices for 34 ambiguous MOVI or MVNI words. The remaining 1,088 post-indexed structures require an explicit form. These counts overlap other family checks. The [alias checker](../../tools/check_a64_aliases.py) independently starts from source operands for nine aliases and 35 SIMD and GPR controls.

```text
cargo test --frozen -p varcha-arm --all-features --test selector_simd -- --include-ignored
```

### Scalar floating point

The selector also accepts the 266 [scalar FP forms](SCALAR-FP.md). Use H, S or D views for FP registers. The register classes distinguish integer conversions from conversions within the FP bank. A fixed-point conversion adds a fractional-bit count. High FMOV uses V2D and a final lane immediate of 1. Supply a separate condition only for FCSEL, FCCMP and FCCMPE.

```rust
use varcha_arm::{A64, FpView::D, select, simd::{reg, scalar}};
let args = [reg(D, 0)?, scalar::constant(D, 1.5)?];
let load = select(A64, 0x100, "fmov", &args, None)?;
assert!(load.bytes.is_empty());
# Ok::<(), varcha_core::Error>(())
```

All 3,090 scalar FP words from the Arm and LLVM inventory select the same instruction as the dedicated family constructor. The [SDK check](../../tools/check_arm_fp.py) also selects the 1,612 base-profile words, requires profile errors for the other 1,478, and rejects all 3,090 when FP is disabled. A mnemonic outside the supported families still reports `Unsupported`.

### Loads, stores and prefetch

Single transfers use a register and a memory operand. Pairs use two registers and one memory operand. The memory width counts bits in one element, including the narrower source of a sign-extending load. Use zero for a prefetch hint and an unsigned immediate for the hint number. An ordinary base is X0 through X30 or SP. A literal LDR, LDRSW or PRFM accepts either a PC-based memory operand with an absolute target or just a target operand.

| Address | Selection |
| --- | --- |
| Byte displacement with scale zero | Prefer the unsigned scaled encoding. For ordinary loads and stores, a negative or unaligned offset in −256…255 uses the unscaled form. PRFM requires its own scaled range. |
| Explicit LDUR, STUR or PRFUM spelling | Use the signed nine-bit byte displacement even when the scaled form fits. |
| LDTR or STTR spelling | Use the unprivileged form. |
| Nonzero scale | W index with UXTW or X index with LSL. Use one for an unshifted register, including W0, or the element size in bytes for a shifted index. Indexed PRFM uses one or eight. |
| LDP, STP, LDPSW, LDNP or STNP | Offset pair or non-temporal pair. No writeback. |

Use [explicit addressing](#explicit-addressing) or the [exact form](src/load.rs) for writeback, signed indexes or a byte index with an explicit zero shift. The selection API also accepts RPRFM, LS64 and guarded stack stores. Fixed-width FP transfers use B, H, S, D or Q for singles and S, D or Q for pairs and literals. Profile and overlap checks apply during construction.

The [tests](tests/load_inventory/selection.rs) reproduce 109 of the 209 integer and hint catalog entries by name. The other entries require explicit control over writeback (36), signed indexes (56) or zero shifts (8). The LLVM comparison assembles 652 independent source lines for integer, FP and prefetch addresses, including literal range limits.

### Explicit addressing

[`select_with`](src/select.rs) takes the same arguments as `select` plus an `Addressing`. `Addressing::Plain` behaves exactly like `select`. `PreIndex` and `PostIndex` choose the base-updating form of integer and SIMD&FP single and pair transfers, SIMD&FP structure transfers, the LRCPC3 and LSUI transfers, LDRAA and LDRAB, and the memory tagging stores. A post-indexed structure takes an immediate equal to the transfer size or an index register with scale 1. `Index(extend, shifted)` chooses a register-offset form with an explicit UXTW, LSL, SXTW or SXTX extend and shift, including an explicit zero shift on byte transfers. The addressing never comes from the operands, so `select` alone still cannot add writeback. LDUR, LDTR, literal and non-temporal spellings reject the other variants with `Error::Operand`. A request matching two forms returns `Error::Context`.

```rust
use varcha_arm::{A64, Addressing, select_with};
use varcha_core::{Memory, Operand::{Mem, Reg}};
let base = Memory { base: 33, displacement: 16, width: 64, ..Memory::default() };
let pre = select_with(A64, 0, "ldr", &[Reg(32), Mem(base)], None, Addressing::PreIndex)?;
assert_eq!(pre.code, 0xf840_0c00); // LDR X0, [X1, #16]!
# Ok::<(), varcha_core::Error>(())
```

The [offline inventory test](tests/select_addressing.rs) gives each enabled input the addressing implied by its decoded writeback and index fields. 22,931 inputs now reconstruct by name, including all 2,108 fixed-width inputs that previously needed an explicit form: 1,088 post-indexed structures, 942 other writebacks and 78 index encodings. The 93 ambiguous requests still return `Context`. The 23,169 SVE and SME inputs that `select_with` cannot name select with an [arrangement](#scalable-arrangements).

### Ordered and atomic transfers

Keep the explicit register order and memory width used by each family constructor. For example, CASP takes both compare registers, both replacement registers and a memory operand with the width of one register. The checked constructor enforces even first registers and consecutive successors. An LSE or LSUI store alias such as `staddl` or `sttaddl` takes a source and an address. The selected instruction contains the discarded result register as WZR or XZR. The selector never adds acquire ordering to a store alias.

The [catalog test](tests/atomic_catalog.rs) covers 237 integer atomic and exclusive forms, 120 floating-point atomics, 64 RCW forms, 19 ordered forms and 56 LSUI forms. Eight more ordered forms and eight LSUI forms update the base and require explicit constructors. The [LLVM address check](tests/extended_address.rs) reselects 1,052 non-writeback examples using independently supplied mnemonics. The [SDK comparison](../../tools/check_aarchmrs.py) covers 6,760 base and extended transfers in total, including the integer and floating-point loads and stores above.

### System operations and extensions

The [system catalog](src/system/forms.rs) uses numeric register IDs for MRS and MSR. For immediate MSR use the field number followed by its value. SYSP uses an index operand for the packed CRn and CRm fields. SYS defaults its final register to XZR. ISB and CLREX default to 15. When FEAT_XS is enabled, DSB options 2, 6, 10 and 14 can also identify nXS encodings. These requests return `Context`. Arm's immediate spelling of the nXS barriers, `#16`, `#20`, `#24` and `#28` for OSHNXS, NSHNXS, ISHNXS and SYNXS, names them without ambiguity, as LLVM MC 21 also accepts, and the exact form remains available.

With `APPLE_AMX`, the 24 Apple AMX operations select by their vendor names, such as `amxldx`, with one X register, or none for `amxset` and `amxclr`.

`hint` accepts an immediate from 0 to 127. Assigned operand-free hints accept their names. CHKFEAT takes X16. Use the numeric selector for hints with keywords. Dedicated pointer authentication instructions, memory tagging, crypto and CRC32 accept canonical operands. LDRAA, LDRAB and the tagged stores select the offset form. Use the family constructor for writeback.

Each memory operation stage can be selected independently. Layout still requires compatible prologue, main and epilogue stages in one block. The [catalog tests](tests/selector_catalog.rs) include every hint value, all 132 memory operation stages and the 41 fixed crypto and CRC forms. The SDK audit covers 1,631 unique selections and seven ambiguous barrier requests in these families.

### Scalable counts, predicates and streaming state

The [scalable selector](src/select/scalable.rs) uses a Z or P register ID only when the operation determines the element arrangement. Use `sve::z` and `sve::p` for these registers, or `arm_z` and `arm_p` in Python. Use exact SVE or SME forms for arrangements the name does not specify.

- CNT, INC, DEC and their saturating forms use the B, H, W or D suffix. The optional pattern and multiplier default to ALL (31) and 1. Supply both Xd and its matching Wd for a signed, widening saturating operation. A vector destination requires H, W or D.
- RDVL, RDSVL, ADDVL, ADDPL, ADDSVL and ADDSPL take a signed multiplier in −32…31. In Python, use `Operand.signed` even for a positive multiplier.
- Predicate logic and first-fault operations take explicit P registers. Two-operand MOV copies a predicate. For three P registers, MOV can either merge or zero inactive lanes. Like BRKA and BRKB this requires a policy, so the selector reports `Context`. Choose the underlying AND or SEL operation for MOV, or pass the exact SVE form. MOVPRFX by name accepts the unpredicated pair. Check the [consumer pairing rules](MOVPRFX.md) before emission.
- SMSTART and SMSTOP default to both SM and ZA. A state mask of 1 selects SM and 2 selects ZA. ZERO accepts a tile mask, the whole ZA register or ZT0. Slice addressing requires the precise matrix form. Profile availability describes support for an instruction, independently of runtime streaming state.

Select BRKA or BRKB with `sve::Op::brka(policy)` or `sve::Op::brkb(policy)`. Supply three P registers, including the governing predicate in the middle. `Policy::Merge` reads the old destination, `Policy::Zero` clears the inactive lanes. For immediate CPY, use `Element::cpy_immediate(merge, shifted)` and a signed eight-bit value. Even when shifted, the operand is the value before the shift. The [binding selectors](../../bindings/README.md#explicit-sve-policies) use the same rules.

[Offline tests](tests/selector_scalable.rs) exercise state transitions, count patterns, predicate aliases, disabled profiles and malformed roles. The installed SDK audit selects 1,194 SVE and 49 SME examples, with 24 additional BRKA and BRKB cases requiring explicit policy. The policy checks rebuild those 24 words and 24 immediate CPY words from the arrangement fields in the Arm samples.

The [predicated arithmetic catalog](SVE-PREDICATED.md) selects 309 arrangements by name, data width and operand shape. It covers 923 scalable examples requiring an exact form.

The [grouped transfer catalog](SME-TRANSFER.md) selects the full register list for LD1, ST1, LDNT1 and STNT1. Use `sme::transfer::Transfer::select` with the count, register stride and address mode. This covers 1,536 of the scalable examples requiring an exact form.

The [ZA arithmetic catalog](SME-ARRAY.md) selects 328 arrangements by operation, accumulator width, source width, VGx and source shape. This covers another 3,258 examples requiring an exact form, including FP8 and integer dot products with a 32-bit accumulator.

The [ZA tile catalog](SME-TILES.md) selects 110 arrangements for tile additions, data movement, load and store instructions. The inventory includes 722 examples assembled with these selectors.

### Scalable arrangements

A Z, P or ZA register ID carries no element size, so a scalable request also states the suffixes and qualifiers that assembly syntax writes. [`select_arranged`](src/select/arranged.rs) takes a profile, instruction address, case-insensitive canonical name, operands and an `Arrangement`. It considers every SVE and SME form ID with that name, builds each with its family constructor, and keeps those whose `sve::info` or `sme::info` matches. Exactly one form must remain: a request that several forms accept returns `Error::Context`, a name without scalable forms returns `Error::Unsupported`, and a disabled profile returns `Error::Profile`.

| Arrangement | Assembly | Default |
| --- | --- | --- |
| `Arrangement::uniform(bits)` | One width for every sized operand: `add z0.s, z1.s, z2.s` | Required, or `elements` |
| `Arrangement::elements([u16; 5])` | Width per operand, zero without a suffix: `sdot z0.s, z1.b, z2.b` is `[32, 8, 8, 0, 0]` | Required, or `uniform` |
| `with_predicate(Policy)` | `/m` or `/z` on the governing predicate | Either |
| `with_shift(bits)` | `lsl #8` on an arithmetic, CPY or DUP immediate | Either |
| `with_registers(counts, strides)` | `{z0.s-z3.s}`, `{z0.s, z8.s}` and predicate pairs | Any |
| `with_group(vgx, slices)` | `vgx2`, `vgx4` and a slice range such as `w8, 0:1` | Any |
| `with_za(bits)` | `za.s`, `za1.d` | Any |
| `with_orientation(Orientation)` | Horizontal or vertical tile slices | Either |
| `with_extend(Extend, bits)` | `[x0, z1.s, sxtw]` and the ADR index extend | Any |

`Arrangement::of(&i)` recovers every qualifier of a decoded or assembled instruction, so selecting with the decoded operands and `Arrangement::of` rebuilds it. Each call walks the scalable encoding space. For repeated selection build a `ScalableIndex` once, in caller storage of `ScalableIndexStorage::CAPACITY` words (`get_or_build`) or a supplied `u32` slice, and call `index.select`. The index holds the 3,932 SVE and SME form IDs sorted by name. It takes about 0.1 s to build in an optimized build and needs no allocator. The walk leaves the low register fields clear in unallocated space unless a probe finds a recipe there. The [catalog test](tests/select_arranged.rs) requires its result to equal the scalable forms of the exhaustive [effects ledger](EFFECTS.psv).

```rust
use varcha_arm::{A64, SVE2, Arrangement, ScalableIndexStorage, sve::z};
let mut storage = Box::new(ScalableIndexStorage::empty());
let index = storage.get_or_build()?;
let args = [z(0)?, z(1)?, z(2)?];
let dot = index.select(A64.with_options(SVE2), 0, "sdot", &args, Arrangement::elements([32, 8, 8, 0, 0]))?;
assert_eq!(dot.code, 0x4480_0000); // sdot z0.s, z1.b, z2.b
# Ok::<(), varcha_core::Error>(())
```

On the offline inventory every one of the 23,193 SVE and SME inputs that plain selection cannot name, including the 24 BRKA and BRKB requests that need a predicate policy, rebuilds by name with its arrangement. None remains ambiguous. Together with `select_with`, 46,124 of the 46,193 enabled inputs rebuild by name from their decoded operands. The other 69 are fixed-width requests that two forms accept and return `Context`. All 7,058 sampled form IDs have a by-name witness: the five that only those requests reached, MOVI and MVNI with MSL on 2S and 4S and the nXS DSB, rebuild by name through the shifted-value immediate and the `#16` to `#28` spelling.

Each of the 69 is inherent to the typed operand convention, not to Arm's syntax, which writes the distinguishing keyword. The test pins them by mnemonic:

| Requests | Forms that accept the same typed operands | Keyword the operands do not carry | By-name alternative |
| --- | --- | --- | --- |
| 28: ADD, ADDS, SUB and SUBS, 7 each | 32-bit shifted register with kind 0 to 2 and amount 0 to 4, and extended register with the same numbers | LSL, LSR or ASR, against UXTB, UXTH or UXTW | None for these values. Each form has witnesses with other values, and the integer form selects either. |
| 34: MOVI and MVNI, 17 each | 2S or 4S with shift 8 or 16, LSL and MSL | `lsl` or `msl` | The shifted value as one immediate. It names 32 of the 34. The other two have a zero byte, so their value is at most 255 and means LSL #0. |
| 7: DSB | With FEAT_XS, an ordinary DSB option 2, 6, 10 or 14 and the nXS barrier | `nXS` | `#16`, `#20`, `#24` or `#28` names the nXS form for its four inputs. The three ordinary barriers are unambiguous on a profile without FEAT_XS. |

```text
cargo test --frozen -p varcha-arm --all-features --test select_arranged
VARCHA_AARCHMRS=Instructions.json cargo test --frozen -p varcha-arm --all-features --release --test select_arranged -- --ignored
VARCHA_A64_INVENTORY=target/a64-oracle/a64/inventory.txt cargo test --frozen -p varcha-arm --all-features --release --test select_arranged -- --ignored
```

`VARCHA_A64_INVENTORY` names a saved inventory list, such as the equality oracle's, that reproduces the inventory's order digest. It replaces the AARCHMRS file and LLVM MC on hosts without them, as on rustbox on 15 December 2026, where the run reproduced the counts above.

A second test walks all 7,648 form IDs of the exhaustive [effects ledger](EFFECTS.psv), not only the sampled ones, on the broad profile with both Apple options. 3,812 representatives rebuild by name with `select_with`, 3,822 with their arrangement and the nXS DSB through `#16`. The zero fields of twelve representatives make the request ambiguous: the shifted and extended W ADD, ADDS, SUB and SUBS with amount 0, and MOVI and MVNI with MSL and a zero byte. Another word of each form, with a shift of 5, an SXTB extend or a nonzero byte, rebuilds by name. The unallocated PSTATE form is never available, so no constructor builds it.

```text
cargo test --frozen -p varcha-arm --all-features --release --test select_arranged -- --ignored ledger_forms
```

## Building a block

The Rust facade’s [`arm::Assembler`](../../crates/disasm/src/arm_asm.rs) shares statement storage and label allocation with x86. Use `with_storage` for a fixed buffer. The [example](../../README.md#building-typed-blocks) assembles a loop without an allocator. For multiple blocks, choose disjoint label ranges with `with_label_base` or `new_with_label_base` and pass their `block(base)` views to the common layout engine.

- Use `Gpr::W(n)` and `Gpr::X(n)` for registers 0 through 31. Index 31 always denotes the zero register. Use `Gpr::Sp` or `Gpr::Wsp` for a stack pointer. The assembler validates the width and role at each use.
- `add`, `adds`, `sub`, `subs` and `cmp` accept an unshifted register or a `u32` immediate. The immediate must fit 12 bits directly or after an exact right shift by 12. `emit` accepts a mnemonic. `integer` takes a specific catalog form, validation IP, explicit operands and optional condition.
- `b`, `bl`, `b_cond`, `cbz`, `cbnz`, `tbz`, `tbnz` and `adr` take labels. `literal(name, rt, label)` binds a literal LDR, LDRSW or PRFM to a word-aligned datum. Beyond 1 MiB, the direct and A64 veneer policies [expand the load](VENEERS.md#literal-loads-beyond-1-mib) to ADRP and the unsigned-offset load. Layout reports `Alignment` for an unaligned datum and `Range` when no expansion applies. [The literal tests](../../crates/disasm/tests/a64_literals.rs) check all eight literal forms at both range limits and against LLVM MC 21 objects, and 114 expansions against LLVM MC and LLD. For bit tests, a low bit of an X register encodes the corresponding W register. `branch_to` accepts a direct branch form, operands before its target, an optional condition and a label. Use `br`, `blr`, `ret` and `nop` for register transfers and padding instructions.
- For other families, pass a typed or decoded instruction to `exact`. The backend’s `arm::exact` checks the profile and current operands, clears the source span and recovers derived metadata. [The typed inventory](tests/typed_inventory.rs) compares this reconstruction with each family constructor. Unavailable inputs must be kept for inspection or replay. To keep the original mapping when moving decoded code, use `push` with a borrowed statement.

With `asm` enabled, [`integer::AddSub`](src/integer.rs) and [`branch64::TestBit`](src/branch64.rs) expose these rules for individual instructions. For instance, `integer::AddSub::Add.assemble(p, ip, Reg(32), Reg(33), Imm(4096))` builds an ADD with the shifted imm12. `branch64::TestBit::Tbnz.assemble(p, ip, Reg(33), 7, target)` takes an absolute address. The typed block methods use the same checked construction directly, so a client using these methods alone can omit mnemonic dispatch at link time. CMP uses SUBS with the matching zero register.

The [typed construction tests](../../crates/disasm/tests/arm_asm/narrow.rs) compare statements and failures with `select`. They exercise every imm12 field with both shifts, every W and X register identifier in each operand role, stack and zero registers, all 256 caller-supplied bit numbers, and targets on both sides of the test-branch displacement limits.

The [LLVM comparison](../../crates/disasm/tests/arm_asm_llvm.rs) covers 2,164 encodings including all 16 condition fields, 192 bit tests and 16 branch and address limits. Another 19 cases reject out-of-range operands and destinations. [Offline tests](../../crates/disasm/tests/arm_asm.rs) cover failure recovery, forward and backward references, multi-block placement, source mapping, edits and output capacity.

## Scalar integer forms

[`integer::forms()`](src/integer.rs) enumerates 159 canonical forms. The original 74 keep their enumeration positions. An additional 32 immediate and address forms, 48 register forms and five exception immediates use the same Rust, C, C++17 and Python interfaces. Branches have a [separate catalog](README.md#a64-branch-construction).

Use register IDs 0–30 for W0–W30 and 32–62 for X0–X30. WZR and XZR use 31 and 63. SP and WSP use 64 and 65. For example, an ADD immediate can write SP while the corresponding flag-setting operation writes XZR. Pass condition codes only for conditional select and compare. Supply every canonical operand, including a shift of zero or a zero register hidden by an alias.

| Forms | Operand order |
|---|---|
| [ADR](https://www.scs.stanford.edu/~zyedidia/arm64/adr.html), [ADRP](https://www.scs.stanford.edu/~zyedidia/arm64/adrp.html) | X destination, absolute target. ADR uses a signed 21-bit byte offset. ADRP uses a signed 21-bit page offset from the instruction's 4 KiB page and requires a page-aligned target. |
| [ADD](https://www.scs.stanford.edu/~zyedidia/arm64/add_addsub_imm.html), SUB and flag-setting immediate forms | Destination, base, 12-bit immediate, LSL amount of 0 or 12. |
| [Logical immediate](https://www.scs.stanford.edu/~zyedidia/arm64/and_log_imm.html) | Destination, source, expanded mask value in the selected width. Zero and all ones are invalid. |
| MOVN, MOVZ, [MOVK](https://www.scs.stanford.edu/~zyedidia/arm64/movk.html) | Destination, 16-bit value, shift by a multiple of 16 below the register width. MOVK reads the previous destination. |
| SBFM, BFM, [UBFM](https://www.scs.stanford.edu/~zyedidia/arm64/ubfm.html), EXTR | Bitfield operations take destination, source, immr, imms. EXTR takes destination, two sources and the extract offset. |
| [Logical](https://www.scs.stanford.edu/~zyedidia/arm64/and_log_shift.html) and [arithmetic](https://www.scs.stanford.edu/~zyedidia/arm64/add_addsub_shift.html) shifted registers | Destination, both sources, shift kind, amount. LSL, LSR and ASR use 0, 1 and 2. Logical operations also accept ROR as 3. |
| Variable shifts, division and carry operations | Destination, both source registers. |
| MADD and MSUB | Destination, both multiplicands, accumulator. A zero-register accumulator yields the MUL or MNEG alias. |
| [SVC](https://www.scs.stanford.edu/~zyedidia/arm64/svc.html), HVC, SMC, BRK and HLT | One unsigned 16-bit immediate. Nominal flow is Trap. The builder does not check privilege or runtime permission. |

The [offline tests](tests/integer.rs) cover all 65,536 combinations of the eight scalar logical-immediate form IDs and 13 encoding bits. Of these, 20,224 are invalid. An existing decoded instruction re-encodes all 45,312 assigned words exactly. Fresh construction selects canonical rotations for each mask, reproducing 26,544 words unchanged and clearing ignored rotation bits on 18,768. The original bytes remain available to the decoder and replay interfaces.

## Independent comparison

The [AARCHMRS reader](../../tools/check_aarchmrs.py) selects corroborated words using Arm's [2026-03_rel build 751 bit diagrams](INVENTORY.md), LLVM MC 21.1.0 and LLVM 23.1.5. The constructor audit uses the profile with the non-Apple extensions enabled and FP and Advanced SIMD available. It derives expected input bytes and accepted mnemonic roots from the external references. The constructors then consume decoded operands. This tests reconstruction across the public APIs. It does not independently establish every operand meaning, alias choice, hardware effect or possible register combination.

The [Rust audit](tests/typed_inventory.rs) covers 46,379 distinct corroborated words. It excludes the 186 [unavailable words](INVENTORY.md#reviewed-unavailable-inputs) from construction: 176 constrained transfers and ten unallocated PSTATE selectors. Each must refuse `exact` and checked encoding. All 4,349 Arm records have an enabled witness. The sample spans 7,058 form IDs including 159 scalar integer IDs with 1,750 words. Across the 46,193 enabled words, the test compares full and compact decoding, checked encoding of the original, assembly without source bytes, dependencies, flow and final bytes.

- 46,157 byte-free instructions encode to the original word.
- 24 scalar and 12 SVE logical immediates have ignored high rotation bits. LLVM MC separately disassembles and reassembles all 128 sampled logical-mask words. These 36 changes must match its preferred encodings exactly.
- The [SDK audit](../../tools/check_aarchmrs.py) calls Python constructors backed by the C ABI. It checks the same 46,193 words and pins each family's word, record and form ID counts. The C and C++17 consumers exercise selected forms and error paths. A change to constructor coverage requires review.

The SDK audit also classifies each enabled word by what its canonical operands can express. The names and operands come from decoding. The checked family constructor supplies the comparison record. The original bytes and the external references still check the final encoding.

| Construction path | Fixed-width and system | SVE and SME |
|---|---:|---:|
| One form selected by name | 19,580 | 1,243 |
| Ambiguous request returning `Context` | 69 | 24 |
| Checked through the exact form | 2,108 | 23,169 |
| Total enabled inputs | 21,757 | 24,436 |

The 2,108 fixed-width cases include 1,088 post-indexed structures, 942 other writebacks and 78 index encodings. Reusing the decoded operands alone can silently lose writeback or sign extension. Use `exact` when preserving a decoded instruction. The audit also tries mnemonic selection for all 23,169 scalable words requiring an exact form. Each must return `Operand` or `Unsupported`. A successful selection would require reviewing whether the operands identify a unique form.

Set `VARCHA_AARCHMRS` to the pinned `Instructions.json` and `VARCHA_LLVM_ARM23` to `llc` from LLVM 23.1.5, with `llvm-objdump` alongside it. Put Python and LLVM MC 21.1.0 on PATH. The Rust probe needs the source tree, including the inventory reader and Python types. Without `VARCHA_LLVM_ARM23` the constructor audit replays the [recorded LLVM 23 spellings](INVENTORY.md#offline-reproduction) for 493 words. The overlap controls still need `llc`. The SDK invocation requires a matching installed wheel or source bindings with `VARCHA_LIBRARY` pointing at a matching native build. Run from the repository root.

```sh
cargo test --frozen -p varcha-arm --features asm --test typed_inventory -- --ignored
python tools/check_aarchmrs.py "$VARCHA_AARCHMRS" --llvm23-bin "$(dirname "$VARCHA_LLVM_ARM23")" --all-words --typed
```

The offline integer tests require no external references.

```sh
cargo test --frozen -p varcha-arm --features asm,format,info,relocate --test integer
```
