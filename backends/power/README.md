# PowerPC and POWER

The [classic inventory](INVENTORY.md) compares all 1,184 Appendix E.1 rows across seven presets and both byte orders. It includes a [typed arithmetic and bit-operation catalog](INVENTORY.md#fixed-point-arithmetic-and-bit-operations) with XER and undefined-result masks, independent LLVM checks and ADDPCIS relocation.

See [classic scalar selection](INVENTORY.md#classic-scalar-selection) for 76 checked IDs, branch prediction metadata and POWER10 prefixed addresses. The [disjoint accounting](INVENTORY.md#disjoint-accounting) lists every profile and the 89 distinct IDs across all 64 prefixed rows.

## Branch layout

Default widening changes short VLE branches to their wide counterparts, preserving the condition and CR bit. With the direct policy an out-of-range non-linking VLE conditional transfer uses an e_bc guard followed by a local skip and the final e_b. Short se_bc can select CR bits 0 through 3. Long e_bc also supports bits 4 through 15 and counted branches. With `BranchPolicy::Direct` the facade can also extend classic non-linking [BC or BCA](https://www.ibm.com/docs/en/aix/7.1.0?topic=set-bc-branch-conditional-instruction) that tests CR, CTR or both. It keeps BO and BI, branches locally to the outgoing transfer and inserts a direct skip on fallthrough. This evaluates the condition once and decrements CTR only when requested. The final B or BA retains relative or absolute addressing and must fit a signed 26-bit byte offset aligned to four bytes. Linked and unconditional classic forms are left alone.

The [layout tests](../../crates/disasm/tests/power_layout.rs) compare 6,144 sequences with LLVM 23.1.5 across both address widths, byte orders and target modes. They include every BO pattern with at least one active test and every BI index. Encoding agreement does not establish prediction semantics or legality of every hint. Set `LLVM_BIN` to the directory containing Power-capable `llc` and `llvm-objcopy` and run `cargo test --frozen -p varcha --features power,layout --test power_layout -- --include-ignored`.

## Profiles

PPC64 selects big-endian classic instructions. PPC32 narrows addresses and rejects 64-bit integer forms. Add LITTLE_ENDIAN to either, or POWER10 on PPC64 for the supported eight-byte instructions. PPC32.with_options(VLE) selects the separate [big-endian embedded profile](#variable-length-encoding).

The classic slice covers common arithmetic, compare, rotate and mask, logic, branches, LR/CTR/XER transfers, integer displacement loads and stores, sync/isync and the scalar binary floating-point facility below. The vector options add VMX and VSX. POWER10 adds PADDI, selected integer, FP and vector prefixed instructions and Matrix-Multiply Assist (MMA). The [assembler test vectors](https://go.googlesource.com/go/+/3a067b288ef235fdbc88220ea5bb384e0474f09b%5E%21/) illustrate the 64-byte boundary restriction. The [VLE encoding reference](https://go.googlesource.com/arch/+/21375ab36ac3450884ce73b7b4bc00cb75416f7f%5E!/) covers the selected short arithmetic and transfers, E_ADD16I, displacement loads/stores and short or long branches. The [extended catalog](EXTENDED.md) covers decimal and quad-precision floating point, Book I control instructions and PNOP. The [system catalog](SYSTEM.md) covers cache and control instructions, translations, privilege classes and the SPR numbers in Book III Table 5.1. SPE, implementation-specific SPRs and CPU-specific Book E spaces remain outside the subset.

Codes retain fixed opcode bits within the profile. Integer and scalar FP prefixed codes use 0x04000000 plus twice the suffix primary opcode and the PC-relative bit. A prefixed instruction consumes eight bytes atomically. Absolute and relative branches both carry absolute destinations. The encoder recalculates relative offsets and rejects unaligned or unreachable targets. Use the checked addi and branch constructors with asm enabled. For example, branch(PPC64, 0x1000, 0x1010, false, true) constructs a linking relative branch.

GPRs use register numbers 0 through 31. ZERO_BASE distinguishes a constant base from a read of r0. CR masks match architectural bit numbering, with CR0 in the high nibble. Modifiers expose link, CTR, XER, recording and update behavior. A PC-relative memory operand carries its absolute target. Formatted PC-relative targets are diagnostic addresses. The default formatter uses common aliases and format_aliases with false prints base mnemonics.

## Integer transfers, rotates and condition registers

The [integer inventory](examples/check_integer.rs) lists 111 base rows in [Power ISA 3.1C, Appendix E, Table E.1](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf). With 17 record variants and two PC-relative alternatives these cover 130 form IDs. The scope includes 44 indexed loads and stores including byte-reversed, reservation and caching-inhibited forms, four atomic memory operations, the six multiple and string transfers, LQ/STQ, PLQ/PSTQ, all six doubleword rotate operations, CR logic and transfers, compares, selects, bit counts, shifts, time-base reads and barriers. It includes the existing full SYNC. The separate [system inventory](SYSTEM.md#special-purpose-registers) covers MFSPR and MTSPR.

PPC32 and PPC64 include classic scalar encodings through ISA 2.06 within this scope. PPC32 excludes doubleword and quadword GPR transfers, doubleword compares and rotates, and 64-bit arithmetic. POWER8 adds quadword reserve and conditional store. POWER9 adds the 3.0 instructions including CMPRB, CMPEQB, SETB, MCRXRX, count trailing zeros and EXTSWSLI. POWER10 adds PLQ, PSTQ, SETBC and related forms, masked zero counts and register byte reversal. Levels are cumulative. Recognizing an encoding does not imply user-mode availability on every processor. LMW, STMW, LSWI, STSWI, LSWX and STSWX require big-endian mode under Book I, pages 68–71.

With `asm`, use `integer::indexed`, `integer::rotate` or `integer::cr_logic` for named constructors. Use `integer::from_code` to rebuild any supported classic or prefixed integer form after changes to implicit effects, widths or address shape. The returned instruction owns no input bytes.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_power::{PPC64, integer::{self, IndexedOp}};
let load = integer::indexed(PPC64, 0, IndexedOp::Lwarx, 3, 0, 5, true)?;
let access = integer::effects(&load).unwrap();
assert_eq!(access.gpr_read, 1 << 5);
assert_eq!(access.gpr_written, 1 << 3);
let copy = integer::from_code(PPC64, 0, load.code, load.operands())?;
assert_eq!(copy, load);
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

* `integer::encoding` gives fixed bits, the fixed mask and masks by operand slot for the 126 unprefixed form IDs in this inventory. An indexed memory slot contains both address registers. MD shifts and masks preserve the split high bit. EH is a separate immediate on reserve loads, hidden by aliases when zero. Reservation-based conditional stores require the record bit.
* `integer::effects` covers classic and prefixed integer instructions. Bit n in `gpr_read`, `gpr_written` or `gpr_undefined` names rN. The masks include indexed address registers, base updates, even/odd register pairs, ranges ending at r31 and strings wrapping to r0. Undefined writes are included in the written mask. For LSWX and STSWX, `byte_count_from_xer` signals a dynamic count of 0–127 bytes. Width is the maximum of 1,016 bits and register masks are unions over valid counts. A load cannot reach either address register, even when RA is zero. At count zero the first destination of LSWX is undefined. For LSWI and STSWI an immediate of zero denotes 32 bytes.
* Modifier bits 17–21 are `READ_RESERVATION`, `WRITE_RESERVATION`, `CONDITIONAL_STORE`, `READ_TIME_BASE` and `GPR_PAIR`, respectively. Reserve loads write reservation state. Conditional stores read and clear it and may write memory. CR0.LT and GT are cleared and SO comes from XER. CR0.EQ reports success, except that a mismatched reservation within the same aligned block of the smallest supported real page size can leave EQ undefined. Its mask 0x20000000 is in both `written` and `undefined` to reflect both possibilities. No reservation outcome is predicted. Time-base reads accept selectors 268 and 269. CR fields use architectural masks.
* MFOCRF and MTOCRF preserve all 256 field masks. Only one-hot FXM selects a field. Other masks leave RT undefined for MFOCRF (`gpr_undefined`) or the entire CR undefined for MTOCRF (`effects.undefined`), with no defined source dependency. The tests cover all 2,048 combinations of direction, mask, width and byte order. On pre-3.0 processors a one-hot MFOCRF may leave unselected bits of the destination uncleared. The GPR masks describe whole registers. See Book I, pages 129–130.
* SYNC accepts all eight valid L and SC combinations in every classic profile. The aliases name the ISA 3.1 encoding. On earlier processors STNCISYNC and PLWSYNC have LWSYNC semantics, and STCISYNC, STSYNC and PHWSYNC have HWSYNC semantics. Persistence guarantees on those processors also depend on bus implementation. See Book II, Figure 4.4.

### Caching-inhibited and atomic memory operations

The eight ISA 2.05 CIX operations are in [Book III §5.4.1, pp. 1096–1098](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=1132). Use `integer::indexed` with `Lbzcix`, `Lhzcix`, `Lwzcix`, `Ldcix` or the matching `Stbcix`, `Sthcix`, `Stwcix`, `Stdcix` selector. PPC32 excludes LDCIX and STDCIX. The `CACHE_INHIBITED` modifier (bit 22) denotes a guarded, caching-inhibited transfer requiring hypervisor state. The profile does not model privilege, MSR.DR, storage attributes or cache residency.

[Book II §4.5, pp. 1009–1013](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=1045) specifies LWAT, LDAT, STWAT and STDAT. POWER9 and POWER10 profiles assume the optional ISA 3.0 AMO facility. The decoder exposes the RT or RS register, a base-only memory operand at EA and the five-bit FC immediate. RA zero means address zero. Both LAT and STAT read and may write memory. Only LAT returns a result, with LWAT zero-extending it. `ATOMIC_MEMORY` (bit 23) distinguishes these operations. `CONDITIONAL_STORE` marks a data-dependent update. They do not consume reservations or write CR0.

`Memory.width` gives the 32- or 64-bit element at EA. Use `integer::atomic_info` for the whole read and possible write footprint, in bytes. FC 24 and 25 on loads also read the next element. FC 28 reads the previous element, with a negative read offset. FC 24 on stores reads and conditionally updates both elements starting at EA. The decoder does not determine alignment, 32-byte block containment, runtime conditions or exceptions. The 13 load and nine store function codes per width come from figures 4.2 and 4.3. Reserved codes retain their operands and bytes with `available = false`, no defined transfer effects and no checked encoding.

`integer::effects` includes the function-dependent inputs RT+1 and RT+2 with wraparound. Page 1009 explicitly permits RT=31 and RT=RA. LLVM 23.1.5's integrated assembler accepts only even RT on both LAT instructions. The [direct tests](tests/atomic.rs) exercise every RT and FC, including odd targets, wrapping, shared addresses and the different meanings of FC 24.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_power::{PPC64, POWER9, integer::{self, AtomicOp, AtomicFunction}};
let p = PPC64.with_options(POWER9);
let i = integer::atomic(p, 0, AtomicOp::Lwat, 31, 31, AtomicFunction::CompareAndSwapNotEqual)?;
let info = integer::atomic_info(&i).unwrap();
assert_eq!(info.implicit_read, 3); // r0 and r1
assert_eq!(integer::effects(&i).unwrap().gpr_read, 0x8000_0003); // also r31
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

### Independent integer checks

The [manual comparison](examples/check_integer.rs) checks names, revisions and bit allocations against the same extracted Appendix E as the vector check below. For LQ the DQ diagram in Book I, page 63, specifies the reserved low nibble more precisely than the appendix. The [direct tests](tests/integer.rs) cover paired and variable-length transfers, effects, aliases, invalid fields, edits and prefixed relocation. The [inventory sweep](tests/integer_inventory.rs) exercises selector and field variations, including all 40,960 combinations of doubleword rotate operation, record bit, shift operand and mask endpoint per 64-bit byte order.

LLVM 23.1.5 independently reassembled 93,844 unprefixed samples. These include 616 CIX and 5,828 AMO examples. The assembler lacks LSWX and STSWX, rewrites MFTB as MFSPR, accepts only one-hot FXM on MFOCRF and MTOCRF and rejects odd LAT targets. The prefixed PLQ and PSTQ variants are checked with the manual and direct tests. Set `LLVM_BIN` to the directory containing PowerPC-enabled `llc` and `llvm-objcopy` or put them on PATH.

| Profile | Scanned IDs | LLVM IDs | LLVM samples |
|---|---:|---:|---:|
| PPC32 big-endian | 66 | 63 | 1,154 |
| PPC32 little-endian | 60 | 59 | 1,081 |
| PPC64 POWER10 big-endian | 126 | 123 | 45,841 |
| PPC64 POWER10 little-endian | 120 | 119 | 45,768 |

```text
cargo test -p varcha-power --all-features --test integer_inventory -- --ignored --nocapture
cargo run -p varcha-power --example check_integer -- path/to/appendix.txt
```

## Scalar floating point

The reference is [Power ISA 3.1C](https://openpowerfoundation.org/specifications/isa/), Book I §§4.2 and 4.6. Both classic profiles recognize 86 base operations and 50 additional record forms. This includes single and double arithmetic, reciprocal estimates, fused operations, moves, word merges, comparison, software tests, selection, rounding, integer conversion, FPSCR transfers and storage. PPC32 retains 64-bit FPRs. The profiles accept optional and phased-out forms, including double pairs, without checking individual processor availability. POWER10 adds PLFS, PLFD, PSTFS and PSTFD with signed 34-bit offsets or PC-relative targets.

Use `fp::fpr(n)` to build an operand for f0 through f31 (IDs 64–95). Assembly accepts the displayed register order, including FRT, FRA, FRC, FRB for fused operations. Each `fp::Op` exposes its base code. The low bit of a decoded code distinguishes recording forms or PC-relative prefixed forms.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_power::{PPC32, fp::{assemble, fpr, FMADD}};
let i = assemble(PPC32, 0, FMADD, false, &[fpr(1)?, fpr(2)?, fpr(3)?, fpr(4)?])?;
assert_eq!(i.mnemonic, "fmadd");
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

* Storage operands are `Mem` with width in bits. A scale of 1 selects indexed addressing and preserves an index of r0. An update requires a nonzero base. Double pairs use width 128, name the even register and require a multiple-of-four displacement in DS form.
* For a PC-relative prefixed operand, set `Memory.base` to `PC`, `Memory.target` to `Some(address)` and leave the displacement zero. Encoding at a new IP recalculates the signed offset.
* Recording updates CR1 from the FPSCR summary. Compares, tests and MCRFS write the selected CR field. READ_FPSCR and WRITE_FPSCR indicate potential accesses. `fp::effects(&i)` reports GPR and FPR masks, including writeback and odd partners, and potential FPSCR reads, writes and undefined bits. Register n uses bit n. FPSCR masks follow the architectural layout with RN in the low two bits. Masks include sticky and derived summary effects. Runtime exception outcomes, numerical results and implementation-specific traps are outside this model.
* `MTFSF` and `MTFSFI` preserve the optional fields as immediates. The default formatter omits trailing L,W or W when they are zero. The assembler accepts either spelling.

Run `cargo test -p varcha-power --all-features`. The [FP tests](tests/float.rs) include independently assembled LLVM 23.1.5 examples for 84 base operations and field-level examples from Book I §§4.6.4–5 for the six operations unavailable in that assembler. The tests exercise both byte orders, exact-width encoding, edits, reserved bits and split input.

## VMX and VSX

The default profiles leave the vector facilities disabled. Select a cumulative level with `PPC64.with_options(POWER9 | LITTLE_ENDIAN)`, for example. Both byte orders work at each level. The levels group instructions by the introduction revision in Power ISA 3.1C, Appendix E. They do not model processor-specific availability, MSR enable bits or a particular operating system.

| Option | Profile | Revision | Added forms | Cumulative |
|---|---|---|---:|---:|
| VMX | PPC32 or PPC64 | 2.03 AltiVec | 169 | 169 |
| VSX | PPC32 or PPC64 | 2.06 | 142 | 311 |
| POWER8 | PPC64 | 2.07 | 97 | 408 |
| POWER9 | PPC64 | 3.0 and 3.0B | 129 | 537 |
| POWER10 | PPC64 | 3.1 | 150 | 687 |

This includes VMX arithmetic, saturation, permutations, packed decimal, cryptographic transforms, mask and bit manipulation, VSX single and double scalar and vector arithmetic, fused operations, estimates, conversion, compares, classification, GPR moves and storage. POWER10 includes prefixed single and paired vector storage, splats, blends, XXPERMX and XXEVAL. The following VMX and VSX counts exclude the separately checked MMA forms below, quad-precision arithmetic and conversions on primary 63, and unrelated scalar multiply-add instructions on primary 4.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_power::{PPC64, VSX, encode, vector};
let p = PPC64.with_options(VSX);
let mut add = vector::binary(p, 0, vector::XVADDDP, 33, 34, 35)?;
let access = vector::effects(&add).unwrap();
assert_eq!(access.vsr_read, (1 << 34) | (1 << 35));
assert_eq!(access.vsr_written, 1 << 33);
add.operands[0] = vector::vsr(1)?;
let mut bytes = [0; 4];
encode(&add, 0, &mut bytes)?;
assert_eq!(bytes, [0xf0, 0x22, 0x1b, 0x06]);
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

* `vector::vr(0..31)` and `vector::vsr(0..63)` take individual register numbers. IDs are 96–127 and 128–191. `vector::vsr_index` maps f0–f31 onto vs0–vs31 and v0–v31 onto vs32–vs63. The lower 64 bits of a VSR mask name registers 0 through 63. A set bit denotes potential access to any part of that register.
* `vector::required` reports the first supported level. With `asm`, use `vector::assemble` with typed operands and a named operation or `vector::Op::from_code(i.code)` for any supported identity. `binary` handles homogeneous three-register forms. `equal` takes a lane width and the CR6 record choice. Reassemble after a change affecting implicit operands or modifiers. Fixed encodings reject wrong register classes, odd pair starts, invalid address widths, reserved fields and out-of-range immediates. Immediate values with architecturally undefined results, such as a word insertion beyond byte 12, retain their encodings.
* `vector::encoding` gives per-operand masks and fixed bits for each logical word, including split registers and immediates. For prefixed storage the code uses 0x04000080 plus twice the fixed suffix primary and R. The 8RR forms use 0x05000000 plus twice the suffix primary and the selector shifted left by 8. This keeps prefixed vector and scalar storage identities distinct.
* Indexed storage uses `Memory.scale = 1`. The variable-length transfers use the maximum width of 128 bits, a base-only memory operand and an explicit GPR count. Paired transfers have width 256 and name the first, even VSR. DQ displacements are multiples of 16. PC-relative prefixed operands carry the absolute target as described above.
* `vector::effects` includes the shared register mask, both registers of pairs, read-modify-write destinations, address registers, VSCR saturation and non-Java mode, and potential FPSCR flags. Status accesses are conservative and data-independent. They do not predict runtime exceptions, undefined lanes or which bytes a length-limited operation accesses. Optional recording and packed decimal operations write CR6. Explicit BF selections write the specified CR field. Formatter aliases include vmr, vnot, xxmr and xxlnot.

### Independent checks

The [opcode comparison](examples/check_vector.rs) checks 644 mnemonic rows in [Power ISA 3.1C, Appendix E, Table E.1](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf). It covers all 368 VMX rows on primary 4, all 194 on primary 60, 65 vector storage and GPR transfer rows on 6, 31, 57 and 61, and 17 prefixed rows. Separating the 35 optional Rc forms and eight relative storage variants gives 687 identities. The comparison checks the name, introduction level, fixed bits and operand bit positions. The checked PDF identifies itself as v3.1C-rc3, revision 99a1cac. To repeat, extract Appendix E text in page order with one space between binary field groups, as produced by pypdf's plain text extraction. Supply the resulting text file to the example. This reference is external and the backend has no PDF dependency.

The [offline tests](tests/vector.rs) pin independent LLVM words, operand order, effects, edits, rejection and movement. The [inventory test](tests/vector_inventory.rs) sweeps the selectors and checks reconstruction. Its optional LLVM comparison reassembles three operand combinations for each of the 687 identities on both powerpc64 and powerpc64le, totaling 4,122 byte comparisons with LLVM 23.1.5. Set `LLVM_BIN` to a directory containing PowerPC-enabled `llc` and `llvm-objcopy`, or put both on PATH.

```text
cargo test -p varcha-power --all-features
cargo test -p varcha-power --all-features --test vector_inventory -- --ignored --nocapture
cargo run -p varcha-power --example check_vector -- path/to/appendix.txt
```

## POWER10 Matrix-Multiply Assist

`PPC64.with_options(POWER10)` assumes the optional MMA facility is present. Add `LITTLE_ENDIAN` to change the byte order within each word. Other profiles reject these operations. The decoder does not probe a CPU or infer whether VSX is enabled at execution time.

[Book I §7.6.2.12, pp. 876–906](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=912) defines three accumulator transfers and 29 outer-product operations. The latter have both ordinary XX3 and prefixed masked MMIRR:XX3 forms. These 61 mnemonics include integer rank-8, rank-4 and rank-2 operations, bfloat16 and FP16 rank-2 operations, and FP32 and FP64 rank-1 operations. Prefixed pairs keep eight bytes even with all lanes enabled. They cannot start at byte 60 of a 64-byte block.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_power::{PPC64, POWER10, encode, mma};
let p = PPC64.with_options(POWER10);
let masks = mma::Masks { x: 5, y: 6, products: Some(2) };
let i = mma::ger(p, 0, mma::XVI16GER2SPP, 7, 37, 20, Some(masks))?;
let info = mma::info(&i).unwrap();
assert_eq!(info.masks, Some(masks));
assert_eq!((info.acc_read, info.acc_written), (128, 128));
assert_eq!(info.vsr_undefined, 0xf000_0000);
let mut bytes = [0; 8];
encode(&i, 0, &mut bytes)?;
assert_eq!(bytes, 0x0790_8056_ef85_a154u64.to_be_bytes());
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

* `mma::move_acc` builds XXMFACC, XXMTACC or XXSETACCZ. `mma::ger` takes an accumulator index, XA and XB register numbers and optional masks. `None` selects the unprefixed form. The prefixed ID is `0x07900000 | (XO << 3)`. For either form `vector::Op::from_code`, `vector::assemble` and `vector::encoding` use the same IDs and expose split operand fields.
* XMSK has four bits. YMSK has four bits except on FP64, where it has two. Rank one has no PMSK and uses immediate operands 3 and 4 for X and Y. Higher ranks have a product mask of 2, 4 or 8 bits according to rank. To fit five operand slots, immediate 3 stores `(XMSK << 4) | YMSK` and immediate 4 stores PMSK. `Ger::mask_operands` checks and packs these values. The printer displays separate X and Y tokens linked to slot 3 when packed. All mask values use assembly order. A set most significant bit selects the first element.
* `ACC` through `ACC + 7` are register IDs 192–199. [Book I §7.2.1.3, pp. 487–488](https://wiki.raptorcs.com/w/images/5/5f/OPF_PowerISA_v3.1C.pdf#page=523) associates accumulator n with VSRs 4n through 4n+3. XA and XB cannot overlap that group, including when masks are zero. FP64 XA names an even pair. `mma::info` distinguishes defined writes from invalidated aliases. XXMTACC reads the VSR group and defines the accumulator. XXSETACCZ and every GER also define the accumulator. All three kinds leave the associated VSRs undefined. XXMFACC reads the accumulator, writes its four VSRs and invalidates the accumulator. Use `mma::invalidated_by` with VSR or zero-extended FPR write masks to track other instructions that invalidate accumulators.
* `vector::effects` includes the explicit sources, both FP64 XA registers, the implicit VSR transfers, sticky VSCR.SAT and potential FPSCR updates. Effects are conservative for masked-out elements. Non-accumulating FP16 includes a possible VXISI according to the two-product pseudocode on p. 895, though the status summary on p. 897 omits it. The model does not simulate data, per-cell rounding, execution exceptions or incoming accumulator validity. Instructions use normal fall-through with unchanged decoder state.

[The appendix check](examples/check_vector.rs) verifies all 61 MMA rows separately from the other 644 VMX/VSX rows. It takes the FP64 YMSK width from Book I pp. 903–905. Table E.1 marks the entire low nibble variable there, while the instruction-specific layout and LLVM place YMSK in bits 28–29 and leave 30–31 zero. [Operand and edit tests](tests/mma.rs) check both low bits, all accumulator groups, source overlaps, odd pairs, semantic tokens and block boundaries. [The inventory sweep](tests/mma_inventory.rs) checks eight samples per operation in each byte order, including all accumulator indices. The optional LLVM 23.1.5 comparison reassembles the printed operands for all 976 samples and compares every byte.

```text
cargo test -p varcha-power --all-features --test mma_inventory -- --ignored --nocapture
cargo run -p varcha-power --example check_vector -- path/to/appendix.txt
```

## Microsoft Xenon VMX128

The opt-in `VMX128` option bit (`1 << 7`, preset `XENON` / `"ppc64-vmx128"`, option name `"vmx128"`) enables Microsoft's Xenon (Xbox 360) 128-register vector and cache extensions in both 32-bit and 64-bit modes and both byte orders. It stays disabled on every default IBM Power profile (`PPC32`, `PPC64`, `VMX`, `VSX`, `POWER8`–`POWER10`, and `VLE`).

- **Compatibility:** enabling `VMX128` implies the 32-register `VMX` (AltiVec) facility so classic `v0..v31` AltiVec instructions coexist unchanged. Combining `VMX128` with `VLE`, `VSX`, `POWER8`, `POWER9`, or `POWER10` returns `Err(Error::Profile)` because five Xenon form IDs numerically match POWER8–10 operations (`vcmpeqfp128`/`lxvp`, `lvlx128`/`vabsdub`, `lvrx128`/`vabsduh`, `stvlxl128`/`vpopcntb`, `stvrxl128`/`vpopcnth`).
- **Registers:** `v0..v31` reuse `VR..VR + 32` (`96..=127`). `v32..v127` use `VR_HIGH..VR_HIGH + 96` (`200..=295`). `vector::vr` stays limited to `0..32`; use `vmx128::vr(0..128)` and `vmx128::vr_index` for all 128 registers.
- **Module API (`varcha_power::vmx128`):** exposes `Op`, `Encoding`, `Effects` (`u128` `vr_read`/`vr_written` masks covering both Xenon VMX128 and classic 32-register VMX instructions), `vr`, `vr_index`, `encoding`, `effects`, `forms` (`91` forms across primaries `4`, `5`, `6`, and `31`, taking `backends/power/FORMS.psv` from `1,588` to `1,679` locked entries), and `assemble`. `dcbz128` reports `gpr_read` through `integer::effects` and returns `None` from `vmx128::effects`. `select` also accepts 3-operand shorthand for the four tied instructions (`vmaddfp128`, `vmaddcfp128`, `vnmsubfp128`, `vsel128`) plus `vmr128`/`vnot128` aliases emitting `vor128`/`vnor128`.
- **Cross-checked reference resolutions:** verified against `xenia-project/xenia`, `xenia-project/libxenon`, `hedge-dev/XenonRecomp`, `freeqaz/ghidra-xenon-extension`, and `EveryoneEverybody/Xenon360`:
  1. `vupkhsh128` (`0x1800_07a0`) and `vupklsh128` (`0x1800_07e0`) use 2-operand `VA == 0` (`0xfc1f_07f0`), matching Xenia, XenonRecomp, Xenon360, and Ghidra (omitted by `libxenon`'s `VX128_MASK`).
  2. `vcfpsxws128`, `vcfpuxws128`, `vcsxwfp128`, and `vcuxwfp128` take an unsigned 5-bit scale immediate `0..=31` (matching Xenia, XenonRecomp, and Xenon360 rather than `libxenon`'s signed `SIMM`).
  3. `vspltisw128` (`0x1800_0770`) takes two operands (`vD, SIMM`, requiring `VB128 == 0`), matching standard AltiVec `vspltisw`, Xenia, XenonRecomp, and Xenon360.
  4. `vrlw128` is on primary `6` (`0x1800_0050`) and `vsro128` is on primary `5` (`0x1400_03d0`), resolving typos in older `vmx128.txt` notes; `vnmsubfp128` uses `vD, vA, vB, vD` (matching `vmx128.txt`, `libxenon`, and `XenonRecomp` rather than Xenia XML's `disasm` attribute).

```rust
# #[cfg(all(feature = "asm", feature = "format"))]
# fn run() -> varcha_core::Result<()> {
use varcha_core::Syntax;
use varcha_power::{XENON, format, select, vmx128};
let i = select(
    XENON,
    0x1000,
    "vmaddfp128",
    &[vmx128::vr(100)?, vmx128::vr(65)?, vmx128::vr(34)?],
)?;
let mut text = String::new();
format(&i, Syntax::Default, &mut text).unwrap();
assert_eq!(text, "vmaddfp128 v100, v65, v34, v100");
assert_eq!(vmx128::effects(&i).unwrap().vr_written, 1u128 << 100);
# Ok(())
# }
# #[cfg(all(feature = "asm", feature = "format"))]
# run().unwrap();
```

## Variable-length encoding

`PPC32.with_options(VLE)` reads a big-endian halfword at an even address. A leading hex digit of 1, 3, 5 or 7 requires a second halfword. This profile covers all 116 dedicated `se_` and `e_` entries in [NXP VLEPEM Rev. 0, Appendix B](https://www.nxp.com/docs/en/reference-manual/VLEPEM.pdf). Counting separate record and link forms gives 133 IDs. The 12 e200z7 volatile transfers plus [GNU's `se_rfgi` and `e_sc`](https://sourceware.org/pipermail/binutils-cvs/2017-April/045079.html) bring the total to 147 IDs, 64 short and 83 long. This assumes the optional forms are available. It does not imply support on every embedded core. Shared Book E instructions, SPE, privilege checks and exception-state simulation remain outside this profile.

### Branches

With the `asm` feature, `vle::branch` checks the requested width, condition, link bit and absolute destination. This example constructs `se_beq 0x1006`.

```rust
# #[cfg(feature = "asm")]
# fn run() -> varcha_core::Result<()> {
use varcha_power::{PPC32, VLE, encode, vle};
let p = PPC32.with_options(VLE);
let i = vle::branch(p, 0x1000, 0x1006, vle::Width::Short, vle::Condition::Set(2), false)?;
let mut bytes = [0; 2];
encode(&i, 0x1000, &mut bytes)?;
assert_eq!(bytes, [0xe6, 3]);
# Ok(())
# }
# #[cfg(feature = "asm")]
# run().unwrap();
```

All displacements use the current instruction address with 32-bit wraparound. Only even addresses are representable. The encoder checks the chosen form and reports a range error on overflow.

| Forms | Byte displacement | Condition |
|---|---:|---|
| `se_b`, `se_bl` | −256 to 254 | Always |
| `se_bc` | −256 to 254 | CR bit 0–3 clear or set |
| `e_b`, `e_bl` | −16,777,216 to 16,777,214 | Always |
| `e_bc`, `e_bcl` | −32,768 to 32,766 | CR bit 0–15 clear or set, or CTR after decrement nonzero or zero |

[The conditional forms](https://www.nxp.com/docs/en/reference-manual/VLEPEM.pdf#page=45) carry `[Imm(BO), Imm(BI), Target(address)]`. BO 0 and 1 test the selected CR bit for clear and set, respectively. BO 2 and 3 decrement CTR and test for nonzero and zero. These two forms use `READ_CTR | WRITE_CTR` and preserve ignored BI bits. A linking form adds `LINK | WRITE_LR` and reports a call even if conditional. Use `format_aliases` with `false` to see the raw BO and BI operands. `vle::from_code` rebuilds any supported form from its ID and operand list and derives the effects and modifiers.

### Registers, immediates and memory

Short register fields select r0–r7 and r24–r31. The alternate operand of `se_mtar` and `se_mfar` selects r8–r23. SCI8 arithmetic and signed compares expose the expanded 32-bit value as a signed operand. Logical forms and unsigned compares expose it as unsigned. Unchanged instructions preserve the original placement of all-zero and all-one SCI8 values. Fresh assembly uses the lowest representable scale.

Short displacement transfers read r0 when selected. The long displacement forms with a constant zero base carry `ZERO_BASE`. Update transfers reject RA=0 and update loads also reject RA=RD. [`e_lmw`](https://www.nxp.com/docs/en/reference-manual/VLEPEM.pdf#page=75) rejects RA in the loaded range. `integer::effects` includes the full GPR range and any writeback. `Memory.width` gives the total transfer size in bits.

For the [e200z7 volatile transfers, §3.14](https://community.nxp.com/pwmxy87654/attachments/pwmxy87654/Layerscape/15693/1/e200z760RM.pdf#page=109), `vle::context_transfer` returns the implicit group and direction. The GPR group contains r0 and r3–r12. The SPR group contains CR, LR, CTR and XER. The SRR, CSRR, DSRR and MCSRR groups each transfer two saved state registers.

### Independent checks

[Offline tests](tests/vle.rs) cover all 65,536 possible first halfwords, 640 long conditional branch cases, signed displacement boundaries, edits and all 2,048 SCI8 payloads in both arithmetic and logical contexts. [The optional checks](tests/vle_inventory.rs) read two external sources.

* Set `VARCHA_NXP_VLE` to UTF-8 text extracted from VLEPEM with pypdf's `page.extract_text()` on each page. The test checks the fixed bits, identity and re-encoding of all 58 short and 58 long rows, including 133 IDs after Rc and LK expansion.
* Set `VARCHA_BINUTILS_PPC` to [the pinned GNU PowerPC fixture directory](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/gas/testsuite/gas/ppc/). The seven `.d` files in the test supply 324 dedicated VLE examples. Exactly 323 match the operands, alias spelling and bytes across 145 IDs, including 88 direct branches. Relocations are checked at the displayed address before linking. The remaining example in `vle.d` at 0x90 encodes `e_lhzu r7,62(0)`. The test requires rejection because [VLEPEM p. 3-41](https://www.nxp.com/docs/en/reference-manual/VLEPEM.pdf#page=73) forbids RA=0.

```text
cargo test -p varcha-power --all-features --test vle_inventory -- --ignored --nocapture
```

## Benchmarks

On `rustbox` (23 December 2026, P-core 3 `nice -20`), across `ppc64le-scalar`, `ppc64be-vsx` and `power10-prefixed`: `varcha-compact` runs in `13.49–14.90` ns/insn (**0.620–0.636×** `yaxpeax-power`) and `varcha-record+print` runs in `47.10–48.43` ns/insn (**0.677–0.683×** `yaxpeax-power`, **0.09–0.11×** Capstone 6 `iter`, **0.15–0.17×** LLVM 21). See [benchmarks/isa/README.md](../../benchmarks/isa/README.md#pinned-p-core-results-rustbox-23-december-2026).
