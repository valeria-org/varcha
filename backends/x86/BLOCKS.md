# x86 block relocation

The default `Widen` policy keeps the requested branch width until a transfer needs a wider form. `Exact` forbids that promotion. `Direct` permits direct sequences and `Indirect` also permits x86-64 transfers through a readable inline pointer.

## Relaxation

Choose `Relax`, `RelaxDirect` or `RelaxIndirect` for the corresponding policy with an initial shortening pass. The API accepts the same blocks, explicit references and external symbols. The change is local to this layout. The source instruction retains its original byte span.

- Direct JMP, Jcc, Knights Corner JKcc and XBEGIN try a shorter displacement. The original form must be recoverable by promotion. Operand-size overrides on short branches preserve their IP arithmetic. A CALL retains its return-address width.
- In long mode, eligible [scalar](#scalar-memory), [vector](#vector-memory) and [APX](#apx-and-rex2) memory operations try RIP-relative addressing first. If the displacement does not fit, the 32-bit address calculation is available for targets below 4 GiB. A target that starts a moved instruction follows it, as [data addresses in moved code](#data-addresses-in-moved-code) describe. Any other absolute target is retained unless a reference explicitly binds that operand to a label.
- Layout recalculates addresses, labels, widths and alignment each pass. It widens a candidate only after preceding sizes have settled. The result is a valid layout with no global minimum-size guarantee. The mapping's `widened` field describes promotion from the initial candidate. Compare `source_len` and the final length for net size changes.
- In 16-, 32- and 64-bit modes, `Direct` and `Indirect` support [LOOP, LOOPE, LOOPNE](https://www.felixcloutier.com/x86/loop:loopcc) and the JCXZ family. The original predicate runs once, with its counter width preserved. Fallthrough skips the transfer. The last jump uses the native displacement width for the mode. Only that transfer binds the user's label. The x86-64 indirect case binds the address literal instead. The direct rule excludes operand-size overrides that change IP arithmetic.

The [Rust tests](../../crates/disasm/tests/x86_relax.rs) cover wrapped IP, address-size prefixes, symbol fields, capacity and alignment. The [binding tests](../../bindings/python/tests/test_relax.py) include a masked Knights Corner branch. A native instruction view can omit the display name. Predicate inversion therefore uses the checked form ID.

## Relocation kinds

The layout binds a label to a direct `Operand::Target`, to IP-relative memory (`Memory.target`) and to three absolute operand kinds: a memory address without base or index, an address immediate and the offset of a direct far pointer. The [relocation kinds test](../../crates/disasm/tests/x86_relocation_kinds.rs) exercises each kind through the typed block assembler in all three modes. It checks the decoded destination against the bound label, the fixup's field location, length, kind and IP width, and the refusal of every kind a mode lacks. The table is the test's ledger.

| Kind | 16 | 32 | 64 | Check |
|---|---|---|---|---|
| rel8 branch | Yes | Yes | Yes | JMP, Jcc, LOOP and JCXZ/JECXZ (no JCXZ in long mode) with the native IP width |
| rel16 branch | Yes | Yes | Yes | Native in 16-bit code, `BRANCH16` (66h) in 32-bit code, AMD 16-bit IP in long mode. JMP, Jcc and CALL |
| rel32 branch | Yes | Yes | Yes | `BRANCH32` (66h) in 16-bit code. JMP, Jcc and CALL |
| Short to near widening | Yes | Yes | Yes | `Exact` reports `Range`, `Widen` promotes and marks the mapping |
| Near to short relaxation | Yes | Yes | Yes | `Relax` shortens a NEAR request in range |
| Counted branch expansion | Yes | Yes | Yes | LOOP beyond rel8 under `Direct` |
| XBEGIN fallback | Yes | Yes | Yes | rel16 and rel32 |
| IP wrap across blocks | Yes | Yes | n/a | A branch at the top of the address space to a label at the bottom. The fixup computes modulo the IP width. |
| IP wrap within a block | Yes | Yes | n/a | JMP, Jcc, CALL and LOOP to a label after the wrap, a backward JMP from after the wrap, and absolute fields past it. A block lifted above the address space keeps linear addresses, and a narrow branch reports `Range`. |
| External symbol | Yes | Yes | Yes | `Options.symbols` supplies the label. An unbound label returns `Unbound`. |
| RIP-relative data | n/a | n/a | Yes | Memory operand bound with `reference` |
| EIP-relative data | n/a | n/a | Yes | `ADDRESS_OVERRIDE` (67h) and 32-bit address arithmetic |
| Absolute branch | n/a | n/a | Yes | APX JMPABS, an 8-byte `Absolute` field |
| Absolute pointer literal | n/a | n/a | Yes | `Indirect` policy inline pointer for a distant JMP |
| Absolute data address | Yes | Yes | Yes | ModRM disp16 or disp32 without base or index and accumulator moffs (A0–A3), loads and stores, with and without 67h. A 2-, 4- or 8-byte `Absolute` field. |
| Address immediate | Yes | Yes | Yes | MOV r, imm and r/m, imm, PUSH imm and MOV r64, imm64, zero- and sign-extended. A 1-, 2-, 4- or 8-byte `Absolute` field. |
| Far pointer | Yes | Yes | n/a | Direct JMP and CALL ptr16:16 and ptr16:32, with and without 66h. An `Absolute` field over the offset. The selector stays. |

### Binding an absolute address

`Statement::Reference(instruction, operand, label)` names the operand that receives the label's address, as it does for branches and IP-relative memory. [`x86::address_operand`](src/write.rs) decides which operands qualify: a memory operand with neither base, index nor IP-relative target, an immediate that fills an immediate field of the checked form, and a direct far pointer. A trailing control byte of a 0F 3A, XOP, 3DNow! or Knights Corner form, the implicit count of a shift by one, registers and based memory return `Operand` from `Assembler::reference` and from layout. `Assembler::emit_reference` selects a form by name and binds one operand. The placeholder value selects the form, so pass `Modifiers::FULL_IMMEDIATE` where a short sign-extended immediate would be chosen.

The label's address replaces the operand's value; there is no addend. [`x86::set_address`](src/write.rs) stores it and reports `Range` when the field cannot hold it.

* A memory address must fit the address size: 16, 32 or 64 bits, with 67h selecting the other size. A 64-bit ModRM address must also sign-extend from 32 bits, so a label above 2 GiB needs `mov_moffs` with a 64-bit address. A 67h address in long mode zero-extends and reaches 4 GiB.
* A zero-extended immediate field takes addresses below 2<sup>8n</sup>. A sign-extended field receives the operand-size value: `push imm8` in 32-bit code holds `0xffff_ff80` but not `0x80`, and `mov rax, imm32` holds `0xffff_ffff_8000_0000` but not `0x8000_0000`.
* A far pointer offset takes 16 or 32 bits.

A label after the IP wrap in a block that starts inside the 16- or 32-bit address space takes its address after the wrap, for branches and absolute fields alike, as a branch's own IP arithmetic does. A lifted block keeps linear addresses, and imported symbol addresses are used as given. The fixup is `FieldKind::Absolute` with `base` and `address_bits` zero. Its `target` is the address the decoded operand supplies at full width, and its offset and length cover the field, which for a far pointer is the offset alone. A reference to an absolute operand labels only that field. Other fields of the same instruction report no label. Layout sizes, binds and range-checks every reference before writing any byte.

### Data addresses in moved code

`relocate`, `relocate_owned` and layouts of decoded statements move instructions that keep their source span. Their data references follow the rule of iced's block encoder, which [re-points](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/block_enc/instr/ip_relmem_instr.rs) an IP-relative operand at the moved instruction that starts at its target:

* A RIP- or EIP-relative target, or an absolute data address, that names a moved instruction start follows that instruction to its new place, including after earlier instructions change size. Any other address stays, including one inside a moved instruction and the low bytes a wrapped source instruction occupies. A kept or moved target that the field cannot reach reports `Range`: a RIP-relative displacement beyond ±2 GiB, an EIP-relative target at or above 4 GiB, or an absolute address beyond its field.
* Branch targets keep their stricter rule: one inside a moved instruction fails with `Context`, since a jump there cannot be preserved.
* Only absolute addresses in the code's own segment move. In 32- and 64-bit code CS, DS, ES and SS share base zero: the flat model, which long mode makes architectural. FS and GS have their own bases and never move. 16-bit code uses separate segments, so only an explicit CS override addresses the code there. An address computation by LEA follows the same rule. IP-relative memory exists only in long mode.
* Address immediates and far pointers stay. An immediate need not be an address, and a far pointer's selector names a segment whose base layout does not know. Bind a label to move either.
* An implicitly moved address reports no new fixup. IP-relative fields are reported as before, and record counts are unchanged.

Reporting `Context` for a data address inside a moved instruction was considered and rejected. The four C4 streams contain 429 RIP-relative targets inside instructions (236 in the backend stream, 34 in the C++ stream, 159 in the held-out stream), mostly LEA and MOVUPS operands whose targets coincide with the middle of other instructions. They would have made three of the four streams unrelocatable, and iced keeps them.

The [moved-code test](../../crates/disasm/tests/x86_relocation_kinds.rs) checks each rule in all three modes, including a widened branch before the moved target, RIP and EIP forms, LEA and vector loads, moffs and 67h absolute forms, the six segment overrides, the IP wrap and the agreement of `relocate` with `relocate_owned`.

[`relocate_compare`](../../benchmarks/c4/src/bin/relocate_compare.rs) moves each C4 stream to the three `relocate_digest` placements with Varcha and with iced's `BlockEncoder`, decodes both outputs and checks every original instruction with a near branch or IP-relative memory target. In all 12 relocations both engines point at the relocated copy of the same instruction or both keep the original address:

| Stream | Instructions | Byte-identical | Branch targets follow / keep | IP-relative targets follow / keep |
|---|---:|---:|---:|---:|
| Mixed Rust | 282 | 282 | 44 / 0 | 3 / 0 |
| Rust backend | 103,117 | 98,827 | 21,709 / 1 | 3,315 / 236 |
| C++ client | 79,790 | 77,927 | 12,134 / 0 | 380 / 34 |
| Held-out Rust | 120,891 | 119,277 | 21,148 / 0 | 5,730 / 159 |

The counts are the same at each placement, with no other difference class. The kept branch target lies outside the stream. Bytes differ where the layouts differ. Most differing instructions are branches and LEAs of equal length whose displacement reaches the same target from a shifted place. Varcha also encodes the zero displacement of long NOPs canonically without a disp32, so they take 6 or 5 bytes where iced keeps 10 or 9, and iced shortens some near JMPs that Varcha's default `Widen` policy keeps. 385, 944 and 131 instructions of the three larger streams differ in length.

```powershell
cargo run --offline --release --manifest-path benchmarks/c4/Cargo.toml --bin relocate_compare -- target\inputs
```

### Encoding each instruction once

Layout sizes a statement by encoding it. Each map entry holds the [`Scratch`](../../crates/layout/src/lib.rs) storage of its statement, which keeps the last encoding of up to 16 bytes, and the final emission copies those bytes instead of encoding the instruction again. A layout whose sizes settle therefore encodes each instruction once where it can:

* An instruction without a relative branch target or IP-relative operand encodes to the same bytes at any address (`Engine::position_independent`). Layout encodes it while it builds the map, and keeps that encoding unless the instruction is widened or expanded.
* An instruction with one such target encodes to the same bytes wherever it and its target move by the same amount (`Engine::translation_invariant`). Layout notes the statement that the target follows and the distance to it. A later pass encodes the instruction again only when that distance has changed, for example across an instruction whose length changed, or when the target stays outside the moved code while the instruction moves.
* References to labels, groups, other targets and encodings longer than 16 bytes, such as long expansions, are encoded in every pass, and emission copies the last pass's bytes when they fit or encodes once more.

`relocate` builds each x86 instruction's map entry, and encodes it if it has no relative target, as soon as it has decoded the instruction into its slot, while the 320-byte statement is still in cache. The sizing passes then read only the slots of instructions with a relative target, and emission reads none. A failure in decoding can therefore leave map entries behind, as a failed layout can.

The results do not change: the bytes are those that encoding at the final place gives, and a [layout test](../../crates/layout/src/lib.rs) compares layout with these rules against layout that encodes every instruction in every pass, and every emitted instruction against its prepared statement encoded at its final place. On the four C4 streams `relocate` now encodes 1.00, 1.014, 1.007 and 1.00 times per instruction (mixed, backend, C++, held-out), against 2.00, 2.245, 2.157 and 2.00 before: the backend and C++ streams take a second sizing pass, in which the 1,415 and 540 instructions whose distance to their target changed are encoded again. See the [fifth C4 round](../../benchmarks/c4/README.md#fifth-round-14-december-2026) for the cost.

### LLVM comparison

The ignored test assembles each absolute kind with LLVM MC 21.1.0 and links it with LLD 21.1.0 into a flat binary at several bases, with the label 0, 128 or 4,096 bytes after or before the instruction. It covers 16 instructions in 16-bit code, 16 in 32-bit code and 15 in 64-bit code: ModRM and moffs loads and stores, MOV, PUSH and MOV r/m immediates, MOVABS and the four far pointer forms. Both engines produced identical bytes for 384, 312 and 396 programs. For 72 32-bit and 204 64-bit programs LLD reported a relocation out of range and Varcha reported `Range`. Eight branch programs per legacy mode that wrap the IP within a block match LLVM's bytes for the same program at an unwrapped base.

LLVM MC rejects `addr32` in 16-bit code and encodes `addr16` disp-only operands in 32-bit code with a 32-bit displacement, which decodes as `[di]`. These forms are checked against the decoder only. In long mode LLVM applies `R_X86_64_32S` to a 67h disp32, which zero-extends, so the comparison stops at 2 GiB for that form.

```powershell
$env:LLVM_MC_BIN = "C:/LLVM21/bin"
$env:VARCHA_LLD = "C:/LLVM21/bin/ld.lld.exe"
cargo test --frozen -p varcha --all-features --test x86_relocation_kinds -- --include-ignored
```

## Scalar memory

For an explicit PC-relative memory operand, `Relax`, `RelaxDirect` and `RelaxIndirect` first remove any address-size override. Compute the signed 32-bit displacement from the end of the **whole** instruction, including any immediate. If this fails, `67` selects a zero-extended 32-bit address and changes that end by one byte. [AMD64 Architecture Programmer’s Manual, volume 1, section 2.2.5](https://docs.amd.com/api/khub/documents/sfvvekC9mDflu6vd3R0NXA/content) describes the address calculation. The encoder rejects a target whose high bits would be lost. Other policies keep the address size fixed.

The [selector](src/construct.rs) accepts scalar MOV, including segment-register transfers, MOVSX, MOVSXD, MOVZX, LEA, ALU and TEST, shifts and rotates, multiply and divide, CMOVcc, SETcc, bit scans and counts, exchange, XADD and compare-exchange. It preserves legal LOCK prefixes, the data width and register selection. A segment **override**, a second implicit address, an indexed bit string, a stack or control transfer, a reserved hint or an unavailable instruction stays outside this rule. Structural decoding remains independent of relocation eligibility.

The [iced comparison](../../benchmarks/comparison/src/bin/check_relax.rs) varies both primary and 0F opcode maps, ModRM.reg, operand and address sizes, REX and LOCK. It canonicalizes the input with iced and deduplicates equivalent sources. The pinned checkout supplied 8,004 encodings across 410 code labels, including 1,554 locked operations and 752 with trailing immediates. Nine target choices per source exercise both signed endpoints, the adjacent failures, 0, the 4 GiB boundary and both directions across a 64-bit address wrap.

- Of 72,036 requests, both block encoders used RIP for 32,016 and EIP for 16,008. Both refused 24,012, leaving Varcha's output unchanged.
- Of 48,024 successes, 47,544 matched byte for byte. The remaining 480 differed only in legacy prefix order. The check compares the entire iced-decoded instruction, prefix multiset, trailing bytes, displacement field location, target, label and address width. It also recomputes every address independently from the emitted bytes.

## Vector memory

The same rule applies to ModRM memory operands on MMX, 3DNow!, SSE, VEX, XOP vector, VEX KMOV and standard EVEX vector forms. It requires an explicit vector, MMX or mask register. The data width, mask, zeroing and broadcast controls stay intact. The address uses a full disp32 even if a base-register form would allow compression. Include trailing immediates, XOP register selectors and 3DNow! selectors when computing the new IP. VSIB needs a SIB byte and cannot encode IP-relative memory.

The [comparison](../../benchmarks/comparison/src/bin/check_relax.rs) reads the two 64-bit iced decoder files. It selects instructions with a memory operand and an explicit vector, MMX or mask register, skips VSIB, replaces the address with RIP or EIP, removes any segment override and encodes with iced. Deduplication yields 13,862 sources across 2,796 iced codes.

| Encoding | Sources |
|---|---:|
| Legacy | 756 |
| 3DNow! | 48 |
| VEX | 1,652 |
| XOP | 150 |
| EVEX | 11,256 |

Of those sources, 7,028 have writemasks, 2,594 zeroing, 1,762 broadcast and 2,020 a trailing immediate. These groups overlap. Each source uses the same nine targets as the scalar check. The two block encoders produced identical bytes on 55,448 RIP and 27,724 EIP layouts and rejected the same 41,586 out-of-range requests. The checks include fixup location, label, address width and absolute target.

Reproduce both comparisons from the project root with the pinned iced checkout alongside Varcha.

```sh
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features relax-check --bin check_relax -- ../iced/src/UnitTests/Intel/Decoder
```

## APX and REX2

A PC-relative address may change width on the above scalar forms with REX2, and on checked APX integer and promoted forms with one explicit address. Preserve NDD, NF, ZU, conditional source flags and default flag values. This includes promoted KMOV. For ENQCMD, ENQCMDS and MOVDIR64B the address width also chooses the destination pointer in a GPR. Those instructions retain their address size, even if an address override could make the explicit source reachable. The [APX tests](../../crates/disasm/tests/x86_relax.rs) cover this exclusion, extended registers and a 15-byte relocated CCMP. See the [Intel APX specification, revision 7](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf) for the prefix fields and promoted forms.

The [XED comparison](../../tools/check_apx_layout.py) runs as part of the [instruction inventory](XED-INVENTORY.md). It starts with 2,111 APX memory witnesses, excluding seven AMX examples and six cases with two address calculations. Clearing the address extensions and replacing the memory fields with a relative disp32 leaves 2,083 distinct RIP encodings covering 1,242 XED slots and 692 IFORMs. The checker adds 364 REX2 examples using R16, R23, R24 and R31 across maps 0 and 1, then tests both RIP and EIP sources. XED checks every source and every distinct output.

For each of 4,894 sources, seven symbol values test the two signed reach limits and their neighbors, zero, 4 GiB minus one and 4 GiB. Of 34,258 layouts, 9,788 selected RIP, 9,788 selected EIP and 14,682 returned a range error. XED matched the operand text and IFORM on all 8,128 distinct outputs. Relative to the input with only the address fields updated, 3,320 layouts clear a redundant operand-size bit with W set and 24 clear W on INVEPT, INVVPID or INVPCID. The comparison checks the new address, label, displacement offset and length separately.

## Pinned comparison

[The checker](../../tools/check_x86_blocks.py) verifies the digest of the 19 [iced test files](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/block_enc/tests) with line endings normalized to LF. It reads literal fixture data and runs the installed Python and native libraries. It never executes a machine-code sample.

```sh
python tools/check_x86_blocks.py ../iced/src/rust/iced-x86/src/block_enc/tests
```

| Test group | Declarations | Result |
|---|---:|---|
| Matching layouts | 116 | Identical output bytes and instruction offsets. The one fixture with four memory references into the moved block, `ip_rel_fwd_bwd`, matches both without labels, by the [moved-code rule](#data-addresses-in-moved-code), and with explicit labels. |
| Pointer placement | 7 | All 47 indirect transfers select the same targets. iced uses an aligned pool. Varcha places a pointer after each transfer, with the corresponding skip on a conditional fallthrough or a call return. |
| Truncated IP | 4 | `Range` after the reference bytes resolve to the wrong address under the chosen IP width. |
| API behavior | 10 | Empty blocks, default policy, result metadata, invalid modes, data and constructed PC-relative memory. |

**15 December 2026.** The checker failed on `ip_rel_64.ip_rel_fwd_bwd` from `cf7952d` on. That commit made an IP-relative target that names a moved instruction start follow the instruction. The checker still required the fixups of the unlabelled layout to keep the original targets 0x8028 and 0x8000. They now name the moved instructions at base + 0x26 and base (0x8000000000000026 and 0x8000000000000000), the addresses in iced's expected output for this fixture. That output is reproduced byte for byte, so this was a stale expectation and not a product bug. Built at `cf7952d~1` the old checker passes, and built at `cf7952d` it fails. The checker now requires the new targets and iced's bytes for the unlabelled layout, and keeps the labelled check. Its totals are unchanged.

The 127 data fixtures contain 2,224 input instructions. Across the 123 successful layouts the checker verifies 2,092 source mappings, 2,240 emitted parts, 1,045 relative address fields and 47 absolute pointer fields. For the 24 direct sequences and 47 indirect ones, iced marks the original offset with `u32::MAX`. Varcha preserves every part and address field. For all 2,259 immediate and displacement fields the checker verifies span bounds by decoding the final instruction. That last check is internal consistency. The independent expected bytes, offsets and pool addresses come from the fixtures.

**Pointer placement.** The checker follows each pointer in both layouts, verifies the condition or counter prefix, the local skip and the direct or indirect transfer kind, and compares each unaffected instruction at its respective mapped offset. On expanded calls the pushed return address points at a short jump over the pointer. Code observing the pushed address can distinguish the layouts. The user must authorize indirect transfers through the policy.

**Truncated IP.** The `jcc_short_fwd_os` and `jcc_short_bwd_os` fixtures in 32-bit mode and in the AMD 64-bit profile each use 16 operand-size-prefixed conditional jumps. The source block starts at `0x8000`. The new bases are `0x80000000` and `0x8000000000000000`. A smaller example is `66 70 00 90`. The branch targets the NOP at offset 3 before movement. At the new base the same branch would reach address 3, outside the moved block. The [16-bit operand-size rule](https://www.felixcloutier.com/x86/jcc) and the [AMD branch profile](README.md#legacy-selections-and-branches) explain the truncation. The checker decodes every reference branch at its new IP and computes the truncated target independently. Varcha refuses to silently truncate the resolved destination. A caller intending a different IP width can explicitly select a new branch.

**API cases.** Varcha validates bitness on the instruction profile before assembly. The four invalid-bitness tests therefore exercise profile rejection. The default policy refuses out-of-range direct transfers that require an inline pointer. The checker retries with explicit indirect permission. The native layout reports records together for an installed Python client, independent of iced's separate metadata request flags.
