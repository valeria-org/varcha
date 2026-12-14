# x86 register, memory and stack uses

[`usage`](src/usage.rs) visits locations involved in one decoded or checked instruction. It needs no heap, input stream, feature flag or machine state. It runs only when requested. A caller that needs only the flags, uncertainty mask or stack delta can pass an empty closure.

```rust
use varcha_x86::{Access, DEFAULT, Register, Usage, decode_fields, usage};

// mov eax, [rbx + 4]
let (i, _) = decode_fields(DEFAULT, &[0x8b, 0x43, 4], 0x1000, true).unwrap();
let mut reads = 0;
let s = usage(&i, |event| match event {
    Usage::Register(r) if r.register == Register::EAX => {
        assert_eq!(r.access, Access::Write);
        assert_eq!(r.zero_extends_to, Some(Register::RAX));
    }
    Usage::Memory(m) if m.access == Access::Read => {
        reads += 1;
        assert_eq!(m.memory, Register::RBX.memory(4, 32));
    }
    _ => {}
}).unwrap();
assert_eq!(reads, 1);
assert_eq!(s.stack_delta, Some(0));
assert_eq!(s.unknown, 0);
```

## Reading a visit

* Each event has an access, a role and an optional zero-based operand index. Registers used as a base, index or segment carry that memory operand's index. Implicit accumulator, count, status and stack effects can have no matching operand. A register may appear several times. Keep the roles to distinguish an address from a data input. For set queries union the reads and writes across all events. The callback order does not describe execution order.
* `Read`, `Write` and `ReadWrite` describe ordinary dependencies. `ConditionalRead` and `ConditionalWrite` cover possible accesses. `ReadConditionalWrite` always reads and may write. `ConditionalReadWrite` makes both directions conditional, as for the index of a repeated string operation. The conditions can be flag predicates, counts or active vector lanes. The interface does not predict actual lane masks or faults.
* `Address` reports an expression with no memory data transfer. [LEA](https://www.felixcloutier.com/x86/lea) still depends on its contributing base and index. Inert multi-byte NOPs preserve their ModRM expressions without inventing those dependencies. Keep address-only events out of load and store lists.
* A register event describes the low register or source width. `zero_extends_to` identifies the complete write when upper bits clear. In long mode an EAX read/write consumes EAX and defines RAX. AX or AH ordinarily leaves the other bits intact. APX upper-zeroing forms and vector upper-lane clearing are represented explicitly. The vector aggregate uses the ZMM ID even on profiles with narrower architectural registers. An ordinary legacy SSE write has no such extension. For a conditional write apply the extension on the write path.
* `UsageSummary.effects` recomputes [the explicit masks and tracked RFLAGS](INSTRUCTION-INFO.md) after operand edits. For example, ADC reads CF, while XOR with identical GPR operands does not depend on either input. For possible preservation on a variable-count shift, repeated comparison or privileged flag update see `flags(i, cl)`. The status bits include CF, PF, AF, ZF, SF, IF, DF, OF and AC. [Measured values of otherwise undefined flags](FLAGS.md) are separate.
* Use a decoded or checked record. This query accepts an empty mnemonic for code-based imports. It does not validate arbitrary assembly requests. If it returns an error, discard any events already delivered. To size a fixed output buffer, count with a first visit. A nested ENTER can produce more than 64 events.

## Memory expressions and frames

`MemoryUse` contains an ordinary `Memory`, effective address width, selected segment where applicable, and VSIB index element width in bits or zero. The displacement is in bytes. Width is in bits, with zero for unspecified or variable size. `target` takes precedence for resolved RIP/EIP-relative operands. In 64-bit mode segment selection remains visible, but only FS and GS contribute segment reads. A masked transfer reports a possible access with its nominal width. A string event describes one element. See `string_info` for repeat count, iteration bounds and direction.

[Tile load](https://www.felixcloutier.com/x86/tileloadd:tileloaddt1) and store events start at base plus displacement. The SIB index is a separate stride dependency. The encoded scale and index remain available on the original operand. For high-half Knights Corner stream instructions the reported origin is 64 bytes before the encoded address, as in [Intel 327364, VLOADUNPACKHD](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=350). These expressions cannot specify every address touched without tile or mask state. [UMONITOR](https://www.felixcloutier.com/x86/umonitor) records the byte-load dependency used for its permission checks.

Stack addresses refer to the values before execution. [POP](https://www.felixcloutier.com/x86/pop) adjusts an explicit destination based on the stack pointer after incrementing it. Thus `pop qword ptr [rsp + 8]` reads at old RSP and writes at old RSP + 16. The reported stack delta is signed and measured in bytes. Slot size follows the operation, independently of address prefix 67. The query assumes the stack-address width equals the profile mode. In 16- and 32-bit protected mode the actual stack-segment B bit can differ. The profile does not contain that descriptor. A [32-bit segment push](https://www.felixcloutier.com/x86/push) always reserves four bytes but can store only the low two. Its slot is still 32 bits and `UNKNOWN_WIDTH` is set.

The query recognizes constant updates of the full stack pointer by [ADD](https://www.felixcloutier.com/x86/add) or SUB immediate, INC, DEC and LEA with just that base and a displacement. It returns the signed representative modulo the stack width. For example, `sub rsp, -8` gives +8. APX separate destinations require the old stack pointer as the source. Identity moves, self-exchanges and known [rotate](https://www.felixcloutier.com/x86/rcl:rcr:rol:ror) or shift counts that preserve the pointer give zero, subject to upper-bit clearing. A write to ESP in long mode can clear high bits, even when the low result is unchanged.

`None` means no fixed adjustment was derived. Examples include LEAVE, POP into the stack pointer, adds with a carry input and partial-width increments that can wrap within the pointer. Far transfers and interrupt returns can have a nominal frame size with `UNKNOWN_STACK` set. Privilege changes or task switches can replace the stack. The query assumes ordinary execution and does not enumerate faults, shadow stacks, descriptor-table walks or full task state.

## Limits

`UsageSummary.unknown` is a bit mask. A zero value means no known uncertainty within the modeled dependencies. The interface covers named registers, memory expressions and the tracked flags. It does not promise a full architectural state transition, byte-level liveness of vector lanes, alias analysis or a count of physical bus transactions.

| Bit value | Symbol | Interpretation |
| ---: | --- | --- |
| 1 | `UNKNOWN_REGISTERS` | Further implicit registers may be involved, including system state and undocumented operations |
| 2 | `UNKNOWN_MEMORY` | Further accesses or address adjustments are possible, such as a register-indexed bit string, indirect pointer table or later tile rows |
| 4 | `UNKNOWN_STACK` | The final stack pointer may depend on external state or values |
| 8 | `UNKNOWN_CONDITION` | The access conditions are incomplete, for example F2 on a non-comparison string or implementation-dependent FX state |
| 16 | `UNKNOWN_WIDTH` | A data width is variable or uncertain |
| 32 | `INVALID_USAGE` | Structural or unavailable record. Any reported uses are nominal |

The x87 register numbers are relative to TOP on entry. Use `x87_stack` for pushes, pops, rotations and possible TOP changes. x87 tag state, MXCSR and other control words are separate from RFLAGS. For state-dependent vendor instructions consult `padlock_info_for`, `cyrix_effects`, `ace_mxcsr` and `bsr_access`. The latter identifies the exact high, low or grouped BSR access.

## System and vendor dependencies

* [SYSCALL](https://www.felixcloutier.com/x86/syscall) and [SYSENTER](https://www.felixcloutier.com/x86/sysenter) write CS and SS. SKINIT reads EAX, writes the visible general registers, segment selectors, CR0, CR2–4 and DR0–3,6,7, and preserves the CD and NW bits of CR0. The visit includes that CR0 input and leaves unrepresented reset state, physical memory and the stack delta uncertain. See [AMD 24593, Table 14-1](https://www.sra.uni-hannover.de/Lehre/SS24/V_BSB/doc/amd64_manual_vol2.pdf#page=482) and [section 15.27](https://trenchboot.org/references/AMD64-Architecture-Programmers-Manual_Volume-2_Ch15.27_rev3.29.pdf#page=4).
* MCOMMIT and TLBSYNC order earlier operations without introducing data operands. Hidden controls such as interrupt status, transactional state and the GS base are outside the register bank. A change to such a control alone leaves `UNKNOWN_REGISTERS` set and does not imply a data-memory access. See [AMD 24594, MCOMMIT](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=272) and [TLBSYNC](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=527).
* PadLock usage represents possible effects across vendors. [VIA 1.66, section 2.1](https://kib.kiev.ua/x86docs/VIA/rng-r1.66.pdf#page=10) allows XSTORE to return zero bytes without storing or advancing the pointer. [Zhaoxin, sections 1.1–1.3](https://kib.kiev.ua/x86docs/Zhaoxin/padlock%20instruction%20set%20reference-4.pdf#page=3) report a control output in DX. The model uses the VIA EAX/EDX spellings for XSTORE, including 16-bit addressing. The exact vendor widths and memory footprint remain uncertain.
* XSHA1 and XSHA256 use the accumulator even for some zero-length cases. Padding and progress depend on the implementation. See [VIA, hash engine](https://kib.kiev.ua/x86docs/VIA/rng-r1.66.pdf#page=26) and [Zhaoxin, sections 3.1–3.2 and 4.1–4.2](https://kib.kiev.ua/x86docs/Zhaoxin/padlock%20instruction%20set%20reference-4.pdf). MONTMUL2 and XMODEXP require F3 but take an operand size in CX, ECX or RCX. Their base reads and result stores are ordinary accesses. Scratch reads can depend on continuation state. [GMI, sections 2.1–2.2](https://kib.kiev.ua/x86docs/Zhaoxin/ZX_GMI_Reference-4.pdf#page=8) separately specify a zero-count no-op for SM3 and feedback storage for SM4.

## Reproducing the comparison

Run from the repository root with the [pinned iced text files](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo). The [comparison](examples/check_info/usage.rs) reads the three mode files and MemorySizeInfo.txt, normalizes register ranges and read/write directions, and compares memory expressions including segment, scale, displacement, address width, VSIB width, transfer width and access. A full-width zero-extending output is compared at its enclosing register. Duplicate effects on a location collapse to a set. The test also repeats every comparison without the mnemonic cache. No fixture is executed.

```sh
cargo run --frozen -p varcha-x86 --example check_info -- ../iced/src/UnitTests/Intel/InstructionInfo
cargo test --frozen -p varcha-x86 --no-default-features --test usage
```

Across the 12,467 instructions admitted by [the effects check](INSTRUCTION-INFO.md), 12,285 register sets and 11,900 memory sets agree directly. The register sets are nonempty on at least one side for 12,092 rows, the memory sets for 5,365. Of 337 rows specifying a stack adjustment, 325 agree directly. All compared fields agree directly on **11,778 rows**, including 419 marked partial. The 11,359 direct matches without uncertainty can still include equally empty sets. These counts describe the fixture alone.

Pass `--details` to list the 689 differing rows (`DIFF`) and the 628 with uncertainty (`PARTIAL`). Their intersection contains 209 rows. In bit order the overlapping uncertainty counts are 351 registers, 457 memory, 99 stack, 317 condition, 294 width and 3 invalid. Every difference must reproduce the exact sets after the individual changes below. The checker also verifies the nominal POP slot size and LEAVE sentinel when the final SP depends on data.

A separate comparison folds conditional accesses into possible read/write directions and treats the total width of repeated strings as unknown. It keeps segment, displacement, scale, address width, VSIB width, ordinary transfer widths and stack results. Under this projection 12,294 register sets, 12,443 memory sets and 12,273 combined rows agree. The additional 495 combined matches are the 401 masked transfers, 88 REP widths and 6 SM3 conditions. The direct checks remain independent.

| Rows | Difference |
| ---: | --- |
| 401 | Masked memory directions are conditional here. Addresses and data widths agree. |
| 88 | REP retains the element width here. The reference gives an unknown total size. |
| 48 | F2 on non-comparison strings also leaves the counter unspecified. |
| 12 | LEAVE and POP into SP have no fixed final stack adjustment. |
| 1 | IRETD in long mode folds the low ESP write into the wider RSP write. |
| 6 | Unmasked KNC SET forms overwrite the carry mask. See [KNC](KNC.md). |
| 1 | INSERTQ retains destination bits. See [the explicit comparisons](INSTRUCTION-INFO.md). |
| 4 | FX save and restore expose the nominal x87, MMX and XMM register image with an uncertainty bit. |
| 61 | Undocumented KNC rows do not establish that an encoded mask is consumed. |
| 4 | SYSENTER and SYSCALL include CS and SS writes. |
| 3 | SKINIT reads CR0 in addition to the reset outputs. |
| 12 | XSTORE includes possible DX changes. Non-REP output depends on readiness. |
| 12 | CBC and CFB include possible VIA feedback pointer updates. |
| 12 | The older fixture has empty sets for MONTMUL2 and XMODEXP. |
| 6 | XRNG2 uses different control inputs and outputs. |
| 6 | SM3 accumulator reads are conditional on nonzero count. |
| 6 | SM4 may store feedback. |
| 3 | MONTMUL reads state and a context pointer for a nonzero bit size. The context can include writable scratch. See [VIA, section 5.1](https://kib.kiev.ua/x86docs/VIA/rng-r1.66.pdf#page=29) and [Zhaoxin, section 4.3](https://kib.kiev.ua/x86docs/Zhaoxin/padlock%20instruction%20set%20reference-4.pdf#page=11). |
| 3 | Unavailable MONTMUL shapes do not receive inferred implicit uses. |
