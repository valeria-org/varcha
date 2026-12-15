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
* `Read`, `Write` and `ReadWrite` describe ordinary dependencies. `ConditionalRead` and `ConditionalWrite` cover possible accesses. `ReadConditionalWrite` always reads and may write. `ConditionalReadWrite` makes both directions conditional, as for the index of a repeated string operation. The conditions can be flag predicates, counts or active vector lanes. The interface does not predict actual lane masks or faults. One operand can need two events: a [VEX gather](EFFECTS.md#double-shifts-by-zero-and-vex-gather-destinations) reports its destination as `ConditionalRead` for the masked-off elements and as `Write`, because the bits above the vector length are always cleared.
* `Address` reports an expression with no memory data transfer. [LEA](https://www.felixcloutier.com/x86/lea) still depends on its contributing base and index. Inert multi-byte NOPs preserve their ModRM expressions without inventing those dependencies. Keep address-only events out of load and store lists.
* A register event describes the low register or source width. `zero_extends_to` identifies the complete write when upper bits clear. In long mode an EAX read/write consumes EAX and defines RAX. AX or AH ordinarily leaves the other bits intact. APX upper-zeroing forms and vector upper-lane clearing are represented explicitly. The vector aggregate uses the ZMM ID even on profiles with narrower architectural registers. An ordinary legacy SSE write has no such extension. For a conditional write apply the extension on the write path.
* `UsageSummary.effects` recomputes [the explicit masks and tracked RFLAGS](INSTRUCTION-INFO.md) after operand edits. For example, ADC reads CF, while XOR with identical GPR operands does not depend on either input. For possible preservation on a variable-count shift, repeated comparison or privileged flag update see `flags(i, cl)`. The status bits include CF, PF, AF, ZF, SF, IF, DF, OF and AC. [Measured values of otherwise undefined flags](FLAGS.md) are separate.
* Use a decoded or checked record. This query accepts an empty mnemonic for code-based imports. It does not validate arbitrary assembly requests. If it returns an error, discard any events already delivered. To size a fixed output buffer, count with a first visit. A nested ENTER can produce more than 64 events.

## Evaluating addresses

Call `MemoryUse::effective_address` for the offset or `MemoryUse::virtual_address` to include the segment base. Both take a zero-based element number and a callback furnishing `(Register, element, element_bits)` values. Use element zero for a scalar address. The callback receives two zeros on scalar requests. A segment input is a **base**, so pass zero for a flat segment. The virtual query honors the supplied segment value even for a synthetic flat-mode test. LEA and address-only MPX comparisons have no segment request. Address registers come from `m.memory`. For example, an LEA that writes EAX can use a 64-bit address and depend only on the low 32 bits of each register.

```rust
use varcha_x86::{decode_fields, usage, Register as R, Usage, DEFAULT};

let (i, _) = decode_fields(DEFAULT, &[0x64, 0x67, 0x8b, 0x44, 0x93, 0xf8], 0, true).unwrap();
usage(&i, |event| {
    if let Usage::Memory(m) = event {
        let read = |r, _, _| match r {
            R::EBX => Some(0xffff_fffc),
            R::EDX => Some(4),
            R::FS => Some(0x7fff_0000_0000),
            _ => None,
        };
        assert_eq!(m.effective_address(0, read), Ok(4));
        assert_eq!(m.virtual_address(0, read), Ok(0x7fff_0000_0004));
    }
}).unwrap();
```

The calculation uses the resolved target when present. Otherwise it adds displacement, base and scaled index with wrapping arithmetic. A 32-bit VSIB element is sign-extended before scaling. [XLAT](https://cdrdv2-public.intel.com/929356/334569-093-sdm-vol-2d.pdf#page=41) takes AL as an unsigned byte. The offset wraps to the address width **before** the segment base is added.

Address events use the register roles and scale of the encoded form. For example, a checked 16-bit operand supplied as `[si+bp]` produces `AddressBase(BP)`, `AddressIndex(SI)` and the [default SS segment](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf#page=35). A lone SI in the index slot becomes the base. A zero scale on an explicit memory operand becomes one in the event. An ordinary SIB with no index retains its encoded scale, which has no effect on the address. These normalizations leave the original instruction and operands unchanged.

[MPX BNDLDX and BNDSTX](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf#page=222) read the SIB index as a separate pointer value. The address event omits that index and retains base plus displacement. The table lookup itself remains uncertain. See [the limits](#limits) for other adjustments. An address-only event describes encoded syntax and implies no data access. This query never reads memory at the calculated address.

For [register-indexed memory bit strings](BITSTRINGS.md), `bit_string_use(&i, index)` adjusts the word address using the signed low bits of the original index. Resolve the returned memory use to get the selected word and inspect `bit` for the position within it. Ordinary `usage` still reports the nominal expression and `UNKNOWN_MEMORY`.

The [memory comparison](examples/check_memory.rs) evaluates all 21,628 ADD and VPSCATTERDD rows in the [iced memory fixtures](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder). It compares the base, index and segment roles against the fixture columns, including 2,696 SS defaults. The offset and virtual address checks use synthetic register values, a negative VSIB lane and nonzero segment bases. Of the 15,840 nonunit scales, 426 have no index and 15,414 participate in the address. Rebuilding each row, plus 5,788 zero-scale and 368 reversed-order variants, preserves the memory use, register dependencies and expected encoding. The [form tests](tests/address_forms.rs) also exercise XLAT, MIB, PUSH and POP. LLVM MC 21.1.0 independently checks ten REX and REX2 examples with register numbers sharing the low bits of SP or BP.

The [fixture checker](../../tools/check_x86_addresses.py) reads all 128 [iced address examples](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Instruction/VirtualAddressTests.txt). It matched 125 directly. Three VPSCATTERQD cases request qword 2 from XMM1, a 128-bit register with only [two such elements](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf#page=2058). The query rejects those requests. Repeating the arithmetic with the supplied index value at lane 1 matched all three target addresses. Removing each required input in turn gave 282 `Context` errors. The [instruction-info comparison](examples/check_info/usage.rs) also checks that all 6,152 reported memory expressions can be evaluated with zero input values. This last check is internal consistency.

```sh
cargo run --frozen -p varcha-x86 --all-features --example check_memory -- ../iced/src/UnitTests/Intel/Decoder
cargo test --frozen -p varcha-x86 --all-features --test address_forms -- --include-ignored
python tools/check_x86_addresses.py ../iced/src/UnitTests/Intel/Instruction/VirtualAddressTests.txt
```

## Memory expressions and frames

`MemoryUse` contains an ordinary `Memory`, effective address width, selected segment where applicable, and VSIB index element width in bits or zero. The displacement is in bytes. Width is in bits, with zero for unspecified or variable size. `target` takes precedence for resolved RIP/EIP-relative operands. In 64-bit mode segment selection remains visible, but only FS and GS contribute segment reads. A masked transfer reports a possible access with its nominal width. A string event describes one element. See `string_info` for repeat count, iteration bounds and direction.

[Tile load](https://www.felixcloutier.com/x86/tileloadd:tileloaddt1) and store events start at base plus displacement. The SIB index is a separate stride dependency. The encoded scale and index remain available on the original operand. For high-half Knights Corner stream instructions the reported origin is 64 bytes before the encoded address, as in [Intel 327364, VLOADUNPACKHD](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf#page=350). These expressions cannot specify every address touched without tile or mask state. [UMONITOR](https://www.felixcloutier.com/x86/umonitor) records the byte-load dependency used for its permission checks.

Stack addresses refer to the values before execution. [POP](https://www.felixcloutier.com/x86/pop) adjusts an explicit destination based on the stack pointer after incrementing it. Thus `pop qword ptr [rsp + 8]` reads at old RSP and writes at old RSP + 16. The reported stack delta is signed and measured in bytes. Slot size follows the operation, independently of address prefix 67. The ordinary query uses the code width for the implicit stack. Use `usage_with_stack` if the stack segment has a different width. A [32-bit segment push](https://www.felixcloutier.com/x86/push) always reserves four bytes but can store only the low two. Its slot is still 32 bits and `UNKNOWN_WIDTH` is set.

The query recognizes constant updates of the full stack pointer by [ADD](https://www.felixcloutier.com/x86/add) or SUB immediate, INC, DEC and LEA with just that base and a displacement. It returns the signed representative modulo the stack width. For example, `sub rsp, -8` gives +8. APX separate destinations require the old stack pointer as the source. Identity moves, self-exchanges and known [rotate](https://www.felixcloutier.com/x86/rcl:rcr:rol:ror) or shift counts that preserve the pointer give zero, subject to upper-bit clearing. A write to ESP in long mode can clear high bits, even when the low result is unchanged.

`None` means no fixed adjustment was derived. Examples include LEAVE, POP into the stack pointer, adds with a carry input and partial-width increments that can wrap within the pointer. Far transfers and interrupt returns can have a nominal frame size with `UNKNOWN_STACK` set. Privilege changes or task switches can replace the stack. The query assumes ordinary execution and does not enumerate faults, shadow stacks, descriptor-table walks or full task state.

### Far transfer selectors

The register list reports the visible CS selector as `UseRole::Implicit` on ordinary intersegment transfers. In legacy modes, a CS override on an indirect target can separately contribute a segment read for the address. A near transfer leaves CS unchanged.

| Operation | CS access | Nominal frame at the same privilege level |
| --- | --- | --- |
| [Far CALL](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=827) | Read and write | Save the old CS, then the return offset. The stack grows by two operand-sized slots. |
| [Far JMP](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1208) | Write | Replace the selector without saving a return address. |
| [RETF](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1861) | Write | Pop the offset and selector. An immediate adds its unsigned byte count to the release. |
| [IRET, IRETD and IRETQ](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1190) | Write | Pop the offset, CS and flags. In 64-bit mode the nominal frame also supplies the stack pointer and SS. |

The frame slot width follows the transfer size, independently of the 16-bit selector and of the active stack pointer width. The [AMD manual, volume 3 revision 3.36](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=175) distinguishes an ordinary far call from a gate or task switch. In legacy protected mode a [far jump](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=246) can also select a task. A 16- or 32-bit decoding profile does not tell us which protection mode is active. Such jumps therefore report a nominal zero delta with `UNKNOWN_STACK`, `UNKNOWN_REGISTERS` and `UNKNOWN_MEMORY`. Hardware task switches are unsupported in long mode. The same uncertainty bits remain set on far calls, [far returns](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=345) and [interrupt returns](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=435). A nominal adjustment is not a prediction of the final pointer after an outer-level return, an SS:RSP reload or a task switch.

[Offline tests](tests/far_usage.rs) compare decoded and constructed operations and separate the control selector from an explicit CS segment override. With the matching Python package and native library installed, the [optional checker](tests/check_far_usage.py) reads the [iced decoder fixtures](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder) as data. It derives the transfer family, widths, mode options and immediate from each fixture and checks the manual rules above. This covers 70 far transfers and 252 near controls. The 478 queries include both stack-address sizes in 16- and 32-bit modes and both AMD and Intel interpretations of REX.W in long mode.

```sh
cargo test --frozen -p varcha-x86 --all-features --test far_usage
python -B backends/x86/tests/check_far_usage.py ../iced/src/UnitTests/Intel/Decoder
```

### Independent stack-address size

Outside 64-bit mode, the stack segment's B bit selects SP (16) or ESP (32). Code width, explicit memory addressing and operand width are separate. In 64-bit mode the implicit pointer is always RSP. The query accepts the effective stack-address size as a separate input because the same instruction can run under different stack descriptors. An incompatible combination returns `Error::Profile` before visiting any location.

```rust
use varcha_core::Profile;
use varcha_x86::{decode_fields, usage_with_stack, Register, Usage, DEFAULT};

let code32 = Profile { mode: 32, ..DEFAULT };
let (push, _) = decode_fields(code32, &[0x50], 0, true).unwrap();
let result = usage_with_stack(&push, 16, |event| {
    if let Usage::Memory(m) = event {
        assert_eq!(m.memory, Register::SP.memory(-4, 32));
        assert_eq!(m.address_bits, 16);
    }
}).unwrap();
assert_eq!(result.stack_delta, Some(-4));
```

* [PUSH](https://www.felixcloutier.com/x86/push) changes the selected pointer by the slot width. `STACK16` and `STACK32` in the assembler choose the **operand** width only.
* [ENTER](https://www.felixcloutier.com/x86/enter) uses the stack width for addresses in the display and the operand width for each saved value. [LEAVE](https://www.felixcloutier.com/x86/leave) takes the initial address from BP or EBP according to the stack width and pops the operand-sized frame pointer. Its final stack delta is data-dependent.
* [POP](https://www.felixcloutier.com/x86/pop) through ESP with a 16-bit stack reports the nominal post-increment address and sets `UNKNOWN_MEMORY`. The high half of the explicit address can differ on a low-half wrap. The adjustment of SP itself remains known.
* An ADD or SUB on ESP determines the adjustment of a 16-bit SP modulo 65,536. An SP update can wrap within the low half of ESP, so a 32-bit stack can have an unknown delta.

The [protected-mode probe](tests/stack_address/oracle.py) uses a software emulator with independent code and stack descriptors. It tests 240 combinations across both descriptor widths, operand widths and address widths. [The test](tests/stack_address.rs) compares 496 memory events, including read or write direction, addresses and sizes. It compares all 208 known pointer adjustments. Sixteen LEAVE cases and sixteen partial SP arithmetic cases remain dynamic. The initial pointers avoid the ambiguous POP wrap. No processor-specific wrap result is inferred.

```sh
cargo test --frozen -p varcha-x86 --no-default-features --test stack_address
# Optional Python Unicorn 2.1.4
cargo test --frozen -p varcha-x86 --test stack_address -- --ignored
```

## Known vector masks

[`masked_memory_use(&i, mask)`](src/usage/masked.rs) reports which logical memory elements contribute data on normal completion. Use a decoded or checked instruction. Pass the original EVEX or MVEX k-register value. For legacy and VEX forms pack the sign bits of the original mask vector into an unsigned integer, with bit zero for its lowest element. The element size for MASKMOVQ and MASKMOVDQU is one byte. Bits beyond the instruction's lane count are ignored.

The returned `memory` is the same conditional event as in `usage`. Its width and addressing inputs stay intact. `element_bits` gives the size of one memory data element. Each set bit `j` in `active` identifies one such element. A zero bitset is a successful result. Unsupported forms, including unmasked EVEX or MVEX and register-only operations, have no such result. For [Knights Corner](KNC.md#masked-memory-data), `Error::Context` indicates missing state for a pack, unpack, permutation, gather or scatter. A supported form disabled by the profile returns `Error::Profile`.

* **Scalar address.** Evaluate `memory.virtual_address(0, read)`. Element `j` starts at byte offset `j * element_bits / 8` from the resulting origin. This includes implicit DI, EDI or RDI on the byte stores. Never pass a nonzero lane to the scalar address evaluator.
* **VSIB.** Evaluate `memory.virtual_address(j, read)` for each active bit. Supply the selected index lane as a raw value of width `memory.vsib_bits`, which can differ from `element_bits`. For VEX and EVEX, the participating count is the encoded vector length divided by the larger of those two widths. Some physical index lanes can therefore be unused. For either address kind, supply the pre-instruction base and any segment base as scalar values. See [evaluating addresses](#evaluating-addresses).

```rust
use varcha_x86::{DEFAULT, Register, decode_fields, masked_memory_use};

// VPCOMPRESSQ [rax+8]{k3}, zmm2. Two sparse input lanes produce adjacent stores.
let (i, _) = decode_fields(DEFAULT, &[0x62,0xf2,0xfd,0x4b,0x8b,0x50,1], 0, true).unwrap();
let data = masked_memory_use(&i, 0x84).unwrap();
assert_eq!((data.element_bits, data.active), (64, 0b11));
let origin = data.memory.virtual_address(0, |r, _, _| match r {
    Register::RAX => Some(0x100),
    Register::DS => Some(0),
    _ => None,
}).unwrap();
assert_eq!(origin, 0x108); // participating qwords at 0x108 and 0x110
```

### Supported data mappings

The implementation follows the Intel SDM 090 [opmask rules](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=652) and the operation for each instruction.

| Memory data | Covered forms and mapping |
| --- | --- |
| One element per selected lane | [MASKMOVDQU](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1286), [MASKMOVQ](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1288), VMASKMOVDQU, [VMASKMOVPS/PD](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2460), [VPMASKMOVD/Q](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2615), EVEX VMOVDQA32/64, VMOVDQU8/16/32/64, VMOVAPS/APD/UPS/UPD and VMOVSS/SD/SH. Scalar moves use bit zero only. |
| One stored or indexed value per selected lane | [Gathers](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2402) and [scatters](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2662) with dword or qword indices and data. A repeated address still has a separate bit for each participating lane. |
| Packed values or one shared scalar for an embedded broadcast | VADD, VSUB, VMUL, VDIV, VMIN, VMAX and VSQRT on PH/PS/PD, VFIXUPIMM and VRANGE on PS/PD, VPOPCNT, [VPSHLD](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2666) and VPSHRD with immediate or variable counts, VGF2P8MULB and [VPSHUFBITQMB](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2678). |
| One dword per selected result or a shared dword | VPDPBUSD, VPDPWSSD and their saturating forms, VDPBF16PS, complex FP16 VFMADD, VFCMADD, VFMUL and VFCMUL. [VCVTNE2PS2BF16](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2076) uses memory only for the low half of the result. |
| One 64-bit matrix for each group of eight output bytes, or a single shared matrix | [VGF2P8AFFINEQB](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1129) and [VGF2P8AFFINEINVQB](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1126). |
| Repeated block | [VBROADCAST](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2056) of one scalar or a block of 32- or 64-bit elements and [VPBROADCAST](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2486) from a byte, word, dword or qword. Fold selected lanes onto the original source block. |
| Consecutive prefix of memory | Floating and integer [compress](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2070) stores and [expand](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2208) loads. The number of elements equals the population count of the in-range mask. |
| Four dwords if any result participates | [V4FMADDPS and V4FNMADDPS](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2940), [VP4DPWSSD](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2954) and VP4DPWSSDS use 16 low mask bits. [V4FMADDSS and V4FNMADDSS](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2942) use just bit zero. |

**Faults and restart.** These are logical dependencies. Even with no participating data, an instruction can access memory or fault. In particular, the SDM entries above explicitly exclude memory fault suppression on EVEX GFNI affine operations and VCVTNE2PS2BF16. The query cannot predict alignment checks, memory traffic, completion order, partially updated masks or progress after a fault.

[Offline checks](tests/check_masked_memory.py) take directions, widths and vector shapes from the [pinned iced files](#reproducing-the-comparison) and [XED](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1). A separate per-position model applies the SDM and Xeon Phi mappings to these inputs. The 401 nominal iced differences remain intentional. All rows (12 legacy, 38 VEX, 244 EVEX and 107 MVEX) get 68 masks each, including every individual bit. The optional XED inventory adds five masks for each of 18,237 available default-profile witnesses across 387 forms and 122 instruction classes. Of these witnesses, 15,073 are VPSCATTERDD variants.

Run with a matching [Python SDK](../../bindings/python/README.md#x86-dependencies). Omit the final path for the iced checks alone.

```sh
cargo test --frozen -p varcha-x86 --all-features --test masked_memory
python backends/x86/tests/check_masked_memory.py ../iced/src/UnitTests/Intel/InstructionInfo target/xed-inventory/witnesses.tsv
```

## Known repeat counts

Pass the original count register to `usage_with_repeat` to refine a REP, REPE or REPNE string operation. The second argument is the stack-address width, as for `usage_with_stack`. The **string address size** selects CX, ECX or RCX independently of the stack and data widths. The query accepts the full unsigned register value and ignores higher bits.

```rust
use varcha_x86::{decode_fields, usage_with_repeat, Usage, DEFAULT, DF, STATUS};

// repe cmpsb
let (i, _) = decode_fields(DEFAULT, &[0xf3, 0xa6], 0, true).unwrap();
let mut reads = 0;
let idle = usage_with_repeat(&i, 64, 0, |event| {
    assert!(!matches!(event, Usage::Memory(_)));
}).unwrap();
assert_eq!(idle.effects, Default::default());
let active = usage_with_repeat(&i, 64, 8, |event| {
    if matches!(event, Usage::Memory(_)) { reads += 1; }
}).unwrap();
assert_eq!(reads, 2); // one element at each index
assert_eq!((active.effects.read, active.effects.written), (DF, STATUS));
```

* At zero, the instruction reads the counter. There is no data, port, segment or tracked flag access. The summary clears the explicit operand masks. In 64-bit mode with address override, see the exception below.
* With a nonzero count, normal completion requires at least one iteration. Data, index and segment uses are unconditional and the counter is read and written. CMPS and SCAS update the status flags before testing the new ZF. They can stop after one element. Use `string_info(&i).unwrap().iterations(count)` for the bounds. A memory event describes one element regardless of the count.
* Omitting the count keeps the ordinary conditional report. F2 on a non-comparison, unavailable or invalid encodings and other instructions retain their existing uses and uncertainty even when a count is supplied. The query assumes successful execution including any I/O permission checks.

See the Intel SDM 090 operations for [REP](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1849), [REPE](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1851) and [REPNE](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1853), and [AMD 24594 revision 3.36, Repeat Prefixes](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=54).

**Zero ECX with 32-bit addressing in long mode.** Upper halves can change even without an iteration. The query leaves these changes conditional, following the distinction in [Linux KVM v6.14](https://github.com/torvalds/linux/blob/v6.14/arch/x86/kvm/emulate.c#L2462-L2490) on its [zero-count path](https://github.com/torvalds/linux/blob/v6.14/arch/x86/kvm/emulate.c#L4918-L4926). ECX gets `ReadConditionalWrite`. MOVS also reports conditional ESI and EDI updates, and STOS a conditional EDI update. The low bits are retained. The possible writes clear the upper halves. `UNKNOWN_CONDITION` stays set. This is a conservative union of modeled behaviors, with no claim about a specific processor.

The [fixture comparison](examples/check_info/usage.rs) applies six count values to each of 230 iced string rows. It checks all register and memory dependencies for 88 defined repeated forms against the prefix rules and the fixture's directions. The 94 single operations and 48 unspecified F2 cases must stay unchanged. [Offline tests](tests/strings.rs) compare decoded and constructed instructions across 408 combinations, including address overrides.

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

The x87 register numbers are relative to TOP on entry. Use `x87_stack` for pushes, pops, rotations and possible TOP changes. Use [`x87_condition`](INSTRUCTION-INFO.md#x87-status-word-conditions) for x87 C0 through C3. The x87 control word, tag word and exception status are reported by [`x87_state`](EFFECTS.md#x87-state) and MXCSR by [`mxcsr`](EFFECTS.md#mxcsr). Both are separate from RFLAGS. For state-dependent vendor instructions consult `padlock_info_for`, `cyrix_effects`, `ace_mxcsr` and `bsr_access`. The latter identifies the exact high, low or grouped BSR access. [EFFECTS.md](EFFECTS.md) lists, for every form ID, which query covers each category and the documented reason for every remaining unknown bit.

## Cost

`analyze` and `usage` select the rule of the most common forms with one table lookup on the opcode key: the primary ALU, MOV, LEA, TEST, INC and DEC, IMUL, groups 1 to 5, shifts, Jcc, CMOVcc, SETcc, PUSH, POP, CALL and RET, and the legacy MOVUPS, MOVAPS, MOVSS, MOVSD and XORPS families. For these forms `usage` skips the recipe lookup and the family checks and calls the visitor directly, without dynamic dispatch. APX, EVEX, VEX, writemasks, far CALL and JMP and every other form take the general rules, which remain the reference. Unit tests compare both paths on every representative of these forms in all dialect profiles with operand, prefix, count and stack-width variants, and the [effects digest](examples/effects_digest.rs) compares each change with the previous build over the pinned streams and the XED witness inputs in all three modes and the named processor profiles. The [C4 info row](../../benchmarks/c4/README.md#instruction-information) fell from 122–141 to 47–61 ns per instruction.

`analyze_inst`, `usage_inst` and `usage_inst_with_stack` answer the same queries on the packed 48-byte `Inst`, with a profile that supplies the decoding options. They equal `analyze` and `usage` on `Inst::to_instruction(profile, &[])`. The same forms take one table lookup on the opcode key and group, which yields a rule template: the flag masks, the explicit read and write masks for each operand count, the stack and implicit uses, and one operand-dependent fix (zero idioms, scalar register moves, shift counts, conditions). Operand kinds, registers and the memory operand come from `Inst::op_kind`, `op_register` and the memory accessors, so no `Operand` array is built. Records with more than three operands or a second memory operand, and every other form, expand and take the general rules. The packed unit tests compare both on every fast representative and its variants, and the effects digest compares them on 15.6 million records. See the [packed info row](../../benchmarks/c4/README.md#packed-records).

## XSAVE register state

XSAVE, XSAVEOPT, XSAVEC and XSAVES read EAX and EDX to select state components. Their named data registers are `ConditionalRead`. XRSTOR and XRSTORS read the same mask and report `ConditionalWrite` for the data registers, including possible initialization. This also covers the 64-bit pointer layouts. The visit reports the union over possible runtime masks for the chosen profile. A wide vector event can describe just part of the register.

| Profile selection | Possible data registers |
| --- | --- |
| x87 enabled, MMX enabled | ST0–7 and MM0–7 respectively, two views of the same state |
| SSE baseline, AVX or AVX2, AVX512F or AVX10 | One widest vector alias per index, XMM, YMM or ZMM respectively. Legacy modes cover indices 0–7. Long mode covers 0–15 for XMM or YMM and 0–31 for ZMM. |
| AVX512F or AVX10 | K0–7 in every mode |
| MPX | BND0–3 |
| AMX_TILE | TMM0–7 |
| APX | R16–31 in every mode, even where an address operand cannot use those registers |

The [Intel SDM 090, Volume 1, sections 13.5–13.13](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=330) defines the components, including separate low and high vector portions. [AVX10.2 section 3.1.3](https://cdrdv2-public.intel.com/855340/361050-004-intel-avx10.2-spec.pdf#page=21) retains this state layout. [APX 355828-007 sections 3.1.4.1 and 3.1.4.3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=39) describe indirect access to all EGPRs outside long mode and the reuse of MPX storage. A synthetic profile enabling both lists both possibilities. Intel specifies that a processor will never enumerate both. The named `x86-16` and `x86-32` profiles omit APX.

`UNKNOWN_REGISTERS` covers unrepresented state such as MXCSR and supervisor registers. `UNKNOWN_CONDITION` covers component selection by EDX:EAX, XCR0, IA32_XSS for supervisor forms, the saved state bitmap and applicable save optimizations. `UNKNOWN_WIDTH` remains set for the single variable-sized memory operand. These uses cannot determine which bytes transfer at run time.

[Tests](tests/xstate_usage.rs) check 48 encodings across the six opcodes, code modes, address overrides and pointer layouts. They compare the same dependencies after typed construction and check 40 additional combinations of profile, direction and availability.

## Transaction abort and system management return

An empty explicit operand list cannot establish that the stack pointer is unchanged. The [state restoration tests](tests/state_restore.rs) check both transfers below. Each has `stack_delta = None` and `UNKNOWN_STACK`. Neither consumes an ordinary stack slot.

* [Intel SDM, XABORT](https://cdrdv2-public.intel.com/858449/334569-088-sdm-vol-2d.pdf#page=23) specifies two paths. Outside an RTM transaction the instruction falls through. Inside one, it restores the outermost XBEGIN checkpoint, writes abort status to EAX, then transfers to the saved fallback address. The immediate supplies bits 31–24 of that status. The usage query reports a conditional EAX write, `UNKNOWN_REGISTERS` for the wider rollback and `UNKNOWN_CONDITION` for transaction state. Discarding earlier stores does not add a data-memory operand to XABORT. [DynamoRIO 11.3.0](https://github.com/DynamoRIO/dynamorio/blob/release_11.3.0/core/ir/x86/decode_table.c#L2951) also names EAX as a destination.
* [RSM restores state from SMRAM](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=205). The [legacy map](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=207) and the [Intel 64 map](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=209) both restore the six segment selectors and the stack pointer. See also [AMD APM volume 2, section 10.2.3](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=393) and [QEMU 10.2.0](https://github.com/qemu/qemu/blob/v10.2.0/target/i386/tcg/system/smm_helper.c#L176-L250). A 16- or 32-bit handler can restore a wider state. Those profiles report the common low 32 bits of eight GPRs, including ESP, with no claim about the high halves. A 64-bit handler reports the sixteen 64-bit GPRs, including RSP. `UNKNOWN_REGISTERS` and `UNKNOWN_MEMORY` cover additional state and the unavailable physical save-area address. The stack-address override does not choose the save map.

Both XBEGIN and XABORT have `Flow::Conditional`. Only XBEGIN encodes an explicit fallback target. [Moving both instructions](../../crates/disasm/tests/x86_relax.rs) retargets the XBEGIN when the destination moves and preserves every bit of the XABORT status. Checking the operand kind distinguishes that immediate from an address even when they have the same numeric value. The optional [revision comparison](../../benchmarks/comparison/COMPACT.md) requires `--xabort-flow` when comparing to a pre-correction snapshot.

## Virtualization state transfers

Stack adjustment describes the current transfer, before a possible later return to the original context. A new context can supply its own stack pointer. These forms report `stack_delta = None` with `UNKNOWN_STACK`, `UNKNOWN_CONDITION`, `UNKNOWN_REGISTERS` and `UNKNOWN_MEMORY`. They emit no ordinary stack slot. The processor state, transition conditions and any additional interface arguments are outside this model. An empty visit with this mask still means partial information.

* VMLAUNCH and VMRESUME conditionally write the stack pointer and ES, CS, SS, DS, FS and GS on guest entry. See [Intel SDM Vol. 3C, §§27.3.2.2–3](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=81) and the [Bochs 3.0 implementation](https://github.com/bochs-emu/Bochs/blob/REL_3_0_FINAL/bochs/cpu/vmx.cc#L1944).
* VMRUN reads the host accumulator, stack pointer and ES, CS, SS and DS and can install guest values in them. A narrower address-size input gets a separate AX or EAX read. This preserves the saved accumulator width. See [AMD APM Vol. 2, §15.5](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=587) and [QEMU 10.2.0](https://github.com/qemu/qemu/blob/v10.2.0/target/i386/tcg/system/svm_helper.c#L211-L345). [VMLOAD and VMSAVE](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=592) handle additional state with zero stack delta.
* [VMCALL](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=222), [VMMCALL](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=617), [VMGEXIT](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=689) and [TDCALL](https://cdrdv2-public.intel.com/868136/252046-081-sdm-change-document.pdf#page=941) can involve an exit. The new stack comes from [Intel host state](https://cdrdv2-public.intel.com/789585/326019-sdm-vol-3c.pdf#page=123) or [AMD host state](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf#page=593). [SEAMCALL and SEAMRET](https://cdrdv2-public.intel.com/868136/252046-081-sdm-change-document.pdf#page=937) transfer through a separate context. Of these six forms only [SEAMCALL](https://cdrdv2-public.intel.com/733582/intel-tdx-cpu-architectural-specification.pdf#page=25) reports a named register input here, RAX.

The named stack pointer and saved accumulator use RSP and RAX in 64-bit mode, ESP and EAX in legacy profiles, independent of the stack-address setting. This describes the visible register footprint. It does not predict the other context's mode or the values of high halves. Unavailable forms retain nominal usage with `INVALID_USAGE`. The [Rust](tests/vm_usage.rs) and [Python](../../bindings/python/tests/test_x86_usage.py) tests check 11 encodings across five code and stack-address combinations plus 20 controls. All fixtures are static byte inputs.

## System and vendor dependencies

* [SYSCALL](https://www.felixcloutier.com/x86/syscall) and [SYSENTER](https://www.felixcloutier.com/x86/sysenter) write CS and SS. SKINIT reads EAX, writes the visible general registers, segment selectors, CR0, CR2–4 and DR0–3,6,7, and preserves the CD and NW bits of CR0. The visit includes that CR0 input and leaves unrepresented reset state, physical memory and the stack delta uncertain. See [AMD 24593, Table 14-1](https://www.sra.uni-hannover.de/Lehre/SS24/V_BSB/doc/amd64_manual_vol2.pdf#page=482) and [section 15.27](https://trenchboot.org/references/AMD64-Architecture-Programmers-Manual_Volume-2_Ch15.27_rev3.29.pdf#page=4).
* MCOMMIT and TLBSYNC order earlier operations without introducing data operands. Hidden controls such as interrupt status, transactional state and the GS base are outside the register bank. A change to such a control alone leaves `UNKNOWN_REGISTERS` set and does not imply a data-memory access. See [AMD 24594, MCOMMIT](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=272) and [TLBSYNC](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=527).
* PadLock usage represents possible effects across vendors. [VIA 1.66, section 2.1](https://kib.kiev.ua/x86docs/VIA/rng-r1.66.pdf#page=10) allows XSTORE to return zero bytes without storing or advancing the pointer. [Zhaoxin, sections 1.1–1.3](https://kib.kiev.ua/x86docs/Zhaoxin/padlock%20instruction%20set%20reference-4.pdf#page=3) report a control output in DX. The model uses the VIA EAX/EDX spellings for XSTORE, including 16-bit addressing. The exact vendor widths and memory footprint remain uncertain.
* XSHA1 and XSHA256 use the accumulator even for some zero-length cases. Padding and progress depend on the implementation. See [VIA, hash engine](https://kib.kiev.ua/x86docs/VIA/rng-r1.66.pdf#page=26) and [Zhaoxin, sections 3.1–3.2 and 4.1–4.2](https://kib.kiev.ua/x86docs/Zhaoxin/padlock%20instruction%20set%20reference-4.pdf). MONTMUL2 and XMODEXP require F3 but take an operand size in CX, ECX or RCX. Their base reads and result stores are ordinary accesses. Scratch reads can depend on continuation state. [GMI, sections 2.1–2.2](https://kib.kiev.ua/x86docs/Zhaoxin/ZX_GMI_Reference-4.pdf#page=8) separately specify a zero-count no-op for SM3 and feedback storage for SM4.

## Reproducing the comparison

Run from the repository root with the [pinned iced text files](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo). The [comparison](examples/check_info/usage.rs) reads the three mode files and MemorySizeInfo.txt, normalizes register ranges and read/write directions, and compares memory expressions including segment, scale, displacement, address width, VSIB width, transfer width and access. A full-width zero-extending output is compared at its enclosing register. Duplicate effects on a location collapse to a set. The test also repeats every comparison without the mnemonic cache. No fixture is executed.

```sh
cargo run --frozen -p varcha-x86 --example check_info -- ../iced/src/UnitTests/Intel/InstructionInfo
cargo test --frozen -p varcha-x86 --no-default-features --test usage --test xstate_usage
```

Across the 12,467 instructions admitted by [the effects check](INSTRUCTION-INFO.md), 12,197 register sets and 11,888 memory sets agree directly. The register sets are nonempty on at least one side for 12,100 rows, the memory sets for 5,365. Of 337 rows specifying a stack adjustment, 325 agree directly. All compared fields agree directly on **11,694 rows**, including 367 marked partial. The 11,327 direct matches without uncertainty can still include equally empty sets. These counts describe the fixture alone.

Pass `--details` to list the 773 differing rows (`DIFF`) and the 633 with uncertainty (`PARTIAL`). Their intersection contains 266 rows. Two direct matches use POP through ESP on a 16-bit stack. Both report possible memory uncertainty if SP wraps. In bit order the overlapping uncertainty counts are 354 registers, 461 memory, 123 stack, 350 condition, 294 width and 3 invalid. Every difference must reproduce the exact sets after the individual changes below. The 20 virtualization transfer rows omit stack expectations. The checker verifies their dynamic stack result and uncertainty mask before comparing the specified fields. It also verifies the nominal POP slot size and LEAVE sentinel when the final SP depends on data.

A separate comparison folds conditional accesses into possible read/write directions and treats the total width of repeated strings as unknown. It keeps segment, displacement, scale, address width, VSIB width, ordinary transfer widths and stack results. Under this projection 12,222 register sets, 12,431 memory sets and 12,189 combined rows agree. The additional 495 combined matches are the 401 masked transfers, including the 16 VEX gathers, 88 REP widths and 6 SM3 conditions. The direct checks remain independent.

| Rows | Difference |
| ---: | --- |
| 385 | Masked memory directions are conditional here. Addresses and data widths agree. [Known vector masks](#known-vector-masks) and [MVEX contexts](KNC.md#masked-memory-data) refine these rows and the 16 below. |
| 16 | VEX gathers have the same conditional memory and also read the destination conditionally, since elements whose mask bit is clear keep their value ([SDM VGATHERDPS](https://www.felixcloutier.com/x86/vgatherdps:vgatherdpd), `regs/vex-gather-dest` in the [iced effects client](../../benchmarks/comparison/src/bin/check_effects.rs)). |
| 24 | **Open product bug, not a reviewed difference:** SHLD and SHRD with an immediate count masked to zero lose the destination write. See [INSTRUCTION-INFO](INSTRUCTION-INFO.md#differences-asserted-individually). |
| 88 | REP retains the element width here. The reference gives an unknown total size. |
| 48 | F2 on non-comparison strings also leaves the counter unspecified. |
| 12 | LEAVE and POP into SP have no fixed final stack adjustment. |
| 16 | [Far CALL and JMP](#far-transfer-selectors) write CS. The 11 calls also save its previous value. |
| 20 | RETF and interrupt returns restore CS. |
| 1 | IRETD in long mode restores CS and folds the low ESP write into the wider RSP write. |
| 6 | Unmasked KNC SET forms overwrite the carry mask. See [KNC](KNC.md). |
| 1 | INSERTQ retains destination bits. See [the explicit comparisons](INSTRUCTION-INFO.md). |
| 12 | XSAVE and XRSTOR families expose 80 possible named state registers on the fixture profile. Mask and address dependencies agree. |
| 4 | FX save and restore expose the nominal x87, MMX and XMM register image with an uncertainty bit. |
| 61 | Undocumented KNC rows do not establish that an encoded mask is consumed. |
| 1 | [XABORT](#transaction-abort-and-system-management-return) conditionally writes EAX. |
| 1 | [RSM](#transaction-abort-and-system-management-return) restores the sixteen GPRs and six segment selectors on the 64-bit fixture. |
| 4 | [VMLAUNCH and VMRESUME](#virtualization-state-transfers) conditionally load the stack pointer and six segment selectors. |
| 6 | [VMRUN](#virtualization-state-transfers) includes host and guest state in addition to the address input. |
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

**15 December 2026.** The usage comparison had not followed `31b593a`, which made the VEX gather destination a conditional read and dropped the destination write of zero-count SHLD and SHRD. The 16 VEX gathers now take the reviewed `regs/vex-gather-dest` class, and the 401 masked rows split into 385 and 16. The 24 double-shift rows are pinned as an open product bug, measured on rustbox and described in [INSTRUCTION-INFO](INSTRUCTION-INFO.md#differences-asserted-individually). Together they moved the figures above. Direct rows went from 11,718 to 11,694 (the double shifts). Register sets went from 12,225 to 12,197 (the gathers and 12 register double shifts) and memory sets from 11,900 to 11,888 (12 memory double shifts). The projected register, memory and combined matches went from 12,234, 12,443 and 12,213 to 12,222, 12,431 and 12,189 (the double shifts only).
