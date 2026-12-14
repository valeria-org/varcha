# Archived examples for inactive Python interfaces

## Inspect and edit a stream

```python
from varcha import Decoder, Operand, Target

decoder = Decoder(Target.EVM, bytes.fromhex("61 00 05 5b"), ip=0x100)
push = next(decoder)
assert push.ip == 0x100
assert push.format() == "PUSH2 0x0005"
assert push.effects.push == 1

edited = push.with_operand(0, Operand.imm(256))
assert edited.encode() == bytes.fromhex("61 01 00")
assert push.replay() == bytes.fromhex("61 00 05")
```

## Assemble EVM labels and values

`evm_push` accepts unsigned 256-bit integers or exact big-endian byte payloads. `minimal=True` also trims leading zero bytes in a byte payload. `instruction.evm_value()` includes the right-zero padding of a short final PUSH. `evm_opcode` reports the minimum required depth including DUP and SWAP.

```python
from varcha import EvmAssembler, evm_is_jumpdest, evm_opcode

a = EvmAssembler()
end = a.label()
a.jump(end)
a.jumpdest(end)
a.push(0)
b = a.assemble()
assert b.data.hex() == "6003565b5f"
assert evm_is_jumpdest(b.data, b.fixups[0].target)
assert evm_opcode(0x9f).depth == 17
```

`jump` emits a PUSH followed by JUMP or, with `conditional=True`, JUMPI. Its destination must be a typed JUMPDEST in this layout. Use `push_label` for a general data address. Both choose the shortest legal width by default. Supply `width=2` to require PUSH2. In a fork supporting PUSH0 a zero address can have a zero-length fixup.

For a complete decoded address PUSH, `evm_declare_jump(push, automatic=True)` preserves the old source mapping and enables resizing. Keep the following jump in the same block. Use `evm_dependency(i)` to identify unresolved jumps, code-position dependencies and shortened PUSHes. See [declared jump addresses](../../../backends/evm/README.md#declared-jump-addresses) for the boundary and external reference policy.

For Thumb, `arm_thumb16_examples(p)` and `arm_thumb16_make` use the [profile's narrow forms](../../../backends/arm/THUMB16.md). `arm_thumb_shift_forms()` provides the 28 [shifted-register forms](../../../backends/arm/THUMB_WIDE.md) by base spelling. See the [wide Thumb memory API](../../../backends/arm/THUMB_MEM.md) for `ArmThumbMemOp` and `i.arm_thumb_mem_info()`.

## A32 branches and Thumb predicate blocks

`arm_branch32_make` accepts an `ArmBranch32` selector and one register or absolute target. A wide Thumb branch may inherit its condition from the last IT slot. Keep the next cursor returned by `Instruction.arm_predicate()` to construct the following slot.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "t32")
head = v.arm_thumb16_make(p, 0xbf01, v.Operand.imm(1), v.Operand.imm(8))
branch = v.arm_branch32_make(p, v.ArmBranch32.B_W, v.Operand.target(0x100),
                             origin=head.arm_predicate().next)
assert v.arm_predicate_encode_group([head, branch]).hex() == "18bf00f07db8"
head = head.with_operand(0, v.Operand.imm(0))
branch = branch.with_arm_predicate(it=head.arm_predicate().next.a)
assert v.arm_predicate_encode_group([head, branch]).hex() == "08bf00f07db8"
```

A vector group uses the incoming `vpt` field from `next.b`. For VPST use `arm_mve_make` with selector 0xfe310f4d and a nonzero mask immediate. [Predicate metadata](../../../backends/arm/PREDICATION.md) reports whether a member is Then or Else, whether it inverts P0 and how many slots remain. Rebuild every affected slot after changing a predicate. A standalone instruction returns `None` from `arm_predicate()`.

## Arm scalar and media instructions

`ARM_SYSTEM_SBZ` marks nonzero Should-Be-Zero bits in CFINV, XAFLAG, AXFLAG, TENTER and TIndex immediates. Use `replay()` to recover the original bytes. Checked encoding rejects these forms. For CFINV, XAFLAG and AXFLAG, `arm_integer_forms()[item.code].make(profile)` builds the canonical CRm-zero form on a profile with the required feature.

`arm_integer_forms()` gives A64 builders by code. `arm_load_examples()` gives editable, unplaced examples with the register and address classes for each transfer. `arm_media_forms()` uses the A32 or wide Thumb base mnemonic. The instruction's `arm_load_info()` reports GPR masks and the number of bytes transferred, including both elements in a pair. This query also covers authenticated loads, fixed-width FP/SIMD, ordered, exclusive, atomic and LSUI transfers. Byte counts are nominal. A conditional store can leave memory unchanged. A [constrained transfer](../../../backends/arm/A64-PROFILES.md#constrained-transfers) has `available == False` and `arm_load_info().constrained == True`. Use `arm_vector_effects()` for its vector masks.

`arm_load_address(base=None, index=None)` resolves the [first byte and optional writeback](../../../backends/arm/README.md#transfer-addresses) from the register values before the transfer. Pass the raw offset register in `index`. For an Advanced SIMD structure with register post-indexing this value is the increment in bytes. Authenticated loads return `None`.

```python
from varcha import (Memory, Operand, Profile, Target, arm_integer_forms,
                    arm_load_make, arm_media_forms)

a64 = Profile.named(Target.ARM, "a64")
reg = Operand.reg
select = arm_integer_forms()[0x9a800000]
assert select.make(a64, reg(32), reg(33), reg(34), condition=0).format() == "csel x0, x1, x2, eq"
addr = Memory(base=39, index=0, scale=2, width=16)
load = arm_load_make(a64, 0x78e0d800, reg(8), Operand.mem(addr))
assert load.format() == "ldrsh w8, [x7, w0, sxtw #1]"
assert load.arm_load_info().read_bytes == 2
thumb = Profile.named(Target.ARM, "t32-dsp")
add = arm_media_forms()["sadd16"].make(thumb, reg(1), reg(2), reg(3))
assert add.encode().hex() == "92fa03f1"
```

For Thumb IT members, provide the incoming cursor as `origin` and keep the IT instruction and its members together during block layout. Use `condition` only for A32 when constructing media operations.

`arm_coprocessor_examples(32)` and `arm_coprocessor_examples(16)` return 13 editable CP14 and CP15 system transfers per state. For MRC and MCR, operand 3 holds the two four-bit control selectors. The memory forms expose a 32-bit transfer, with the option on unindexed forms kept separate from the displacement.

```python
from varcha import Operand, Profile, Target, arm_coprocessor_make
p = Profile.named(Target.ARM, "a32")
idx, imm = Operand.index, Operand.imm
i = arm_coprocessor_make(p, 0x0e000e10, idx(14), imm(2), Operand.reg(3),
                         idx(4 << 4 | 5), imm(6), condition=1)
assert i.format() == "mcrne p14, #2, r3, c4, c5, #6"
assert i.encode().hex() == "d53e441e"
```

`arm_hint_make(a64, 34)` constructs BTI C. `arm_vfp_examples(32)` and `arm_vfp_examples(16)` enumerate A32 and T32 scalar floating-point operations and transfers. Each entry supplies the correct profile, form key and sample operands. The instruction's `arm_vfp_info()` returns the feature requirement, predication support, numerical immediate and signed list writeback where applicable.

```python
from varcha import Profile, Target, arm_vfp_make, arm_vfp_register
p = Profile.named(Target.ARM, "t32-m-fp")
args = tuple(arm_vfp_register(32, n) for n in (0, 4, 1))
add = arm_vfp_make(p, 0xee300a00, *args)
assert add.format() == "vadd.f32 s0, s4, s1"
assert add.arm_vector_effects().vector_read == 5
```

## AArch32 Advanced SIMD

`arm_neon_examples(32)` and `arm_neon_examples(16)` each return 1,048 editable data-processing examples keyed by execution-state-specific form ID. Each example enables all the covered A-profile optional features. Read `arm_neon_info().feature` to see which extra bits are required before building for another profile. A missing feature keeps the decoded form visible with `available=False` and prevents checked construction.

```python
from varcha import Cursor, Profile, Target, arm_neon_examples, arm_neon_make, arm_neon_register

row = arm_neon_examples(32)[0xf2200840]
info = row.arm_neon_info()
assert info.allows_it and info.suffix == "i32"
q = [arm_neon_register(128, n) for n in range(3)]
thumb = Profile.named(Target.ARM, "t32")
add = arm_neon_make(thumb, info.t32_code, *q, origin=Cursor(2, 0x18))
assert add.format() == "vaddne.i32 q0, q1, q2"
assert add.encode().hex() == "22ef4408"
assert add.arm_vector_effects().vector_written == 3
```

The register width is 32 for S, 64 for D and 128 for Q. Supply lane indices, rotation angles in degrees, table counts and expanded constants as unsigned immediates. VMOV.F32 takes the IEEE element bits and reports its numerical value in `info.immediate`. A32 vector data processing is unconditional. Thumb IT members take their predicate from the incoming cursor. Move a member with the whole group.

`undefined_registers` and the read and write masks in `arm_vector_effects()` use D-register bits. For example, VZIP with Q2 in both operand positions has an arbitrary result in D4 and D5, mask `0x30`. Saturation may update the sticky `ARM_FPSCR_QC` status bit. The catalog excludes crypto, structure transfers and M-profile MVE.

### Structure loads and stores

`arm_structure_examples(32)` and `arm_structure_examples(16)` each cover 978 A-profile selectors for VLD1–VLD4 and VST1–VST4. For a known form, `arm_structure_make` takes the first D operand, a register count, memory from `arm_structure_memory` and, for lane operations, a lane index. Alternatively construct an `ArmStructureForm` and pass register numbers directly.

```python
from varcha import ArmStructureForm, ArmStructureKind, ArmStructureUpdate, Cursor, Profile, Target

thumb = Profile.named(Target.ARM, "t32")
lane = ArmStructureForm(ArmStructureKind.LANE, load=True, fields=4, element_bits=32,
                        registers=4, stride=2, alignment_bits=128,
                        update=ArmStructureUpdate.REGISTER)
load = lane.make(thumb, first=8, base=1, index=0, lane=1, origin=Cursor(2, 0x18))
assert load.format() == "vld4ne.32 {d8[1], d10[1], d12[1], d14[1]}, [r1:128], r0"
info = load.arm_structure_info()
assert info.register_mask == 0x5500 and info.transfer_bytes == 16
assert load.arm_vector_effects().vector_read == info.register_mask
```

`MULTIPLE` transfers all listed registers. `LANE` transfers one element per register. `REPLICATE` loads a structure and fills the destination lanes. The memory width is total traffic in bits. `index=0` means a register update by R0. Omit the index for a fixed base or `IMMEDIATE` writeback by the transfer byte count. The base update takes place after the access. A32 is unconditional. T32 accepts an incoming IT cursor.

## AArch32 control forms and addresses

`arm_control32_forms(profile)` returns a dictionary keyed by instruction code. `arm_control32_from_code` and `arm_control32_named` select one form, and `instruction.arm_control32_form()` identifies an existing instruction. Provide the operand count when looking up a mnemonic with operands. CPSIE and CPSID use one operand for an interrupt mask or two for a mask and a mode. The `allows_predicate` field indicates whether an A32 condition or Thumb IT state is permitted. Mainline has 35 forms. DMB, DSB and ISB accept a four-bit option. DSB options 0 and 4 cannot be predicated. `available` describes the form on this profile and `no_effect` marks inactive hints. SG consumes an IT slot unconditionally. To distinguish an unavailable extension from a constrained operand, compare `form.available` with `instruction.available`. Checked construction reports `Status.OPERAND` on bad fields for an enabled form. Generic encoding rejects any unavailable instruction with `Status.PROFILE`.

```python
import varcha as v

arm = v.Profile.named(v.Target.ARM, "a32")
thumb = v.Profile.named(v.Target.ARM, "t32")
enable = v.arm_control32_named(arm, "cpsie", 2)
assert enable.make(arm, v.Operand.imm(3), v.Operand.imm(19)).format() == "cpsie if, #19"
wait = v.arm_control32_named(thumb, "wfi.w").make(thumb, origin=v.Cursor(2, 8))
assert wait.format() == "wfieq.w"

op = v.ArmPrefetchOp.literal(v.ArmPrefetchHint.PLD, 0xfe4)
hint = op.make(thumb, origin=v.Cursor(0x1002))
assert hint.code == op.code(thumb)
assert hint.format() == "pld [pc, #-32]"
assert hint.arm_prefetch_info() == v.ArmPrefetchInfo(op, 0x8000, False)
assert hint.encode(0x1006).hex() == "1ff824f0"
adr = v.arm_adr32(arm, 1, 0x1014, condition=1, origin=v.Cursor(0x1000))
assert adr.render(aliases=False).text == "addne r1, pc, #12"
```

`ArmPrefetchOp.immediate` takes a base and signed byte displacement. `literal` takes an absolute 32-bit target for PLD or PLI. `register` takes a base, an index and optional `subtract`, `shift` and `amount`. Thumb permits positive LSL by 0–3. Use `shift=v.ArmShift32.ROR` and amount zero for A32 RRX. The read mask uses bit 15 for PC. The address has zero transfer width. A decoded hint retains negative zero while fresh construction uses positive zero. `arm_adr32` takes a register number from 0 to 14 and an absolute address. A32 prefetch hints and ADR reject incoming Thumb state. Keep Thumb IT members with their group during relocation.

## AArch32 MRS and MSR

`arm_status_forms(profile)` enumerates 128 A32, 98 A-profile Thumb or 90 Mainline Thumb forms keyed by code. Keep the profile with the code. Each form fixes the special register, leaving the ordinary register or expanded immediate to supply. `arm_status_info()` retrieves the same description from a decoded or constructed instruction. The `requires_security` and `requires_pacbti` fields identify forms that need `m-security` or `m-pacbti` in `extensions_hi`.

```python
from varcha import ArmStatusAction, Operand, Profile, Target, arm_status_forms

arm = Profile.named(Target.ARM, "a32")
op = next(f for f in arm_status_forms(arm).values()
          if f.name == "apsr_nzcvq" and f.action == ArmStatusAction.IMMEDIATE)
item = op.make(arm, Operand.imm(0x80000000), condition=1)
assert item.encode().hex() == "02f12813"
assert item.arm_status_info().mask == 8
```

`arm_status_make(profile, code, *operands)` accepts both operands in assembly order. Use `Operand.reg(form.register_id)` for the status register. Thumb takes condition 14 and an incoming IT cursor. Eight Mainline GE writes require DSP or MVE. A missing feature leaves the decoded form inspectable and prevents checked construction. See the [status guide](../../../backends/arm/STATUS32.md) for masked views and remaining limits.

## Wide Thumb integer immediates

`arm_thumb_imm_forms()` returns 33 selectors keyed by the unpredicated mnemonic. Supply expanded unsigned constants. ADDW and SUBW use a plain twelve-bit immediate. MOVW and MOVT take sixteen bits. ADR.W takes an absolute target and recomputes the offset from its aligned PC during relocation. Use `arm_thumb_imm_make` when you already have the numeric form ID.

```python
from varcha import Cursor, Operand, Profile, Target, arm_thumb_imm_forms

thumb = Profile.named(Target.ARM, "t32")
ops = arm_thumb_imm_forms()
adr = ops["adr.w"].make(thumb, Operand.reg(3), Operand.target(0x1210), origin=Cursor(0x1002))
assert adr.encode().hex() == "0ff20c23"
assert adr.encode(0x1110).hex() == "0ff2fc03"
upper = ops["movt"].make(thumb, Operand.reg(4), Operand.imm(0xbeef), origin=Cursor(2, 0x18))
assert upper.format() == "movtne r4, #48879"
```

## MIPS16e delay slots and stack frames

The MIPS16e builders default to the little-endian `mips16` profile. Use `mips16_make(code, *operands)` to select an exact ID, or use `mips16_branch`, `mips16_jump`, `mips16_register_jump` and `mips16_stack` for checked operands. `mips16_forms()` lists the 66 base forms and 31 optional extended IDs.

```python
from varcha import (Block, Mips16Form, Mips16Frame, Operand, assemble,
                    mips16_jump, mips16_make, mips16_stack, mips16_with_slot)

li = mips16_make(Mips16Form.LI.code(extended=True), Operand.reg(2), Operand.imm(0x1234))
assert li.encode().hex() == "22f2146a"
jump = mips16_jump(0x2000, ip=0x1000)
pair = mips16_with_slot(jump, Mips16Form.ADDIU_PC, Operand.reg(2), Operand.target(0x1008))
assert pair[1].mips16_effects().slot_origin == 0x1000
assert assemble([Block(0x1004, pair)]).data.hex() == "00180008010a"

save = mips16_stack(Mips16Frame(arguments=0, bytes=128, registers=1 << 31))
access = save.mips16_effects()
assert access.stack_adjustment == -128
assert (access.transfers[0].reg, access.transfers[0].offset) == (31, -4)
```

Both members of a constructed pair have empty source spans. Keep the two records adjacent in layout. The follower's PC-relative operands use the jump's aligned address. `mips16_effects()` checks edited fields, reports the ISA bit on the link value and gives stack offsets relative to the original SP. The [MIPS guide](../../../backends/mips/README.md#mips16e-on-mips32) describes the scope and byte orders.

## MIPS16e2

Use `mips16e2_forms()` for the additional 50 fixed four-byte forms. `Mips16e2Form.example()` constructs a record with every variable field zero. `make()` selects `mips16e2` by default, or `mips16e2-mt` for the eight MT-only forms. Pass an explicit profile to enforce a specific target and byte order.

```python
from varcha import Mips16e2Form as E2, Memory, Operand

field = E2.INS_ZERO.make(Operand.reg(6), Operand.reg(0), Operand.imm(2), Operand.imm(17))
assert field.encode().hex() == "92f0c430"
load = E2.LWR.make(Operand.reg(2), Operand.mem(Memory(base=3, width=32, displacement=-1)))
assert load.mips16_effects().memory_read == 4
assert load.mips16e2_effects().merge_bytes == (4, 3, 2, 1)
cop = E2.MFC0.make(Operand.reg(7), Operand.index(13), Operand.imm(3))
assert cop.mips16e2_effects().select == 3
```

The [MIPS16e2 profile](../../../backends/mips/README.md#mips16e2) retains all the base forms. `mips16_effects()` reports possible GPR writes and upper bounds on data transfers. `mips16e2_effects()` provides the additional conditions, lower bounds, merge counts by effective address, barriers and system-register details. It returns `None` on a base instruction.

## MIPS floating-point registers

The same bits can name a single wide register or two adjacent registers. Use the profile when constructing operands.

```python
from varcha import MipsFpKind, MipsFpRegister, Profile, Target, decode

p = Profile.named(Target.MIPS, "micromips32")
i = decode(p, bytes.fromhex("c4543011"))
assert i.format() == "add.d $f2, $f4, $f6"
assert MipsFpRegister.from_id(i.operands[0].value).kind == MipsFpKind.PAIR
assert i.mips_fp_effects().fpr_written == (1 << 2) | (1 << 3)
```

`MipsFpRegister.fpr(profile, index, bits)` checks that the specified register can hold that width. The effects include explicit control transfers and condition-code aliases. Rounding and exception changes require additional analysis.

## Inspect and remap CPython code-object metadata

`PythonCode.from_code` accepts a code object on CPython 3.11 or 3.12. It selects the matching release and snapshots baseline `co_code`, `co_exceptiontable`, `co_linetable` and `co_firstlineno`. To inspect data from another interpreter, pass all five values explicitly as `PythonCode(profile, code, exceptions, locations, first_line)`. Use `b""` for a known empty table. Both tables are required.

On a matching runtime use `PythonCode.from_code(code, adaptive=True)` to inspect specialized words and inline caches. Call `.deoptimize()` before editing or moving the snapshot. The lower-level helpers are `python_opcode`, `python_deoptimize` and `python_deoptimize_stream`. See the [adaptive tests](tests/test_python_adaptive.py) for exact replay.

With a matching CPython 3.12 code object, `PythonCode.from_code(code, monitored=True)` saves both the instrumented stream and the matching `co_code`. `snapshot.resolve_monitoring()` uses that baseline to recover hidden instructions. `python_monitoring_event` reports the visible trigger on the original word. The [monitoring guide](../../../backends/cpython/README.md#monitored-snapshots-on-cpython-31210) explains the limits on nested events and edits.

For baseline assembly choose an explicit interpreter profile. `python_make` accepts a packed argument or an absolute byte target. Use `python_compare` and `python_load_attr` to choose the release-specific comparison mask or receiver form. A constructed instruction can be formatted before placement. Encoding resolves the jump width at the given IP.

Use `python_select` for a mnemonic and split operands. `python_operand_spec` describes the index space and any flags. `python_canonical` validates an edited baseline instruction and discards redundant prefixes while preserving absolute targets. CPython 3.12 also exposes compiler stack counts including forwarded values through `python_compiler_window`. See [operand rules and limits](../../../backends/cpython/README.md#typed-selection-and-canonical-encoding).

```python
from varcha import (Operand, Profile, Target, decode, python_canonical,
                    python_compiler_window, python_operand_spec, python_select)

p = Profile.named(Target.CPYTHON, "cpython312")
assert python_operand_spec(p, 116).flags == 1
op = python_select(p, "LOAD_GLOBAL", Operand.index(3), Operand.imm(1))
assert op.encode() == bytes([116, 7]) + bytes(8)
old = decode(p, bytes([144, 0, 124, 3]))
assert old.replay() == old.encode() == bytes([144, 0, 124, 3])
assert python_canonical(old).encode() == bytes([124, 3])
assert python_compiler_window(p, 120, 7) == (7, 8)
```

```python
from varcha import (Profile, PythonComparison, Target, python_compare,
                    python_load_attr, python_make, python_stack_io)

p = Profile.named(Target.CPYTHON, "cpython312")
assert python_compare(p, PythonComparison.EQUAL).encode() == bytes([107, 40, 0, 0])
assert python_load_attr(p, 7, method=True).encode() == bytes([106, 15]) + bytes(18)
assert python_make(p, 140, target=4096).encode(8192) == bytes([144, 8, 140, 2])
assert python_stack_io(p, 93, taken=True) == (0, 1)
```

`python_stack_io` uses the physical opcode, packed argument and optional branch edge. It returns compiler stack counts as `(pop, push)` or `None` when the edge is missing or the counts exceed 16 bits. In 3.12 the compiler accounts for cleanup in END_FOR and END_SEND. Full code objects require FOR_ITER and SEND to target those words. Remapping can delete a source-position run by mapping both endpoints to the same offset. Protected exception ranges must stay nonempty.

```python
from varcha import PythonCode

def first(items):
    try:
        return items[0]
    except IndexError:
        return None

source = PythonCode.from_code(first.__code__)
tables = source.read()
assert tables.handlers and tables.positions

# Add a NOP after RESUME, updating jumps, handlers and source positions.
changed = source.splice(2, 2, b"\x09\x00")
assert changed.read().instructions == tables.instructions + 1
assert changed.read().handlers[0].target == tables.handlers[0].target + 2
```

`read()` validates grouped instructions, jumps and both tables. Its immutable `PythonMetadata` result counts logical instructions, grouping prefixes and inline caches. A `PythonHandler` gives the protected byte range, target, stack depth and `lasti` flag. Each `PythonPosition` describes a physical byte range with optional start and end lines and columns. Missing coordinates are `None`. All byte ranges start at a zero-based offset into the code stream and exclude the end.

`splice(start, end, replacement)` returns a new baseline snapshot. Both offsets must fall between complete logical instructions. The replacement can be empty, and its own jumps must stay inside it. Retained jumps and handler targets follow the original group across insertions. An incoming edge to a replaced first group names the first new group. Removing a target or cutting through an interior protected boundary fails. Insertions at protected endpoints stay outside. The new words have no source coordinates. See the [complete edit rules](../../../backends/cpython/README.md#splicing-a-baseline-code-object).

`remap` takes an already assembled replacement and rebuilds both tables. Supply an old-to-new byte offset mapping that preserves order and maps zero to zero, the exclusive end to the new end, and every position boundary, protected range boundary and handler target. Include physical boundaries inside cache runs where needed. All offsets must be even. A protected exception range must remain nonempty. Invalid streams and incomplete maps raise `VarchaError`.

For `remap` the replacement must already contain the desired jump operands. The metadata API leaves stack validity, constants, names and frame layout to the caller. It never installs or executes the replacement.

## Choose a CIL instruction

`cil_operators` returns immutable descriptors for all 219 standard identities plus the selected Mono private map. `select` preserves the exact spelling and width. A direct branch takes one absolute target. A switch takes one target per arm, with offsets measured from the end of the entire table.

```python
from varcha import Operand, Profile, Target, cil_operators, cil_select

p = Profile(Target.CIL, 335)
ops = {o.mnemonic: o for o in cil_operators(p)}
assert ops["ldarg"].select(Operand.index(1)).encode().hex() == "fe090100"
assert cil_select(p, "br", Operand.target(17), ip=19).encode().hex() == "38f9ffffff"
table = ops["switch"].select(Operand.target(18), Operand.target(5), ip=5)
assert table.cil_switch_targets() == (18, 5)
```

Check `op.standalone` before selecting a prefix. In grouped mode attach prefixes with `with_cil_prefixes`. Mono conversion bytes take `Operand.imm` and runtime indexes take `Operand.index`. A private runtime index is opaque to the CIL metadata APIs.

## Inspect a CIL stack

For Mono private opcodes select the producer and look up the byte after F0. The descriptor reports both the effective stack counts and the original `opcode.def` fields. Missing fixed counts are `None`. See [the five JIT source comparisons](../../../backends/cil/README.md#mono-private-instructions).

```python
from varcha import Flow, Profile, Target, cil_mono_operator

p = Profile.named(Target.CIL, "mono900")
op = cil_mono_operator(0x0f, p)
assert (op.name, op.flow, op.pop, op.push) == ("mono_dyn_call", Flow.CALL, 2, 0)
assert (op.declared_flow, op.declared_pop, op.declared_push) == (Flow.NEXT, 0, 1)
```

Pass signatures after the metadata blob length prefix. The caller supplies the enclosing method and the method or call-site signatures used by reachable instructions. Stack offsets are relative to the first code byte.

```python
from varcha import CilMethod, CilSignature, CilTokenKind

body = CilMethod.parse(bytes.fromhex("22 17 2801000006 26 2a"))
token, = body.tokens()
assert token.kind == CilTokenKind.METHOD
owner = CilSignature.parse(bytes.fromhex("000001"))
callee = CilSignature.parse(bytes.fromhex("00010808"))
stack = body.analyze_stack(owner, {token.value: callee})
assert stack.maximum == 1 and stack.height(6) == 1
assert stack.height(2) is None
```

`cil_tokens()` includes operands of grouped prefixes. `cil_effects(callee, owner=owner, height=1)` resolves individual stack counts. Missing context can leave a count unknown. Full method analysis requires the relevant signatures and rejects inconsistent stack heights.

## Edit a CIL method

`Instruction.cil_token_sites()` returns byte offsets within the current instruction. `CilMethod.token_sites()` includes the method header in its offsets. Supply one replacement for every occurrence in the returned order, including repeated values. For methods the sequence starts with the optional local signature, then catch types, then instruction references. `with_cil_tokens` edits one instruction, including any `constrained.` token before the main opcode.

```python
from varcha import CilMethod

body = CilMethod.parse(bytes.fromhex("22 17 2801000006 26 2a"))
site, = body.token_sites()
assert (site.offset, site.token.value) == (3, 0x06000001)
changed = body.replace_tokens([0x06000002])
assert changed.data.hex() == "22172802000006262a"
```

The editor checks metadata token shapes and preserves all other bytes. Resolve the new references against the destination metadata and pass the new signatures to `analyze_stack` separately.

`CilMethod.parse` consumes the first complete method body. It checks grouped prefix, transfer and exception boundaries and retains immutable snapshots of the code and sections. Use the `dotnet-static-virtual` preset for the .NET extension to `constrained.` with `call` and `ldftn`.

```python
from varcha import CilMethod

method = CilMethod.parse(bytes.fromhex("0e 2b00 2a"))
edited = method.replace_code(bytes.fromhex("2b00 00 2a"), {0: 0, 2: 3}, remap_branches=True)
assert edited.data == bytes.fromhex("12 2b01 00 2a")
```

The map uses byte offsets from the start of IL. The new nop shifts the target from 2 to 3. When remapping, include every original branch, leave and switch site and target. To delete a transfer, lay out the final displacements and omit `remap_branches`. Both modes require mapped exception endpoints and filter starts. Check stack limits and metadata types separately.

## Assemble Wasm operators and change branch depths

`wasm_operators(profile)` returns immutable descriptions of all 566 operators, including disabled ones. Inspect `available` for the identity and `arguments` for the [immediate roles](../../../backends/wasm/README.md#operator-discovery-and-selection). `max_align` uses log2 bytes. The selector checks the supplied operands against the profile and copies variable payloads.

```python
from varcha import Operand, Profile, Target, wasm_operators, wasm_select

p = Profile.named(Target.WASM, "core")
assert sum(op.available for op in wasm_operators(p)) == 437
load = wasm_select(p, "i32.load", Operand.imm(2), Operand.index(0), Operand.imm(12))
assert load.encode().hex() == "28020c"

branch = wasm_select(p, "br", Operand.depth(0))
edited = branch.with_wasm_labels([100, 200, 300], [200])
assert edited.wasm_depths() == (1,)
```

`wasm_select` distinguishes the two `select` forms by arity. For `ref.test` or `ref.cast` pass the full ID via `code=` or call `op.select(*operands)` on the descriptor. Use `with_wasm_labels(scope, targets)` for symbolic IDs. Include the implicit function label first, then each enclosing block, loop, if or try. An inner ID shadows an outer one. A `try_table` resolves its own clauses in the outer scope. Targets follow `wasm_depths()` order. Validate the finished body in its module.

`wasm_from_encoding(profile, wire)` accepts one complete encoded operator. It returns a fresh instruction with no source span, just like the GC and exception builders. Use `encode()` to serialize it. For exact replay of the input including any LEB padding use `decode(profile, wire)`. Editing a decoded instruction preserves its original source span for layout and disables replay on the edited copy.

```python
from varcha import Block, WasmSpace, assemble, wasm_br_table, wasm_throw

table = wasm_br_table([0, 128], default=1)
assert table.wasm_depths() == (0, 128, 1)
shorter = table.with_wasm_depths([1, 0])
assert assemble([Block(64, (table, shorter))]).data.hex() == "0e02008001010e010100"

throw = wasm_throw(3).wasm_remap({(WasmSpace.TAG, 3): 128})
assert throw.encode().hex() == "088001"
```

`wasm_depths()` returns one label for direct, null and cast branches, a table's arms followed by its default, or one label per catch of a `try_table`. `with_wasm_depths()` preserves the number of labels except for `br_table`, which always needs a default. `wasm_remap()` changes only the specified indices in one instruction, including embedded types and catch tags. It preserves field ordinals and label depths. Verify control and index bounds with `WasmModule.replace_checked`.

## Validate and edit a Wasm module

`WasmModule.parse` checks framing and defaults to the MVP profile. Call `validate` to check Core 1.0 types. The body ordinal excludes imports. Include the final end opcode in the expression.

```python
from varcha import WasmModule, WasmValidationError

module = WasmModule.parse(bytes.fromhex("0061736d01000000 010401600000 03020100 0a040102000b"))
module.validate()
edited = module.replace_checked(0, b"\x01\x0b")
assert edited.bodies[0].expression == b"\x01\x0b"
try:
    module.replace_checked(0, b"\x41\x00\x0b")
except WasmValidationError as exc:
    assert exc.diagnostic.replacement and exc.diagnostic.offset == 2
```

`check_body` and `replace_expression` perform structural checks. `validate` and `replace_checked` apply the selected profile to the entire module. For Core 2.0 use `core`. Use `wasm-threads` for shared-memory and atomic operations or `wasm-tail-call` for return calls. `wasm_atomic(subopcode)` looks up operator metadata for the unsigned subopcode following FE. The relaxed SIMD, multi-memory and memory64 profiles enable other extensions. The memory64 preset also supports multiple memories. No module is instantiated.

`wasm-extended-const` enables [integer arithmetic in constant expressions](../../../backends/wasm/README.md#extended-constant-expressions) and reads of earlier immutable globals. Checked edits validate these initializers and preserve non-code sections.

`wasm-gc` enables [GC and recursive types](../../../backends/wasm/README.md#gc-and-recursive-types). Pass a subopcode following FB to `wasm_gc` for a descriptor or to `wasm_gc_make` for a constructed instruction. Use `wasm_ref_eq()` for the separate D3 operator. These constructors default to the GC preset. A `WasmReference` enum names an abstract heap, while a plain integer identifies a concrete type index. Cast branches use the nullable bits of the source and target. For `ref.test` and `ref.cast` the subopcode determines nullability, so leave `WasmHeap.nullable` false.

```python
from varcha import (WasmGcImmediate, WasmGcShape, WasmHeap, WasmReference,
                    wasm_gc, wasm_gc_make)

arg = WasmGcImmediate(WasmGcShape.BRANCH, depth=0,
                      source=WasmHeap(WasmReference.ANYREF, True), target=WasmHeap(64))
branch = wasm_gc_make(24, arg)
assert wasm_gc(24).name == "br_on_cast"
assert branch.encode().hex() == "fb1801006ec000"
assert branch.wasm_gc_immediate() == arg
```

`wasm_gc_immediate()` reflects edits. An instruction can be assembled without a module. Use `WasmModule.replace_checked` to validate referenced declarations and branch targets when editing a body.

`wasm-function-references` enables typed references, `call_ref` and null-refining branches. Add the `tail-call` option for `return_call_ref`. Both calls take type indices. Null branches take label depths. See [the validation scope](../../../backends/wasm/README.md#typed-function-references).

```python
from dataclasses import replace
from varcha import Instruction, Operand, Profile, Target, profile_options

p = Profile.named(Target.WASM, "wasm-function-references")
assert Instruction.build(p, 0x14, Operand.index(128)).encode().hex() == "148001"
assert Instruction.build(p, 0xd5, Operand.depth(2)).encode().hex() == "d502"
p = replace(p, options=p.options | profile_options(Target.WASM)["tail-call"])
assert Instruction.build(p, 0x15, Operand.index(0)).encode().hex() == "1500"
```

```python
from varcha import Profile, Target, WasmModule

data = bytes.fromhex("0061736d01000000 010401600000 03020100 0a040102000b")
core = WasmModule.parse(data, Profile.named(Target.WASM, "core"))
vector = b"\xfd\x0c" + bytes(range(16))
updated = core.replace_checked(0, vector + b"\x1a\x0b")
updated.validate()
```

## Read a PUC Lua chunk

`LuaChunk.parse(data)` selects the Lua 5.1–5.4 dialect and byte order from the binary header. `chunk.prototype()` reads the root. Use `chunk.prototype(p.children[n])` for a nested function. The prototype exposes raw string bytes, typed constants, locals, grouped `instructions` and the corresponding `lines`. `p.capture(slot, site=ip)` resolves a capture at a closure instruction, including 5.1 inline words. For later versions `p.capture(slot)` also reads the function's own descriptor.

`p.splice(start, end, replacement)` returns a new chunk. Offsets count bytes from the first instruction and the end is exclusive. Preserve the word count if the function has debug locations or pass `drop_locations=True` to remove that function's lines and local ranges. The [container tests](../../../tools/check_containers.py) include a complete traversal of eight compiler fixtures.

## Inspect and edit a LuaJIT dump

LuaJIT v2 dumps store children before the parent. `chunk.prototype()` selects the root and `chunk.prototype(index)` uses that postorder numbering. `gc_constants` follows instruction operand order. It includes `JitChild` references, byte strings, `JitTable` values and `JitCData`. The prototype also exposes numeric constants, locals, upvalues, source lines and grouped instructions.

```python
from varcha import JitChunk

chunk = JitChunk.parse(bytes.fromhex("1b4c4a020a0b020001000000014b00010000"))
root = chunk.prototype()
assert root.instructions[0].format() == "RET0 R0, 1"
updated = root.splice(0, 0, bytes.fromhex("12000000"))
assert updated.prototype().code == bytes.fromhex("12000000") + root.code
assert updated.prototype().splice(0, 4, b"") == chunk
```

Use code-relative byte offsets aligned to whole words. The dump header selects the dialect, endianness and frame layout. At a numeric or generic loop setup or step, `p.for_loop(offset)` reports `prep`, `body`, `step`, `exit` and the register range. An insertion at `body` participates in every iteration, including when `body == step` in an empty loop.

Use `p.splice_with_debug(start, end, replacement, lines)` to resize and retain debug data. Pass one absolute source line per replacement word within the existing definition interval, or an empty sequence if the prototype has no debug data. An endpoint strictly inside the removed range needs a complete rewrite. Plain `splice` preserves packed records only for equal sizes, or pass `drop_locations=True` to discard the selected prototype's entire debug record including upvalue names.

`p.debug_info()` returns an immutable `JitDebugInfo` or `None`. Each `JitDebugLocal` retains the compact loop-name flag and exact half-open PC range. PC 0 denotes the implicit function header and PC 1 the first stored word. Use `rewrite_with_debug` to replace linked code, source lines, upvalue names and local scopes together. The dump must allow debug data. This example adds records to an unstripped dump and then inserts a word.

```python
from varcha import JitChunk, JitDebugInfo

p = JitChunk.parse(bytes.fromhex("1b4c4a0200000c02000100000001004b00010000")).prototype()
info = JitDebugInfo(3, 10, (5,), (), ())
q = p.rewrite_with_debug(p.code, info).prototype()
assert q.debug_info() == info
result = q.splice_with_debug(0, 0, bytes.fromhex("12000000"), [4])
assert result.prototype().lines == (4, 5)
```

With the wheel installed, run `python tools/check_jit_debug.py path/to/luajit-trees` against the [two compiler trees](../../../backends/lua/README.md#luajit-reference-checks). The check compiles and lists functions without calling them.

## Split input

```python
from varcha import Decoder, NeedMore, Target

stream = Decoder(Target.EVM, b"\x62\xaa", final_input=False)
try:
    stream.decode()
except NeedMore as exc:
    assert exc.needed == 2 and stream.position == 0
stream.feed(b"\xbb\xcc", final_input=True)
assert next(stream).format() == "PUSH3 0xaabbcc"
```

The cursor advances only on success. A decoder retains its full input for seeking and is intended for one consumer. For bounded input, use `step(profile, remaining_bytes, cursor, final_input=False)` and keep the returned cursor. Supply the entire undecoded suffix on retry. VarchaError carries a Status, a stream offset or flattened statement number when relevant, and any reported capacity.

## Assemble or move several blocks

All VM instructions in the same layout must have the same profile. This includes separate blocks, feature masks and dialect options. Construct instructions using the common profile before calling `assemble`. A mixed layout raises `VarchaError` with `Status.PROFILE` at the first incompatible statement.

Use `presets(target)`, `profile_options(target)` and `profile_extensions(target)` to inspect available configurations and option bits. The native engine supplies both mappings. Selecting an option is subject to the backend's mode restrictions. `Instruction.arm_atomic_info()` reports transfer width, element count, ordering and constraints for supported operations, including the `a64-atomics` preset.

```python
from varcha import Profile, Target, decode, presets, profile_options, wasm_simd

arm = Profile.named(Target.ARM, "a64-fp16")
assert arm.options & profile_options(Target.ARM)["fp16"]
assert decode(arm, bytes.fromhex("4108e31e")).format() == "fmul h1, h2, h3"
assert presets(Target.EVM)["shanghai"].mode == 7
assert wasm_simd(0xae).name == "i32x4.add"
```

`instruction.x86_conditional(rflags)` selects the flag and operand effects of CCMP or CTEST for the supplied input flags. `instruction.power_fp_effects()` reports potential GPR, FPR and FPSCR accesses. `wasm_simd(subopcode)` looks up a binary SIMD operator by the unsigned integer after FD. These functions return `None` when a detail is inapplicable. For edited instructions, the two instruction methods normalize the new encoding before querying it.

### Power system operations and special registers

`power_system_examples()` provides 42 forms keyed by exact instruction ID. Select a base mnemonic with `power_system_select` and use `power_system_make` with the operand sequence in the example. For MFSPR and MTSPR, `power_spr_make` accepts a stem, number or `PowerSpr` record. The builders default to POWER10 and accept `profile=` and `ip=`.

```python
from varcha import PowerPrivilege, PowerSpecial, power_spr_make, power_spr_select

assert power_spr_select("ctrl").number == 136
assert power_spr_select("ctrl", write=True).number == 152
i = power_spr_make("TAR", 4)
assert i.encode().hex() == "7c8fcaa6"
assert i.format() == "mftar r4"
m = i.power_system_info()
assert m.privilege == PowerPrivilege.PROBLEM
assert m.special_read == PowerSpecial.TAR and m.spr.number == 815
```

`power_sprs()` returns all 124 paths keyed by number. `power_spr_query(number)` retrieves one path. Each direction has its own privilege and alias metadata. A missing privilege means an unassigned direction. `power_system_info()` returns `None` on unrelated or unavailable instructions. The query separates architectural privilege from whether decoding recognizes the instruction. See the [Power system guide](../../../backends/power/SYSTEM.md) for indexed memory widths, scope and operand edits that require rebuilding.

### Power decimal, binary quad and control instructions

`power_extended_examples()` returns 156 examples keyed by exact form ID. Select a case-insensitive spelling with all mnemonic suffixes, then pass the ID and operands to the checked builder. It defaults to POWER10 with `ip=0`. Use `profile=` to restrict the revision or select little-endian output.

```python
from varcha import Operand, PowerExtendedFamily, power_extended_make, power_extended_select

code = power_extended_select("daddq.")
i = power_extended_make(code, Operand.reg(94), Operand.reg(68), Operand.reg(70))
assert i.encode().hex() == "ffc43005"
m = i.power_extended_info()
assert m.family == PowerExtendedFamily.DECIMAL
assert m.pair_operands == 7
assert (m.fpr_read, m.fpr_written) == (0xf0, 3 << 30)
```

FPRs use register IDs 64–95. A decimal pair takes the even register and includes its neighbor in the masks. Binary quad forms use VR IDs 96–127. `PowerExtendedInfo` also reports VSR, FPSCR and `PowerSpecial` accesses, undefined FPSCR and CTR bits, rounding, conditional traps and reserved prediction hints. The method returns `None` on unrelated or unavailable instructions. Supply PNOP's suffix as a single `Operand.imm` even though the formatted mnemonic omits it. See the [Power guide](../../../backends/power/EXTENDED.md).

### Power classic scalar and branch controls

`power_classic_examples()` returns 76 examples keyed by exact code. Use `power_classic_select(name)` with the base mnemonic including link, absolute or record suffixes. Set `prefix_relative=True` only for a POWER10 R=1 prefix. The default profile for construction is POWER10.

```python
from varcha import Operand, PowerDestination, power_classic_make, power_classic_select

bcl = power_classic_select("bcl")
i = power_classic_make(bcl, Operand.imm(11), Operand.imm(31), Operand.target(0x1020), ip=0x1000)
m = i.power_branch_info()
assert m.destination == PowerDestination.RELATIVE and m.link_address == 0x1004
assert m.cr_set and m.ctr_zero
```

The [branch query](../../../backends/power/INVENTORY.md#classic-scalar-selection) includes BCTAR and BCTARL, and returns `None` on unrelated instructions. CR and CTR predicates each use `None` for an ignored test. The CTR test follows the decrement. PC-relative loads and stores take `Operand.mem(Memory(base=32, target=address, width=bits))`. PADDI with R=1 uses `Operand.reg(0)` as RA and `Operand.target(address)` as the last operand.

### Power fixed-point arithmetic

Use the base spelling with its exact overflow and record suffixes to select a form. The builder defaults to POWER10. Specify `profile=` to restrict the instruction set or choose little-endian output.

```python
from varcha import Operand, PowerXer, power_alu_examples, power_alu_make, power_alu_select

forms = power_alu_examples()
code = power_alu_select("subfzeo.")
i = power_alu_make(code, Operand.reg(9), Operand.reg(20))
assert i.encode().hex() == "7d340591"
assert i.power_alu_info().xer_read == PowerXer.SO | PowerXer.CA
assert forms[code].power_alu_info().overflow_enabled
```

`power_alu_examples()` returns 180 editable examples keyed by code. Each example uses the earliest applicable preset. In `power_alu_info()`, `result_undefined` is the always-undefined portion of the destination register and `may_be_undefined` identifies data-dependent cases. Reserved and unrelated forms return `None`. For ADDPCIS pass `Operand.target(address)` as the second operand. Re-encoding at another IP preserves that address if representable. See the [Power inventory](../../../backends/power/INVENTORY.md#effects-and-addresses) for XER masks and profile distinctions.

### Power VLE

`power_vle_branch` and `power_vle_make` default to the big-endian `vle` profile. The branch builder checks an absolute target against the requested size. Select `CLEAR` or `SET` for a CR bit test, or pass `COUNTER_NONZERO` or `COUNTER_ZERO` for a long branch that decrements CTR before testing it.

```python
from varcha import (Memory, Operand, PowerVleCondition as Condition, PowerVleGroup,
                    PowerVleWidth as Width, power_vle_branch, power_vle_make)

branch = power_vle_branch(0x1006, Width.SHORT, Condition.SET, 2, ip=0x1000)
assert branch.format() == "se_beq 0x1006"
assert branch.encode(0x1002).hex() == "e602"
assert power_vle_make(branch.code, *branch.operands, ip=branch.ip) == branch

load = power_vle_make(0x18001000, Operand.mem(Memory(base=1, width=352)))
context = load.power_vle_context()
assert context.load and context.group is PowerVleGroup.GPR
assert load.power_integer_effects().gpr_written == 0x1ff9
```

Use the decoded ID and exact operands with `power_vle_make` to derive modifiers and effects after a change of form. `power_vle_context()` reports the implicit register group of a volatile load or store and returns `None` on unrelated forms. See the [Power guide](../../../backends/power/README.md#variable-length-encoding) for the group widths, branch ranges and optional extensions.

### Power atomic and matrix operations

`power_atomic` defaults to the POWER9 preset. `power_move_acc` and `power_ger` default to POWER10. Pass a profile explicitly to change byte order or verify availability. Constructors return byte-free templates. Use `encode()` to place them and `normalized()` to obtain a decoded snapshot.

```python
from varcha import (PowerAtomicFunction, PowerAtomicOp, PowerGer, PowerMmaMasks,
                    PowerMove, power_atomic, power_ger, power_move_acc)

load = power_atomic(PowerAtomicOp.LDAT, 31, 4, PowerAtomicFunction.DECREMENT_BOUNDED)
span = load.power_atomic_info()
assert (span.fc, span.read_offset, span.read_bytes, span.write_bytes) == (28, -8, 16, 8)

start = power_move_acc(PowerMove.XXSETACCZ, 7)
assert start.power_mma_info().acc_written == 1 << 7
masks = PowerMmaMasks(5, 6, 2)
step = power_ger(PowerGer.XVI16GER2SPP, 7, 37, 20, masks=masks)
assert step.power_mma_info().masks == masks
assert step.power_vector_effects().vscr_written == 1
assert step.encode().hex() == "07908056ef85a154"
```

`power_atomic_info()` distinguishes load increment-bounded and store-twin even though both encode FC 24. It returns `None` on reserved functions. `power_mma_info()` reports register-level effects, including invalidated aliases. Check `is_move` before comparing numeric selectors. Omit `masks` for an unprefixed GER. Rank-one forms take only X and Y. Higher ranks require a product mask and pack X and Y together into immediate operand 3. Both queries normalize edits before inspection.

### Label example

```python
from varcha import Assembler, Instruction, Operand, Target, assemble

source = Assembler()
destination = Assembler()
exit_label = destination.label("exit")
branch = Instruction.build(Target.CIL, 0x2b, Operand.target(0), advance=2)
source.reference(branch, 0, exit_label)
destination.bind(exit_label)
destination.emit(Instruction.build(Target.CIL, 0x2a))

result = assemble([source.block(0x10), destination.block(0x100)])
assert result.address(exit_label) == 0x100
assert result.mappings[0].widened
assert result.block_bytes(0) == bytes.fromhex("38 eb 00 00 00")
```

The code-object tests compare handlers and positions with `dis.Bytecode` and `co_positions()` on CPython 3.11 and 3.12. Repeat discovery on 3.11.9 and 3.12.10 with `-X no_debug_ranges` to cover absent columns. Other interpreters still run the explicit-profile tests.

For a broader optional comparison, install the wheel in a clean environment for CPython 3.11.9 or 3.12.10. From the repository root, run the following command with that environment's interpreter and no `VARCHA_LIBRARY` override.

```sh
python -I -B tools/check_python.py
```

The [check](../../../tools/check_python.py) walks the nested code objects of twelve standard-library modules. It compares grouped opcodes, byte offsets and jump targets with `dis`, checks each encoding against `co_code`, verifies handlers and per-word positions, and remaps both tables with an identity map. It never executes rewritten code. Run it once per pinned interpreter. Totals depend on the installed standard library.

## Thumb generic coprocessors

The [Mainline catalog](../../../backends/arm/MCP.md) covers 46 forms. `arm_mcp_examples()` returns editable examples on generic coprocessor zero. A `cdecp0` through `cdecp7` option assigns that slot to the custom datapath dialect. For CDP and MCR/MRC the fourth operand packs CRn and CRm together.

```python
import varcha as v

profile = v.Profile.named(v.Target.ARM, "t32-m")
code = v.arm_mcp_select(v.ArmMcpKind.MRC)
i = v.arm_mcp_make(profile, code, v.Operand.index(0), v.Operand.imm(2),
                   v.Operand.reg(v.ARM_APSR_NZCV), v.Operand.index(0x56), v.Operand.imm(7))
assert i.format() == "mrc p0, #2, apsr_nzcv, c5, c6, #7"
assert i.effects.written == 15 and i.arm_mcp_info().gpr_written == 0
```

For LDC and STC select an `ArmMcpAddress`. A literal uses `Memory(base=15, width=32, target=address)` and the target can be bound to a label at operand 2. Memory width describes a single word. The coprocessor chooses the total number of words.

## Thumb custom datapath

Select the implementation's custom coprocessors individually on a Mainline profile. The [CDEv1 guide](../../../backends/arm/CDE.md) lists all 30 form keys by bank and class. The immediate is a raw selector. The operation's result is implementation-defined.

```python
from dataclasses import replace
import varcha as v

profile = replace(v.Profile.named(v.Target.ARM, "t32-m"),
                  extensions_hi=v.profile_extensions_hi(v.Target.ARM)["cdecp7"])
code = v.arm_cde_select(v.ArmCdeBank.PAIR, 3, accumulate=True)
i = v.arm_cde_make(profile, code, v.Operand.index(7), v.Operand.reg(10),
                   v.Operand.reg(5), v.Operand.reg(v.ARM_APSR_NZCV), v.Operand.imm(63))
assert i.format() == "cx3da p7, r10, r11, r5, apsr_nzcv, #63"
assert i.arm_cde_info().gpr_written == 0xc00
```

`arm_cde_examples()` returns editable examples on CP0. Pair destinations imply the next register. S and D forms require scalar FP or MVE. Q forms require MVE and take an incoming VPT mask in `origin.b`. The `s_read` and `s_written` masks count 32-bit S registers, including the two or four registers occupied by each D or Q operand.

## Thumb vector predication

Use `arm_mve_examples()` and `arm_mve_make` for [MVE](../../../backends/arm/MVE.md). Pass `origin=Cursor(ip=address, b=mask)` to construct a predicated member. For sequential decoding, `Decoder` carries the state automatically.

For [Armv8.1-M low-overhead loops](../../../backends/arm/LOOPS.md), use `arm_loop_examples()`, `arm_loop_make` and `instruction.arm_loop_info()`. Pass absolute byte addresses with `Operand.target`. For [FP and vector context transfers](../../../backends/arm/MSTATE.md), use `arm_mstate_examples()`, `arm_mstate_make` and `instruction.arm_mstate_info()`. The latter reports conditional effects when the result depends on runtime state.

```python
from varcha import Decoder, Profile, Target

profile = Profile.named(Target.ARM, "t32-mve")
data = bytes.fromhex("41fe028f 02ef4628 01fe6f0f")
block = list(Decoder(profile, data))
assert [i.arm_mve_info().mask_after for i in block] == [12, 24, 0]
assert block[-1].format() == "vcmpe.u8 cs, q0, zr"
```

The `mve-fp` bit belongs to `profile_extensions_hi(Target.ARM)`. Set it alongside scalar single or double precision and half precision to enable floating-point MVE. The scalar settings alone leave the vector floating-point forms unavailable. Use the separate `v8.1m` bit on `t32-m` for Mainline without MVE. `arm_mve_info()` returns `gpr_read` and `gpr_written` for the core registers and `q_read` and `q_written` for the vector bank. A memory operand on a gather or scatter can use Q0 through Q7, numbered 160 through 167, as the base or index.
