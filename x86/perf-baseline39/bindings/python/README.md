# Varcha for Python

The Python package uses the standard library and the same native engine as the C and C++ packages. A wheel includes the platform library. Python 3.10 or later with ctypes can use the installed package without Cargo, external Python packages or a separate native installation.

This preview uses [ABI 4](../README.md). Reinstall the matching wheel and update any `VARCHA_LIBRARY` override when upgrading from ABI 1–3. On first native use the loader checks the ABI number and instruction size before accepting the library. `abi_version()` reports the loaded version.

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

## Inspect formatted operands

`render` returns the complete text and tokens with UTF-8 byte offsets. Each token exposes its own `text` so callers need no conversion between byte and character offsets. Operand indices refer to the original instruction, including when a formatter reverses the printed order.

```python
from varcha import Radix, Symbol, Syntax, Target, TokenRole, decode

i = decode(Target.X86, bytes.fromhex("488b052d120000"), 4096)
view = i.render(Syntax.GAS, radix=Radix.HEX, uppercase_mnemonics=True,
                uppercase_registers=True, symbols={8756: Symbol("πVar", -12)})
assert view.text == "MOVQ πVar-0xc(%RIP), %RAX"
assert [(t.text, t.operand) for t in view.tokens if t.role == TokenRole.REGISTER] == [
    ("%RIP", 1), ("%RAX", 0)]
```

`symbols` maps exact addresses to nonempty strings or `Symbol(name, addend)`. Labels are inserted literally at recognized targets, including entries of CIL switch tables. Integer constants retain their numeric spelling. Use `tokens=False` for text only. `aliases=False` suppresses optional Power aliases and selected Arm aliases.

## Native batches

`Decoder.batch(limit=64)` returns a tuple of complete instructions. `Decoder.scan(limit=256)` returns smaller `Summary` records containing byte position, IP, length, logical advance, form ID, flow and availability. Both advance the same cursor. An empty tuple means the final input is exhausted or the requested limit was zero.

```python
from varcha import Decoder, NeedMore, Target

stream = Decoder(Target.X86, b"\x90\xeb", final_input=False)
try:
    stream.batch()
except NeedMore as exc:
    assert exc.partial[0].mnemonic == "nop"
    assert stream.position == exc.offset == 1
    stream.feed(b"\x00", final_input=True)
    assert stream.scan()[0].length == 2
```

On any decode error, `VarchaError.partial` holds the complete prefix. The decoder keeps the unconsumed suffix. Only feed additional bytes.

## Scalar assembly

```python
from varcha import X86Assembler, X86Modifiers, x86_gpr

a = X86Assembler()
done = a.label()
rax, rcx, rbx, r18 = (x86_gpr(k) for k in (0, 1, 3, 18))
a.instruction("add", r18, rax, rbx, flags=X86Modifiers.NF)
a.jz(done)
a.mov(rcx, r18)
a.bind(done)
a.ret()
image = a.assemble(0x1000)
assert image.data == bytes.fromhex("62 f4 ec 14 01 d8 74 04 d5 48 89 d1 c3")
assert image.fixups[0].target == 0x100c
```

Use `x86_mnemonics()` for canonical selector names and `x86_select(name, *operands)` to construct a single instruction. Integers denote immediates. Supply `Operand.target(address)` for a direct branch destination. `X86Assembler` requires a consistent profile across all its instructions. See the [selector tests](tests/test_selector.py) for exact-width immediates, memory operands and conditional flags.

Select x87 registers with `x86_st(0)` through `x86_st(7)`, relative to TOP. The [scalar selector](../../backends/x86/SCALAR-SELECT.md) accepts x87 operations and one segment override on an explicit memory operand. Use a memory width in bits to choose a format.

```python
from varcha import Memory, X86Modifiers, x86_gpr, x86_select, x86_st

source = Memory(base=x86_gpr(0).value, width=80)
load = x86_select("fld", source, flags=X86Modifiers.FS)
assert load.encode() == bytes.fromhex("64 db 28")
assert x86_select("fsubp", x86_st(3)).encode() == bytes.fromhex("de eb")
```

For a historical opcode map, add the relevant bit from `profile_extensions_hi` before reading the stream. In the Cyrix SMM dialect the first two bytes below form a complete instruction. The generic profile uses the same bytes to enter the three-byte opcode map.

```python
from dataclasses import replace
from varcha import Profile, Target, decode, profile_extensions_hi, x86_select

p = Profile.named(Target.X86, "x86-32")
bits = profile_extensions_hi(Target.X86)
p = replace(p, extensions_hi=p.extensions_hi | bits["cyrix-smm"])
i = decode(p, bytes.fromhex("0f3890"))
assert i.replay() == bytes.fromhex("0f38")
assert x86_select("smint", profile=p).encode() == i.replay()
```

The [Knights Corner API](../../backends/x86/KNC.md) has its own form catalog for the `x86-knc` preset. For ordinary x86, check `i.available` and `i.x86_diagnostics()` before attempting an edit. Structural records can preserve an entire rejected encoding.

Use `x86_segment(index)` with indices 0 through 5 for ES, CS, SS, DS, FS and GS. `Instruction.x86_details().immediate2` is the second immediate span of ENTER. `Instruction.x86_string_info(count, rflags=0)` reports the signed index step and iteration bounds. Bounds are unknown for F2 on a non-comparison. `X86Modifiers.REP`, `REPNE` and `ADDRESS_OVERRIDE` select string prefixes. `BND` and `BRANCH16` select supported branch variants.

`Profile(target, mode, options=0, extensions=0, extensions_hi=0, extensions_2=0)` has four
independent unsigned 64-bit masks. Discover each with `profile_options(target)`,
`profile_extensions(target)`, `profile_extensions_hi(target)` and `profile_extensions_2(target)`.
Each dictionary supplies bits for its own word. A custom profile may leave
new extension words at zero even if a named preset enables additional features.
Use `dataclasses.replace` to retain the other words when editing one mask.
Values outside the unsigned range raise `OverflowError` on native conversion.
Unknown bits in any extension word produce `VarchaError(Status.PROFILE)`.

```python
from dataclasses import replace
from varcha import Profile, Target, decode, profile_extensions, profile_extensions_hi

ace2 = profile_extensions(Target.X86)["padlock-ace2"]
lkgs = profile_extensions_hi(Target.X86)["lkgs"]
p = replace(Profile.default(Target.X86), extensions=ace2, extensions_hi=lkgs)
ctr = decode(p, bytes.fromhex("f3 0f a7 d8"))
assert ctr.available and ctr.x86_padlock_info().extension == 1 << 16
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

For a complete decoded address PUSH, `evm_declare_jump(push, automatic=True)` preserves the old source mapping and enables resizing. Keep the following jump in the same block. Use `evm_dependency(i)` to identify unresolved jumps, code-position dependencies and shortened PUSHes. See [declared jump addresses](../../backends/evm/README.md#declared-jump-addresses) for the boundary and external reference policy.

## Select x86 vector encodings

`x86_vector_candidates("vaddps")` lists forms before profile and operand checks. `x86_select_vector` returns a fresh instruction. `X86Assembler.vector` appends it to a block. When broadcast leaves two possible vector lengths, specify the width using `VectorOptions(bits=...)`.

```python
from varcha import EvexOptions, VectorOptions, X86Assembler, x86_select_vector, x86_ymm

args = tuple(x86_ymm(n) for n in (2, 3, 4))
add = x86_select_vector("vaddps", *args)
assert add.encode().hex() == "c5e458d4"
assert VectorOptions.of(add).bits == 256
asm = X86Assembler()
asm.vector("vaddps", *args, options=VectorOptions(evex=EvexOptions(mask=2, zeroing=True)))
asm.ret()
assert asm.assemble().data.hex() == "62f164aa58d4c3"
```

`VectorOptions.of` returns the encoded prefix family, vector width, EVEX settings and address modifiers for an available catalog entry. Use `VectorPrefix` to constrain selection and `VectorAddress` for an address override or segment. See [the selector](../../backends/x86/VECTOR-SELECT.md) for all represented families.

## AVX10 and ACE forms

Use `x86_vector_forms` to select by mnemonic and encoded width. Some forms also differ in direction, prefix or W. `x86_vector_info` returns the original selection, its decorator options and any scale groups, source pair, butterfly control or MXCSR masks.

```python
from varcha import EvexOptions, EvexRounding, x86_vector_forms, x86_vector_info, x86_xmm

compare, = x86_vector_forms("vcomxsh", 128)
opts = EvexOptions(rounding=EvexRounding.SAE)
item = compare.build(x86_xmm(2), x86_xmm(3), options=opts)
assert item.encode() == bytes.fromhex("62f57e182fd3")
assert x86_vector_info(item).form.avx10_version == 2
```

The [vector tests](tests/test_vector_forms.py) include AVX10.3, both VMOVD directions and ACE paired registers. The [feature guide](../../backends/x86/AVX10.md) explains independent auxiliary bits.

## A64 mixed precision and packed lookups

Use `arm_mixed_forms()` for all 107 fixed IDs, `ArmMixedForm.from_code(code)` for a known ID or `select` with the destination and first source views. Use `Profile(Target.ARM, 64, form.feature, extensions=form.extensions)` for the minimum A64 profile. For FDOT and FMLAL by element pass `indexed=True`. A table lookup takes a segment in its register fields.

```python
from varcha import (ArmFpView as F, ArmMixedForm, ArmMixedOperation as Op,
                    ArmMixedRegisters as R, Profile, Target, arm_fp_identify, decode)

form = ArmMixedForm.select(Op.LUTI4, F.V8H, F.V8H)
p = Profile(Target.ARM, 64, form.feature)
item = form.assemble(p, R.lookup(5, first=31, indices=16, segment=3), ip=0x1000)
assert item.format() == "luti4 v5.8h, {v31.8h, v0.8h}, v16[3]"
assert item.arm_vector_effects().vector_read == 0x80010001
assert item.encode().hex() == "e573504e"
decoded = decode(p, item.encode())
assert decoded.arm_mixed_form() == form
assert arm_fp_identify(decoded.operands[3].value) == (F.Q, 16)
assert form.make(p, *decoded.operands).encode() == item.encode()
assert decoded.with_operand(3, F.Q.reg(17)).encode().hex() == "e573514e"
```

`ArmMixedRegisters.pair`, `.three`, `.indexed` and `.lookup` use V-register numbers. Use `form.make` to supply explicit operands with views. The [Arm guide](../../backends/arm/README.md#a64-mixed-precision-and-packed-lookups) describes the lane ranges and table layouts. `destination` distinguishes replacement, accumulation, low-half preservation and conditional scalar merging. `uses_fpcr` and `uses_fpmr` describe control inputs. `arm_mixed_form()` and `arm_vector_effects()` inspect checked edits.

## A64 branch veneers

Choose `BranchPolicy.A64_VENEER_IP0` or `A64_VENEER_IP1` only if X16 or
X17 may be overwritten on the taken path and all destinations support
indirect entry. `A64_BTI_IP0` and `A64_BTI_IP1` also require a compatible
explicit BTI instruction at the destination in the supplied layout.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64")
call = v.decode(p, bytes.fromhex("00000094"))
entry = v.Label("entry")
code = v.Block(0x200000, (v.Reference(call, 0, entry),))
image = v.assemble([code], symbols={entry: 0x10001234},
                   branches=v.BranchPolicy.A64_VENEER_IP0)
kind = image.parts[0].expansion
assert kind == v.Expansion.A64_PAGE_IP0
info = v.a64_veneer_info(call, image.mappings[0].ip, kind)
assert (info.scratch, info.length, info.return_ip) == (16, 12, 0x20000c)
assert [f.target for f in image.fixups] == [0x10001234] * 2
```

The example keeps the call's link and uses no readable inline literal.
`BranchPolicy.a64_scratch` gives the authorized register and
`Expansion.a64_scratch` reports the actual register on a taken path.
Each returns `None` when inapplicable.
See the [Arm guide](../../backends/arm/VENEERS.md) for conditional guards,
clobbers and landing checks.

## A64 page associations

Use `pairs=` on `assemble` or `Assembler.assemble` to bind an A64 ADRP and
the immediately following ADD or unsigned-offset load/store. Count every
item across blocks when choosing the statement index. Here a signed byte
addend carries into a different page and the load uses an eight-byte scale.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64")
items = (v.decode(p, bytes.fromhex("03000090"), 0),
         v.decode(p, bytes.fromhex("640040f9"), 4))
datum = v.Label("datum")
image = v.assemble([v.Block(0xffc, items)], symbols={datum: 0xff8},
                   pairs=[v.PagePair(0, datum, 32)])
assert image.data.hex() == "030000b0640c40f9"
assert [f.target for f in image.fixups] == [0x1018, 0x1018]
assert [f.base for f in image.fixups] == [0, 0x1000]
assert image.mappings[1].group_index == 1
```

An integer target in `PagePair(index, address, addend)` stays absolute.
Use `PagePair.source(index, old_ip, addend)` to follow an original instruction
start across relocation. Both addends default to zero. See the [Arm guide](../../backends/arm/PAGE_PAIRS.md).

## A64 memory copy and set

Use `arm_mops_named` for a mnemonic or `arm_mops_from_code` for a form key. Each of the 132 editable templates in `arm_mops_examples()` carries the minimum profile masks. The 44 prologue forms build complete operations. For example, copy with an unprivileged read and a non-temporal write.

```python
import varcha as v

form = v.arm_mops_named("cpyprtwn")
p = v.Profile(v.Target.ARM, 64, options=form.option, extensions=form.extension)
regs = v.ArmMopsRegisters(destination=0, count=2, source=1)
group = form.sequence(p, regs, ip=0x1000)
wire = v.arm_mops_encode_group(group, ip=0x2000)
assert wire.hex() == "4064011d4064411d4064811d"
decoded = v.arm_mops_decode_group(p, wire, ip=0x2000)
assert decoded[1].arm_mops_info().option_b_only == 3
edited = tuple(i.with_operand(2, v.Operand.reg(35)) for i in decoded)
v.arm_mops_check_group(edited)
assert v.assemble([v.Block(0x3000, edited)]).data == v.arm_mops_encode_group(edited)
```

`ArmMopsRegisters` uses architectural X numbers. `form.build` constructs a single stage with those numbers. `form.make` accepts explicit operands in assembly order with X0–X30 encoded as IDs 32–62. Memory operands carry only a base. The example changes the byte count register from X2 to X3 in all three stages. To select a form by access, use `arm_mops_select` with `read_access=None` on SET, SETG and SETGO. SET and SETG accept XZR as source 31. Omit the source on SETGO.

`arm_mops_info()` reports data and tag accesses, a granule size in bytes and GPR masks. Bit n denotes Xn, excluding XZR. The `option_b_only` subset identifies address writes that depend on the implementation. Actual transfer lengths are dynamic. SETG and SETGO require `mte` or `mte2` in options. The `mops-go` extension enables `mops` too.

`arm_mops_scan(items)` checks MOPS ordering within an instruction stream. Use `final_input=False` to return a pending IP and form for an incomplete triplet. For incremental checks start with `state = v.ArmMopsSequence()`, retain `state = state.advance(item)` after each successful step, and call `state.finish()` at the end. `state.next()` returns the pending IP and form or `None`. Feature-disabled stages remain inspectable. Use single-word decoding to inspect constrained register combinations or a SETGO `ARM_MOPS_SBO` violation. Only complete enabled triplets may move. See the [Arm guide](../../backends/arm/README.md#a64-memory-copy-and-set).

## A64 memory tagging

`arm_mte_examples()` returns editable templates keyed by form code. Select the opcode and displacement mode with `arm_mte_select`, or recover the descriptor from `arm_mte_from_code(i.code)`. The form supplies the minimum option bit. The `mte2` option enables all 25 forms, including the 22 available with `mte`.

```python
import varcha as v

form = v.arm_mte_select(v.ArmMteOperation.STGP, v.ArmMteAddress.PRE_INDEX)
p = v.Profile(v.Target.ARM, 64, form.feature)
i = form.make(p, v.Operand.reg(32), v.Operand.reg(33), form.memory(64, 32))
assert i.format() == "stgp x0, x1, [sp, #32]!"
assert i.encode().hex() == "e0078169"
m = i.arm_mte_info()
assert m.tags == v.ArmMteTags.STORE_ADDRESS
assert (m.granules, m.written_bytes) == (1, 16)
assert i.with_operand(2, form.memory(36, -1024)).arm_mte_info().gpr_written == 1 << 4
```

`form.memory` takes the base register ID and signed byte displacement, checked in multiples of 16. X0–X30 use IDs 32–62, XZR uses 63 and SP uses 64. Select `OFFSET` for LDG. Omit the mode on arithmetic and block operations. The helpers `arm_mte_make` and `arm_mte_memory` accept a form code directly. IRG can omit the last XZR operand. For CMPP use SUBPS with XZR as destination.

`arm_mte_info()` reports register masks with SP in bit 31. Tag granules cover 16 bytes each. The ordinary data count excludes tag storage. `None` in either count indicates a runtime block size, identified by `block`. A disabled feature still permits inspection and replay. ADDG or SUBG with a nonzero Should-Be-Zero field sets `ARM_MTE_SBZ` and `constrained`. Rebuild from its form and operands to obtain a canonical encoding. See the [Arm guide](../../backends/arm/README.md#a64-memory-tagging).

## A64 scalable vectors

`arm_sve_info()` reports static facts even for an instruction unavailable on the chosen profile. Supply the vector length in bits to obtain transfer sizes. A gather can use a separate address for each lane.

```python
from varcha import ArmSveKind, Profile, Target, arm_p, arm_sve_make, arm_z, decode

p = Profile.named(Target.ARM, "a64-sve2")
code = ArmSveKind.ADD_MERGE.form(32)
dst = arm_z(7)
add = arm_sve_make(p, code, dst, arm_p(5), dst, arm_z(10))
assert add.encode() == bytes.fromhex("47158004")
assert add.arm_sve_info().predicate_read == 1 << 5

gather = decode(p, bytes.fromhex("e624e8c4")).arm_sve_info(512)
assert gather.first_fault and gather.signed_load
assert gather.transfer_bytes == 16
assert gather.footprint is None
```

Use `a64-sve` for base SVE. The `a64-sve2` preset includes SVE. Matrix operations may require extra `bf16`, `f32mm` or `f64mm` bits. See the [scalable vector tests](tests/test_sve.py) for address extensions, first-fault register access and grouped transfers.

### SVE floating-point forms

`arm_sve_fp_forms()` returns a dictionary keyed by normalized code. Use `arm_sve_fp_from_code` or `Instruction.arm_sve_fp_form()` for a single layout. Supply one integer per field. Register values are numbers within their banks. For pairs supply only the even first Z. Repeat tied registers and use exact IEEE bits for floating immediates. A lane is an index within a 128-bit segment.

```python
from dataclasses import replace
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64-sve2")
p = replace(p, options=p.options | v.profile_options(v.Target.ARM)["fp8fma"])
form = v.arm_sve_fp_from_code(0x6420c000)
assert form.lanes == 16 and form.reads_fpmr
i = form.make(p, 31, 30, 7, 15)
assert i.format() == "fmlallbb z31.s, z30.b, z7.b[15]"
assert i.arm_sve_info().vector_read == 0xc0000080
assert i.encode() == bytes.fromhex("dfcf3f64")
```

Use the `feature` and `extensions` masks together, or select `streaming_feature` and `streaming_extensions` when the former is nonzero. These describe processor capabilities independently of the current thread's streaming state.

### SVE integer multiply, widening and narrowing

`arm_sve_intx_examples()` returns editable templates keyed by form code. For a known operation choose a form by destination and first input widths, then pass the register and immediate operands to `arm_sve_make`.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64-sve2")
code = v.arm_sve_intx_select("smullb", 64, 32, indexed=True)
i = v.arm_sve_make(p, code, v.arm_z(0), v.arm_z(1), v.arm_z(15), v.Operand.imm(3))
assert i.encode().hex() == "20c8ff44"
assert i.arm_sve_info().vector_read == 0x8002
```

For complex indexed forms the rotation follows the index. Paired narrowing takes the even first Z register followed by a fixed count of 2. See [the integer tests](tests/test_sve_intx.py) for shifts, optional profile gates and rejected edits.

### SVE unary, table and arithmetic templates

Use `arm_sve_unary_examples()` for unary operations and filters. Select an exact policy and pair of element widths with `arm_sve_unary_select`. For table lookup, cryptographic transforms, counts, quad reductions, pointer arithmetic and pairwise integer operations, use `arm_sve_extra_examples()`. A register group operand holds the first register in the group. Query `minimum_vl` before supplying an effective length to `arm_sve_info`.

```python
import varcha as v

code = v.arm_sve_unary_select("fcvt", 16, 64, v.ArmSvePolicy.ZERO)
p = v.arm_sve_unary_examples()[code].profile
i = v.arm_sve_make(p, code, v.arm_z(3), v.arm_p(2), v.arm_z(30))
assert i.format() == "fcvt z3.h, p2/z, z30.d"
t = v.arm_sve_extra_examples()[0x4560ac00]
assert t.arm_sve_info().minimum_vl == 512
```

### SVE permutations and logical immediates

`arm_sve_perm_examples()` returns all 90 templates. Pass a form code to `arm_sve_perm_info` for its operand shape, width and minimum vector length. The [operand table](../../backends/arm/SVE-PERM.md) includes the tied registers, list counts and indices expected by `arm_sve_make`.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64-sve2")
code = v.arm_sve_perm_select("splice", 64, v.ArmSvePermShape.CONSTRUCTIVE)
i = v.arm_sve_make(p, code, v.arm_z(13), v.arm_p(6), v.arm_z(31), v.Operand.imm(2))
assert i.format() == "splice z13.d, p6, {z31.d, z0.d}"
assert i.arm_sve_info().vector_read == 0x80000001
```

For ZIP, UZP and TRN on Q elements, the primary requirement is SVE with F64MM. The alternative combines SVE or SVE2 with `arm_sve_perm_info(code).alternative_extensions`. Both require maximum implemented and effective VL of at least 256 bits. Pass the current length to `arm_sve_info` to validate it. Zero requests static metadata only.

### SVE memory operations

`arm_sve_transfer_examples()` returns editable templates keyed by form code. Select a transfer by name and shape when the code is unknown. Use register IDs for the address and register numbers for data and predicate operands. In this example SP has ID 64 and the group wraps from Z31 to Z0.

```python
import varcha as v

opts = v.profile_options(v.Target.ARM)
ext = v.profile_extensions(v.Target.ARM)
p = v.Profile(v.Target.ARM, 64, opts["sve2"], ext["sve2p1"])
code = v.arm_sve_transfer_select("ld4q", 128, v.ArmSveAddress.SCALED)
address = v.arm_sve_memory(code, 64, displacement=-32)
load = v.arm_sve_transfer_build(p, code, 30, 7, address)
assert load.encode() == bytes.fromhex("feff98a5")
info = load.arm_sve_info(384)
assert info.vector_written == 0xc0000003
assert (info.transfer_bytes, info.byte_offset) == (192, -1536)
```

For a prefetch, supply the four-bit hint in place of a data register. Whole-register LDR and STR take `None` for the governing predicate. `ArmSveInfo.prefetch` is absent on data transfers and `replicate_bytes` gives the fixed source size for a replicating load. The profile requirements are `feature` with `extensions` or, where provided, `streaming_feature` with `streaming_extensions`. See [memory tests](tests/test_sve_memory.py) for vector indices, fixed displacements and unavailable forms.

## A64 system operations

`arm_system64_examples()` returns unplaced instructions keyed by form code. For A64, `profile_extensions` supplies additional bits for features such as 128-bit register transfers, timed waits and barriers.

For [named system operations](../../backends/arm/SYSTEM_OPS.md), `arm_system_operations()` returns a dictionary keyed by the instruction word with Rt cleared. `op.arguments` is an `ArmSystemArguments` value. Use `op.keyword` for the full option with the NXS suffix where present. `op.make(p, rt=4)` builds a source, destination or pair with register 4. Use 31 for an omitted register. TLBIP requires the `sysinstr128` extension. `i.arm_system_op()` identifies the named operation or returns `None` if the numeric form is needed.

For [A64 register operands](../../backends/arm/SYSTEM_REGISTERS.md), `ArmSystemRegister.from_name(p, "TTBR0_EL1")` returns the selector and its fields. Set `read=False` for MSR. `from_id` and `from_fields` support numeric lookup and an optional profile. The `pair_name` property returns the MRRS or MSRR spelling when assigned.

For Thumb, `arm_thumb16_examples(p)` and `arm_thumb16_make` use the [profile's narrow forms](../../backends/arm/THUMB16.md). `arm_thumb_shift_forms()` provides the 28 [shifted-register forms](../../backends/arm/THUMB_WIDE.md) by base spelling. See the [wide Thumb memory API](../../backends/arm/THUMB_MEM.md) for `ArmThumbMemOp` and `i.arm_thumb_mem_info()`.

```python
from varcha import Operand, Profile, Target, arm_system64_make, profile_extensions

xs = profile_extensions(Target.ARM)["xs"]
p = Profile(Target.ARM, 64, extensions=xs)
dsb = arm_system64_make(p, 0xd503323f, Operand.imm(10))
assert dsb.format() == "dsb ishnxs"
assert dsb.encode().hex() == "3f3a03d5"
```

## A64 ordered transfers

`arm_ordered_examples()` returns 24 LRCPC3 templates and three LSCP templates. Use the template profile to select the required extension. Use byte displacements with `arm_ordered_make`. For a lane load, change the fourth operand to select the other half of the same register.

```python
from varcha import Operand, arm_ordered_examples, arm_ordered_make

f = arm_ordered_examples()[0x0d418400]
lane = arm_ordered_make(f.profile, f.code, *f.operands[:3], Operand.imm(1))
assert lane.encode().hex() == "4084414d"
access = lane.arm_ordered_info()
assert access.vector_read == access.vector_written == 1
```

Ordinary ordered and exclusive loads retain acquire semantics with WZR or XZR destinations. Atomic updates can suppress acquire when the destination discards the old value. Compare `order` and `effective_order` in the relevant query.

## A64 unprivileged transfers

`arm_lsui_examples()` returns all 64 [LSUI forms](../../backends/arm/LSUI.md), keyed by code. Choose a code with `arm_lsui_select` and pass the operands in architectural order. Every form requires the `lsui` extension. Q pairs also require FP.

```python
import varcha as v

bit = v.profile_extensions(v.Target.ARM)["lsui"]
p = v.Profile(v.Target.ARM, 64, extensions=bit)
code = v.arm_lsui_select(v.ArmAtomicOperation.ADD, v.ArmAtomicOrder.RELEASE, 32)
addr = v.Operand.mem(v.Memory(base=64, width=32))
i = v.arm_lsui_make(p, code, v.Operand.reg(2), v.Operand.reg(31), addr)
assert i.format() == "sttaddl w2, [sp]"
assert i.render(aliases=False).text == "ldtaddl w2, wzr, [sp]"
assert i.encode().hex() == "ff076219"
info = i.arm_lsui_info()
assert info.read_bytes == info.written_bytes == 4
assert info.gpr_written == 0
```

For CASPT use two 64-bit elements and `ArmLsuiAddress.BASE`. Pass both registers of each pair. A pair load or store uses two 64-bit X or 128-bit Q elements, relaxed order, and `NON_TEMPORAL`, `OFFSET`, `PRE_INDEX` or `POST_INDEX`. The displacement is in bytes. Memory width is per element in bits. `arm_lsui_info()` reports static properties for disabled decodes and validates edited instructions. Register masks omit zero registers and assign bit 31 to SP or Q31 in their respective banks.

## A64 floating-point atomics

`arm_fpatomic_examples()` returns the 120 [LSFE](../../backends/arm/README.md#a64-floating-point-atomics) examples keyed by code. Each profile includes `lsfe` in its extension word. Select a code by operation, precision and access when constructing an instruction.

```python
import varcha as v

bit = v.profile_extensions(v.Target.ARM)["lsfe"]
p = v.Profile(v.Target.ARM, 64, extensions=bit)
code = v.arm_fpatomic_select(v.ArmFpAtomicOperation.ADD, v.ArmFpAtomicPrecision.F16,
                             v.ArmFpAtomicAccess.LOAD_ACQUIRE)
i = v.arm_fpatomic_registers(p, code, 0, 31, 2)
assert i.format() == "ldfadda h0, h31, [x2]"
assert i.encode().hex() == "5f00a07c"
assert i.arm_fpatomic_info().v_written == 1 << 31

store = v.arm_fpatomic_select(v.ArmFpAtomicOperation.MAX_NUM, v.ArmFpAtomicPrecision.BF16,
                              v.ArmFpAtomicAccess.STORE_RELEASE)
j = v.arm_fpatomic_registers(p, store, 31, None, 31)
assert j.format() == "stbfmaxnml h31, [sp]"
assert v.arm_fpatomic_make(p, store, *j.operands).encode() == j.encode()
```

The destination is a register number for loads and `None` for stores. Register 31 is V31 for data and SP for the base. Both access classes atomically read and update memory. `arm_fpatomic_make` accepts explicit scalar register operands and a base-only memory operand with the element width in bits. `arm_fpatomic_info()` reports the ordering, register masks, tag-check request and FP control effects. It validates edits and also describes disabled decoded forms.

## A64 Read-Check-Write

`arm_rcw_examples()` exposes the 64 form IDs. Supply explicit operands with `arm_rcw_make` or the two register numbers and address register with `arm_rcw_registers`. The latter uses the even starts of paired compare-and-swap registers. Number 31 denotes XZR for data and SP for the base.

```python
from varcha import ArmAtomicOrder, arm_rcw_examples, arm_rcw_registers

f = arm_rcw_examples()[0x38e09000]
i = arm_rcw_registers(f.profile, f.code, 1, 31, 2)
access = i.arm_rcw_info()
assert access.order == ArmAtomicOrder.ACQ_REL
assert access.effective_order == ArmAtomicOrder.RELEASE
```

`arm_rcw_info()` describes register constraints, encoded order and register dependencies even for unavailable forms. It cannot determine dynamic exception-level and translation state.

## A64 branches

`arm_branch64_forms()` provides 51 form descriptors, including consistent conditional branches and the CMPBR register, immediate, byte and halfword comparisons. Only B.cond and BC.cond require a separate condition argument. Construct comparisons by spelling with `arm_compare_branch`. X0 is register ID 32 and a target is an absolute address.

```python
from varcha import Operand, Profile, Target, arm_compare_branch, profile_options
p = Profile(Target.ARM, 64, profile_options(Target.ARM)["cmpbr"])
i = arm_compare_branch(p, "cbge", 32, Operand.imm(64), 0x1008, ip=0x1000)
assert i.format() == "cbgt x0, #63, 0x1008"
assert i.encode().hex() == "40801ff5"
```

## A64 pointer authentication

`arm_pauth_forms()` returns 51 descriptors keyed by code. Select one with `arm_pauth_from_code` or `arm_pauth_named`. The descriptor's `example()` supplies editable operands and a supporting profile. Build instructions with `form.make` or `arm_pauth_make`.

```python
from varcha import Memory, Operand, Profile, Target, arm_pauth_named, profile_options

p = Profile(Target.ARM, 64, profile_options(Target.ARM)["pauth"])
load = arm_pauth_named("ldrab", writeback=True)
address = Memory(base=64, width=64, displacement=-4096)
i = load.make(p, Operand.reg(63), Operand.mem(address))
assert i.encode().hex() == "ff0fe0f8"
assert i.arm_pauth_info().gpr_written == 1 << 31
```

In the physical register masks, bit 31 is SP and XZR contributes no bit. `arm_pauth_info()` separates optional PACM-dependent reads from unconditional ones. A form with `has_label` takes the absolute modifier address as `Operand.target(address)`. A standalone move preserves this address if the backward offset is representable.

`pauth-lr` enables both feature levels. A missing feature leaves a decoded dedicated instruction inspectable with `available == False`. Assembly and encoding require the extension. For the 14 compatible HINT names use `arm_pauth_hints()` with `arm_hint_make`. Without the extension they remain available and report `inactive_hint`. See the [API tests](tests/test_arm_pauth.py) for profile changes, edits and label limits.

## Arm scalar and media instructions

`arm_integer_forms()` gives A64 builders by code. `arm_load_examples()` gives editable, unplaced examples with the register and address classes for each transfer. `arm_media_forms()` uses the A32 or wide Thumb base mnemonic. The instruction's `arm_load_info()` reports GPR masks and the number of bytes transferred, including both elements in a pair.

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

`arm_status_make(profile, code, *operands)` accepts both operands in assembly order. Use `Operand.reg(form.register_id)` for the status register. Thumb takes condition 14 and an incoming IT cursor. Eight Mainline GE writes require DSP or MVE. A missing feature leaves the decoded form inspectable and prevents checked construction. See the [status guide](../../backends/arm/STATUS32.md) for masked views and remaining limits.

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

## A64 streaming state and matrix registers

`arm_sme_info` separates the CPU feature mask from the incoming SVCR requirements. The optional streaming vector length is in bits. A scaled transfer without that value leaves the byte offset and transfer size unknown. Read the outgoing state from `arm_sme_transition`. Missing required bits raise `VarchaError` with `Status.CONTEXT`. The transition models a successful execution under the supplied state.

```python
from varcha import (ArmSmeOp, ArmSmeState, Operand, Profile, Target, arm_sme_make,
                    arm_sme_tile, decode)

p = Profile.named(Target.ARM, "a64-sme2")
start = arm_sme_make(p, ArmSmeOp.SMSTART, Operand.imm(3))
state = start.arm_sme_transition(0)
assert state.zero_za and state.reset_sve
assert state.state == ArmSmeState.SM | ArmSmeState.ZA
mac = decode(p, bytes.fromhex("402083a0"))
assert mac.arm_sme_info().za_written == 0x1111
assert mac.with_operand(0, arm_sme_tile(1)).arm_sme_info().za_written == 0x2222
load = decode(p, bytes.fromhex("59b545a1")).arm_sme_info(512)
assert (load.transfer_bytes, load.byte_offset) == (256, 1280)
```

### SME2 matrix slices and grouped vectors

`arm_sme_info().minimum_svl` reports a minimum streaming vector length
in bits. Compare it to the runtime SVL separately from SVCR and the
profile. The length passed to `arm_sme_info(svl_bits)` scales transfers.
Querying a disabled instruction still reports the required masks.

```python
from dataclasses import replace
from varcha import (Operand, Profile, Target, arm_sme_make, arm_sme_tile,
                    arm_z, decode, profile_extensions)

base = Profile.named(Target.ARM, "a64-sme2")
ext = profile_extensions(Target.ARM)
p = replace(base, extensions=ext["sme2p1"])
movaz = arm_sme_make(p, 0xc0c68600, arm_z(28), arm_sme_tile(7),
                     Operand.reg(15), Operand.imm(0))
assert movaz.encode().hex() == "fce6c6c0"
assert movaz.arm_sme_info().minimum_svl == 256
assert movaz.with_operand(1, arm_sme_tile(4)).arm_sme_info().za_written == 0x1010

p = replace(base, extensions=ext["sme2p3"])
lookup = decode(p, bytes.fromhex("f3ff68c1"))
assert lookup.arm_sme_info().minimum_svl == 128
assert lookup.arm_sme_info().vector_read == 0x80000301
```

The extension bits `sme2p1`, `sme2p2`, `sme2p3` include earlier
revisions and require the `sme2` option. Vector MOVT and paired-index
LUTI4 use `sme-lutv2`, with `sme2p1` also needed for strided results.
FP8 ZA products use `sme-f8f16` or `sme-f8f32` in the extension word.
Grouped FP8 conversions and FSCALE require the `fp8` option, and grouped
FAMIN/MAX requires `faminmax`. The [operand and fixture guide](../../backends/arm/SME-GROUPS.md)
lists the LLVM inputs for `python -I tools/check_sme.py PATH --outer --groups`.

### ZA outer products

`arm_sme_outer_forms()` returns the 185 fixed IDs keyed to descriptors, including 36 predicated forms, 136 quarter-tile forms and 13 sparse forms. Use `arm_sme_outer_from_code` for one ID or `instruction.arm_sme_outer_form()` for an existing instruction. A non-outer-product instruction returns `None`. The descriptor and `arm_sme_info()` both report the minimum `feature` mask in the profile's options word and the additional `extensions` mask in its extensions word.

```python
from dataclasses import replace
from varcha import (ArmSmeOuterArgs, Profile, Target, arm_sme_outer_from_code,
                    decode, profile_extensions)

base = Profile.named(Target.ARM, "a64-sme2")
bits = profile_extensions(Target.ARM)
p = replace(base, extensions=bits["sme-mop4"])
form = arm_sme_outer_from_code(0x80100200)
assert (form.name, form.left_count, form.right_count) == ("fmop4a", 2, 2)
args = ArmSmeOuterArgs.quarter(za=3, zn=14, zm=30)
i = form.make(p, args)
assert i.encode().hex() == "c3031e80"
assert i.arm_sme_info().vector_read == 0xc000c000
off = decode(base, i.encode())
assert not off.available and off.arm_sme_outer_form() == form
assert off.arm_sme_info().extensions == bits["sme-mop4"]
```

`ArmSmeOuterArgs` uses register numbers, taking the first Z number of each group. The quarter-tile inputs start at even registers in Z0–Z14 and Z16–Z30 respectively, including singleton inputs. For merging predicates use `predicated(za, zn, zm, pn, pm)` with P0–P7. For sparse operations use `sparse(za, zn, zm, zk, index)` with an even-aligned left pair, Z20–Z23 or Z28–Z31 as the control, and index 0–3. The standalone `arm_sme_outer_make(profile, code, args)` accepts the same arguments as the descriptor's `make`.

The [Arm outer-product guide](../../backends/arm/MOP4.md) covers the optional `sme-mop4`, `sme-tmop`, `sme-f8f32` and `sme-f8f16` extensions. SME2 satisfies SME and SME_F8F16 satisfies SME_F8F32. Use the decoded instruction's `available` field for the effective result. To check the installed wheel against [the pinned LLVM examples](https://github.com/llvm/llvm-project/tree/3623fe661ae35c6c80ac221f14d85be76aa870f1/llvm/test/MC/AArch64), run `python -I tools/check_sme.py path/to/llvm/test/MC/AArch64 --outer` from the source tree. This adds 451 examples covering 151 new forms to the existing 10,380 rows. The additional fixtures are in `SME2p2` and `FP8_SME2`.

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

Both members of a constructed pair have empty source spans. Keep the two records adjacent in layout. The follower's PC-relative operands use the jump's aligned address. `mips16_effects()` checks edited fields, reports the ISA bit on the link value and gives stack offsets relative to the original SP. The [MIPS guide](../../backends/mips/README.md#mips16e-on-mips32) describes the scope and byte orders.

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

The [MIPS16e2 profile](../../backends/mips/README.md#mips16e2) retains all the base forms. `mips16_effects()` reports possible GPR writes and upper bounds on data transfers. `mips16e2_effects()` provides the additional conditions, lower bounds, merge counts by effective address, barriers and system-register details. It returns `None` on a base instruction.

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

## Inspect processor-specific encodings

An [early x86 dialect](../../backends/x86/EARLY.md) can change where the next instruction begins. Choose the interpretation that matches the source of the bytes. Both profiles preserve the original bytes for replay. Checked encoding uses the canonical opcode for a duplicate instruction. In this profile `F1 90` is a LOCK NOP and its canonical bytes are `F0 90`. The generic profile starts the stream with INT1.

```python
from varcha import Decoder, Profile, Target

raw = bytes.fromhex("0f64fe")
early = Profile.named(Target.X86, "x86-16-early")
modern = Profile.named(Target.X86, "x86-16")
pair = list(Decoder(early, raw))
assert [i.format() for i in pair] == ["pop cs", "je 1"]
assert b"".join(i.replay() for i in pair) == raw
assert pair[1].encode() == bytes.fromhex("74fe")
assert [i.format() for i in Decoder(modern, raw)] == ["pcmpgtb mm7, mm6"]
```

`Instruction.x86_legacy38_implicit()` exposes implicit EAX and XMM access for covered legacy 0F 38 Key Locker, blend and SHA instructions. It returns `None` if no implicit access is modeled for the form. XMM bit n names XMMn. Writes include conditional updates and clobbers. Explicit operands retain their own read and write masks in `effects`.

```python
from varcha import Target, decode, x86_tmm

op = decode(Target.X86, bytes.fromhex("f3 0f 38 dc d3"))
implicit = op.x86_legacy38_implicit()
assert implicit.reads_eax and implicit.xmm_reads == 1
assert implicit.xmm_writes == 0
assert x86_tmm(7).value == 268
```

`x86_mm(index)` and `x86_tmm(index)` accept 0 through 7. AMX tile registers have IDs 261 through 268. Their active dimensions depend on the tile configuration.

`x86_cr(index, width=64)` and `x86_dr(index, width=64)` create control and
debug register operands. Use width 32 in 16- and 32-bit profiles. Indices
0 through 15 at width 32 and 0 through 31 at width 64 include reserved fields. The decoder
marks a reserved CR1 operand unavailable, and checked assembly rejects it.

`x86_tr(index)` accepts test-register fields 0 through 7. To assemble TR3 through TR7, select a 16- or 32-bit profile with `profile_extensions_hi(Target.X86)["mov-tr"]` set in `extensions_hi`.

```python
from varcha import Target, decode, x86_cr, x86_dr, x86_gpr, x86_select

assert x86_select("mov", x86_gpr(1), x86_cr(0)).encode().hex() == "0f20c1"
assert x86_select("mov", x86_dr(2), x86_gpr(7)).encode().hex() == "0f23d7"
reserved = decode(Target.X86, bytes.fromhex("0f20c9"))
assert reserved.operands[1] == x86_cr(1)
assert not reserved.available and reserved.x86_diagnostics().invalid_operand
```

`x86_processors(mode=64)` returns model names with separate decoder profiles, flag selectors and optional external comparison archive names. Use a [fresh lookup](../../backends/x86/PROCESSORS.md) when changing modes. The registered options are a subset of the chip's ISA. The library never inspects the host processor. Use `profile_options(Target.X86)["strict-encoding"]` to request stricter rejection.

```python
from varcha import Target, X86Fault, X86Lock, decode, x86_processors

models = x86_processors()
intel = models["intel-i7-9750h"]
amd = models["amd-ryzen-7-7700x"]
raw = bytes.fromhex("0f0d10")
assert decode(intel.profile, raw).mnemonic == "prefetchwt1"
assert decode(amd.profile, raw).mnemonic == "prefetch"

locked = decode(Target.X86, bytes.fromhex("f0 0f 0d 08"))
d = locked.x86_diagnostics()
assert d.lock == X86Lock.FORBIDDEN and d.fault == X86Fault.INVALID_OPCODE
assert not locked.available and locked.replay() == bytes.fromhex("f00f0d08")
assert decode(Target.X86, b"\xf4").x86_diagnostics(cpl=3).fault == X86Fault.GENERAL_PROTECTION
assert decode(Target.X86, bytes.fromhex("82c001")).x86_diagnostics().invalid_mode
assert decode(Target.X86, bytes.fromhex("0fc7c8")).x86_diagnostics().invalid_operand
```

`x86_diagnostics` reports known rules. An absent fault leaves other execution conditions unresolved. Use the original instruction for exact replay. For AArch64 use `Profile.named(Target.ARM, "apple-m1-max")` to select Apple system register names and AMX.

## x86 dependencies

`x86_usage()` returns the flag effects, register and memory uses, nominal stack change in bytes and an uncertainty mask. Use `slot` to identify the original operand. Implicit uses can have no slot. Check `unknown` before treating this as a complete dependency list. A known stack adjustment can coexist with other unknown effects. See the [usage guide](../../backends/x86/USAGE.md).

```python
from varcha import Syntax, Target, X86Access, X86Role, decode, x86_gpr

i = decode(Target.X86, bytes.fromhex("89d8"))
assert i.format(Syntax.FAST) == "mov eax,ebx"
u = i.x86_usage()
assert u.uses[0].zero_extends_to == x86_gpr(0, 64).value
push = decode(Target.X86, b"\x50").x86_usage()
assert push.stack_delta == -8
assert any(r.role == X86Role.STACK and r.access == X86Access.WRITE for r in push.uses)
```

## Architectural and processor-specific flags

```python
from varcha import Target, X86CPU, decode

shift = decode(Target.X86, bytes.fromhex("d3 e5"))
architectural = shift.x86_details()
ryzen = shift.x86_details(X86CPU.RYZEN_7700X)
assert architectural.undefined_flags == ryzen.undefined_flags
assert ryzen.guard_mask == 31
assert ryzen.observed_set == 16
assert shift.x86_details(X86CPU.RYZEN_7700X, cl=0).source is None

mul = decode(Target.X86, bytes.fromhex("0f af c3"))
assert mul.x86_observe(X86CPU.RYZEN_7700X).from_prior == 0xd4
assert mul.x86_observe(X86CPU.INTEL_13900E).from_product == 0xc4
assert mul.x86_observe(X86CPU.INTEL_13900E, product=0).set == 0x44
assert mul.x86_observe(X86CPU.INTEL_13900P, product=0).set == 0x04
assert mul.x86_details().undefined_flags == 0xd4

andn = decode(Target.X86, bytes.fromhex("c4e268f2c1"))
assert andn.x86_observe(X86CPU.RYZEN_3900X).from_result == 4
assert andn.x86_observe(X86CPU.RYZEN_3900X, result=3).set == 4
assert andn.x86_observe(X86CPU.RYZEN_3900X, result=1).cleared == 0x14
assert andn.x86_details().undefined_flags == 0x14

rcr = decode(Target.X86, bytes.fromhex("c0d802"))
assert rcr.x86_observe(X86CPU.INTEL_13900E, operand=1, prior=0).set == 0x800
assert rcr.x86_observe(X86CPU.INTEL_13900P, operand=1, prior=0).cleared == 0x800
assert rcr.effects.undefined_flags == 0x800

rcr64 = decode(Target.X86, bytes.fromhex("48c1d802"))
assert rcr64.x86_observe(X86CPU.INTEL_13900P).overflow_operand_mask == 1 << 63
assert rcr64.x86_observe(X86CPU.INTEL_13900E).overflow_operand_mask == 1
```

The observation applies only to the recorded model and instruction shape. For shifts with an unknown count, a guard can require nonzero masked CL. For [CL-count rotates](../../backends/x86/FLAGS.md#register-rotates-by-cl), supply `cl=` to request an observation. `decode(Target.X86, bytes.fromhex("48 d3 c9")).x86_observe(X86CPU.INTEL_13900E, cl=3).set` includes OF because both required bits of RCX are in CL. `source` identifies the evidence, and `modrm`, `sib`, `immediate` and `displacement` locate fields in the instruction bytes. For [immediate register rotates](../../backends/x86/FLAGS.md#immediate-register-rotates), pass `operand=` with the original 8-, 32- or 64-bit value and `prior=` with the incoming flags. For AH supply the byte itself. Until all inputs are known, `overflow_operand_mask`, `overflow_carry` and `overflow_invert` describe the XOR for OF.

A Target selects its backend default. Use `Profile.default(Target.X86)` to inspect native defaults or pass an explicit `Profile(target, mode, options)` to select a mode. The CPYTHON target interprets CPython bytecode independently of the interpreter hosting this binding. Choose `Profile.named(Target.CPYTHON, "cpython312")` for 3.12 baseline streams. The default remains 3.11.

Decoder retains immutable bytes and copies mutable input. Instructions, byte operands and effects are immutable snapshots. They remain valid when the decoder goes away. An instruction's `len` is physical length, `advance` is the logical address increment and `origin.position` is a byte offset. A short EVM PUSH can have different physical and logical lengths.

- `decode(target, data, ip=0)` returns one instruction or None at end. A Decoder also supports iteration, `decode()`, `decode_out(InstructionSlot())`, `position`, `ip`, `cursor` and boundary-checked `seek(position)`.
- `instruction.edit(...)` and `with_operand(...)` preserve the original source span for relocation. `encode(ip)` reconstructs fields at the requested location. `normalized(ip)` refreshes all derived metadata by decoding those bytes. Replay requires a pristine snapshot.
- `instruction.format(Syntax.INTEL)` selects a formatter where supported. Formatting an edited or constructed instruction first normalizes it.
- `Instruction.build(profile, code, *operands, ip=0, modifiers=0, advance=0)` constructs a form by numeric ID. Refer to the backend README for IDs, operand kinds and profile limits. Set the nominal advance when creating branch statements that need a provisional layout size.

## Inspect and remap CPython code-object metadata

`PythonCode.from_code` accepts a code object on CPython 3.11 or 3.12. It selects the matching release and snapshots baseline `co_code`, `co_exceptiontable`, `co_linetable` and `co_firstlineno`. To inspect data from another interpreter, pass all five values explicitly as `PythonCode(profile, code, exceptions, locations, first_line)`. Use `b""` for a known empty table. Both tables are required.

On a matching runtime use `PythonCode.from_code(code, adaptive=True)` to inspect specialized words and inline caches. Call `.deoptimize()` before editing or moving the snapshot. The lower-level helpers are `python_opcode`, `python_deoptimize` and `python_deoptimize_stream`. See the [adaptive tests](tests/test_python_adaptive.py) for exact replay.

With a matching CPython 3.12 code object, `PythonCode.from_code(code, monitored=True)` saves both the instrumented stream and the matching `co_code`. `snapshot.resolve_monitoring()` uses that baseline to recover hidden instructions. `python_monitoring_event` reports the visible trigger on the original word. The [monitoring guide](../../backends/cpython/README.md#monitored-snapshots-on-cpython-31210) explains the limits on nested events and edits.

For baseline assembly choose an explicit interpreter profile. `python_make` accepts a packed argument or an absolute byte target. Use `python_compare` and `python_load_attr` to choose the release-specific comparison mask or receiver form. A constructed instruction can be formatted before placement. Encoding resolves the jump width at the given IP.

Use `python_select` for a mnemonic and split operands. `python_operand_spec` describes the index space and any flags. `python_canonical` validates an edited baseline instruction and discards redundant prefixes while preserving absolute targets. CPython 3.12 also exposes compiler stack counts including forwarded values through `python_compiler_window`. See [operand rules and limits](../../backends/cpython/README.md#typed-selection-and-canonical-encoding).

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

`splice(start, end, replacement)` returns a new baseline snapshot. Both offsets must fall between complete logical instructions. The replacement can be empty, and its own jumps must stay inside it. Retained jumps and handler targets follow the original group across insertions. An incoming edge to a replaced first group names the first new group. Removing a target or cutting through an interior protected boundary fails. Insertions at protected endpoints stay outside. The new words have no source coordinates. See the [complete edit rules](../../backends/cpython/README.md#splicing-a-baseline-code-object).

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

For Mono private opcodes select the producer and look up the byte after F0. The descriptor reports both the effective stack counts and the original `opcode.def` fields. Missing fixed counts are `None`. See [the five JIT source comparisons](../../backends/cil/README.md#mono-private-instructions).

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

`wasm_operators(profile)` returns immutable descriptions of all 566 operators, including disabled ones. Inspect `available` for the identity and `arguments` for the [immediate roles](../../backends/wasm/README.md#operator-discovery-and-selection). `max_align` uses log2 bytes. The selector checks the supplied operands against the profile and copies variable payloads.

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

`wasm-extended-const` enables [integer arithmetic in constant expressions](../../backends/wasm/README.md#extended-constant-expressions) and reads of earlier immutable globals. Checked edits validate these initializers and preserve non-code sections.

`wasm-gc` enables [GC and recursive types](../../backends/wasm/README.md#gc-and-recursive-types). Pass a subopcode following FB to `wasm_gc` for a descriptor or to `wasm_gc_make` for a constructed instruction. Use `wasm_ref_eq()` for the separate D3 operator. These constructors default to the GC preset. A `WasmReference` enum names an abstract heap, while a plain integer identifies a concrete type index. Cast branches use the nullable bits of the source and target. For `ref.test` and `ref.cast` the subopcode determines nullability, so leave `WasmHeap.nullable` false.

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

`wasm-function-references` enables typed references, `call_ref` and null-refining branches. Add the `tail-call` option for `return_call_ref`. Both calls take type indices. Null branches take label depths. See [the validation scope](../../backends/wasm/README.md#typed-function-references).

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

`p.splice(start, end, replacement)` returns a new chunk. Offsets count bytes from the first instruction and the end is exclusive. Preserve the word count if the function has debug locations or pass `drop_locations=True` to remove that function's lines and local ranges. The [container tests](../../tools/check_containers.py) include a complete traversal of eight compiler fixtures.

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

With the wheel installed, run `python tools/check_jit_debug.py path/to/luajit-trees` against the [two compiler trees](../../backends/lua/README.md#luajit-reference-checks). The check compiles and lists functions without calling them.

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

`power_sprs()` returns all 124 paths keyed by number. `power_spr_query(number)` retrieves one path. Each direction has its own privilege and alias metadata. A missing privilege means an unassigned direction. `power_system_info()` returns `None` on unrelated or unavailable instructions. The query separates architectural privilege from whether decoding recognizes the instruction. See the [Power system guide](../../backends/power/SYSTEM.md) for indexed memory widths, scope and operand edits that require rebuilding.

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

FPRs use register IDs 64–95. A decimal pair takes the even register and includes its neighbor in the masks. Binary quad forms use VR IDs 96–127. `PowerExtendedInfo` also reports VSR, FPSCR and `PowerSpecial` accesses, undefined FPSCR and CTR bits, rounding, conditional traps and reserved prediction hints. The method returns `None` on unrelated or unavailable instructions. Supply PNOP's suffix as a single `Operand.imm` even though the formatted mnemonic omits it. See the [Power guide](../../backends/power/EXTENDED.md).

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

The [branch query](../../backends/power/INVENTORY.md#classic-scalar-selection) includes BCTAR and BCTARL, and returns `None` on unrelated instructions. CR and CTR predicates each use `None` for an ignored test. The CTR test follows the decrement. PC-relative loads and stores take `Operand.mem(Memory(base=32, target=address, width=bits))`. PADDI with R=1 uses `Operand.reg(0)` as RA and `Operand.target(address)` as the last operand.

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

`power_alu_examples()` returns 180 editable examples keyed by code. Each example uses the earliest applicable preset. In `power_alu_info()`, `result_undefined` is the always-undefined portion of the destination register and `may_be_undefined` identifies data-dependent cases. Reserved and unrelated forms return `None`. For ADDPCIS pass `Operand.target(address)` as the second operand. Re-encoding at another IP preserves that address if representable. See the [Power inventory](../../backends/power/INVENTORY.md#effects-and-addresses) for XER masks and profile distinctions.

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

Use the decoded ID and exact operands with `power_vle_make` to derive modifiers and effects after a change of form. `power_vle_context()` reports the implicit register group of a volatile load or store and returns `None` on unrelated forms. See the [Power guide](../../backends/power/README.md#variable-length-encoding) for the group widths, branch ranges and optional extensions.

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

Labels use object identity, so separate builders can share an explicit label. The assembler also accepts `data(bytes)`, `align(alignment, fill)` and snapshots from a decoder. For implicit relocation, create `Block(new_base, tuple(decoder))` and pass it to assemble. Mappings record block and item indices, original spans, new addresses, output offsets, lengths, labels and widening. Output concatenates block bytes without inserting address gaps.

External symbols and branch expansions are opt-in. The following example permits a short-only x86-64 loop to reach an external address through a direct jump.

```python
from varcha import Assembler, BranchPolicy, Target, decode

a = Assembler()
dest = a.label("destination")
a.reference(decode(Target.X86, bytes.fromhex("e2 00")), 0, dest)
image = a.assemble(0x1000, symbols={dest: 0x9000}, branches=BranchPolicy.DIRECT)
assert [p.length for p in image.parts] == [2, 2, 5]
assert image.fixups[-1].target == 0x9000
assert image.fixups[-1].label is dest
```

`BranchPolicy.WIDEN` is the default. `EXACT` keeps fixed-width branch forms. `DIRECT` enables x86 count and loop sequences, Arm conditional pairs and Power conditional sequences. Inspect `parts` and `fixups` for every emitted transfer. `INDIRECT` also permits x86-64 inline pointers. These add a memory read, require valid indirect targets and change the observed return address for expanded calls. `RELAX`, `RELAX_DIRECT` and `RELAX_INDIRECT` first try [shorter x86 forms](../../backends/x86/BLOCKS.md), then apply the corresponding widening, direct or indirect policy. See the [policy table](../../README.md#moving-code). For relative fields use `fixup.address_bits` when adding the displacement to `fixup.base`. Keep a complete MIPS delay-slot pair or Thumb predicate group in one block. Mappings give its size and each member's index.

## Build and test offline

Run these commands from the repository root with the release library already built. The packager needs Python 3.11 or later for tomllib. It copies the local platform binary into a wheel and writes package metadata using the standard library. The output path is printed.

```sh
python bindings/python/build_wheel.py
python -m pip install --no-index --no-deps --find-links dist varcha
python -I -m unittest discover -s bindings/python/tests -v
```

Use a clean virtual environment to test the installed wheel. For local development, set VARCHA_LIBRARY to an explicit shared-library path or use the default release build. The packager accepts `--library PATH` and `--out DIRECTORY`. It validates the ABI version and instruction record size before packing. A host wheel needs testing on the target operating system. There is no cross-platform binary compatibility guarantee.

The code-object tests compare handlers and positions with `dis.Bytecode` and `co_positions()` on CPython 3.11 and 3.12. Repeat discovery on 3.11.9 and 3.12.10 with `-X no_debug_ranges` to cover absent columns. Other interpreters still run the explicit-profile tests.

For a broader optional comparison, install the wheel in a clean environment for CPython 3.11.9 or 3.12.10. From the repository root, run the following command with that environment's interpreter and no `VARCHA_LIBRARY` override.

```sh
python -I -B tools/check_python.py
```

The [check](../../tools/check_python.py) walks the nested code objects of twelve standard-library modules. It compares grouped opcodes, byte offsets and jump targets with `dis`, checks each encoding against `co_code`, verifies handlers and per-word positions, and remaps both tables with an identity map. It never executes rewritten code. Run it once per pinned interpreter. Totals depend on the installed standard library.

Iteration makes one native call per record. `batch` and `scan` each use a single native call per group. Python owns the returned objects, and a reusable slot reuses only the holder. See the [API timings](../../benchmarks/README.md#python-stream-apis) for measured costs. No target-specific decoder is reimplemented in Python.

## Thumb generic coprocessors

The [Mainline catalog](../../backends/arm/MCP.md) covers 46 forms. `arm_mcp_examples()` returns editable examples on generic coprocessor zero. A `cdecp0` through `cdecp7` option assigns that slot to the custom datapath dialect. For CDP and MCR/MRC the fourth operand packs CRn and CRm together.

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

Select the implementation's custom coprocessors individually on a Mainline profile. The [CDEv1 guide](../../backends/arm/CDE.md) lists all 30 form keys by bank and class. The immediate is a raw selector. The operation's result is implementation-defined.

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

Use `arm_mve_examples()` and `arm_mve_make` for [MVE](../../backends/arm/MVE.md). Pass `origin=Cursor(ip=address, b=mask)` to construct a predicated member. For sequential decoding, `Decoder` carries the state automatically.

For [Armv8.1-M low-overhead loops](../../backends/arm/LOOPS.md), use `arm_loop_examples()`, `arm_loop_make` and `instruction.arm_loop_info()`. Pass absolute byte addresses with `Operand.target`. For [FP and vector context transfers](../../backends/arm/MSTATE.md), use `arm_mstate_examples()`, `arm_mstate_make` and `instruction.arm_mstate_info()`. The latter reports conditional effects when the result depends on runtime state.

```python
from varcha import Decoder, Profile, Target

profile = Profile.named(Target.ARM, "t32-mve")
data = bytes.fromhex("41fe028f 02ef4628 01fe6f0f")
block = list(Decoder(profile, data))
assert [i.arm_mve_info().mask_after for i in block] == [12, 24, 0]
assert block[-1].format() == "vcmpe.u8 cs, q0, zr"
```

The `mve-fp` bit belongs to `profile_extensions_hi(Target.ARM)`. Set it alongside scalar single or double precision and half precision to enable floating-point MVE. The scalar settings alone leave the vector floating-point forms unavailable. Use the separate `v8.1m` bit on `t32-m` for Mainline without MVE. `arm_mve_info()` returns `gpr_read` and `gpr_written` for the core registers and `q_read` and `q_written` for the vector bank. A memory operand on a gather or scatter can use Q0 through Q7, numbered 160 through 167, as the base or index.
