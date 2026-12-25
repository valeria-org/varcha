# Varcha for Python (ABI 10)

Python 3.10+ wraps the native C library via `ctypes` with zero Rust toolchain or third-party Python dependencies. All **10 active targets (`1..=10`)** are exposed: `Target.X86`, `Target.ARM` (A64, A32, T32/Thumb-16/MVE), `Target.MIPS`, `Target.POWER`, `Target.EVM`, `Target.LUA`, `Target.CPYTHON`, `Target.WASM`, `Target.CIL`, and `Target.RISCV`.

This guide targets **[ABI 10](../README.md)** (`634` functions, `244` records, `1,799` fields, `100` presets, `628` Python tests). Reinstall the matching wheel and update any `VARCHA_LIBRARY` override when upgrading from ABI 1–9; on first native use the loader checks `abi_version()`, `instruction_size()`, and every required export (raising `ImportError` listing any mismatch).

Verify an isolated wheel with:

```sh
python -I -B tools/check_wheel.py dist/varcha-0.2.0-py3-none-win_amd64.whl --python path/to/python.exe
```

## Core decoding, profiles, and batches

`Profile(target, mode, options=0, extensions=0, extensions_1=0, extensions_2=0)` holds four independent 64-bit masks discovered via `profile_options(target)` and `profile_extensions{,_1,_2}(target)` (use `dataclasses.replace` when toggling bits; keep word and mask paired). Validate with `profile.validate()`. Always check `instruction.available` separately from structural decoding.

```python
from varcha import Decoder, Operand, Target

decoder = Decoder(Target.X86, bytes.fromhex("b8 05 00 00 00 90"), ip=0x100)
move = next(decoder)
assert move.ip == 0x100 and move.format() == "mov eax, 5"
assert next(decoder).ip == 0x105

edited = move.with_operand(1, Operand.imm(256))
assert edited.encode() == bytes.fromhex("b8 00 01 00 00")
assert move.replay() == bytes.fromhex("b8 05 00 00 00")
```

- **Batches & scans:** `Decoder.batch(limit=64)` returns `Instruction` tuples; `Decoder.scan(limit=256)` returns `Summary` tuples; `Decoder.scan_x86_fields(limit=256)` returns `X86FieldSummary` physical byte spans (compressed EVEX disp8 is one raw byte); `Decoder.scan_x86_lengths(limit)` returns `bytes`.
- **Owned packed records (all 10 targets):** `Decoder.decode_{x86,arm,mips,mips_state,power,evm,lua,cpython,wasm,cil,riscv}()` return compact record lists (`X86Inst`, `ArmInst` with `.len` `2`/`4`, `MipsInst`, `PowerInst`, `EvmInst`, `LuaInst`, `CpythonInst`, `WasmInst`, `CilInst`, `RiscvInst`). For large CPython corpora, prefer `ctypes va_cpython_decode` or Rust `compact` over per-instruction Python `Decoder` iteration (see [benchmarks/vm/README.md](../../benchmarks/vm/README.md)).
- **Seeking & split input:** `seek(position)` scans from the base IP and raises `VarchaError` (`Status.RANGE` at offset `0` if out of bounds, or instruction start on interior offset) without moving the cursor. Pass `final_input=False`, catch `NeedMore` (inspect `.partial`, `.offset`, `.needed`), and call `feed(new_bytes, final_input=...)`.

## Stream diagnostics

`Decoder.diagnose()` probes the next unread instruction without advancing (`None` on success or final EOF). For detached buffers, call `diagnose(profile, suffix, cursor, final_input=False)`. Never use `len(evidence)` as a skip length.

```python
from varcha import Decoder, NeedMore, Target

stream = Decoder(Target.X86, bytes.fromhex("90 b8 aa"), ip=0x100, final_input=False)
try:
    stream.batch()
except NeedMore as exc:
    assert len(exc.partial) == 1 and exc.ip == 0x101
    failure = stream.diagnose()
    assert failure.cursor.position == 1
    assert failure.evidence == bytes.fromhex("b8 aa") and failure.needed == 3
    stream.feed(bytes.fromhex("bb cc dd"), final_input=True)
    assert stream.decode().ip == 0x101 and stream.diagnose() is None
```

## Formatting, spans, and x86 listing options

`render` returns UTF-8 text and tokens carrying `.text` and original `.operand` slots (even when operand order reverses); `symbols` maps exact addresses to strings or `Symbol(name, addend)`; pass `tokens=False` for text only or `aliases=False` to suppress selected aliases.

```python
from varcha import Radix, Symbol, Syntax, Target, TokenRole, decode

i = decode(Target.X86, bytes.fromhex("488b052d120000"), 4096)
view = i.render(Syntax.GAS, radix=Radix.HEX, uppercase_mnemonics=True,
                uppercase_registers=True, symbols={8756: Symbol("πVar", -12)})
assert view.text == "MOVQ πVar-0xc(%RIP), %RAX"
assert [(t.text, t.operand) for t in view.tokens if t.role == TokenRole.REGISTER] == [
    ("%RIP", 1), ("%RAX", 0)]
```

`X86FormatOptions(syntax, **changes)` mirrors Rust [`x86::FormatOptions`](../../backends/x86/FORMAT.md#options); pass it to `Instruction.format_with(options)`, `Instruction.render(x86=options)`, or `X86Inst.format(options, data)`.

## Assembly, layout, and relocation

`Assembler`, `X86Assembler`, `ArmAssembler` (A64/A32/T32/M-profile), `MipsAssembler`, `PowerAssembler`, `EvmAssembler`, `LuaAssembler`, `CPythonAssembler`, `WasmAssembler`, `CilAssembler`, and `RiscvAssembler` share labels, `data`, `align`, `emit`, `reference`, `exact`, and `reference_exact`. Use `relocate([CodeBlock(profile, data, ip, base)])` for one-call relocation, `Assembly.map_offset` / `map_stream_offset` to translate boundaries, and `BranchPolicy` (`WIDEN` default, `EXACT`, `DIRECT`, `INDIRECT`, `RELAX*`, `A64_{VENEER,BTI}_{IP0,IP1}`). VM layouts require one shared profile across all blocks.

```python
from varcha import CodeBlock, Profile, Target, relocate

p = Profile.default(Target.X86)
moved = relocate([CodeBlock(p, bytes.fromhex("90eb00c3"), 0x1000, 0x2000)])
assert moved.data.hex() == "90eb00c3" and moved.mappings[1].source_ip == 0x1001
```

## x86 guide

- **Scalar & absolute references:** `x86_select(name, *ops, flags=...)` (`X86Modifiers` incl. `NF`, `EVEX`, `FULL_IMMEDIATE`, `HINT_*`, `NOTRACK`, `BND`, `BRANCH{16,32,64}`, `NEAR`, segments), `x86_select_query`, `x86_mnemonics()`, `x86_{gpr,high8,st,mm,tmm,cr,dr,tr,bnd,segment,xmm,ymm,zmm,opmask,bsr0}`, `x86_register_info`, `X86Assembler.emit_reference`, `Instruction.{x86_address_operand,x86_set_address,x86_address_span}`, `x86_{shorten,promote,set_relative_ip_width}`.
- **Historical & processors:** `x86-16-early` (`extensions_2`), Cyrix/SMM (`extensions_1`), `x86_processors(mode)`, `x86_generation_models(mode)`, `x86_generations()`, `Instruction.{x86_diagnostics,x86_generation,x86_cpuid,x86_op_info,x86_audit,x86_mxcsr,x87_state,x87_condition,x86_traits,x86_operation,x86_string_info,x86_legacy38_implicit,x86_encode_fields}`, `x86_forms(profile)` (cached), `x86_select_knc`.

### Select x86 vector encodings

```python
from varcha import EvexOptions, VectorOptions, X86Assembler, x86_select_vector, x86_ymm

args = tuple(x86_ymm(n) for n in (2, 3, 4))
add = x86_select_vector("vaddps", *args)
assert add.encode().hex() == "c5e458d4" and VectorOptions.of(add).bits == 256
asm = X86Assembler()
asm.vector("vaddps", *args, options=VectorOptions(evex=EvexOptions(mask=2, zeroing=True)))
asm.ret()
assert asm.assemble().data.hex() == "62f164aa58d4c3"
```

Use `x86_vector_candidates(name)` to list shapes before filtering; see [VECTOR-SELECT.md](../../backends/x86/VECTOR-SELECT.md).

### AVX10 and ACE forms

```python
from varcha import EvexOptions, EvexRounding, x86_vector_forms, x86_vector_info, x86_xmm

compare, = x86_vector_forms("vcomxsh", 128)
item = compare.build(x86_xmm(2), x86_xmm(3), options=EvexOptions(rounding=EvexRounding.SAE))
assert item.encode() == bytes.fromhex("62f57e182fd3")
assert x86_vector_info(item).form.avx10_version == 2
```

### x86 dependencies

Use `x86_usage(stack_bits=..., repeat_count=...)`, `x86_masked_memory_use(mask, ...)` (Knights Corner keywords: `stream_origin`, `permute_indices`, `remaining_mask`), `x86_bit_string_use(index)`, `effective_address`/`virtual_address`, and processor flag queries `x86_details`, `x86_observe`, `x86_double_shift_overflow`:

```python
import varcha as v

i = v.decode(v.Target.X86, bytes.fromhex("62 f2 fd 0b 90 54 a1 01"))
m, bits, active = i.x86_masked_memory_use(0b110)
assert (bits, m.vsib_bits, active) == (64, 32, 0b10)
values = {v.x86_gpr(1, 64).value: 0x100, (v.x86_xmm(4).value, 1, 32): 0xfffffffe, m.segment: 0}
assert m.virtual_address(values, 1) == 0x100
```

See [USAGE.md](../../backends/x86/USAGE.md), [FLAGS.md](../../backends/x86/FLAGS.md), and [BITSTRINGS.md](../../backends/x86/BITSTRINGS.md).

## Arm guide (A64, A32, T32, Thumb-16)

- **Selection & Arm32/Thumb:** `arm_select(name, *ops, condition=..., addressing=...)` (`ArmAddressing.{pre_index,post_index,index}`), `arm_select_arranged(..., arrangement=ArmArrangement...)`, `arm_scalable_forms`, `ArmAssembler` (`literal`, `arranged`, `branch32`, `thumb16`, `thumb16_branch`, `adr32`), `arm_{integer,branch64,crypto,load,ordered,atomic,fpatomic,rcw,mte,mops,pauth,system64,system_operations,hint,amx,mixed,sve_*,sme_*}`.
- **FP, SIMD, audit, streaming:** `arm_fp_{register,identify,constant,assemble}`, `Instruction.{arm_fp_info,arm_fp_status,arm_fp_controls,arm_fp_bf16,arm_fp_complex,arm_fp_arithmetic,arm_fp_conversion,arm_saturation,arm_vector_effects,arm_audit,arm_streaming,arm_condition,arm_load_address}` (`ArmStreaming.REQUIRES_FA64_OR_FPRCVT = 3`).
- **Branch veneers:** `BranchPolicy.A64_{VENEER,BTI}_{IP0,IP1}` with `a64_veneer_info(call, ip, expansion)`.

### A64 SIMD arithmetic, transfers and crypto

```python
from varcha import ArmFpView as F, Memory, Operand, Profile, Target, arm_crypto_make, arm_simd_make

base = Profile.named(Target.ARM, "a64")
add = arm_simd_make(base, 0x4ea08400, F.V4S.reg(0), F.V4S.reg(1), F.V4S.reg(2))
assert add.encode() == bytes.fromhex("2084a24e") and add.arm_vector_effects().vector_read == 6

address = Operand.mem(Memory(base=35, displacement=32, width=256))
load = arm_simd_make(base, 0x4cc0a000, F.V16B.reg(31), Operand.imm(2), address)
assert load.format() == "ld1 {v31.16b, v0.16b}, [x3], #32"

crc = arm_crypto_make(Profile.named(Target.ARM, "a64-crypto"), 0x1ac04800,
                      Operand.reg(0), Operand.reg(1), Operand.reg(2))
assert crc.format() == "crc32w w0, w1, w2"
```

### A64 page associations

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64")
items = (v.decode(p, bytes.fromhex("03000090"), 0),
         v.decode(p, bytes.fromhex("640040f9"), 4))
datum = v.Label("datum")
image = v.assemble([v.Block(0xffc, items)], symbols={datum: 0xff8},
                   pairs=[v.PagePair(0, datum, 32)])
assert image.data.hex() == "030000b0640c40f9"
assert image.mappings[1].group_index == 1
```

### A64 unprivileged transfers

```python
import varcha as v

p = v.Profile(v.Target.ARM, 64, extensions=v.profile_extensions(v.Target.ARM)["lsui"])
code = v.arm_lsui_select(v.ArmAtomicOperation.ADD, v.ArmAtomicOrder.RELEASE, 32)
i = v.arm_lsui_make(p, code, v.Operand.reg(2), v.Operand.reg(31),
                    v.Operand.mem(v.Memory(base=64, width=32)))
assert i.format() == "sttaddl w2, [sp]" and i.arm_lsui_info().gpr_written == 0
```

### A64 scalar effects

```python
from varcha import Target, arm_condition_holds, decode

item = decode(Target.ARM, bytes.fromhex("2000829a"))  # csel x0, x1, x2, eq
assert item.arm_scalar64_info().x_read == 0b110 and arm_condition_holds(0, 4)
assert item.arm_scalar64_info(nzcv=4).x_read == 0b010
assert item.arm_scalar64_info(nzcv=0).x_read == 0b100
```

### SVE MOVPRFX pairs

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64-sve")
add = v.decode(p, bytes.fromhex("040d8004"), ip=0x104)
pair = v.arm_movprfx_prepend(v.ArmMovprfxKind(32, v.ArmSvePolicy.ZERO, 3), 7, add)
assert v.arm_movprfx_encode_pair(*pair) == bytes.fromhex("e42c9004 040d8004")
assert v.arm_movprfx_query(pair[0], add.with_operand(3, v.arm_z(4))).verdict == v.ArmMovprfxVerdict.REJECTED
```

### AArch64 compiler and vendor profiles

```python
from varcha import Profile, Target, decode

cpu = Profile.named(Target.ARM, "apple-m1-llvm")
vendor = Profile.named(Target.ARM, "apple-m1-max")
combined = Profile(cpu.target, cpu.mode, cpu.options | vendor.options, cpu.extensions)
assert decode(cpu, bytes.fromhex("2000c1da")).available
assert not decode(cpu, bytes.fromhex("20122000")).available
assert decode(combined, bytes.fromhex("20122000")).available
```

## MIPS, Power, RISC-V, and VM guides (ABI 10)

### MIPS16e, delay slots and stack frames

`MipsInst`, `MipsAssembler`, `Decoder.decode_mips()`, `Decoder.decode_mips_state()`, `mips_decode_state` (threads delay-slot `State`), `mips_select`, `mips_standard_make`, `mips_micro_{make,multiple}`, `mips16_forms()`, `mips16_{make,branch,jump,register_jump,stack,with_slot}`, and `mips16e2_forms()`. See [backends/mips/README.md](../../backends/mips/README.md).

### Power fixed-point arithmetic

`PowerInst`, `PowerAssembler`, `Decoder.decode_power()`, `power_select`, `power_alu_{examples,select,make}` (`alu_info`), `power_{classic,extended}_{examples,select,make}`, `power_vle_{make,branch}` (`vle_context`), `power_{atomic,move_acc,ger}`, and `{branch,extended,atomic,mma}_info`. See [backends/power/INVENTORY.md](../../backends/power/INVENTORY.md).

### RISC-V

`RiscvInst`, `RiscvAssembler`, `Decoder.decode_riscv()`, `riscv_select`, `riscv_{auipc_addi,auipc_jalr,reg_name,csr_name,effects}`. See [backends/riscv/README.md](../../backends/riscv/README.md).

### Assemble EVM labels and values

`EvmInst`, `EvmAssembler`, `Decoder.decode_evm()`, `evm_{opcode,make,select,dependency,declare_jump,push,value,is_jumpdest,build_jumpdests,validate_jumps,analyze_stack,parse_eof,validate_eof}`. See [backends/evm/README.md](../../backends/evm/README.md).

### Inspect and edit a LuaJIT dump

PUC Lua (`5.1–5.4`): `LuaInst`, `LuaProto`, `LuaAssembler`, `lua_{read,capture_at,arithmetic,for_loop,word_lines,splice,splice_with_debug,rewrite_with_debug,select,verify}`. LuaJIT v2: `JitProto`, `jit_{read,patch,recover_snapshot,snapshot_for,for_loop,debug_locals,splice,splice_with_debug,rewrite_with_debug,verify}`. See [backends/lua/README.md](../../backends/lua/README.md).

### Inspect and remap CPython code-object metadata

`CpythonInst`, `CPythonAssembler`, `PythonCode`, `PythonCodeObject`, `python_{opcode_info,monitoring_event,resolve_monitoring,make,operand_spec,select,canonical,compiler_window,compare,load_attr,stack_io,deoptimize,deoptimize_stream,read,remap,splice,pyc_header,pyc_codes,analyze_stack}`. See [backends/cpython/README.md](../../backends/cpython/README.md).

### WebAssembly

`WasmInst`, `WasmAssembler`, `Decoder.decode_wasm()`, `wasm_{from_encoding,operators,select,depths,br_table,with_depths,with_labels,remap,read,check_body,validate,replace,gc,gc_immediate_of,gc_make,ref_eq,catches,exception,try_table}` plus SIMD/atomic/exception helpers. See [backends/wasm/README.md](../../backends/wasm/README.md).

### Inspect a CIL stack

`CilInst`, `CilAssembler`, `CilPeImage`, `CilMethod`, `CilMethodInfo`, `Decoder.decode_cil()`, `Instruction.cil_pack()`, `cil_{mono_operator,simple,constant,variable,branch,token,raw_prefix,switch,operators,select,parse_local_signature}`, `CilMethod.analyze_stack(..., locals=...)`, and `CilPeImage.verify_method(..., strict=...)`. See [backends/cil/README.md](../../backends/cil/README.md).

Across all 10 targets, packed records share `Cls.pack(inst)`, `Instruction.pack()` / `Instruction.<target>_pack()`, and `Decoder.decode_records(limit)`; the 9 targets whose `format()` needs no profile argument (all except `ArmInst`) also implement `str(rec)`.

## Build and test offline

Build the release library first (`CARGO_INCREMENTAL=0`), then package and test the wheel (Python 3.11+ required for `tomllib`):

```sh
python bindings/python/build_wheel.py
python -m pip install --no-index --no-deps --find-links dist varcha
python -I -m unittest discover -s bindings/python/tests -v
```

Use `VARCHA_LIBRARY` to override the bundled shared library path. `build_wheel.py` accepts `--library PATH` and `--out DIRECTORY`. Iteration makes one native call per instruction, while `batch`, `scan`, and `scan_x86_fields` make one native call per group (see [benchmarks/README.md](../../benchmarks/README.md#python-stream-apis)).
