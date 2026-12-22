# Varcha for Python

Use `Target.X86` for x86 in 16-, 32- or 64-bit mode, `Target.ARM` for A64, A32 and T32 (including Thumb-16 and Armv8.1-M MVE/Mainline), `Target.MIPS` for standard/microMIPS/MIPS16e/MIPS16e2, `Target.POWER` for classic/POWER10/VLE, `Target.EVM`, `Target.LUA`, `Target.CPYTHON`, `Target.WASM`, `Target.CIL` for ECMA-335 and Mono `F0`, or `Target.RISCV` for RV32/RV64 (ABI IDs `1..=10`). A wheel includes the same native engine as the C and C++ packages. Python 3.10 or later with ctypes can use the installed package without Cargo, external Python packages or a separate native installation.

This preview uses [ABI 10](../README.md) (`634` functions, `244` records, `1,799` fields, `100` presets across all 10 active targets `1..=10`). Reinstall the matching wheel and update any `VARCHA_LIBRARY` override when upgrading from ABI 1–9. On first native use the loader verifies the ABI number, all required exports, and the instruction size before exchanging records. `abi_version()` reports the loaded version. ABI 9 added `EvmInst`/`EvmAssembler`/`evm_*`, `LuaInst`/`LuaProto`/`LuaAssembler`/`lua_*` and `JitProto`/`jit_*`, `CpythonInst`/`CPythonAssembler`/`PythonCode`/`PythonCodeObject`/`python_analyze_stack`/`python_*`, `WasmInst`/`WasmAssembler`/`wasm_*`, `RiscvInst`/`RiscvAssembler`/`riscv_*`, and `Decoder.decode_{evm,lua,cpython,wasm,riscv}()`. ABI 10 added `MipsInst`/`MipsAssembler`/`Decoder.decode_mips()`/`Decoder.decode_mips_state()`/`mips_decode_state`/`mips_*` and `PowerInst`/`PowerAssembler`/`Decoder.decode_power()`/`power_*`. Earlier ABI 8 additions remain available, including `CilPeImage`/`CilMethodInfo`, `CilPeImage.verify_method(..., strict=...)`, `cil_parse_local_signature`, `CilMethod.analyze_stack(..., locals=...)`, `CilAssembler`, `CilInst`, `Decoder.decode_cil()`, `Instruction.cil_pack()`, `Instruction.exact()` on `Target.CIL`, and `ArmInst`/`Decoder.decode_arm()` across A64, A32, T32 and Thumb-16 (`ArmInst.len` reports `2` or `4`).

A library from an earlier ABI build may lack functions added later. The loader raises `ImportError` with the library path and the missing names. An explicit `VARCHA_LIBRARY` override takes precedence over the bundled library. If it fails, update it or unset it to use the wheel's library. Keep the native library and Python package from the same build.

The [isolated wheel check](../../tools/check_wheel.py) runs the binding suite and stream comparisons under a second interpreter, including the embeddable Windows distribution. From the repository root, run `python -I -B tools/check_wheel.py dist/varcha-0.2.0-py3-none-win_amd64.whl --python path/to/python.exe`.

Feature discovery returns one dictionary per target and word. Keep the word together with each mask, as bit zero can name different features in different words. Discovery raises `ValueError` on duplicate names, repeated masks within one word or incompatible profile rows from a native library. Use a matching wheel and library if this occurs.

## Inspect and edit a stream

Call `profile.validate()` to check a modified `Profile`. It returns `None` for a valid configuration and raises `VarchaError` on failure. `Decoder` validates the profile during construction even when the input is empty. A valid profile can still recognize instructions that it cannot execute. Check `instruction.available` separately.

```python
from varcha import Decoder, Operand, Target

decoder = Decoder(Target.X86, bytes.fromhex("b8 05 00 00 00 90"), ip=0x100)
move = next(decoder)
assert move.ip == 0x100
assert move.format() == "mov eax, 5"
assert next(decoder).ip == 0x105

edited = move.with_operand(1, Operand.imm(256))
assert edited.encode() == bytes.fromhex("b8 00 01 00 00")
assert move.replay() == bytes.fromhex("b8 05 00 00 00")
```

## Stream diagnostics

`Decoder.diagnose()` checks the next read without consuming bytes or restarting an iterator. It returns `None` on success or final EOF. On failure, `Diagnostic.cursor` retains the input position and IP. `evidence` holds a bounded copy of the relevant bytes. Its length never implies a safe recovery distance. For a detached chunk, `diagnose(profile, suffix, cursor, final_input=False)` takes the same inputs as `step`.

`VarchaError` from a failed stream read exposes `offset` and `ip` without an extra probe. After a partial batch, the exception also retains the committed results in `partial`. Supply only new bytes to `feed`.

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
    assert stream.decode().ip == 0x101
    assert stream.diagnose() is None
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

`symbols` maps exact addresses to nonempty strings or `Symbol(name, addend)`. Labels are inserted literally at recognized targets. Integer constants retain their numeric spelling. Use `tokens=False` for text only. `aliases=False` suppresses selected A64 aliases.

## x86 listing options

`X86FormatOptions(syntax, **changes)` holds every field of the Rust [`x86::FormatOptions`](../../backends/x86/FORMAT.md#options) under the same names, starting from the defaults of a syntax. `Instruction.format_with(options)` lists an x86 instruction with them. `X86Inst.format(options_or_syntax, data)` lists a packed record without expanding it. Pass the original bytes as `data`, as for `expand`.

```python
from varcha import Decoder, Syntax, Target, X86FormatOptions, X86NumberBase

code = bytes.fromhex("4883ec28")
options = X86FormatOptions(Syntax.INTEL, uppercase_mnemonics=True,
                           number_base=X86NumberBase.DECIMAL)
record = Decoder(Target.X86, code).decode_x86()[0]
assert record.format(options, code) == "SUB rsp, 40"
```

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

### Inspect x86 byte spans

`Decoder.scan_x86_fields(limit=256)` returns immutable `X86FieldSummary` entries with the usual summary fields, modifiers and physical offsets. Each row is independent of the decoder, source and native library. It has no operands or flags. The scan commits the same prefix on failure as `scan`. An ARM64 decoder raises `VarchaError` with `Status.UNSUPPORTED` even at limit zero.

```python
from varcha import Decoder, Target

data = bytes.fromhex("90 62 f1 7d 48 70 40 fe e4")
nop, shuffle = Decoder(Target.X86, data).scan_x86_fields()
assert nop.displacement is None
assert shuffle.opcode == (4, 1)
assert shuffle.modrm == 5 and shuffle.sib is None
assert shuffle.displacement == (6, 1)
assert shuffle.immediate == (7, 1)
offset, length = shuffle.displacement
start = shuffle.position + offset
assert data[start:start + length] == b"\xfe"
```

Each span is an `(offset, length)` pair in bytes from the instruction start. The compressed EVEX displacement above uses one byte, `fe`. Its signed value −2 scales by 64 to give the memory displacement −128. Use `decode` or `batch` for the interpreted value. The separate `immediate2` span covers the second immediate of forms such as ENTER.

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

For [opcode-qualified forms](../../backends/x86/SCALAR-SELECT.md#opcode-qualified-selectors), `x86_select("reservednop_0f1f", x86_gpr(0, 32), x86_gpr(3, 32))` builds `0F 1F D8` under the default profile. The `x86_reserved_nop` helper still requires `force-reserved-nop`. Select a Cyrix encoding such as `undoc_d9d7` with the `cyrix-fpu` feature in a legacy profile. Bare `reservednop` and `undoc` names remain ambiguous.

For [alternate shift encodings](../../backends/x86/SCALAR-SELECT.md#alternate-immediate-and-shift-encodings), `x86_select("sal_r6", x86_gpr(0, 32), 1, flags=X86Modifiers.FULL_IMMEDIATE)` emits `C1 F0 01`. Add `X86Modifiers.EVEX` to request the APX EVEX encoding of any operation that has one, like the `{evex}` pseudo prefix. Operations without an EVEX form raise `Status.OPERAND`. Use `test_r1` to select the alternate TEST immediate and `add_82` or the corresponding ALU name in legacy mode for a byte immediate.

Select x87 registers with `x86_st(0)` through `x86_st(7)`, relative to TOP. The [scalar selector](../../backends/x86/SCALAR-SELECT.md) accepts x87 operations and one segment override on an explicit memory operand. Use a memory width in bits to choose a format.

```python
from varcha import Memory, X86Modifiers, X87C1Source, X87Condition, x86_gpr, x86_select, x86_st

source = Memory(base=x86_gpr(0).value, width=80)
load = x86_select("fld", source, flags=X86Modifiers.FS)
assert load.encode() == bytes.fromhex("64 db 28")
assert x86_select("fsubp", x86_st(3)).encode() == bytes.fromhex("de eb")
fsw = x86_select("fprem1").x87_condition()
assert fsw.c1 == X87C1Source.QUOTIENT
assert fsw.if_complete == X87Condition.C0 | X87Condition.C3 | X87Condition.C1
```

`Instruction.x87_condition()` returns the [status-word masks](../../backends/x86/INSTRUCTION-INFO.md#x87-status-word-conditions) or `None` for unrelated and unclassified operations. `if_complete` selects the results usable only when the output C2 is clear. `written` includes variable outputs that can depend on rounding or a stack fault. Fixed clears are listed in `cleared`.

For a historical opcode map, add the relevant bit from `profile_extensions_1` before reading the stream. In the Cyrix SMM dialect the first two bytes below form a complete instruction. The generic profile uses the same bytes to enter the three-byte opcode map.

```python
from dataclasses import replace
from varcha import Profile, Target, decode, profile_extensions_1, x86_select

p = Profile.named(Target.X86, "x86-32")
bits = profile_extensions_1(Target.X86)
p = replace(p, extensions_1=p.extensions_1 | bits["cyrix-smm"])
i = decode(p, bytes.fromhex("0f3890"))
assert i.replay() == bytes.fromhex("0f38")
assert x86_select("smint", profile=p).encode() == i.replay()
```

The [Knights Corner API](../../backends/x86/KNC.md) has its own form catalog for the `x86-knc` preset. For ordinary x86, check `i.available` and `i.x86_diagnostics()` before attempting an edit. Structural records can preserve an entire rejected encoding.

Use `x86_segment(index)` with indices 0 through 5 for ES, CS, SS, DS, FS and GS. `Instruction.x86_details().immediate2` is the second immediate span of ENTER. `Instruction.x86_string_info(count, rflags=0)` reports the signed index step and iteration bounds. Bounds are unknown for F2 on a non-comparison. `X86Modifiers.REP`, `REPNE` and `ADDRESS_OVERRIDE` select string prefixes. `BND`, `HINT_TAKEN`, `HINT_NOT_TAKEN` and `NOTRACK` select supported branch prefixes. `BRANCH16`, `BRANCH32` and `BRANCH64` select the control transfer width independently of `NEAR`. Use `OPERAND_OVERRIDE` on memory descriptor operations. See [the selection rules](../../backends/x86/SCALAR-SELECT.md#branch-and-address-controls).

`Profile(target, mode, options=0, extensions=0, extensions_1=0, extensions_2=0)` has four
independent unsigned 64-bit masks. Discover each with `profile_options(target)`,
`profile_extensions(target)`, `profile_extensions_1(target)` and `profile_extensions_2(target)`.
Each dictionary supplies bits for its own word. A custom profile may leave
new extension words at zero even if a named preset enables additional features.
Use `dataclasses.replace` to retain the other words when editing one mask.
Values outside the unsigned range raise `OverflowError` on native conversion.
Unknown bits in any extension word produce `VarchaError(Status.PROFILE)`.

```python
from dataclasses import replace
from varcha import Profile, Target, decode, profile_extensions, profile_extensions_1

ace2 = profile_extensions(Target.X86)["padlock-ace2"]
lkgs = profile_extensions_1(Target.X86)["lkgs"]
p = replace(Profile.default(Target.X86), extensions=ace2, extensions_1=lkgs)
ctr = decode(p, bytes.fromhex("f3 0f a7 d8"))
assert ctr.available and ctr.x86_padlock_info().extensions == 1 << 16
```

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

## x86 CPUID

`Instruction.x86_cpuid()` returns the possible feature combinations for a classified instruction, including an unavailable one. Each inner tuple contains tests that must all pass. For example, an EVEX.256 VADDPS can satisfy the AVX512F and AVX512VL tests together, or the AVX10 enable and minimum-version tests together. Use `test.matches(raw)` with the requested register from a saved CPUID snapshot. For prefetch operations, pass `vendor="AMD"` or `vendor="Intel"` to `x86_cpuid` to distinguish their enumeration rules. A result of `None` from the instruction query means the form lacks a classification. See [scalar](../../backends/x86/CPUID-SCALAR.md), [legacy and vendor-specific](../../backends/x86/CPUID-LEGACY.md), [APX](../../backends/x86/APX-CENSUS.md#cpuid-requirements) and [vector](../../backends/x86/CPUID-VECTOR.md) coverage.

## x86 per-form metadata

`x86_op_info(profile, code)` and `Instruction.x86_op_info()` return a frozen `X86OpInfo` in the style of iced's `OpCodeInfo`. The instruction query also reflects a 67h prefix, a short branch's target width and a memory operand. `op_code_string()`, `instruction_string()` and `cpuid()` derive the notation and CPUID groups on request. `x86_forms(profile)` lists every form ID of a profile. The first call per profile takes about a second and later calls return the cached tuple. See [the metadata guide](../../backends/x86/OPINFO.md) for the derivation.

```python
import varcha as v

p = v.Profile.default(v.Target.X86)
info = v.decode(p, bytes.fromhex("62f27d4850c1")).x86_op_info()
assert info.op_code_string() == "EVEX.512.66.0F38.W0 50 /r"
assert info.encoding is v.X86Encoding.EVEX and info.l is v.X86VectorLength.L512
assert info.flags & v.X86OpFlags.BROADCAST and info.broadcast_bits == 32
assert info.operands[2].kind is v.X86OperandKind.REGISTER_OR_MEMORY
assert info.code in v.x86_forms(p)
sample = v.x86_representative(p, info.code, v.X86OperandShape.MEMORY)
```

## Rebuild x86 records and query their effects

`x86_select_query(i)` returns the `x86_select` name and `X86Modifiers` that rebuild a decoded scalar instruction, or `None` for SIMD and Knights Corner forms. `x86_select_knc` selects a Knights Corner form by name. `Instruction.x86_audit()` names the query that reports each effect category, `x86_mxcsr()` and `x87_state()` give MXCSR and x87 control, tag and status uses, `x86_traits()` gives far pointers, loaded segments, condition codes and widths, and `x86_operation(family)` runs one operation classifier. `x86_encode_fields(ip)` encodes and describes the new byte spans.

```python
from varcha import (Profile, Target, X86EffectSource, X86OperationFamily, decode, x86_select,
                    x86_select_query)

p = Profile.default(Target.X86)
lock = decode(p, bytes.fromhex("f0480fb10b"))
name, flags = x86_select_query(lock)
assert x86_select(name, *lock.operands, flags=flags).encode() == lock.bytes
addps = decode(p, bytes.fromhex("0f58c1"))
assert addps.x86_audit().mxcsr.source is X86EffectSource.MXCSR and addps.x86_mxcsr().daz
assert decode(p, bytes.fromhex("7400")).x86_traits().condition_reads == 0x40
assert decode(p, bytes.fromhex("0f30")).x86_operation(X86OperationFamily.SYSTEM) == "wrmsr"
wire, fields = decode(p, bytes.fromhex("488b0510000000")).x86_encode_fields(0x1000)
assert wire.hex() == "488b0510f0ffff" and fields.displacement == (3, 4)
```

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

## A64 scalar floating point

Use `ArmFpView.H`, `S` or `D` for typed scalar operands. `arm_select` and `ArmAssembler.instruction` accept the same mnemonic, register views and immediate operands as `arm_fp_assemble`. For FCSEL and FCCMP/E pass `condition` separately. `arm_fp_info` reports data dependencies for an optional incoming NZCV nibble, with N in bit 3 and V in bit 0.

```python
from varcha import ArmFpView as F, Operand, Profile, Target, arm_fp_assemble, arm_select

p = Profile.named(Target.ARM, "a64")
move = arm_select("fmov", F.D.reg(31), F.D.constant(0.125), profile=p)
assert move.encode().hex() == "1f10681e"

compare = arm_fp_assemble(p, "fccmp", F.D.reg(1), F.D.reg(2), Operand.imm(10), condition=0)
assert compare.arm_fp_info().condition_passed is None
assert compare.arm_fp_info(nzcv=4).registers.vector_read == 0b110
failed = compare.arm_fp_info(nzcv=0)
assert failed.condition_passed is False and failed.registers.vector_read == 0
assert (failed.effects.set, failed.effects.cleared) == (10, 5)

from varcha import ArmFpcrRead, ArmFpsr
assert compare.arm_fp_status().fpcr_read == ArmFpcrRead.CONDITIONAL
assert compare.arm_fp_status(4).fpsr_may_set == ArmFpsr.IOC | ArmFpsr.IDC
assert not compare.arm_fp_status(0).fpsr_may_set
```

The [status query](../../backends/arm/SCALAR-FP.md#fpcr-and-cumulative-status) preserves nominal behavior on disabled forms and reports `available=False`. The FPSR mask bounds possible cumulative updates. Use `merge_operand` as an extra upper-lane input only when Arm's `IsMerging` holds.

`arm_fp_constant(view, value)` and `view.constant(value)` require exact FMOV values. Use `Operand.imm(0)` for FCMP/E against zero. For a transfer to or from `Vn.D[1]`, supply `F.V2D.reg(n)` and a trailing `Operand.imm(1)`. General-purpose IDs 0 through 31 name W0 through WZR and 32 through 63 name X0 through XZR. The query preserves inactive decoded forms and checks edits before reporting effects.

With a matching wheel installed, LLVM MC 21.1.0 on PATH and AARCHMRS 2026-03_rel build 751 available, run `python tools/check_arm_fp.py /path/to/Instructions.json` from the source root. The [comparison](../../tools/check_arm_fp.py) checks 3,090 corroborated words in 266 records and rejects 96 invalid fixed-point scale combinations. It also checks disabled profiles and 1,728 known-NZCV cases.

## A64 SIMD arithmetic, transfers and crypto

Use `arm_simd_make` with a canonical form ID and typed operands. The ID is the instruction's `code` field, with the register and immediate fields removed. Use `arm_crypto_make` for standard vector crypto or GPR checksums. Both return instructions with an empty source span. Use `encode()` to emit them.

```python
from varcha import ArmFpView as F, Memory, Operand, Profile, Target, arm_crypto_make, arm_simd_make

base = Profile.named(Target.ARM, "a64")
add = arm_simd_make(base, 0x4ea08400, F.V4S.reg(0), F.V4S.reg(1), F.V4S.reg(2))
assert add.encode() == bytes.fromhex("2084a24e")
assert add.arm_vector_effects().vector_read == 6

address = Operand.mem(Memory(base=35, displacement=32, width=256))
load = arm_simd_make(base, 0x4cc0a000, F.V16B.reg(31), Operand.imm(2), address)
assert load.format() == "ld1 {v31.16b, v0.16b}, [x3], #32"
assert load.arm_vector_effects().vector_written == 0x80000001

crypto = Profile.named(Target.ARM, "a64-crypto")
crc = arm_crypto_make(crypto, 0x1ac04800, Operand.reg(0), Operand.reg(1), Operand.reg(2))
assert crc.format() == "crc32w w0, w1, w2"
```

For register lists, give the first register followed by the count. The memory width for a structure covers the entire transfer in bits. A literal load uses `Memory(base=66, width=128, target=address)` for a Q destination, where 66 is PC and the target is absolute. The [Arm guide](../../backends/arm/README.md#a64-simd-builders-in-the-sdks) covers ignored copy bits and the audit scope.

## A64 scalar and fixed-width FP controls

`arm_fp_controls(nzcv=None)` reports [shared FPCR, FPMR and FPSR information](../../backends/arm/FP-CONTROLS.md) for scalar and fixed-width floating-point forms. Unrelated instructions return `None`. `fpsr_may_set` is `None` when the exception mask is unknown and zero when no cumulative exceptions are possible. Check `available` before assuming execution.

```python
from varcha import ArmFpmr, ArmFpsr, Profile, Target, decode

p = Profile.named(Target.ARM, "a64")
i = decode(p, bytes.fromhex("2078e12e"))  # BF2CVTL V0.8H, V1.8B
c = i.arm_fp_controls()
assert c.fpmr_read == (ArmFpmr.F8S2 | ArmFpmr.LSCALE2)
assert c.fpsr_may_set == ArmFpsr.IOC
assert not c.available  # The base profile lacks FP8.
```

## A64 SIMD BF16 and complex arithmetic

`arm_fp_bf16()` and `arm_fp_complex()` report [per-result dependencies](../../backends/arm/FP-PRODUCTS.md) for BF16 products and complex arithmetic. Unrelated instructions return `None`. The `inputs` tuple has one entry for each active result with masks of the source lanes in `vd`, `vn` and `vm`. In this example, the first real component consumes the imaginary component of the first Vn pair and the imaginary component of the second Vm pair.

```python
from varcha import ArmFpLaneInputs, Profile, Target, decode

p = Profile.named(Target.ARM, "a64")
i = decode(p, bytes.fromhex("2078826f"))  # FCMLA V0.4S, V1.4S, V2.S[1], #270
s = i.arm_fp_complex()
assert (s.rotation, s.indexed_lane) == (270, 1)
assert s.inputs[0] == ArmFpLaneInputs(vd=1, vn=2, vm=8)
assert not s.status.available  # The base profile lacks FCMA.
```

## A64 SIMD FP arithmetic

`arm_fp_arithmetic()` returns `ArmFpArithmetic` for fixed-width SIMD FP arithmetic, comparisons, reductions and estimates or `None` for unrelated instructions. `status.fpsr_may_set` reports possible cumulative exceptions. Check `status.available` before assuming execution. The [arithmetic guide](../../backends/arm/FP-ARITHMETIC.md) describes the lane layouts and conditional merges.

```python
from varcha import ArmFpView, Profile, Target, arm_simd_make

p = Profile.named(Target.ARM, "a64")
s = ArmFpView.S
compare = arm_simd_make(p, 0x5e20e400, s.reg(0), s.reg(1), s.reg(2))
effects = compare.arm_fp_arithmetic()
assert effects.status.available
assert effects.registers.vector_read == 6
assert effects.status.merge_operand == 2
```

## A64 SIMD FP conversions

`arm_fp_conversion()` returns `ArmFpConversion` for fixed-width FP conversions, rounding and widening products or `None` for unrelated instructions. `arm_fp_conversion_make` accepts a canonical form ID and typed operands. The [Arm guide](../../backends/arm/FP-CONVERSION.md) explains lane ranges, possible cumulative exceptions and upper-lane merges. Check `status.available` before assuming execution.

```python
from varcha import ArmFpView, ArmFpRounding, Profile, Target, arm_fp_conversion_make

a64 = Profile.named(Target.ARM, "a64")
i = arm_fp_conversion_make(a64, 0x7e616800, ArmFpView.S.reg(0), ArmFpView.D.reg(1))
s = i.arm_fp_conversion()
assert s.rounding == ArmFpRounding.ODD
assert s.registers.vector_read == 2
assert s.status.merge_operand == 0
```

## A64 integer saturation

`arm_saturation()` returns `ArmSaturation` for fixed-width saturation operations or `None` for unrelated instructions. `arm_saturation_make` takes a canonical form ID followed by typed operands. The [Arm guide](../../backends/arm/SATURATION.md) explains lane ranges and the sticky FPSR.QC bit. An unavailable instruction still has nominal metadata.

```python
from varcha import ArmFpView, ArmFpsr, Operand, Profile, Target, arm_saturation_make

a64 = Profile.named(Target.ARM, "a64")
narrow = arm_saturation_make(a64, 0x6f109400, ArmFpView.V8H.reg(0),
                             ArmFpView.V4S.reg(1), Operand.imm(16))
s = narrow.arm_saturation()
assert s.available and s.result_start == 4 and s.lanes == 4
assert not s.accumulator and not s.fpsr_may_set
edited = narrow.with_operand(2, Operand.imm(15))
assert edited.arm_saturation().fpsr_may_set == ArmFpsr.QC
```

## A64 mixed precision and packed lookups

Use `arm_mixed_forms()` for all 107 fixed IDs, `ArmMixedForm.from_code(code)` for a known ID or `select` with the destination and first source views. Use `Profile(Target.ARM, 64, form.options, extensions=form.extensions)` for the minimum A64 profile. For FDOT and FMLAL by element pass `indexed=True`. A table lookup takes a segment in its register fields.

```python
from varcha import (ArmFpView as F, ArmMixedForm, ArmMixedOperation as Op,
                    ArmMixedRegisters as R, Profile, Target, arm_fp_identify, decode)

form = ArmMixedForm.select(Op.LUTI4, F.V8H, F.V8H)
p = Profile(Target.ARM, 64, form.options)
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

## A64 scalar assembly

`arm_select` selects a checked instruction without source bytes. Supply `arm_w(n)` or `arm_x(n)` for a general register. Index 31 names WZR or XZR. The stack pointers have separate constructors `arm_wsp()` and `arm_sp()`. Integers are unsigned immediates. For [GPR MOV](../../backends/arm/TYPED.md#scalar-integer-aliases) use `Operand.signed` for negative constants. The value must fit the requested width and one instruction. CSET, CSETM, CINC, CINV and CNEG take a separate `condition=` from 0 through 13. Use `Operand.target(address)` for an absolute destination and set `ip=` to the instruction address for range checks.

Use [Advanced SIMD views](../../backends/arm/TYPED.md#fixed-width-simd) for vector operations and put lane numbers after the registers. MOVI and MVNI on V2S or V4S with shift 8 or 16 raise `Status.CONTEXT`. Select the exact form with `arm_simd_make`. Structure transfers use the total memory width in bits.

```python
from varcha import ArmFpView as F
from varcha import ArmAssembler, Memory, Operand, arm_select, arm_w, arm_x

d, n, m = (F.V4S.reg(i) for i in (1, 2, 3))
assert arm_select("fadd", d, n, m).encode().hex() == "41d4234e"
assert arm_select("mov", d, arm_w(2), 2).encode().hex() == "411c144e"
move = arm_select("mov", arm_w(1), Operand.signed(-1))
assert move.encode() == bytes.fromhex("01008012")
assert arm_select("mov", arm_w(1), 0xffffffff) == move
add = arm_select("add", arm_x(0), arm_x(1), 4096)
assert add.encode() == bytes.fromhex("20 04 40 91")
load = arm_select("ldr", arm_x(0), Memory(base=33, width=64, displacement=-8))
assert load.encode() == bytes.fromhex("20 80 5f f8")
jump = arm_select("b", Operand.target(0x1014), condition=1, ip=0x1000)
assert jump.encode() == bytes.fromhex("a1 00 00 54")

a = ArmAssembler()
done = a.label("done")
a.emit(add)
a.branch("cbz", done, arm_w(2))
a.instruction("cmp", arm_x(0), 0)
a.branch("b", done, condition=1)
a.instruction("nop")
a.bind(done)
a.instruction("ret")
image = a.assemble(0x1000)
assert image.address(done) == 0x1014
assert [f.target for f in image.fixups] == [0x1014, 0x1014]
```

Pass `profile=` to select a specific A64 configuration. The selector accepts the canonical operand lists from `arm_integer_forms()` and `arm_branch64_forms()`, plus NOP, implicit X30 for RET, CMP, and three-operand ADD, ADDS, SUB and SUBS. It chooses the immediate shift for arithmetic values such as 4096. Use the explicit extended form for register addition from SP. Give `condition=` separately for conditional compares, selects, B.cond and BC.cond. For example, `"b"` with `condition=1` requests B.NE. When shifted and extended forms both fit a tuple, `Status.CONTEXT` leaves the choice to the caller. Use the intended descriptor's `make` method.

Pass `Memory` or `Operand.mem(memory)` for loads, stores and prefetches. Use base 32 through 62 for X0 through X30 or 64 for SP. Width is the size of one element in bits. The displacement is in bytes. Set `scale=1` for an unshifted index, including W0 at `index=0`. Use `Operand.target(address)` for a literal load or literal prefetch.

`branch(name, label, *operands)` supplies the final target from a label. For instance, `a.branch("ldr", label, arm_x(0))` binds an LDR literal to data placed at `label`. A failed selection leaves the block unchanged. Native selection errors identify the next statement through `VarchaError.statement`. Layout resolves label addresses, imports and range checks when you call `assemble`. For multiple blocks pass snapshots from `a.block(base)` to `varcha.assemble`. The existing [veneer policies](#a64-branch-veneers) also apply to these blocks.

## A64 explicit addressing and effects coverage

`arm_select` never adds writeback. Pass `addressing=ArmAddressing.pre_index()`, `ArmAddressing.post_index()` or `ArmAddressing.index(ArmExtend.SXTW, shifted=True)` to choose a base-updating or extended-index transfer. `ArmAssembler.instruction` takes the same keyword. A request that matches two forms raises `VarchaError` with `Status.CONTEXT`.

`Instruction.arm_audit()` returns an `ArmEffectAudit` with one `ArmCoverage` per category, naming the `ArmEffectSource` query that reports it or the `ArmEffectGap` that leaves it unknown. See the [effects ledger](../../backends/arm/EFFECTS.md). `arm_sve_fp_controls()` and `arm_sme_fp_controls()` return `ArmFpControls` for scalable floating-point forms, and `arm_streaming()` classifies fixed-width SIMD&FP forms for Streaming SVE mode.

```python
from varcha import ArmAddressing, ArmEffectSource, ArmStreaming, Memory, Profile, Target, arm_select, arm_x, decode

p = Profile.default(Target.ARM)
pre = arm_select("ldr", arm_x(0), Memory(base=33, displacement=16, width=64), profile=p,
                 addressing=ArmAddressing.pre_index())
assert pre.format() == "ldr x0, [x1, #16]!"
fadd = decode(p, bytes.fromhex("00d4204e"))
assert fadd.arm_audit().fp_status.source is ArmEffectSource.FP_CONTROLS
assert fadd.arm_streaming() is ArmStreaming.REQUIRES_FA64
```

## A64 selection by element arrangement

A Z, P or ZA register carries no element size. `arm_select_arranged` selects an SVE or SME form by name, operands and an `ArmArrangement` of the suffixes that assembly writes. Build one with `ArmArrangement.uniform(bits)` or `ArmArrangement.elements(*bits)` and add a predicate qualifier, shift, register lists, ZA group, view, orientation or extend with the `with_*` methods. `Instruction.arm_arrangement()` recovers the arrangement of a form, `arm_scalable_forms(name)` lists form IDs, and `ArmAssembler.arranged` and `ArmAssembler.literal` add arranged forms and PC-relative literal loads to a block.

```python
from varcha import ArmArrangement, ArmAssembler, ArmSvePolicy, Operand, Profile, Target, arm_p, arm_select_arranged, arm_x, arm_z

sve = Profile.named(Target.ARM, "a64-sve")
add = arm_select_arranged("add", arm_z(0), arm_z(1), arm_z(2), arrangement=ArmArrangement.uniform(32), profile=sve)
assert add.format() == "add z0.s, z1.s, z2.s"
shape = ArmArrangement.elements(32).with_predicate(ArmSvePolicy.MERGE).with_shift(8)
mov = arm_select_arranged("cpy", arm_z(0), arm_p(1), Operand.signed(5), arrangement=shape, profile=sve)
assert mov.arm_arrangement().shift == 8
code = ArmAssembler(sve)
datum = code.label()
code.literal("ldr", arm_x(1), datum)
code.instruction("ret")
code.bind(datum)
code.data(bytes(8))
assert code.assemble(0x1000).data[:4] == bytes.fromhex("41000058")
```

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

## Relocate streams in one call

`relocate` decodes each `CodeBlock(profile, data, ip, base)` and lays its instructions out at the new base, as `assemble` does with decoded blocks. Page pairs count decoded instructions across all streams.

```python
from varcha import CodeBlock, Profile, Target, relocate

p = Profile.default(Target.X86)
moved = relocate([CodeBlock(p, bytes.fromhex("90eb00c3"), 0x1000, 0x2000)])
assert moved.data.hex() == "90eb00c3" and moved.mappings[1].source_ip == 0x1001
```

## Bind absolute x86 addresses

A reference can also bind a label to an absolute memory address, an address immediate or a far-pointer offset, which yields one `FieldKind.ABSOLUTE` fixup. `X86Assembler.emit_reference(name, *args, operand=, label=, flags=)` selects by name and binds one operand. `Instruction.x86_address_operand(k)` returns the `X86Address` an operand holds, or `None`. `x86_set_address(k, address)` stores one, and `x86_address_span(fields, k)` finds its bytes. In moved code a RIP- or EIP-relative target, or an absolute address in the code segment, that names a moved instruction start follows it. Immediates and far pointers stay. See the [x86 block guide](../../backends/x86/BLOCKS.md#binding-an-absolute-address).

```python
from varcha import (CodeBlock, Memory, Profile, Target, X86Address, X86AddressField,
                    X86Assembler, decode, relocate, x86_gpr)

p = Profile.named(Target.X86, "x86-32")
a = X86Assembler(p)
table = a.label()
a.emit_reference("mov", x86_gpr(3, 32), Memory(width=32), operand=1, label=table)
a.bind(table)
a.data(bytes(4))
image = a.assemble(0x401000)
assert image.data.hex() == "8b1d0610400000000000"
load = decode(p, image.data[:6], 0x401000)
assert load.x86_address_operand(1) == X86Address(X86AddressField.MEMORY, 0x401006)
x = Profile.default(Target.X86)
moved = relocate([CodeBlock(x, bytes.fromhex("90eb7f8b05f7ffffff90"), 0x1000, 0x2000)])
assert moved.data.hex() == "90e97cf0ffff8b05f4ffffff90"
```

## A64 memory copy and set

Use `arm_mops_named` for a mnemonic or `arm_mops_from_code` for a form key. Each of the 132 editable templates in `arm_mops_examples()` carries the minimum profile masks. The 44 prologue forms build complete operations. For example, copy with an unprivileged read and a non-temporal write.

```python
import varcha as v

form = v.arm_mops_named("cpyprtwn")
p = v.Profile(v.Target.ARM, 64, options=form.options, extensions=form.extensions)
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

A direct branch or call can target the prologue. A transfer into the main stage or epilogue raises `VarchaError` with `Status.CONTEXT`. Its `statement` is the transfer's index across all blocks. This includes resolved labels and external symbols. A data reference to the same address remains valid.

## A64 memory tagging

`arm_mte_examples()` returns editable templates keyed by form code. Select the opcode and displacement mode with `arm_mte_select`, or recover the descriptor from `arm_mte_from_code(i.code)`. The form supplies the minimum option bit. The `mte2` option enables all 25 forms, including the 22 available with `mte`.

```python
import varcha as v

form = v.arm_mte_select(v.ArmMteOperation.STGP, v.ArmMteAddress.PRE_INDEX)
p = v.Profile(v.Target.ARM, 64, form.options)
i = form.make(p, v.Operand.reg(32), v.Operand.reg(33), form.memory(64, 32))
assert i.format() == "stgp x0, x1, [sp, #32]!"
assert i.encode().hex() == "e0078169"
m = i.arm_mte_info()
assert m.tags == v.ArmMteTags.STORE_ADDRESS
assert (m.granules, m.written_bytes) == (1, 16)
assert i.arm_mte_address(0x1000) == v.ArmMteResolvedAddress(0x1020, 1, 16, (64, 0x1020))
assert i.with_operand(2, form.memory(36, -1024)).arm_mte_info().gpr_written == 1 << 4
```

`form.memory` takes the base register ID and signed byte displacement, checked in multiples of 16. X0–X30 use IDs 32–62, XZR uses 63 and SP uses 64. Select `OFFSET` for LDG. Omit the mode on arithmetic and block operations. The helpers `arm_mte_make` and `arm_mte_memory` accept a form code directly. IRG can omit the last XZR operand. For CMPP use SUBPS with XZR as destination.

`arm_mte_address(base, bs=None)` resolves the first covered data address, tag count, ordinary data bytes written and optional writeback from the original base. Pass `bs` only for LDGM and STGM (GMID_EL1.BS, 2–6) or STZGM (DCZID_EL0.BS, 2–9). LDG rounds down to the containing granule. Fixed-size stores require 16-byte alignment. Unrelated operations return `None`.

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

### SVE MOVPRFX pairs

Use `arm_movprfx_prepend` to place a prefix four bytes before an existing consumer, inheriting its destination. `ArmMovprfxKind()` selects the plain form. Supply the element width in bits, `MERGE` or `ZERO` policy and predicate index for a predicated prefix.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64-sve")
add = v.decode(p, bytes.fromhex("040d8004"), ip=0x104)
kind = v.ArmMovprfxKind(32, v.ArmSvePolicy.ZERO, 3)
pair = v.arm_movprfx_prepend(kind, 7, add)
assert pair[0].ip == 0x100
assert v.arm_movprfx_encode_pair(*pair) == bytes.fromhex("e42c9004 040d8004")

edited = add.with_operand(3, v.arm_z(4))
info = v.arm_movprfx_query(pair[0], edited)
assert info.verdict == v.ArmMovprfxVerdict.REJECTED
assert info.violation == v.ArmMovprfxViolation.SOURCE_OVERLAP
assert info.operand == 3
```

`arm_movprfx_make(p, kind, 4, 7, ip=0x100)` builds the prefix alone. Query takes adjacent instructions on the same enabled profile and checks their current operands. Prepend and pair encoding raise `VarchaError` with `Status.CONTEXT` for a rejected pair and `Status.UNSUPPORTED` where the relationship remains unverified. See the [pairing evidence](../../backends/arm/MOVPRFX.md) for the scope of the check.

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

Use the `options` and `extensions` masks together, or select `streaming_options` and `streaming_extensions` when the former is nonzero. These describe processor capabilities independently of the current thread's streaming state.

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

For a prefetch, supply the four-bit hint in place of a data register. Whole-register LDR and STR take `None` for the governing predicate. `ArmSveInfo.prefetch` is absent on data transfers and `replicate_bytes` gives the fixed source size for a replicating load. The profile requirements are `options` with `extensions` or, where provided, `streaming_options` with `streaming_extensions`. See [memory tests](tests/test_sve_memory.py) for vector indices, fixed displacements and unavailable forms.

## A64 system operations

`arm_system64_examples()` returns unplaced instructions keyed by form code. For A64, `profile_extensions` supplies additional bits for features such as 128-bit register transfers, timed waits and barriers.

For [named system operations](../../backends/arm/SYSTEM_OPS.md), `arm_system_operations()` returns a dictionary keyed by the instruction word with Rt cleared. `op.arguments` is an `ArmSystemArguments` value. Use `op.keyword` for the full option with the NXS suffix where present. `op.make(p, rt=4)` builds a source, destination or pair with register 4. Use 31 for an omitted register. TLBIP requires the `sysinstr128` extension. `i.arm_system_op()` identifies the named operation or returns `None` if the numeric form is needed.

For [A64 register operands](../../backends/arm/SYSTEM_REGISTERS.md), `ArmSystemRegister.from_name(p, "TTBR0_EL1")` returns the selector and its fields. Set `read=False` for MSR. `from_id` and `from_fields` support numeric lookup and an optional profile. The `pair_name` property returns the MRRS or MSRR spelling when assigned.

```python
from varcha import Operand, Profile, Target, arm_system64_make, profile_extensions

xs = profile_extensions(Target.ARM)["xs"]
p = Profile(Target.ARM, 64, extensions=xs)
dsb = arm_system64_make(p, 0xd503323f, Operand.imm(10))
assert dsb.format() == "dsb ishnxs"
assert dsb.encode().hex() == "3f3a03d5"
```

## A64 integer atomics and exclusives

`arm_atomic_examples()` returns all 237 ordered, exclusive and integer atomic templates by form code. `arm_atomic_select` takes the encoded order, memory element width in bits and element count. A compare-and-swap pair uses four explicit registers and one memory operand. X0 through X30 have IDs 32 through 62.

```python
from varcha import ArmAtomicOperation, ArmAtomicOrder, Memory, Operand
from varcha import arm_atomic_examples, arm_atomic_make, arm_atomic_select

code = arm_atomic_select(ArmAtomicOperation.COMPARE_SWAP, ArmAtomicOrder.ACQ_REL, 64, 2)
p = arm_atomic_examples()[code].profile
pair = arm_atomic_make(p, code, *map(Operand.reg, (32, 33, 34, 35)),
                       Operand.mem(Memory(base=36, width=64)))
assert pair.encode().hex() == "82fc6048"
assert pair.arm_atomic_info().conditional_write
```

Use the encoded order even when discarding a result weakens the effective order. For store aliases include the explicit zero-register result.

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

## A64 scalar effects

`Instruction.arm_scalar64_info()` returns [A64 scalar effects including integer transfers, CRC32 and system transfers](../../backends/arm/SCALAR64.md) or `None` for unrelated instructions. Pass an incoming NZCV nibble to select a path. N is bit 3 and V is bit 0. The Python wrapper normalizes edits and validates byte-free templates. Original unavailable encodings retain nominal effects.

```python
from varcha import Target, arm_condition_holds, decode
item = decode(Target.ARM, bytes.fromhex("2000829a"))  # csel x0, x1, x2, eq
assert item.arm_scalar64_info().x_read == 0b110
assert arm_condition_holds(0, 4)
assert item.arm_scalar64_info(nzcv=4).x_read == 0b010
assert item.arm_scalar64_info(nzcv=0).x_read == 0b100
```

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

## A64 scalar instructions and transfer addresses

`ARM_SYSTEM_SBZ` marks nonzero Should-Be-Zero bits in SB, CFINV, XAFLAG, AXFLAG, TENTER and TIndex immediates. `ARM_INTEGER_SBO` marks SMULH or UMULH with Ra other than 31. `ARM_FP_SBZ` marks scalar FCMP or FCMPE against zero with nonzero Rm. Use `replay()` to recover the original bytes. Checked encoding rejects these forms. For CFINV, XAFLAG and AXFLAG, `arm_integer_forms()[item.code].make(profile)` builds the canonical CRm-zero form on a profile with the required feature.

`arm_integer_forms()` gives [159 A64 builders by code](../../backends/arm/TYPED.md). ADR and ADRP use `Operand.target` for an absolute destination address. Specify immediate shifts even when zero. Logical immediates take expanded mask values. `arm_load_examples()` gives editable, unplaced examples with the register and address classes for each transfer. `arm_hint_make(a64, 34)` constructs BTI C. The instruction's `arm_load_info()` reports GPR masks and the number of bytes transferred, including both elements in a pair. This query also covers authenticated loads, fixed-width FP/SIMD, ordered, exclusive, atomic and LSUI transfers. Byte counts are nominal. A conditional store can leave memory unchanged. A [constrained transfer](../../backends/arm/A64-PROFILES.md#constrained-transfers) has `available == False` and `arm_load_info().constrained == True`. Use `arm_vector_effects()` for its vector masks.

`arm_load_address(base=None, index=None)` resolves the [first byte and optional writeback](../../backends/arm/README.md#transfer-addresses) from the register values before the transfer. Pass the raw offset register in `index`. For an Advanced SIMD structure with register post-indexing this value is the increment in bytes. Authenticated loads return `None`.

```python
from varcha import (Memory, Operand, Profile, Target, arm_integer_forms,
                    arm_load_make)

a64 = Profile.named(Target.ARM, "a64")
reg = Operand.reg
select = arm_integer_forms()[0x9a800000]
assert select.make(a64, reg(32), reg(33), reg(34), condition=0).format() == "csel x0, x1, x2, eq"
addr = Memory(base=39, index=0, scale=2, width=16)
load = arm_load_make(a64, 0x78e0d800, reg(8), Operand.mem(addr))
assert load.format() == "ldrsh w8, [x7, w0, sxtw #1]"
assert load.arm_load_info().read_bytes == 2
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
assert state.fpsr_reset == 0x0800009f
assert state.fpmr_reset == 0  # Applies where FPMR exists.
assert start.arm_sme_transition(state.state).fpsr_reset is None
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

### ZA tiles and whole rows

`arm_sme_tile_forms()` indexes 110 [tile forms](../../backends/arm/SME-TILES.md)
by normalized code. Use `arm_sme_tile_select` with the mnemonic, ZA
element width, orientation, group size and operation shape. MOV and
MOVA select the same form. MOVAZ only moves out of ZA.

```python
import varcha as v

p = v.Profile.named(v.Target.ARM, "a64-sme2")
f = v.arm_sme_tile_select("mova", 8, v.ArmSmeOrientation.VERTICAL, 2,
                          v.ArmSmeTileShape.TO_ZA)
i = f.make(p, v.arm_sme_tile(0), v.arm_w(14), v.Operand.imm(14), v.arm_z(22))
assert i.encode().hex() == "c7c204c0"
assert i.arm_sme_tile_form() == f
```

`arm_sme_tile_from_code(code)` looks up a normalized code. `f.example()`
provides a byte-free operand template on an enabled profile. Choose
`ArmSmeOrientation.NONE` for ADDHA, ADDVA and ZA.D array moves. Whole-row
LDR and STR use width 0, horizontal orientation and count 1. Use the same
MUL VL count for their immediate and memory displacement. For a slice use
a memory width in bits, a scale in bytes and XZR (63) when the assembly
text omits the index. The shape can be queried on disabled instructions,
while construction checks the supplied profile.

### ZA array arithmetic

Use `arm_sme_array_select` to choose a [ZA arithmetic form](../../backends/arm/SME-ARRAY.md)
by mnemonic, accumulator and source element widths in bits, VGx (0 when
absent, 2 or 4) and source shape. `arm_sme_array_forms()` returns all 328
descriptors keyed by fixed code. `arm_sme_array_from_code` resolves one ID.
`instruction.arm_sme_array_form()` also recognizes unavailable decoded words
and returns `None` for unrelated instructions.

```python
from varcha import (ArmSmeArrayShape, Profile, Target, Operand,
                    arm_sme_array_select, arm_w, arm_z)

p = Profile.named(Target.ARM, "a64-sme2")
f = arm_sme_array_select("smlall", 32, 8, 4, ArmSmeArrayShape.VECTOR)
i = f.make(p, arm_w(8), Operand.imm(0), arm_z(1), arm_z(2))
assert i.encode().hex() == "200032c1"
assert i.arm_sme_array_form() == f
assert (f.slices, f.left_count, f.right_count) == (4, 4, 1)
```

ZA is implicit. Supply W8–W11 and the first ZA offset, a multiple of
`slices`. Each Z operand names a group start. `UNARY` takes one group,
`VECTOR` takes a vector or wrapping group and one vector, and `GROUP`
takes two aligned groups. `INDEXED` ends with a vector and a lane
immediate below `lanes`. When `left_aligned` is true the first Z number
must be divisible by `left_count`. FVDOTB and FVDOTT use two registers
on the left with VGx4. Use `instruction.arm_sme_transition` separately
to check runtime SM and ZA state.

### Grouped Z transfers

Use `arm_sme_transfer_select` with a mnemonic, group size, register stride
and address kind. A strided pair uses stride 8 and a strided quartet uses
stride 4. A consecutive group of either size uses stride 1. Memory remains
contiguous. `arm_sme_transfer_forms()` returns all 128 descriptors keyed
by form ID. `arm_sme_transfer_from_code` resolves one ID.

```python
from varcha import ArmSmeTransferAddress, Profile, Target, arm_sme_transfer_select

p = Profile.named(Target.ARM, "a64-sme2")
load = arm_sme_transfer_select("ld1b", 2, 8, ArmSmeTransferAddress.INDEX)
i = load.build(p, 0, 9, load.memory(33, 34))  # Z0, Z8, PN9/Z and [X1, X2]
assert i.encode().hex() == "200402a1"
assert i.arm_sme_transfer_form() == load
assert i.arm_sme_info().vector_written == 0x101

store = arm_sme_transfer_select("stnt1d", 4, 1, ArmSmeTransferAddress.SCALED)
j = store.build(p, 28, 15, store.memory(64, displacement=-32))  # SP, #-32, MUL VL
assert j.encode().hex() == "fdff68a0"
assert j.arm_sme_info(256).byte_offset == -1024
```

`memory` takes register IDs. Use X0–X30 (32–62) or SP (64) for the base.
Indexed forms require an X register or XZR (63) as index. Scaled forms
take index 0 and a printed MUL VL multiplier divisible by the group count.
`build` takes the first Z number, PN number (8–15) and a memory operand.
`arm_sme_transfer_memory` and `arm_sme_transfer_build` also accept a form ID.

The [register grouping rules](../../backends/arm/SME-TRANSFER.md) apply
to SME2 in streaming mode and, for consecutive groups, SVE2.1 outside it.
`instruction.arm_sme_transfer_form()` returns a descriptor for disabled
decoded words too, and `None` for unrelated instructions. Checked assembly
on a disabled profile raises `VarchaError` with `Status.PROFILE`.

### ZA outer products

`arm_sme_outer_forms()` returns the 185 fixed IDs keyed to descriptors, including 36 predicated forms, 136 quarter-tile forms and 13 sparse forms. Use `arm_sme_outer_from_code` for one ID or `instruction.arm_sme_outer_form()` for an existing instruction. A non-outer-product instruction returns `None`. The descriptor and `arm_sme_info()` both report the minimum `options` mask in the profile's options word and the additional `extensions` mask in its extensions word.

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

`x86_tr(index)` accepts test-register fields 0 through 7. To assemble TR3 through TR7, select a 16- or 32-bit profile with `profile_extensions_1(Target.X86)["mov-tr"]` set in `extensions_1`.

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

`x86_diagnostics` reports known rules. An absent fault leaves other execution conditions unresolved. Use the original instruction for exact replay.

## AArch64 compiler and vendor profiles

The [Apple M1 compiler profile](../../backends/arm/A64-PROFILES.md#apple-m1-compiler-profile) tracks standard A64 instruction availability in LLVM 23.1.5. Select the M1 Max system register names and AMX forms separately. Combining their options leaves the compiler profile's extension bits intact.

```python
from varcha import Profile, Target, decode

cpu = Profile.named(Target.ARM, "apple-m1-llvm")
vendor = Profile.named(Target.ARM, "apple-m1-max")
combined = Profile(cpu.target, cpu.mode, cpu.options | vendor.options, cpu.extensions)
assert decode(cpu, bytes.fromhex("2000c1da")).available  # PACIA
assert not decode(cpu, bytes.fromhex("20122000")).available  # AMXSET
assert decode(combined, bytes.fromhex("20122000")).available
```

## x86 dependencies

Use `m, bits, active = i.x86_masked_memory_use(mask)` to find [which memory elements participate](../../backends/x86/USAGE.md#known-vector-masks). Pass the original EVEX or MVEX k value or the sign bits of the original mask vector packed into an integer. A zero result is valid. Unclassified forms raise `Status.UNSUPPORTED`. The result describes data dependencies and cannot predict memory faults.

```python
import varcha as v
# VPGATHERDQ uses two qwords and a dword index for each.
i = v.decode(v.Target.X86, bytes.fromhex("62 f2 fd 0b 90 54 a1 01"))
m, bits, active = i.x86_masked_memory_use(0b110)
assert (bits, m.vsib_bits, active) == (64, 32, 0b10)
values = {v.x86_gpr(1, 64).value: 0x100, (v.x86_xmm(4).value, 1, 32): 0xfffffffe,
          m.segment: 0}
assert m.virtual_address(values, 1) == 0x100  # RCX + signed lane 1 * 4 + 8
```

For a scalar address, evaluate `m.virtual_address(values, 0)` and add `j * bits // 8` for each set bit `j` in `active`. Compress and expand use consecutive memory elements even for sparse vector positions.

For [Knights Corner](../../backends/x86/KNC.md#masked-memory-data) pass one additional keyword when `Status.CONTEXT` indicates missing state. Use `stream_origin=` for the linear pack or unpack address returned by the nominal memory event, `permute_indices=` for the 16 original VPERMD index dwords, or `remaining_mask=` for the observed k register after one successful gather or scatter invocation. A mismatch raises `Status.OPERAND`. Supplying multiple keywords raises `ValueError`.

```python
import varcha as v
phi = v.Profile.named(v.Target.X86, "x86-knc")
gather = v.decode(phi, bytes.fromhex("62 f2 f9 0b 90 54 a1 01"))
m, bits, active = gather.x86_masked_memory_use(0b110, remaining_mask=0b100)
assert (active, m.vsib_bits, bits) == (0b010, 32, 64)
```

Use `word, bit = i.x86_bit_string_use(index)` on [memory bit strings](../../backends/x86/BITSTRINGS.md#language-bindings) with a register index. Supply raw unsigned register bits. The instruction width determines which low bits carry the signed index.

A memory event from `x86_usage().uses` exposes `effective_address(values, element=0)` and `virtual_address(values, element=0)`. The latter adds a supplied segment base. The mapping holds unsigned bit patterns. Use register IDs for scalar inputs, including zero for flat segment bases. A VSIB index uses a tuple of register ID, lane and element width in bits. Missing inputs raise `VarchaError` with `Status.CONTEXT`. See [the address rules](../../backends/x86/USAGE.md#evaluating-addresses).

```python
import varcha as v
i = v.decode(v.Target.X86, bytes.fromhex("64 67 8b 44 93 f8"))
m = next(u for u in i.x86_usage().uses if u.location.kind == v.Kind.MEM)
values = {v.x86_gpr(3, 32).value: 0xfffffffc, v.x86_gpr(2, 32).value: 4,
          v.x86_segment(4).value: 0x7fff00000000}
assert m.effective_address(values) == 4
assert m.virtual_address(values) == 0x7fff00000004
```

`x86_usage()` returns the flag effects, register and memory uses, nominal stack change in bytes and an uncertainty mask. Use `slot` to identify the original operand. Implicit uses can have no slot. Check `unknown` before treating this as a complete dependency list. A known stack adjustment can coexist with other unknown effects. The default stack-address size is the code width. Use `x86_usage(stack_bits=16)` or `x86_usage(stack_bits=32)` to specify the actual SS.B choice in legacy modes. In 64-bit mode only 64 is accepted. See the [usage guide](../../backends/x86/USAGE.md).

For REP strings, pass `repeat_count=` with the original unsigned count register. The address size selects the low count bits. At zero there are no memory events. At nonzero counts, events describe one active element per memory operand. The [repeat rules](../../backends/x86/USAGE.md#known-repeat-counts) cover conditional upper-register changes on some zero-count operations.

```python
from varcha import Syntax, Target, X86Access, X86Role, decode, x86_gpr

i = decode(Target.X86, bytes.fromhex("89d8"))
assert i.format(Syntax.FAST) == "mov eax,ebx"
u = i.x86_usage()
assert u.uses[0].zero_extends_to == x86_gpr(0, 64).value
push = decode(Target.X86, b"\x50").x86_usage()
assert push.stack_delta == -8
assert any(r.role == X86Role.STACK and r.access == X86Access.WRITE for r in push.uses)
copy = decode(Target.X86, bytes.fromhex("f3a4"))  # rep movsb
assert len(copy.x86_usage(repeat_count=0).uses) == 1  # read RCX
assert copy.x86_usage(repeat_count=3).effects.writes == 1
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

bextr = decode(Target.X86, bytes.fromhex("c4e268f7c1"))
assert bextr.x86_observe(X86CPU.RYZEN_7700X).from_result == 4
assert bextr.x86_observe(X86CPU.RYZEN_7700X, result=0).set == 0x14
assert bextr.x86_observe(X86CPU.RYZEN_7700X, result=1).cleared == 0x84
assert bextr.x86_details().undefined_flags == 0x94

shrd = decode(Target.X86, bytes.fromhex("0facc803"))
assert shrd.x86_double_shift_overflow(X86CPU.INTEL_13900E, 0, 4) is True
assert shrd.x86_double_shift_overflow(X86CPU.INTEL_13900P, 0, 4) is False
shrd_cl = decode(Target.X86, bytes.fromhex("480fadc8"))  # shrd rax, rcx, cl
assert shrd_cl.x86_double_shift_overflow(X86CPU.INTEL_13900E, 0, 4, cl=4) is True
assert shrd_cl.x86_double_shift_overflow(X86CPU.INTEL_13900E, 0, 4, cl=68) is None
mem = decode(Target.X86, bytes.fromhex("480fac888000000031"))  # shrd qword ptr [rax+128], rcx, 49
assert mem.x86_double_shift_overflow(X86CPU.RYZEN_7700X, 0, 1 << 48) is True
assert mem.x86_double_shift_overflow(X86CPU.INTEL_13900P, 0, 1 << 48) is None

rcr = decode(Target.X86, bytes.fromhex("c0d802"))
assert rcr.x86_observe(X86CPU.INTEL_13900E, operand=1, prior=0).set == 0x800
assert rcr.x86_observe(X86CPU.INTEL_13900P, operand=1, prior=0).cleared == 0x800
assert rcr.effects.undefined_flags == 0x800

rcr64 = decode(Target.X86, bytes.fromhex("48c1d802"))
assert rcr64.x86_observe(X86CPU.INTEL_13900P).overflow_operand_mask == 1 << 63
assert rcr64.x86_observe(X86CPU.INTEL_13900E).overflow_operand_mask == 1
```

For [immediate SHLD and SHRD](../../backends/x86/FLAGS.md#immediate-double-shifts) pass the original destination and source, including the loaded value for memory. The immediate supplies the count. No prior flags are needed. `x86_double_shift_overflow` returns `None` for a defined or preserved OF, missing evidence or inconsistent values for the same register. SHLD and same-register SHRD also expose the destination mask through `x86_observe`.

For [SHRD by CL](../../backends/x86/FLAGS.md#overflow-with-a-known-cl) pass `cl=` with the entire original CL byte, including the masked-off count bits. It must match the low byte of any ECX or RCX data operand. The same result rules apply. A memory base of RCX does not constrain the loaded data.

Evidence for [base plus signed displacement](../../backends/x86/FLAGS.md#double-shifts-with-displacement) varies by model, displacement size and register selection. Pass the original memory contents as the destination value. The comparison requires the shortest address encoding without a SIB.

The observation applies only to the recorded model and instruction shape. For shifts with an unknown count, a guard can require nonzero masked CL. For CL-count rotates of [registers](../../backends/x86/FLAGS.md#register-rotates-by-cl) or [direct memory](../../backends/x86/FLAGS.md#memory-rotates-by-cl), supply `cl=` to request an observation. `decode(Target.X86, bytes.fromhex("48 d3 c9")).x86_observe(X86CPU.INTEL_13900E, cl=3).set` includes OF because both required bits of RCX are in CL. `source` identifies the evidence, and `modrm`, `sib`, `immediate` and `displacement` locate fields in the instruction bytes. For [immediate shifts](../../backends/x86/FLAGS.md#immediate-shifts) or [shifts by CL](../../backends/x86/FLAGS.md#single-shifts-by-cl), pass `operand=` to resolve model-specific OF and CF expressions. At a masked count of eight on a byte operation, `carry_operand_mask` selects the data bit that becomes CF. For example, `decode(Target.X86, bytes.fromhex("d2 29")).x86_observe(X86CPU.INTEL_13900P, cl=8)` gives mask 128. Supplying `operand=128` sets CF and clears that mask. For example, `decode(Target.X86, bytes.fromhex("c0 e4 02")).x86_observe(X86CPU.INTEL_13900E, operand=0x20).set` includes OF. For immediate rotates of [registers](../../backends/x86/FLAGS.md#immediate-register-rotates) and [direct memory](../../backends/x86/FLAGS.md#immediate-memory-rotates), pass `operand=` with the original 8-, 32- or 64-bit value and `prior=` with the incoming flags. For AH supply the byte itself. For memory supply the little-endian value before the rotate. Until all inputs are known, `overflow_operand_mask`, `overflow_carry` and `overflow_invert` describe the XOR for OF.

A Target selects its backend default. Use `Profile.default(Target.X86)` to inspect native defaults or pass an explicit `Profile(target, mode, options)` to select a mode.

Decoder retains immutable bytes and copies mutable input. Instructions, byte operands and effects are immutable snapshots. They remain valid when the decoder goes away. An instruction's `len` is physical length, `advance` is the logical address increment and `origin.position` is a byte offset.

- `decode(target, data, ip=0)` returns one instruction or None at end. A Decoder also supports iteration, `decode()`, `decode_out(InstructionSlot())`, `position`, `ip`, `cursor` and boundary-checked `seek(position)`.
- `instruction.edit(...)` and `with_operand(...)` preserve the original source span for relocation. `encode(ip)` reconstructs fields at the requested location. `normalized(ip)` refreshes all derived metadata by decoding those bytes. Replay requires a pristine snapshot.
- `instruction.format(Syntax.INTEL)` selects a formatter where supported. Formatting a byte-backed edit first normalizes it. Byte-free forms use the native formatter directly.
- `Instruction.build(profile, code, *operands, ip=0, modifiers=0, advance=0)` constructs a form by numeric ID. Refer to the backend README for IDs, operand kinds and profile limits. Set the nominal advance when creating branch statements that need a provisional layout size.

## Split input

```python
from varcha import Decoder, NeedMore, Target

stream = Decoder(Target.ARM, bytes.fromhex("1f20"), final_input=False)
try:
    stream.decode()
except NeedMore as exc:
    assert exc.needed == 2 and stream.position == 0
stream.feed(bytes.fromhex("03d5"), final_input=True)
assert next(stream).format() == "nop"
```

The cursor advances only on success. `seek(position)` uses a native scan. If the requested byte lies inside an instruction, `VarchaError.offset` identifies the start of that instruction. A negative position or a position beyond the end of the buffer raises `VarchaError` with `Status.RANGE` and offset zero, the initial checkpoint. The live cursor stays unchanged. A non-final decoder can raise `NeedMore` while validating a boundary. A decoder retains its full input for seeking and is intended for one consumer. For bounded input, use `step(profile, remaining_bytes, cursor, final_input=False)` and keep the returned cursor. Supply the entire undecoded suffix on retry. VarchaError carries a Status, a stream offset or flattened statement number when relevant, and any reported capacity.

## Assemble or move several blocks

Keep the same target and processor settings across blocks in one layout. Pass that profile to your builders before calling `assemble`.

Use `presets(target)`, `profile_options(target)` and `profile_extensions(target)` to inspect available configurations and option bits. The native engine supplies both mappings. Selecting an option is subject to the backend's mode restrictions. `Instruction.arm_atomic_info()` reports transfer width, element count, ordering and constraints for supported operations, including the `a64-atomics` preset.

```python
from varcha import Profile, Target, decode, presets, profile_options

arm = Profile.named(Target.ARM, "a64-fp16")
assert arm.options & profile_options(Target.ARM)["fp16"]
assert decode(arm, bytes.fromhex("4108e31e")).format() == "fmul h1, h2, h3"
assert {p.mode for p in presets(Target.X86).values()} == {16, 32, 64}
assert {p.mode for p in presets(Target.ARM).values()} == {16, 32, 64}
```

`instruction.x86_conditional(rflags)` selects the flag and operand effects of CCMP or CTEST for the supplied input flags. It returns `None` if inapplicable. For edited instructions it normalizes the new encoding before querying it.

### Reusing a decoded form

`instruction.exact()` checks the current form, operands, modifiers and profile. It returns an independent copy with fresh metadata and no original bytes. The x86 copy starts at IP zero. A64 keeps the original IP to validate addresses. Use the original for `replay()` and the copy for repeated assembly.

x86 semantic queries such as `x86_usage()`, `x86_cpuid()`, `x86_diagnostics()` and `VectorOptions.of(i)` validate current fields without placing the instruction. A decoded span can still serve as the source mapping after an edit. `x86_vector_info(i)` and `x86_knc_info(i)` explicitly inspect the original record when a span is present. Pass `i.exact()` to inspect their edited controls.

`edited.normalized(ip)` checks one placement and returns a fresh replayable instruction. The entire encoding must decode as one instruction. The new record keeps the cursor position and state. Its relocation source is now the chosen IP and the new byte length. Use `emit(edited)` to retain the original mapping, `emit(edited.normalized(ip))` for the refreshed span, or `exact(edited)` to omit the mapping. An unplaced branch may require layout before its target is in range.

`x86_details()` includes physical field offsets. It uses the original bytes for an untouched decode and otherwise encodes the current fields. Supply `ip=` for the new placement if a relative target cannot be reached from the stored IP.

```python
from varcha import Target, decode

ip = 0x7fff_0000_0000
load = decode(Target.X86, bytes.fromhex("48 8b 05 00 00 00 00"), ip)
copy = load.exact()
assert copy.x86_usage() == load.x86_usage()
assert copy.x86_details(ip=ip).displacement == (3, 4)
```

A64 exact copies support the same validation as the native SDK, including Apple AMX. When DUP or INS retains noncanonical ignored bits, use `copy.normalized().arm_vector_effects()`. Byte-free SIMD metadata queries require canonical unused bits.

`Assembler`, `X86Assembler` and `ArmAssembler` keep the source span with `emit(i)` and `reference(i, slot, label)`. Their `exact(i)` and `reference_exact(i, slot, label)` methods discard that span. `ArmAssembler` accepts A64, A32, T32 and M-profile presets, adding `branch32`, `thumb16`, `thumb16_branch` and `adr32` (with automatic narrow-to-wide Thumb relaxation). A reference accepts a direct target or a memory operand with an explicit target, including address zero. Use a power of two for `align`. A rejected slot, profile or alignment leaves the builder unchanged. `VarchaError.statement` gives the next insertion index.

```python
from varcha import Target, X86Assembler, decode

a = X86Assembler()
done = a.label()
branch = decode(Target.X86, bytes.fromhex("eb 00"), ip=0x8000)
a.reference(branch, 0, done)
a.reference_exact(branch, 0, done)
a.bind(done)
result = a.assemble(0x1000)
assert result.data == bytes.fromhex("eb 02 eb 00")
assert [m.source_ip for m in result.mappings] == [0x8000, None, None]
```

### Label example

```python
from varcha import Assembler, Target, assemble, decode

source = Assembler()
destination = Assembler()
exit_label = destination.label("exit")
branch = decode(Target.X86, bytes.fromhex("eb 00"))
source.reference(branch, 0, exit_label)
destination.bind(exit_label)
destination.emit(decode(Target.X86, bytes.fromhex("c3"), ip=2))

result = assemble([source.block(0x10), destination.block(0x100)])
assert result.address(exit_label) == 0x100
assert result.mappings[0].widened
assert result.block_bytes(0) == bytes.fromhex("e9 eb 00 00 00")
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

`BranchPolicy.WIDEN` is the default. `EXACT` keeps fixed-width branch forms. `DIRECT` enables x86 count and loop sequences and A64 conditional pairs. Inspect `parts` and `fixups` for every emitted transfer. `INDIRECT` also permits x86-64 inline pointers. These add a memory read, require valid indirect targets and change the observed return address for expanded calls. `RELAX`, `RELAX_DIRECT` and `RELAX_INDIRECT` first try [shorter x86 forms](../../backends/x86/BLOCKS.md), then apply the corresponding widening, direct or indirect policy. See the [policy table](../../README.md#moving-code). For relative fields use `fixup.address_bits` when adding the displacement to `fixup.base`.

## Build and test offline

Run these commands from the repository root with the release library already built. The packager needs Python 3.11 or later for tomllib. It copies the local platform binary into a wheel and writes package metadata using the standard library. The output path is printed.

```sh
python bindings/python/build_wheel.py
python -m pip install --no-index --no-deps --find-links dist varcha
python -I -m unittest discover -s bindings/python/tests -v
```

Use a clean virtual environment to test the installed wheel. For local development, set VARCHA_LIBRARY to an explicit shared-library path or use the default release build. The packager accepts `--library PATH` and `--out DIRECTORY`. For a native build it runs the same loader checks before packing. Cross-built wheels require these checks on the target host. A host wheel needs testing on the target operating system. There is no cross-platform binary compatibility guarantee.

Iteration makes one native call per record. `batch`, `scan` and `scan_x86_fields` each use a single native call per group. Python owns the returned objects, and a reusable slot reuses only the holder. See the [API timings](../../benchmarks/README.md#python-stream-apis) for measured costs. No target-specific decoder is reimplemented in Python.
