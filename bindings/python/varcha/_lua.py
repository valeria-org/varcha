"""PUC Lua 5.1-5.4 and LuaJIT v2 helpers plus owned 32-byte LuaInst records."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Iterable

from . import _abi as abi
from . import _vmabi as vm
from ._engine import (Buffer, Cursor, Effects, Flow, Instruction, Operand, Profile, Status,
                      Target, VarchaError, _freeze, _uint)
from ._layout import Assembler

SIZE_MAX = (1 << (8 * C.sizeof(abi.Size))) - 1


class LuaKind(IntEnum):
    NIL = 0
    BOOLEAN = 1
    INTEGER = 2
    NUMBER = 3
    STRING = 4


class LuaDebug(IntEnum):
    PRESERVE = 0
    DROP_LOCATIONS = 1


class JitKind(IntEnum):
    NIL = 0
    BOOLEAN = 1
    INTEGER = 2
    NUMBER = 3
    STRING = 4
    CHILD = 5
    TABLE = 6
    I64 = 7
    U64 = 8
    COMPLEX = 9


class JitPatchKind(IntEnum):
    PLAIN = 0
    INTERPRETER = 1
    NUMERIC_SETUP = 2
    TRACE = 3


@dataclass(frozen=True, slots=True)
class LuaConstant:
    kind: LuaKind
    integer: int
    number: float
    text: bytes | None


@dataclass(frozen=True, slots=True)
class LuaLocal:
    name: bytes
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class LuaCapture:
    in_stack: bool
    index: int
    kind: int


@dataclass(frozen=True, slots=True)
class LuaArithmetic:
    metamethod: str
    left_kind: int
    left_value: int
    right_kind: int
    right_value: int
    event: int
    destination: int


@dataclass(frozen=True, slots=True)
class LuaForLoop:
    prep: int
    body: int
    step: int
    exit: int
    mode: int
    register_end: int
    base: int
    results: int


@dataclass(frozen=True, slots=True)
class LuaRow:
    instruction: Instruction
    line: int | None


@dataclass(frozen=True, slots=True)
class LuaProto:
    profile: Profile
    source: bytes | None
    prototypes: int
    parent: int | None
    first_line: int
    last_line: int
    code_offset: int
    code_len: int
    parameters: int
    vararg: int
    stack_size: int
    constants: tuple[LuaConstant, ...]
    children: tuple[int, ...]
    names: tuple[bytes | None, ...]
    locals: tuple[LuaLocal, ...]
    rows: tuple[LuaRow, ...]


@dataclass(frozen=True, slots=True)
class JitValue:
    kind: JitKind
    integer: int
    uinteger: int
    number: float
    imag: float
    text: bytes | None
    child: int
    first: int
    array_count: int
    hash_count: int


@dataclass(frozen=True, slots=True)
class JitUpvalue:
    name: bytes | None
    in_stack: bool
    immutable: bool
    index: int


@dataclass(frozen=True, slots=True)
class JitProto:
    profile: Profile
    source: bytes | None
    prototypes: int
    index: int
    parent: int | None
    first_line: int
    last_line: int
    code_offset: int
    code_len: int
    flags: int
    proto_flags: int
    parameters: int
    stack_size: int
    has_debug: bool
    gc: tuple[JitValue, ...]
    numbers: tuple[JitValue, ...]
    entries: tuple[JitValue, ...]
    children: tuple[int, ...]
    upvalues: tuple[JitUpvalue, ...]
    locals: tuple[LuaLocal, ...]
    rows: tuple[LuaRow, ...]


@dataclass(frozen=True, slots=True)
class JitTraceStart:
    pc: int
    trace: int
    word: int


@dataclass(frozen=True, slots=True)
class JitPatch:
    original: int
    trace: int
    kind: JitPatchKind
    header: bool


@dataclass(frozen=True, slots=True)
class JitForLoop:
    prep: int
    body: int
    step: int
    exit: int
    register_end: int
    base: int
    results: int
    specialized: bool
    fr2: bool


@dataclass(frozen=True, slots=True)
class JitDebugLocal:
    name: bytes
    start_pc: int
    end_pc: int
    special: bool


def _opt_bytes(sp: abi.Span) -> bytes | None:
    if not sp.data:
        return None
    return C.string_at(sp.data, sp.len) if sp.len else b""


def _lua_profile(profile: Profile | None) -> Profile:
    return Profile.default(Target.LUA) if profile is None else profile


def lua_read(source: Buffer, prototype: int = 0) -> LuaProto:
    raw = _freeze(source)
    buffers = abi.Buffers()
    sp = vm.span(raw, buffers)
    info = abi.LuaProto(size=C.sizeof(abi.LuaProto))
    rc = abi.lib().va_lua_read(sp, _uint(prototype, 64), info, None)
    if rc != Status.CAPACITY:
        vm.check(rc)
    consts = (abi.LuaConstant * info.constants)()
    children = (abi.Size * info.children)()
    names = (abi.Span * info.names)()
    locs = (abi.LuaLocal * info.locals)()
    rows = (abi.LuaRow * info.rows)()
    for r in rows:
        r.instruction.size = C.sizeof(abi.Instruction)
    tables = abi.LuaTables(consts, len(consts), children, len(children), names, len(names),
                           locs, len(locs), rows, len(rows))
    vm.check(abi.lib().va_lua_read(sp, _uint(prototype, 64), info, tables))
    p = Profile._from_abi(info.profile)
    py_rows = tuple(
        LuaRow(Instruction._copy(r.instruction, p, Cursor(r.instruction.origin.ip,
               r.instruction.origin.a, r.instruction.origin.b, r.instruction.origin.position)),
               r.line if r.has_line else None)
        for r in rows
    )
    return LuaProto(
        p, _opt_bytes(info.source), info.prototypes,
        None if info.parent == SIZE_MAX else info.parent,
        info.first_line, info.last_line, info.code_offset, info.code_len,
        info.parameters, info.vararg, info.stack_size,
        tuple(LuaConstant(LuaKind(c.kind), c.integer, c.number, _opt_bytes(c.text)) for c in consts),
        tuple(children),
        tuple(_opt_bytes(n) for n in names),
        tuple(LuaLocal(_opt_bytes(l.name) or b"", l.start, l.end) for l in locs),
        py_rows,
    )


def lua_capture_at(source: Buffer, prototype: int, site: int, slot: int) -> LuaCapture:
    raw = _freeze(source)
    buffers = abi.Buffers()
    out = abi.LuaCapture()
    vm.check(abi.lib().va_lua_capture_at(vm.span(raw, buffers), _uint(prototype, 64),
                                         _uint(site, 64), _uint(slot, 64), out))
    return LuaCapture(bool(out.in_stack), out.index, out.kind)


def lua_arithmetic(source: Buffer, prototype: int, offset: int) -> LuaArithmetic:
    raw = _freeze(source)
    buffers = abi.Buffers()
    out = abi.LuaArithmeticInfo()
    vm.check(abi.lib().va_lua_arithmetic(vm.span(raw, buffers), _uint(prototype, 64),
                                         _uint(offset, 64), out))
    mm = C.string_at(out.metamethod.data, out.metamethod.len).decode("ascii")
    return LuaArithmetic(mm, out.left.kind, out.left.value, out.right.kind, out.right.value,
                         out.event, out.destination)


def lua_for_loop(source: Buffer, prototype: int, offset: int) -> LuaForLoop:
    raw = _freeze(source)
    buffers = abi.Buffers()
    out = abi.LuaForLoopInfo()
    vm.check(abi.lib().va_lua_for_loop(vm.span(raw, buffers), _uint(prototype, 64),
                                       _uint(offset, 64), out))
    return LuaForLoop(out.prep, out.body, out.step, out.exit, out.mode, out.register_end,
                      out.base, out.results)


def lua_word_lines(source: Buffer, prototype: int = 0) -> tuple[int, ...]:
    raw = _freeze(source)
    buffers = abi.Buffers()
    sp = vm.span(raw, buffers)
    needed = abi.Size()
    rc = abi.lib().va_lua_word_lines(sp, _uint(prototype, 64), None, 0, needed)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    out = (abi.Size * needed.value)()
    vm.check(abi.lib().va_lua_word_lines(sp, _uint(prototype, 64), out, len(out), needed))
    return tuple(out[:needed.value])


def lua_splice(source: Buffer, prototype: int, start: int, end: int, repl: Buffer,
               policy: LuaDebug = LuaDebug.PRESERVE) -> bytes:
    raw, r = _freeze(source), _freeze(repl)
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_lua_splice, vm.span(raw, buffers), _uint(prototype, 64),
                          _uint(start, 64), _uint(end, 64), vm.span(r, buffers), int(LuaDebug(policy)))


def lua_splice_with_debug(source: Buffer, prototype: int, start: int, end: int, repl: Buffer,
                          lines: Iterable[int]) -> bytes:
    raw, r = _freeze(source), _freeze(repl)
    vals = tuple(_uint(v, 64) for v in lines)
    arr = (abi.Size * len(vals))(*vals)
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_lua_splice_with_debug, vm.span(raw, buffers),
                          _uint(prototype, 64), _uint(start, 64), _uint(end, 64),
                          vm.span(r, buffers), arr, len(arr))


def lua_rewrite_with_debug(source: Buffer, prototype: int, code: Buffer, lines: Iterable[int],
                           locals: Iterable[LuaLocal]) -> bytes:
    raw, c = _freeze(source), _freeze(code)
    buffers = abi.Buffers()
    lvals = tuple(_uint(v, 64) for v in lines)
    larr = (abi.Size * len(lvals))(*lvals)
    locs = tuple(locals)
    rarr = (abi.LuaLocal * len(locs))(*(
        abi.LuaLocal(vm.span(_freeze(l.name), buffers), _uint(l.start, 64), _uint(l.end, 64))
        for l in locs
    ))
    return vm.replacement(abi.lib().va_lua_rewrite_with_debug, vm.span(raw, buffers),
                          _uint(prototype, 64), vm.span(c, buffers), larr, len(larr), rarr, len(rarr))


def lua_select(profile: Profile, mnemonic: str, *args: Operand) -> Instruction:
    text = mnemonic.encode("ascii")
    buffers = abi.Buffers()
    key = abi.Name(buffers.address(text), len(text))
    ops = (abi.Operand * len(args))(*(op._raw(buffers) for op in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_lua_select(profile._raw(), key, ops, len(ops), out))
    return Instruction._copy(out, profile, Cursor())


def lua_verify(source: Buffer, prototype: int = 0) -> None:
    raw = _freeze(source)
    buffers = abi.Buffers()
    vm.check(abi.lib().va_lua_verify(vm.span(raw, buffers), _uint(prototype, 64)))


def _copy_jit_value(v: abi.JitValue) -> JitValue:
    return JitValue(JitKind(v.kind), v.integer, v.uinteger, v.number, v.imag,
                    _opt_bytes(v.text), v.child, v.first, v.array_count, v.hash_count)


def jit_read(source: Buffer, prototype: int = SIZE_MAX) -> JitProto:
    raw = _freeze(source)
    buffers = abi.Buffers()
    sp = vm.span(raw, buffers)
    info = abi.JitProto(size=C.sizeof(abi.JitProto))
    rc = abi.lib().va_jit_read(sp, _uint(prototype, 64), info, None)
    if rc != Status.CAPACITY:
        vm.check(rc)
    gc = (abi.JitValue * info.gc_count)()
    nums = (abi.JitValue * info.numbers)()
    ents = (abi.JitValue * info.entries)()
    children = (abi.Size * info.children)()
    ups = (abi.JitUpvalue * info.upvalues)()
    locs = (abi.LuaLocal * info.locals)()
    rows = (abi.LuaRow * info.rows)()
    for r in rows:
        r.instruction.size = C.sizeof(abi.Instruction)
    tables = abi.JitTables(gc, len(gc), nums, len(nums), ents, len(ents),
                           children, len(children), ups, len(ups), locs, len(locs), rows, len(rows))
    vm.check(abi.lib().va_jit_read(sp, _uint(prototype, 64), info, tables))
    p = Profile._from_abi(info.profile)
    py_rows = tuple(
        LuaRow(Instruction._copy(r.instruction, p, Cursor(r.instruction.origin.ip,
               r.instruction.origin.a, r.instruction.origin.b, r.instruction.origin.position)),
               r.line if r.has_line else None)
        for r in rows
    )
    return JitProto(
        p, _opt_bytes(info.source), info.prototypes, info.index,
        None if info.parent == SIZE_MAX else info.parent,
        info.first_line, info.last_line, info.code_offset, info.code_len,
        info.flags, info.proto_flags, info.parameters, info.stack_size, bool(info.has_debug),
        tuple(_copy_jit_value(v) for v in gc),
        tuple(_copy_jit_value(v) for v in nums),
        tuple(_copy_jit_value(v) for v in ents),
        tuple(children),
        tuple(JitUpvalue(_opt_bytes(u.name), bool(u.in_stack), bool(u.immutable), u.index) for u in ups),
        tuple(LuaLocal(_opt_bytes(l.name) or b"", l.start, l.end) for l in locs),
        py_rows,
    )


def jit_patch(runtime: Profile, word: int) -> JitPatch:
    out = abi.JitPatchInfo()
    vm.check(abi.lib().va_jit_patch(runtime._raw(), _uint(word, 32), out))
    return JitPatch(out.original, out.trace, JitPatchKind(out.kind), bool(out.header))


def jit_recover_snapshot(runtime: Profile, fr2: bool, snapshot: Buffer,
                         starts: Iterable[JitTraceStart] = ()) -> bytes:
    raw = _freeze(snapshot)
    st = tuple(starts)
    arr = (abi.JitTraceStart * len(st))(*(abi.JitTraceStart(s.pc, s.trace, s.word) for s in st))
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_jit_recover_snapshot, runtime._raw(), 1 if fr2 else 0,
                          vm.span(raw, buffers), arr, len(arr))


def jit_snapshot_for(runtime: Profile, dump: Buffer, prototype: int, snapshot: Buffer,
                     starts: Iterable[JitTraceStart] = ()) -> bytes:
    d, s = _freeze(dump), _freeze(snapshot)
    st = tuple(starts)
    arr = (abi.JitTraceStart * len(st))(*(abi.JitTraceStart(x.pc, x.trace, x.word) for x in st))
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_jit_snapshot_for, runtime._raw(), vm.span(d, buffers),
                          _uint(prototype, 64), vm.span(s, buffers), arr, len(arr))


def jit_for_loop(source: Buffer, prototype: int, offset: int) -> JitForLoop:
    raw = _freeze(source)
    buffers = abi.Buffers()
    out = abi.JitForLoopInfo()
    vm.check(abi.lib().va_jit_for_loop(vm.span(raw, buffers), _uint(prototype, 64),
                                       _uint(offset, 64), out))
    return JitForLoop(out.prep, out.body, out.step, out.exit, out.register_end,
                      out.base, out.results, bool(out.specialized), bool(out.fr2))


def jit_debug_locals(source: Buffer, prototype: int = SIZE_MAX) -> tuple[JitDebugLocal, ...]:
    raw = _freeze(source)
    buffers = abi.Buffers()
    sp = vm.span(raw, buffers)
    needed = abi.Size()
    rc = abi.lib().va_jit_debug_locals(sp, _uint(prototype, 64), None, 0, needed)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    rows = (abi.JitDebugLocal * needed.value)()
    vm.check(abi.lib().va_jit_debug_locals(sp, _uint(prototype, 64), rows, len(rows), needed))
    return tuple(JitDebugLocal(_opt_bytes(r.name) or b"", r.start_pc, r.end_pc, bool(r.special))
                 for r in rows[:needed.value])


def jit_splice(source: Buffer, prototype: int, start: int, end: int, repl: Buffer,
               policy: LuaDebug = LuaDebug.PRESERVE) -> bytes:
    raw, r = _freeze(source), _freeze(repl)
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_jit_splice, vm.span(raw, buffers), _uint(prototype, 64),
                          _uint(start, 64), _uint(end, 64), vm.span(r, buffers), int(LuaDebug(policy)))


def jit_splice_with_debug(source: Buffer, prototype: int, start: int, end: int, repl: Buffer,
                          lines: Iterable[int]) -> bytes:
    raw, r = _freeze(source), _freeze(repl)
    vals = tuple(_uint(v, 64) for v in lines)
    arr = (abi.Size * len(vals))(*vals)
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_jit_splice_with_debug, vm.span(raw, buffers),
                          _uint(prototype, 64), _uint(start, 64), _uint(end, 64),
                          vm.span(r, buffers), arr, len(arr))


def jit_rewrite_with_debug(source: Buffer, prototype: int, code: Buffer, first_line: int,
                           line_span: int, lines: Iterable[int], upvalue_names: Iterable[bytes],
                           locals: Iterable[JitDebugLocal]) -> bytes:
    raw, c = _freeze(source), _freeze(code)
    buffers = abi.Buffers()
    lvals = tuple(_uint(v, 64) for v in lines)
    larr = (abi.Size * len(lvals))(*lvals)
    uvals = tuple(upvalue_names)
    uarr = (abi.Span * len(uvals))(*(vm.span(_freeze(u), buffers) for u in uvals))
    dvals = tuple(locals)
    darr = (abi.JitDebugLocal * len(dvals))(*(
        abi.JitDebugLocal(vm.span(_freeze(d.name), buffers), _uint(d.start_pc, 64),
                          _uint(d.end_pc, 64), 1 if d.special else 0)
        for d in dvals
    ))
    info = abi.JitDebugInfo(first_line, line_span, larr, len(larr), uarr, len(uarr), darr, len(darr))
    return vm.replacement(abi.lib().va_jit_rewrite_with_debug, vm.span(raw, buffers),
                          _uint(prototype, 64), vm.span(c, buffers), info)


def jit_verify(source: Buffer, prototype: int = SIZE_MAX) -> None:
    raw = _freeze(source)
    buffers = abi.Buffers()
    vm.check(abi.lib().va_jit_verify(vm.span(raw, buffers), _uint(prototype, 64)))


@dataclass(frozen=True, slots=True)
class LuaInst:
    """Owned 32-byte Lua 5.1-5.4 or LuaJIT v2 record."""

    ip: int
    advance: int
    modifiers: int
    len: int
    code: int
    opcode: int
    flow: Flow
    available: bool
    operand_count: int
    extra_words: int
    _raw: bytes = field(repr=False, compare=True)

    @classmethod
    def _copy(cls, row: abi.LuaInst) -> LuaInst:
        h = abi.LuaHeader()
        vm.check(abi.lib().va_lua_inst_header(row, h))
        return cls(h.lua_ip, h.lua_advance, h.lua_modifiers, h.lua_len, h.lua_code, h.lua_opcode,
                   Flow(h.lua_flow), bool(h.lua_available), h.lua_operand_count,
                   h.lua_extra_words, bytes(row))

    def _native(self) -> abi.LuaInst:
        return abi.LuaInst.from_buffer_copy(self._raw)

    @classmethod
    def pack(cls, view: Instruction) -> LuaInst:
        buffers = abi.Buffers()
        out = abi.LuaInst()
        vm.check(abi.lib().va_lua_inst_pack(view._raw(buffers), out))
        return cls._copy(out)

    @classmethod
    def from_bits(cls, words: Iterable[int]) -> LuaInst:
        vals = tuple(_uint(w) for w in words)
        if len(vals) != 4:
            raise ValueError("expected 4 u64 words")
        arr = (abi.U64 * 4)(*vals)
        out = abi.LuaInst()
        vm.check(abi.lib().va_lua_inst_from_bits(arr, out))
        return cls._copy(out)

    def to_bits(self) -> tuple[int, int, int, int]:
        out = (abi.U64 * 4)()
        vm.check(abi.lib().va_lua_inst_to_bits(self._native(), out))
        return (out[0], out[1], out[2], out[3])

    @property
    def operands(self) -> tuple[Operand, ...]:
        rows = (abi.Operand * 5)()
        count = abi.Size()
        vm.check(abi.lib().va_lua_inst_operands(self._native(), rows, 5, count))
        return tuple(Operand._copy(rows[k]) for k in range(count.value))

    @property
    def mnemonic(self) -> str:
        name = abi.Name()
        vm.check(abi.lib().va_lua_inst_mnemonic(self._native(), name))
        return C.string_at(name.data, name.len).decode("utf-8")

    @property
    def effects(self) -> Effects:
        out = abi.Effects()
        vm.check(abi.lib().va_lua_inst_effects(self._native(), out))
        return Effects._copy(out)

    def capture_bytes(self) -> bytes:
        out = (abi.U8 * 16)()
        length = abi.Size(len(out))
        vm.check(abi.lib().va_lua_inst_capture_bytes(self._native(), out, length))
        return bytes(out[:length.value])

    def companion_word(self) -> int | None:
        has_word = abi.U8()
        word = abi.U32()
        vm.check(abi.lib().va_lua_inst_companion_word(self._native(), C.addressof(has_word), word))
        return word.value if has_word.value else None

    def expand(self, profile: Profile, data: Buffer | None = None) -> Instruction:
        owner = abi.Buffers()
        source = b"" if data is None else _freeze(data)
        addr = owner.address(source, 0) if source else None
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        vm.check(abi.lib().va_lua_inst_expand(profile._raw(), self._native(), addr, len(source), None, out))
        c = out.origin
        return Instruction._copy(out, profile, Cursor(c.ip, c.a, c.b, c.position))

    def format(self) -> str:
        return vm.replacement(abi.lib().va_lua_inst_format, self._native()).decode("utf-8")

    def encode(self, ip: int | None = None) -> bytes:
        at = self.ip if ip is None else _uint(ip)
        return vm.replacement(abi.lib().va_lua_inst_encode, self._native(), at)


class LuaAssembler(Assembler):
    """Label-aware block assembler for PUC Lua and LuaJIT."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = _lua_profile(profile)
        self.profile.validate()

    def instruction(self, mnemonic: str, *args: Operand) -> None:
        self.emit(lua_select(self.profile, mnemonic, *args))
