"""LuaJIT binary dump v2. Serialized prototypes use postorder indexes."""
from __future__ import annotations

import ctypes as C
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag
from pathlib import Path

from . import _abi as abi
from . import _vmabi as vm
from ._abi import I64, P, Profile as RawProfile, Size, Span, U8, U32, U64
from ._engine import Buffer, Cursor, Instruction, Profile, _freeze, _uint
from ._lua import LuaLocal, _BITS, _MAX, _Local, _Row, _bytes, _constant, _lines


class _Value(C.Structure):
    _fields_ = [
        ("integer", I64), ("uinteger", U64), ("number", C.c_double), ("imag", C.c_double),
        ("text", Span), ("child", Size), ("first", Size), ("array_count", Size),
        ("hash_count", Size), ("kind", U8),
    ]


class _Upvalue(C.Structure):
    _fields_ = [("name", Span), ("in_stack", U8), ("immutable", U8), ("index", U8)]


class _TraceStart(C.Structure):
    _fields_ = [("pc", Size), ("trace", U32), ("word", U32)]


class _Patch(C.Structure):
    _fields_ = [("original", U32), ("trace", abi.U16), ("kind", U8), ("header", U8)]


class _DebugLocal(C.Structure):
    _fields_ = [("name", Span), ("start_pc", Size), ("end_pc", Size), ("special", U8)]


class _DebugInfo(C.Structure):
    _fields_ = [("first_line", Size), ("line_span", Size), ("lines", P(Size)),
                ("line_count", Size), ("upvalue_names", P(Span)), ("upvalue_count", Size),
                ("locals", P(_DebugLocal)), ("local_count", Size)]


class _ForLoop(C.Structure):
    _fields_ = [("prep", Size), ("body", Size), ("step", Size), ("exit", Size),
                ("register_end", abi.U16), ("base", U8), ("results", U8),
                ("specialized", U8), ("fr2", U8)]


class _Proto(C.Structure):
    _fields_ = [("size", U32), ("profile", RawProfile), ("source", Span)] + [
        (name, Size) for name in ("prototypes", "index", "parent", "first_line", "last_line",
                                  "code_offset", "code_len", "gc_count", "numbers", "entries",
                                  "children", "upvalues", "locals", "rows")
    ] + [(name, U8) for name in ("flags", "proto_flags", "parameters", "stack_size", "has_debug")]


class _Tables(C.Structure):
    _fields_ = [
        ("gc", P(_Value)), ("gc_capacity", Size),
        ("numbers", P(_Value)), ("number_capacity", Size),
        ("entries", P(_Value)), ("entry_capacity", Size),
        ("children", P(Size)), ("child_capacity", Size),
        ("upvalues", P(_Upvalue)), ("upvalue_capacity", Size),
        ("locals", P(_Local)), ("local_capacity", Size),
        ("rows", P(_Row)), ("row_capacity", Size),
    ]


def configure(dll: C.CDLL, path: Path) -> None:
    output = [abi.Ptr, Size, P(Size)]
    for fn, args in (
        ("va_jit_read", [Span, Size, P(_Proto), P(_Tables)]),
        ("va_jit_patch", [RawProfile, U32, P(_Patch)]),
        ("va_jit_recover_snapshot", [RawProfile, U32, Span, P(_TraceStart), Size, *output]),
        ("va_jit_snapshot_for", [RawProfile, Span, Size, Span, P(_TraceStart), Size, *output]),
        ("va_jit_for_loop", [Span, Size, Size, P(_ForLoop)]),
        ("va_jit_debug_locals", [Span, Size, P(_DebugLocal), Size, P(Size)]),
        ("va_jit_splice", [Span, Size, Size, Size, Span, U32, *output]),
        ("va_jit_splice_with_debug", [Span, Size, Size, Size, Span, P(Size), Size, *output]),
        ("va_jit_rewrite_with_debug", [Span, Size, Span, P(_DebugInfo), *output]),
    ):
        if not hasattr(dll, fn):
            raise ImportError(f"Varcha library at {path} lacks the required {fn} entry point")
        entry = getattr(dll, fn)
        entry.argtypes = args
        entry.restype = abi.I32


class JitPatchKind(IntEnum):
    PLAIN = 0
    INTERPRETER = 1
    NUMERIC_SETUP = 2
    TRACE = 3


@dataclass(frozen=True, slots=True)
class JitPatch:
    """Classify a physical word. A root trace hides the original instruction."""
    kind: JitPatchKind
    header: bool
    trace: int | None
    original: int | None


@dataclass(frozen=True, slots=True)
class JitTraceStart:
    """Root trace at a word PC, counting the loader header as PC 0."""
    pc: int
    trace: int
    word: int


def jit_patch(runtime: Profile, word: int) -> JitPatch:
    """Query a numeric instruction word with the opcode in its low byte."""
    item = _Patch()
    vm.check(abi.lib().va_jit_patch(runtime._raw(), _uint(word, 32), item))
    return JitPatch(JitPatchKind(item.kind), bool(item.header), item.trace or None,
                    None if item.trace else item.original)


def _trace_starts(starts: Iterable[JitTraceStart]) -> C.Array:
    rows = tuple(_TraceStart(_uint(s.pc, _BITS), _uint(s.trace, 32), _uint(s.word, 32))
                 for s in starts)
    return (_TraceStart * len(rows))(*rows)


def jit_recover_snapshot(runtime: Profile, snapshot: Buffer,
                         starts: Iterable[JitTraceStart] = (), *, fr2: bool) -> bytes:
    """Recover stored code bytes from a copied runtime prototype including its header.

    Supply one start per active root in strictly increasing trace number order.
    Pass the actual runtime dialect even if a dump uses only older opcodes.
    """
    buffers = abi.Buffers()
    records = _trace_starts(starts)
    return vm.replacement(abi.lib().va_jit_recover_snapshot, runtime._raw(), _uint(fr2, 1),
                          vm.span(_freeze(snapshot), buffers), records, len(records))


class JitFlags(IntFlag):
    BIG_ENDIAN = 1
    STRIP = 2
    FFI = 4
    FR2 = 8
    BITOP = 16


class JitProtoFlags(IntFlag):
    CHILD = 1
    VARARG = 2
    FFI = 4
    BITOP = 128


class JitCType(IntEnum):
    I64 = 7
    U64 = 8
    COMPLEX = 9


@dataclass(frozen=True, slots=True)
class JitCData:
    kind: JitCType
    value: int | complex


@dataclass(frozen=True, slots=True)
class JitChild:
    index: int


@dataclass(frozen=True, slots=True)
class JitTable:
    """Table template in file order, retaining the zero slot and all hash pairs."""
    array: tuple[None | bool | int | float | bytes, ...]
    pairs: tuple[tuple[None | bool | int | float | bytes, None | bool | int | float | bytes], ...]


@dataclass(frozen=True, slots=True)
class JitUpvalue:
    name: bytes | None
    in_stack: bool
    immutable: bool
    index: int


def _gc(c: _Value, entries: C.Array) -> bytes | JitTable | JitChild | JitCData:
    if c.kind == 4:
        return C.string_at(c.text.data, c.text.len)
    if c.kind == 5:
        return JitChild(c.child)
    if c.kind == 6:
        start = c.first + c.array_count
        values = tuple(_constant(entries[i]) for i in range(c.first, start))
        pairs = tuple((_constant(entries[i]), _constant(entries[i + 1]))
                      for i in range(start, start + 2 * c.hash_count, 2))
        return JitTable(values, pairs)
    kind = JitCType(c.kind)
    if kind == JitCType.COMPLEX:
        return JitCData(kind, complex(c.number, c.imag))
    return JitCData(kind, c.integer if kind == JitCType.I64 else c.uinteger)


@dataclass(frozen=True, slots=True)
class JitDebugLocal:
    """Exact half-open PCs, including the header at 0 and the first stored word at 1."""
    name: bytes
    start_pc: int
    end_pc: int
    special: bool = False

    def _raw(self, buffers: abi.Buffers) -> _DebugLocal:
        return _DebugLocal(vm.span(_freeze(self.name), buffers), _uint(self.start_pc, _BITS),
                           _uint(self.end_pc, _BITS), _uint(self.special, 8))


@dataclass(frozen=True, slots=True)
class JitDebugInfo:
    """Absolute source lines, upvalue names and exact native local records."""
    first_line: int
    line_span: int
    lines: tuple[int, ...]
    upvalue_names: tuple[bytes, ...]
    locals: tuple[JitDebugLocal, ...]


@dataclass(frozen=True, slots=True)
class JitForLoop:
    """Loop offsets in bytes. Zero generator results denote numeric iteration."""
    base: int
    register_end: int
    results: int
    specialized: bool
    fr2: bool
    prep: int
    body: int
    step: int
    exit: int

    @property
    def generic(self) -> bool:
        return self.results != 0

    @property
    def registers(self) -> range:
        return range(self.base, self.register_end)


@dataclass(frozen=True, slots=True)
class JitPrototype:
    index: int
    parent: int | None
    flags: JitProtoFlags
    first_line: int
    last_line: int
    parameters: int
    stack_size: int
    has_debug: bool
    code_offset: int
    code: bytes
    gc_constants: tuple[bytes | JitTable | JitChild | JitCData, ...]
    numbers: tuple[int | float, ...]
    children: tuple[int, ...]
    upvalues: tuple[JitUpvalue, ...]
    locals: tuple[LuaLocal, ...]
    instructions: tuple[Instruction, ...]
    lines: tuple[int | None, ...]
    _data: bytes = field(repr=False)

    def recover_snapshot(self, runtime: Profile, snapshot: Buffer,
                         starts: Iterable[JitTraceStart] = ()) -> bytes:
        """Recover headerless code checked against this dump's frame and pools."""
        buffers = abi.Buffers()
        records = _trace_starts(starts)
        return vm.replacement(abi.lib().va_jit_snapshot_for, runtime._raw(),
                              vm.span(self._data, buffers), _uint(self.index, _BITS),
                              vm.span(_freeze(snapshot), buffers), records, len(records))

    def for_loop(self, offset: int) -> JitForLoop:
        """Resolve the setup or either step word, including specialized pairs loops."""
        buffers = abi.Buffers()
        loop = _ForLoop()
        vm.check(abi.lib().va_jit_for_loop(vm.span(self._data, buffers), _uint(self.index, _BITS),
                                           _uint(offset, _BITS), loop))
        return JitForLoop(loop.base, loop.register_end, loop.results, bool(loop.specialized),
                          bool(loop.fr2), loop.prep, loop.body, loop.step, loop.exit)

    def debug_info(self) -> JitDebugInfo | None:
        """Preserve native local PCs and compact name tags for a complete rewrite."""
        if not self.has_debug:
            return None
        buffers = abi.Buffers()
        entries = (_DebugLocal * len(self.locals))()
        count = Size()
        vm.check(abi.lib().va_jit_debug_locals(vm.span(self._data, buffers), _uint(self.index, _BITS),
                                               entries, len(entries), count))
        locals_ = tuple(JitDebugLocal(C.string_at(e.name.data, e.name.len), e.start_pc, e.end_pc,
                                      bool(e.special)) for e in entries[:count.value])
        lines = tuple(line for line in self.lines if line is not None)
        names = tuple(uv.name for uv in self.upvalues if uv.name is not None)
        return JitDebugInfo(self.first_line, self.last_line - self.first_line, lines, names, locals_)

    def splice_with_debug(self, start: int, end: int, replacement: Buffer,
                          lines: Iterable[int]) -> JitChunk:
        """Retain local scopes and upvalue names. Supply one absolute line per inserted
        word in the current definition interval, or none if the section is absent.
        """
        buffers = abi.Buffers()
        locations = _lines(lines)
        data = vm.replacement(abi.lib().va_jit_splice_with_debug, vm.span(self._data, buffers),
                              _uint(self.index, _BITS), _uint(start, _BITS), _uint(end, _BITS),
                              vm.span(_freeze(replacement), buffers), locations, len(locations))
        return JitChunk.parse(data)

    def rewrite_with_debug(self, code: Buffer, info: JitDebugInfo) -> JitChunk:
        """Write already linked code with all debug records. Requires an unstripped dump."""
        buffers = abi.Buffers()
        locations = _lines(info.lines)
        names = (Span * len(info.upvalue_names))(
            *(vm.span(_freeze(name), buffers) for name in info.upvalue_names))
        records = (_DebugLocal * len(info.locals))(*(local._raw(buffers) for local in info.locals))
        raw = _DebugInfo(_uint(info.first_line, _BITS), _uint(info.line_span, _BITS),
                         locations, len(locations), names, len(names), records, len(records))
        data = vm.replacement(abi.lib().va_jit_rewrite_with_debug, vm.span(self._data, buffers),
                              _uint(self.index, _BITS), vm.span(_freeze(code), buffers), raw)
        return JitChunk.parse(data)

    def splice(self, start: int, end: int, replacement: Buffer, *,
               drop_locations: bool = False) -> JitChunk:
        """Edit bytes in [start,end). Dropping debug also discards upvalue names."""
        buffers = abi.Buffers()
        data = vm.replacement(abi.lib().va_jit_splice, vm.span(self._data, buffers),
                              _uint(self.index, _BITS), _uint(start, _BITS), _uint(end, _BITS),
                              vm.span(_freeze(replacement), buffers), int(bool(drop_locations)))
        return JitChunk.parse(data)


@dataclass(frozen=True, slots=True)
class JitChunk:
    data: bytes = field(repr=False)
    profile: Profile
    flags: JitFlags
    source: bytes | None
    prototype_count: int

    @classmethod
    def parse(cls, data: Buffer) -> JitChunk:
        source = _freeze(data)
        buffers = abi.Buffers()
        info = _Proto(size=C.sizeof(_Proto))
        vm.check(abi.lib().va_jit_read(vm.span(source, buffers), _MAX, info, None))
        p = info.profile
        return cls(source, Profile._from_abi(p), JitFlags(info.flags),
                   _bytes(info.source), info.prototypes)

    def prototype(self, index: int | None = None) -> JitPrototype:
        """Omit the index to read the root. Both constant pools use operand index order."""
        buffers = abi.Buffers()
        info = _Proto(size=C.sizeof(_Proto))
        index = _MAX if index is None else _uint(index, _BITS)
        args = vm.span(self.data, buffers), index, info
        read = abi.lib().va_jit_read
        vm.check(read(*args, None))
        gc = (_Value * info.gc_count)()
        numbers = (_Value * info.numbers)()
        entries = (_Value * info.entries)()
        children = (Size * info.children)()
        upvalues = (_Upvalue * info.upvalues)()
        locals_ = (_Local * info.locals)()
        rows = (_Row * info.rows)()
        tables = _Tables(gc, len(gc), numbers, len(numbers), entries, len(entries),
                         children, len(children), upvalues, len(upvalues),
                         locals_, len(locals_), rows, len(rows))
        vm.check(read(*args, tables))
        return JitPrototype(
            info.index, None if info.parent == _MAX else info.parent, JitProtoFlags(info.proto_flags),
            info.first_line, info.last_line, info.parameters, info.stack_size, bool(info.has_debug),
            info.code_offset, self.data[info.code_offset:info.code_offset + info.code_len],
            tuple(_gc(c, entries) for c in gc),
            tuple(n.integer if n.kind == 2 else n.number for n in numbers),
            tuple(children),
            tuple(JitUpvalue(_bytes(u.name), bool(u.in_stack), bool(u.immutable), u.index) for u in upvalues),
            tuple(LuaLocal(_bytes(l.name), l.start, l.end) for l in locals_),
            tuple(Instruction._copy(r.instruction, self.profile,
                                    Cursor(ip=r.instruction.origin.ip, position=r.instruction.origin.position))
                  for r in rows),
            tuple(r.line if r.has_line else None for r in rows), self.data,
        )
