"""Immutable PUC Lua binary chunks with byte offsets and grouped instructions."""
from __future__ import annotations

import ctypes as C
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from . import _abi as abi
from . import _vmabi as vm
from ._abi import I64, P, Profile as RawProfile, Size, Span, U8, U32
from ._engine import Buffer, Cursor, Instruction, Kind, Operand, Profile, Status, _freeze, _uint


class _Constant(C.Structure):
    _fields_ = [("integer", I64), ("number", C.c_double), ("text", Span), ("kind", U8)]


class _Local(C.Structure):
    _fields_ = [("name", Span), ("start", Size), ("end", Size)]


class _Row(C.Structure):
    _fields_ = [("instruction", abi.Instruction), ("line", Size), ("has_line", U8)]


class _Capture(C.Structure):
    _fields_ = [("in_stack", U8), ("index", U8), ("kind", U8)]


class _Input(C.Structure):
    _fields_ = [("kind", U32), ("value", abi.I32)]

    def operand(self) -> Operand:
        return Operand(Kind(self.kind), self.value)


class _Arithmetic(C.Structure):
    _fields_ = [("metamethod", abi.Name), ("left", _Input), ("right", _Input),
                ("event", U8), ("destination", U8)]


class _ForLoop(C.Structure):
    _fields_ = [("prep", Size), ("body", Size), ("step", Size), ("exit", Size),
                ("mode", U32), ("register_end", abi.U16), ("base", U8), ("results", U8)]


class _Proto(C.Structure):
    _fields_ = [("size", U32), ("profile", RawProfile), ("source", Span)] + [
        (name, Size) for name in ("prototypes", "parent", "first_line", "last_line",
                                  "code_offset", "code_len", "constants", "children",
                                  "upvalues", "names", "locals", "rows")
    ] + [("parameters", U8), ("vararg", U8), ("stack_size", U8)]


class _Tables(C.Structure):
    _fields_ = [
        ("constants", P(_Constant)), ("constant_capacity", Size),
        ("children", P(Size)), ("child_capacity", Size),
        ("names", P(Span)), ("name_capacity", Size),
        ("locals", P(_Local)), ("local_capacity", Size),
        ("rows", P(_Row)), ("row_capacity", Size),
    ]


def configure(dll: C.CDLL, path: Path) -> None:
    output = [abi.Ptr, Size, P(Size)]
    for fn, args in (
        ("va_lua_read", [Span, Size, P(_Proto), P(_Tables)]),
        ("va_lua_capture_at", [Span, Size, Size, Size, P(_Capture)]),
        ("va_lua_arithmetic", [Span, Size, Size, P(_Arithmetic)]),
        ("va_lua_for_loop", [Span, Size, Size, P(_ForLoop)]),
        ("va_lua_word_lines", [Span, Size, P(Size), Size, P(Size)]),
        ("va_lua_splice", [Span, Size, Size, Size, Span, U32, *output]),
        ("va_lua_splice_with_debug", [Span, Size, Size, Size, Span, P(Size), Size, *output]),
        ("va_lua_rewrite_with_debug", [Span, Size, Span, P(Size), Size, P(_Local), Size, *output]),
    ):
        if not hasattr(dll, fn):
            raise ImportError(f"Varcha library at {path} lacks the required {fn} entry point")
        entry = getattr(dll, fn)
        entry.argtypes = args
        entry.restype = abi.I32


_BITS = C.sizeof(Size) * 8
_MAX = (1 << _BITS) - 1


def _bytes(span: Span) -> bytes | None:
    return C.string_at(span.data, span.len) if span.data else None


def _lines(lines: Iterable[int]) -> C.Array:
    values = tuple(_uint(n, _BITS) for n in lines)
    return (Size * len(values))(*values)


def _constant(c: _Constant) -> None | bool | int | float | bytes:
    if c.kind == 0:
        return None
    if c.kind == 1:
        return bool(c.integer)
    if c.kind == 2:
        return c.integer
    if c.kind == 3:
        return c.number
    if c.kind == 4:
        return _bytes(c.text)
    raise ValueError("unrecognized Lua constant")


@dataclass(frozen=True, slots=True)
class LuaLocal:
    name: bytes | None
    start: int
    end: int

    def _raw(self, buffers: abi.Buffers) -> _Local:
        if self.name is None:
            name = Span()
        else:
            raw = _freeze(self.name)
            # A null pointer denotes an absent name, even at length zero.
            name = Span(buffers.address(raw or b"\0"), len(raw))
        return _Local(name, _uint(self.start, _BITS), _uint(self.end, _BITS))


@dataclass(frozen=True, slots=True)
class LuaCapture:
    in_stack: bool
    index: int
    kind: int


@dataclass(frozen=True, slots=True)
class LuaArithmetic:
    """5.4 arithmetic in source order. INDEX operands refer to the constant pool."""
    event: int
    metamethod: str
    destination: int
    left: Operand
    right: Operand


@dataclass(frozen=True, slots=True)
class LuaForLoop:
    """Prototype-relative byte offsets. A numeric loop has zero generator results."""
    mode: int
    base: int
    register_end: int
    results: int
    prep: int
    body: int
    step: int
    exit: int

    @property
    def generic(self) -> bool:
        return self.results != 0

    @property
    def registers(self) -> range:
        """Loop frame slots including iterator scratch registers."""
        return range(self.base, self.register_end)


@dataclass(frozen=True, slots=True)
class LuaPrototype:
    index: int
    parent: int | None
    source: bytes | None
    first_line: int
    last_line: int
    parameters: int
    vararg: bool
    stack_size: int
    code_offset: int
    code: bytes
    constants: tuple[None | bool | int | float | bytes, ...]
    children: tuple[int, ...]
    upvalue_count: int
    upvalue_names: tuple[bytes | None, ...]
    locals: tuple[LuaLocal, ...]
    instructions: tuple[Instruction, ...]
    lines: tuple[int | None, ...]
    _data: bytes = field(repr=False)

    def capture(self, slot: int, *, site: int | None = None) -> LuaCapture:
        """Resolve this function's 5.2+ descriptor or a capture at a child CLOSURE site."""
        offset = _MAX if site is None else _uint(site, _BITS)
        if site is not None and offset == _MAX:
            raise OverflowError("reserved capture site")
        buffers = abi.Buffers()
        c = _Capture()
        vm.check(abi.lib().va_lua_capture_at(vm.span(self._data, buffers), _uint(self.index, _BITS),
                                              offset, _uint(slot, _BITS), c))
        return LuaCapture(bool(c.in_stack), c.index, c.kind)

    def arithmetic(self, offset: int) -> LuaArithmetic:
        """Resolve the 5.4 fast word and adjacent metamethod at this byte offset."""
        buffers = abi.Buffers()
        a = _Arithmetic()
        vm.check(abi.lib().va_lua_arithmetic(vm.span(self._data, buffers), _uint(self.index, _BITS),
                                             _uint(offset, _BITS), a))
        name = C.string_at(a.metamethod.data, a.metamethod.len).decode("ascii")
        return LuaArithmetic(a.event, name, a.destination, a.left.operand(), a.right.operand())

    def for_loop(self, offset: int) -> LuaForLoop:
        """Resolve a numeric or generic loop at its setup or either step word."""
        buffers = abi.Buffers()
        loop = _ForLoop()
        vm.check(abi.lib().va_lua_for_loop(vm.span(self._data, buffers), _uint(self.index, _BITS),
                                           _uint(offset, _BITS), loop))
        return LuaForLoop(loop.mode, loop.base, loop.register_end, loop.results,
                          loop.prep, loop.body, loop.step, loop.exit)

    def word_lines(self) -> tuple[int, ...]:
        """One absolute source line per physical word, or () for a stripped table."""
        buffers = abi.Buffers()
        args = vm.span(self._data, buffers), _uint(self.index, _BITS)
        read = abi.lib().va_lua_word_lines
        n = Size()
        rc = read(*args, None, 0, n)
        if rc != Status.CAPACITY:
            vm.check(rc)
            return ()
        data = (Size * n.value)()
        vm.check(read(*args, data, len(data), n))
        return tuple(data)

    def splice_with_debug(self, start: int, end: int, replacement: Buffer,
                          lines: Iterable[int]) -> LuaChunk:
        """Remap code and local scopes. Supply one line per inserted word if lines exist.

        A local boundary exactly at the insertion stays put, except that
        an exact loop-body scope follows its step even for an empty body.
        Removing an interior boundary requires a complete rewrite_with_debug.
        For a stripped line table pass an empty iterable.
        """
        buffers = abi.Buffers()
        locations = _lines(lines)
        data = vm.replacement(abi.lib().va_lua_splice_with_debug, vm.span(self._data, buffers),
                              _uint(self.index, _BITS), _uint(start, _BITS), _uint(end, _BITS),
                              vm.span(_freeze(replacement), buffers), locations, len(locations))
        return LuaChunk.parse(data)

    def rewrite_with_debug(self, code: Buffer, lines: Iterable[int],
                           locals: Iterable[LuaLocal]) -> LuaChunk:
        """Write linked code, absolute physical word lines and named local byte ranges.

        Pass an empty iterable to omit a table. Local ranges are half-open
        and sorted by start. Function definition lines and names are retained.
        """
        buffers = abi.Buffers()
        locations = _lines(lines)
        records = tuple(local._raw(buffers) for local in locals)
        lifetimes = (_Local * len(records))(*records)
        data = vm.replacement(abi.lib().va_lua_rewrite_with_debug, vm.span(self._data, buffers),
                              _uint(self.index, _BITS), vm.span(_freeze(code), buffers),
                              locations, len(locations), lifetimes, len(lifetimes))
        return LuaChunk.parse(data)

    def splice(self, start: int, end: int, replacement: Buffer, *,
               drop_locations: bool = False) -> LuaChunk:
        """Replace the half-open code range and remap surviving branches in this prototype."""
        buffers = abi.Buffers()
        data = vm.replacement(abi.lib().va_lua_splice, vm.span(self._data, buffers),
                              _uint(self.index, _BITS), _uint(start, _BITS), _uint(end, _BITS),
                              vm.span(_freeze(replacement), buffers), int(bool(drop_locations)))
        return LuaChunk.parse(data)


@dataclass(frozen=True, slots=True)
class LuaChunk:
    data: bytes = field(repr=False)
    profile: Profile
    prototype_count: int

    @classmethod
    def parse(cls, data: Buffer) -> LuaChunk:
        source = _freeze(data)
        buffers = abi.Buffers()
        info = _Proto(size=C.sizeof(_Proto))
        vm.check(abi.lib().va_lua_read(vm.span(source, buffers), 0, info, None))
        p = info.profile
        return cls(source, Profile._from_abi(p), info.prototypes)

    def prototype(self, index: int = 0) -> LuaPrototype:
        """Read a prototype by its zero-based preorder index. The root is zero."""
        buffers = abi.Buffers()
        info = _Proto(size=C.sizeof(_Proto))
        args = vm.span(self.data, buffers), _uint(index, _BITS), info
        read = abi.lib().va_lua_read
        vm.check(read(*args, None))
        values = (_Constant * info.constants)()
        children = (Size * info.children)()
        names = (Span * info.names)()
        locals_ = (_Local * info.locals)()
        rows = (_Row * info.rows)()
        tables = _Tables(values, len(values), children, len(children), names, len(names),
                         locals_, len(locals_), rows, len(rows))
        vm.check(read(*args, tables))
        instructions = tuple(Instruction._copy(r.instruction, self.profile,
                                               Cursor(ip=r.instruction.origin.ip,
                                                      position=r.instruction.origin.position))
                             for r in rows)
        return LuaPrototype(index, None if info.parent == _MAX else info.parent, _bytes(info.source),
                            info.first_line, info.last_line, info.parameters, bool(info.vararg),
                            info.stack_size, info.code_offset,
                            self.data[info.code_offset:info.code_offset + info.code_len],
                            tuple(map(_constant, values)), tuple(children), info.upvalues,
                            tuple(map(_bytes, names)),
                            tuple(LuaLocal(_bytes(l.name), l.start, l.end) for l in locals_),
                            instructions, tuple(r.line if r.has_line else None for r in rows), self.data)
