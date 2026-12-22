"""CPython 3.11/3.12 helpers, .pyc parser, stack analysis, and 32-byte CpythonInst."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag
import sys
from types import CodeType
from typing import Iterable, Mapping

from . import _abi as abi
from . import _vmabi as vm
from ._engine import (Buffer, Cursor, Effects, Flow, Instruction, Operand, Profile, Status,
                      Target, VarchaError, _freeze, _signed, _uint)
from ._layout import Assembler

UINT32_MAX = 0xFFFFFFFF


class PythonOption(IntFlag):
    ADAPTIVE = 1
    MONITORING = 2


class PythonEvent(IntFlag):
    PY_START = 1
    PY_RESUME = 2
    PY_RETURN = 4
    PY_YIELD = 8
    CALL = 16
    LINE = 32
    INSTRUCTION = 64
    JUMP = 128
    BRANCH = 256
    STOP_ITERATION = 512


class PythonArgKind(IntEnum):
    NONE = 0
    OPARG = 1
    TARGET = 2


class PythonComparison(IntEnum):
    LT = 0
    LE = 1
    EQ = 2
    NE = 3
    GT = 4
    GE = 5


class PythonReceiver(IntEnum):
    OBJECT = 0
    IMPLICIT_SUPER = 1
    EXPLICIT_SUPER = 2


class PythonOperandKind(IntEnum):
    NONE = 0
    IMMEDIATE = 1
    CONSTANT = 2
    NAME = 3
    LOCAL = 4
    FREE = 5
    DESTINATION = 6


@dataclass(frozen=True, slots=True)
class PythonCacheField:
    name: str
    words: int


@dataclass(frozen=True, slots=True)
class PythonOpcode:
    code: int
    baseline: int | None
    name: str
    baseline_name: str
    cache_words: int | None
    fields: tuple[PythonCacheField, ...]


@dataclass(frozen=True, slots=True)
class PythonOperands:
    kind: PythonOperandKind
    flags: int
    comparison_mask: bool


@dataclass(frozen=True, slots=True)
class PythonWindow:
    inputs: int
    outputs: int


@dataclass(frozen=True, slots=True)
class PythonStack:
    pop: int
    push: int


@dataclass(frozen=True, slots=True)
class PythonHandler:
    start: int
    end: int
    target: int
    depth: int
    lasti: bool


@dataclass(frozen=True, slots=True)
class PythonPosition:
    start: int
    end: int
    line: int | None
    end_line: int | None
    column: int | None
    end_column: int | None


@dataclass(frozen=True, slots=True)
class PythonTables:
    handlers: tuple[PythonHandler, ...]
    positions: tuple[PythonPosition, ...]
    instructions: int


@dataclass(frozen=True, slots=True)
class PythonCode:
    profile: Profile
    code: bytes
    exceptions: bytes = b""
    locations: bytes = b""
    first_line: int = 1

    @classmethod
    def from_code(cls, code: CodeType) -> PythonCode:
        ver = sys.version_info[:2]
        if ver == (3, 11):
            profile = Profile(Target.CPYTHON, 311)
        elif ver == (3, 12):
            profile = Profile(Target.CPYTHON, 312)
        else:
            raise ValueError(f"Unsupported CPython version {sys.version.split()[0]}")
        return cls(
            profile,
            code.co_code,
            code.co_exceptiontable,
            code.co_linetable,
            max(code.co_firstlineno, 0),
        )

    def read(self) -> PythonTables:
        handlers, positions, instructions = python_read(self)
        return PythonTables(handlers, positions, instructions)

    def remap(self, replacement: Buffer, mapping: Mapping[int, int] | Iterable[tuple[int, int]]) -> PythonCode:
        ex, loc = python_remap(self, replacement, mapping)
        return PythonCode(self.profile, bytes(_freeze(replacement)), ex, loc, self.first_line)

    def _raw(self, buffers: abi.Buffers) -> abi.PythonCode:
        return abi.PythonCode(self.profile._raw(), vm.span(_freeze(self.code), buffers),
                              vm.span(_freeze(self.exceptions), buffers),
                              vm.span(_freeze(self.locations), buffers), _uint(self.first_line, 32))


@dataclass(frozen=True, slots=True)
class PythonPycInfo:
    profile: Profile
    magic: bytes
    flags: int
    mtime: int
    source_size: int
    check_source: bool
    is_hash: bool
    hash_bytes: bytes


@dataclass(frozen=True, slots=True)
class PythonCodeObject:
    profile: Profile
    argcount: int
    posonlyargcount: int
    kwonlyargcount: int
    nlocals: int
    stacksize: int
    flags: int
    firstlineno: int
    code: bytes
    exceptions: bytes
    locations: bytes
    filename: bytes
    name: bytes
    qualname: bytes


@dataclass(frozen=True, slots=True)
class PythonStackSummary:
    max_stack: int
    reachable: int
    total: int
    entries: tuple[tuple[int, int], ...]


SIZE_MAX = (1 << (8 * C.sizeof(abi.Size))) - 1


def _opt_span(sp: abi.Span) -> bytes:
    return C.string_at(sp.data, sp.len) if sp.data and sp.len else b""


def _py_profile(profile: Profile | None) -> Profile:
    return Profile.default(Target.CPYTHON) if profile is None else profile


def python_opcode_info(profile: Profile, code: int) -> PythonOpcode:
    out = abi.PythonOpcode()
    vm.check(abi.lib().va_python_opcode_info(profile._raw(), _uint(code, 32), out))
    name = C.string_at(out.name.data, out.name.len).decode("ascii") if out.name.data and out.name.len else ""
    base = (C.string_at(out.baseline_name.data, out.baseline_name.len).decode("ascii")
            if out.baseline_name.data and out.baseline_name.len else "")
    fields = tuple(
        PythonCacheField(C.string_at(f.name.data, f.name.len).decode("ascii"), f.words)
        for f in out.fields[:out.cache_count]
    )
    return PythonOpcode(
        out.code,
        None if out.baseline == UINT32_MAX else out.baseline,
        name,
        base,
        None if out.cache_words == SIZE_MAX else out.cache_words,
        fields,
    )


def python_monitoring_event(profile: Profile, code: int, argument: int) -> PythonEvent:
    out = abi.U32()
    vm.check(abi.lib().va_python_monitoring_event(profile._raw(), _uint(code, 32), _uint(argument, 32), out))
    return PythonEvent(out.value)


def python_resolve_monitoring(profile: Profile, snapshot: Buffer, baseline: Buffer, ip: int = 0) -> bytes:
    s, b = _freeze(snapshot), _freeze(baseline)
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_python_resolve_monitoring, profile._raw(),
                          vm.span(s, buffers), vm.span(b, buffers), _uint(ip))


def python_make(profile: Profile, code: int, kind: PythonArgKind = PythonArgKind.NONE,
                value: int = 0) -> Instruction:
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_python_make(profile._raw(), _uint(code, 32), int(PythonArgKind(kind)),
                                        _uint(value), out))
    return Instruction._copy(out, profile, Cursor())


def python_operand_spec(profile: Profile, code: int) -> PythonOperands:
    out = abi.PythonOperands()
    vm.check(abi.lib().va_python_operand_spec(profile._raw(), _uint(code, 32), out))
    return PythonOperands(PythonOperandKind(out.kind), out.flags, bool(out.comparison_mask))


def python_select(profile: Profile, mnemonic: str, *args: Operand) -> Instruction:
    text = mnemonic.encode("ascii")
    buffers = abi.Buffers()
    key = abi.Name(buffers.address(text), len(text))
    ops = (abi.Operand * len(args))(*(op._raw(buffers) for op in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_python_select(profile._raw(), key, ops, len(ops), out))
    return Instruction._copy(out, profile, Cursor())


def python_canonical(inst: Instruction) -> Instruction:
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_python_canonical(inst._raw(buffers), out))
    return Instruction._copy(out, inst.profile, Cursor(out.origin.ip, out.origin.a, out.origin.b, out.origin.position))


def python_compiler_window(profile: Profile, code: int, oparg: int) -> PythonWindow:
    out = abi.PythonWindow()
    vm.check(abi.lib().va_python_compiler_window(profile._raw(), _uint(code, 32), _uint(oparg, 32), out))
    return PythonWindow(out.inputs, out.outputs)


def python_compare(profile: Profile, predicate: PythonComparison) -> Instruction:
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_python_compare(profile._raw(), int(PythonComparison(predicate)), out))
    return Instruction._copy(out, profile, Cursor())


def python_load_attr(profile: Profile, index: int, *, method: bool = False,
                     receiver: PythonReceiver = PythonReceiver.OBJECT) -> Instruction:
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_python_load_attr(profile._raw(), _uint(index, 32), 1 if method else 0,
                                             int(PythonReceiver(receiver)), out))
    return Instruction._copy(out, profile, Cursor())


def python_stack_io(profile: Profile, code: int, oparg: int, taken: int = -1) -> PythonStack:
    out = abi.PythonStack()
    vm.check(abi.lib().va_python_stack_io(profile._raw(), _uint(code, 32), _uint(oparg, 32),
                                            _signed(taken), out))
    return PythonStack(out.pop, out.push)


def python_deoptimize(inst: Instruction) -> bytes:
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_python_deoptimize, inst._raw(buffers))


def python_deoptimize_stream(profile: Profile, stream: Buffer, ip: int = 0) -> bytes:
    raw = _freeze(stream)
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_python_deoptimize_stream, profile._raw(),
                          vm.span(raw, buffers), _uint(ip))


def python_read(code: PythonCode) -> tuple[tuple[PythonHandler, ...], tuple[PythonPosition, ...], int]:
    buffers = abi.Buffers()
    raw = code._raw(buffers)
    counts = abi.PythonCounts()
    rc = abi.lib().va_python_read(raw, None, 0, None, 0, counts)
    if rc != Status.CAPACITY:
        vm.check(rc)
    handlers = (abi.PythonHandler * counts.handlers)()
    positions = (abi.PythonPosition * counts.positions)()
    vm.check(abi.lib().va_python_read(raw, handlers, len(handlers), positions, len(positions), counts))
    return (
        tuple(PythonHandler(h.start, h.end, h.target, h.depth, bool(h.lasti)) for h in handlers),
        tuple(PythonPosition(p.start, p.end,
                             None if p.line < 0 else p.line,
                             None if p.end_line < 0 else p.end_line,
                             None if p.column < 0 else p.column,
                             None if p.end_column < 0 else p.end_column)
              for p in positions),
        counts.instructions,
    )


def python_remap(code: PythonCode, replacement: Buffer, mapping: Mapping[int, int] | Iterable[tuple[int, int]]) -> tuple[bytes, bytes]:
    repl = _freeze(replacement)
    pairs = tuple(mapping.items() if isinstance(mapping, Mapping) else mapping)
    offsets = (abi.Offset * len(pairs))(*(abi.Offset(_uint(a), _uint(b)) for a, b in pairs))
    buffers = abi.Buffers()
    raw = code._raw(buffers)
    rsp = vm.span(repl, buffers)
    sizes = abi.PythonSizes()
    rc = abi.lib().va_python_remap(raw, rsp, offsets, len(offsets), None, 0, None, 0, sizes)
    if rc != Status.CAPACITY:
        vm.check(rc)
    ex = (abi.U8 * sizes.exceptions)()
    loc = (abi.U8 * sizes.locations)()
    vm.check(abi.lib().va_python_remap(raw, rsp, offsets, len(offsets), ex, len(ex), loc, len(loc), sizes))
    return bytes(ex[:sizes.exceptions]), bytes(loc[:sizes.locations])


def python_splice(source: PythonCode, start: int, end: int, replacement: Buffer) -> tuple[bytes, bytes, bytes]:
    repl = _freeze(replacement)
    buffers = abi.Buffers()
    raw = source._raw(buffers)
    rsp = vm.span(repl, buffers)
    sizes = abi.PythonSpliceSizes()
    rc = abi.lib().va_python_splice(raw, _uint(start, 64), _uint(end, 64), rsp,
                                    None, 0, None, 0, None, 0, sizes)
    if rc != Status.CAPACITY:
        vm.check(rc)
    c = (abi.U8 * sizes.code)()
    ex = (abi.U8 * sizes.exceptions)()
    loc = (abi.U8 * sizes.locations)()
    vm.check(abi.lib().va_python_splice(raw, _uint(start, 64), _uint(end, 64), rsp,
                                        c, len(c), ex, len(ex), loc, len(loc), sizes))
    return bytes(c[:sizes.code]), bytes(ex[:sizes.exceptions]), bytes(loc[:sizes.locations])


def python_pyc_header(source: Buffer) -> PythonPycInfo:
    raw = _freeze(source)
    buffers = abi.Buffers()
    out = abi.PythonPycInfo()
    vm.check(abi.lib().va_python_pyc_header(vm.span(raw, buffers), out))
    return PythonPycInfo(Profile._from_abi(out.pyc_profile), bytes(out.pyc_magic),
                         out.pyc_flags, out.mtime, out.source_size,
                         bool(out.check_source), bool(out.is_hash), bytes(out.hash_bytes))


def python_pyc_codes(source: Buffer) -> tuple[PythonCodeObject, ...]:
    raw = _freeze(source)
    buffers = abi.Buffers()
    sp = vm.span(raw, buffers)
    count = abi.Size()
    rc = abi.lib().va_python_pyc_codes(sp, None, 0, count)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    rows = (abi.PythonCodeObject * count.value)()
    vm.check(abi.lib().va_python_pyc_codes(sp, rows, len(rows), count))
    return tuple(
        PythonCodeObject(
            Profile._from_abi(r.co_profile), r.co_argcount, r.co_posonlyargcount,
            r.co_kwonlyargcount, r.co_nlocals, r.co_stacksize, r.co_flags, r.co_firstlineno,
            _opt_span(r.co_code), _opt_span(r.co_exceptions), _opt_span(r.co_locations),
            _opt_span(r.co_filename), _opt_span(r.co_name), _opt_span(r.co_qualname),
        )
        for r in rows[:count.value]
    )


def python_analyze_stack(code: PythonCode, stacksize: int) -> PythonStackSummary:
    buffers = abi.Buffers()
    raw = code._raw(buffers)
    summary = abi.PythonStackSummary()
    rc = abi.lib().va_python_analyze_stack(raw, _uint(stacksize, 32), None, 0, summary)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return PythonStackSummary(summary.py_max_stack, summary.py_reachable, summary.py_total, ())
    entries = (abi.PythonStackEntry * summary.py_reachable)()
    vm.check(abi.lib().va_python_analyze_stack(raw, _uint(stacksize, 32), entries, len(entries), summary))
    return PythonStackSummary(
        summary.py_max_stack,
        summary.py_reachable,
        summary.py_total,
        tuple((e.py_offset, e.py_height) for e in entries[:summary.py_reachable]),
    )


@dataclass(frozen=True, slots=True)
class CpythonInst:
    """Owned 32-byte CPython 3.11/3.12 instruction record."""

    ip: int
    advance: int
    modifiers: int
    len: int
    opcode_offset: int
    code: int
    baseline: int
    flow: Flow
    available: bool
    operand_count: int
    cache_words: int
    _raw: bytes = field(repr=False, compare=True)

    @classmethod
    def _copy(cls, row: abi.CpythonInst) -> CpythonInst:
        h = abi.CpythonHeader()
        vm.check(abi.lib().va_cpython_inst_header(row, h))
        return cls(h.cpython_ip, h.cpython_advance, h.cpython_modifiers, h.cpython_len,
                   h.cpython_opcode_offset, h.cpython_code, h.cpython_baseline,
                   Flow(h.cpython_flow), bool(h.cpython_available), h.cpython_operand_count,
                   h.cpython_cache_words, bytes(row))

    def _native(self) -> abi.CpythonInst:
        return abi.CpythonInst.from_buffer_copy(self._raw)

    @classmethod
    def pack(cls, view: Instruction) -> CpythonInst:
        buffers = abi.Buffers()
        out = abi.CpythonInst()
        vm.check(abi.lib().va_cpython_inst_pack(view._raw(buffers), out))
        return cls._copy(out)

    @classmethod
    def from_bits(cls, words: Iterable[int]) -> CpythonInst:
        vals = tuple(_uint(w) for w in words)
        if len(vals) != 4:
            raise ValueError("expected 4 u64 words")
        arr = (abi.U64 * 4)(*vals)
        out = abi.CpythonInst()
        vm.check(abi.lib().va_cpython_inst_from_bits(arr, out))
        return cls._copy(out)

    def to_bits(self) -> tuple[int, int, int, int]:
        out = (abi.U64 * 4)()
        vm.check(abi.lib().va_cpython_inst_to_bits(self._native(), out))
        return (out[0], out[1], out[2], out[3])

    @property
    def operands(self) -> tuple[Operand, ...]:
        rows = (abi.Operand * 5)()
        count = abi.Size()
        vm.check(abi.lib().va_cpython_inst_operands(self._native(), rows, 5, count))
        return tuple(Operand._copy(rows[k]) for k in range(count.value))

    @property
    def mnemonic(self) -> str:
        name = abi.Name()
        vm.check(abi.lib().va_cpython_inst_mnemonic(self._native(), name))
        return C.string_at(name.data, name.len).decode("utf-8")

    @property
    def effects(self) -> Effects:
        out = abi.Effects()
        vm.check(abi.lib().va_cpython_inst_effects(self._native(), out))
        return Effects._copy(out)

    def cache_bytes(self) -> bytes:
        return vm.replacement(abi.lib().va_cpython_inst_cache_bytes, self._native())

    def reconstruct_bytes(self) -> bytes:
        out = (abi.U8 * 16)()
        length = abi.Size(len(out))
        vm.check(abi.lib().va_cpython_inst_reconstruct_bytes(self._native(), out, length))
        return bytes(out[:length.value])

    def arg(self) -> int | None:
        has_arg = abi.U8()
        val = abi.U32()
        vm.check(abi.lib().va_cpython_inst_arg(self._native(), C.addressof(has_arg), val))
        return val.value if has_arg.value else None

    def target(self) -> int | None:
        has_target = abi.U8()
        val = abi.U64()
        vm.check(abi.lib().va_cpython_inst_target(self._native(), C.addressof(has_target), val))
        return val.value if has_target.value else None

    def expand(self, profile: Profile, data: Buffer | None = None) -> Instruction:
        owner = abi.Buffers()
        source = b"" if data is None else _freeze(data)
        addr = owner.address(source, 0) if source else None
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        vm.check(abi.lib().va_cpython_inst_expand(profile._raw(), self._native(), addr, len(source), None, out))
        c = out.origin
        return Instruction._copy(out, profile, Cursor(c.ip, c.a, c.b, c.position))

    def format(self) -> str:
        return vm.replacement(abi.lib().va_cpython_inst_format, self._native()).decode("utf-8")

    def encode(self, ip: int | None = None) -> bytes:
        at = self.ip if ip is None else _uint(ip)
        return vm.replacement(abi.lib().va_cpython_inst_encode, self._native(), at)


class CPythonAssembler(Assembler):
    """Label-aware block assembler for baseline CPython 3.11/3.12."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = _py_profile(profile)
        self.profile.validate()

    def instruction(self, mnemonic: str, *args: Operand) -> None:
        self.emit(python_select(self.profile, mnemonic, *args))
