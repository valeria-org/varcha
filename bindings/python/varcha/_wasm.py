"""WebAssembly core/extension helpers, validation, and 32-byte WasmInst records."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Iterable

from . import _abi as abi
from . import _vmabi as vm
from ._engine import (Buffer, Cursor, Effects, Flow, Instruction, Operand, Profile, Status,
                      Target, VarchaError, _freeze, _signed, _uint)
from ._layout import Assembler


class WasmArgument(IntEnum):
    BLOCK = 1
    DEPTH = 2
    DEPTHS = 3
    CATCHES = 4
    VALUE_TYPE = 5
    TYPE = 6
    FUNCTION = 7
    GLOBAL = 8
    LOCAL = 9
    TABLE = 10
    MEMORY = 11
    ELEMENT = 12
    DATA = 13
    TAG = 14
    FIELD = 15
    ALIGNMENT = 16
    OFFSET = 17
    COUNT = 18
    LANE = 19
    VECTOR = 20
    SHUFFLE = 21
    INTEGER = 22
    FLOAT_BITS = 23
    HEAP = 24
    CAST_FLAGS = 25


class WasmSpace(IntEnum):
    TYPE = 0
    FUNCTION = 1
    GLOBAL = 2
    LOCAL = 3
    TABLE = 4
    MEMORY = 5
    ELEMENT = 6
    DATA = 7
    TAG = 8


class WasmCheck(IntEnum):
    STRUCTURE = 0
    MVP = 1
    TYPED = 2


class WasmReference(IntEnum):
    EXNREF = 0x69
    ARRAYREF = 0x6A
    STRUCTREF = 0x6B
    I31REF = 0x6C
    EQREF = 0x6D
    ANYREF = 0x6E
    EXTERNREF = 0x6F
    FUNCREF = 0x70
    NULLREF = 0x71
    NULLEXTERNREF = 0x72
    NULLFUNCREF = 0x73
    NULLEXNREF = 0x74


class WasmGcShape(IntEnum):
    NONE = 0
    TYPE = 1
    FIELD = 2
    FIXED = 3
    DATA = 4
    ELEMENT = 5
    COPY = 6
    HEAP = 7
    BRANCH = 8


class WasmCatchKind(IntEnum):
    CATCH = 0
    CATCH_REF = 1
    CATCH_ALL = 2
    CATCH_ALL_REF = 3


class WasmStackType(IntEnum):
    NO_VALUE = 0
    ADDRESS = 1
    I32 = 2
    I64 = 3
    F32 = 4
    F64 = 5
    V128 = 6


class WasmSimdShape(IntEnum):
    PLAIN = 0
    VECTOR = 1
    SHUFFLE = 2
    LANE = 3
    MEMORY = 4


class WasmAtomicKind(IntEnum):
    NOTIFY = 0
    WAIT32 = 1
    WAIT64 = 2
    FENCE = 3
    LOAD = 4
    STORE = 5
    ADD = 6
    SUB = 7
    AND = 8
    OR = 9
    XOR = 10
    XCHG = 11
    CMPXCHG = 12


@dataclass(frozen=True, slots=True)
class WasmOperator:
    name: str
    code: int
    available: bool
    max_align: int
    lanes: int
    arguments: tuple[WasmArgument, ...]


@dataclass(frozen=True, slots=True)
class WasmIndexEdit:
    space: WasmSpace
    old_index: int
    new_index: int


@dataclass(frozen=True, slots=True)
class WasmSection:
    offset: int
    len: int
    payload_offset: int
    payload_len: int
    id: int


@dataclass(frozen=True, slots=True)
class WasmBody:
    index: int
    offset: int
    len: int
    locals_offset: int
    locals_len: int
    expression_offset: int
    expression_len: int


@dataclass(frozen=True, slots=True)
class WasmDiagnostic:
    offset: int
    function: int | None
    section: int
    replacement: bool
    valid: bool


@dataclass(frozen=True, slots=True)
class WasmModule:
    sections: tuple[WasmSection, ...]
    bodies: tuple[WasmBody, ...]


@dataclass(frozen=True, slots=True)
class WasmGcOperator:
    name: str
    code: int
    shape: WasmGcShape
    pop: int
    push: int


@dataclass(frozen=True, slots=True)
class WasmHeap:
    abstract_type: int = 0
    index: int = 0
    nullable: bool = False

    def _raw(self) -> abi.WasmHeap:
        return abi.WasmHeap(_uint(self.abstract_type, 32), _uint(self.index, 32), 1 if self.nullable else 0)


@dataclass(frozen=True, slots=True)
class WasmGcImmediate:
    shape: WasmGcShape
    type_index: int = 0
    field: int = 0
    count: int = 0
    data: int = 0
    element: int = 0
    source_type: int = 0
    depth: int = 0
    source: WasmHeap = WasmHeap()
    target: WasmHeap = WasmHeap()

    def _raw(self) -> abi.WasmGcImmediate:
        return abi.WasmGcImmediate(int(WasmGcShape(self.shape)), _uint(self.type_index, 32),
                                   _uint(self.field, 32), _uint(self.count, 32),
                                   _uint(self.data, 32), _uint(self.element, 32),
                                   _uint(self.source_type, 32), _uint(self.depth, 32),
                                   self.source._raw(), self.target._raw())


@dataclass(frozen=True, slots=True)
class WasmCatch:
    kind: WasmCatchKind
    tag: int
    depth: int


@dataclass(frozen=True, slots=True)
class WasmSimdOperator:
    name: str
    code: int
    inputs: tuple[WasmStackType, WasmStackType, WasmStackType]
    result: WasmStackType
    shape: WasmSimdShape
    lanes: int
    max_align: int


@dataclass(frozen=True, slots=True)
class WasmAtomicOperator:
    name: str
    code: int
    inputs: tuple[WasmStackType, WasmStackType, WasmStackType]
    result: WasmStackType
    kind: WasmAtomicKind
    align: int


def _wasm_profile(profile: Profile | None) -> Profile:
    return Profile.default(Target.WASM) if profile is None else profile


def _copy_diag(d: abi.WasmDiagnostic) -> WasmDiagnostic:
    return WasmDiagnostic(d.offset, d.function if d.has_function else None,
                          d.section, bool(d.replacement), bool(d.valid))


def _payload(p: Profile, origin: Cursor, fn, *args) -> Instruction:
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    needed = abi.Size()
    rc = fn(*args, None, 0, needed, out)
    if rc == Status.CAPACITY:
        storage = (abi.U8 * needed.value)()
        vm.check(fn(*args, storage, len(storage), needed, out))
        if needed.value != len(storage):
            raise VarchaError(Status.CONTEXT)
    else:
        vm.check(rc)
    i = Instruction._copy(out, p, origin)
    object.__setattr__(i, "_pristine", False)
    return i


def wasm_from_encoding(profile: Profile, wire: Buffer) -> Instruction:
    raw = _freeze(wire)
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_wasm_from_encoding(profile._raw(), vm.span(raw, buffers), out))
    return Instruction._copy(out, profile, Cursor())


def wasm_operators(profile: Profile) -> tuple[WasmOperator, ...]:
    count = abi.Size()
    rc = abi.lib().va_wasm_operators(profile._raw(), None, 0, count)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    rows = (abi.WasmOperator * count.value)()
    vm.check(abi.lib().va_wasm_operators(profile._raw(), rows, len(rows), count))
    return tuple(
        WasmOperator(C.string_at(r.name.data, r.name.len).decode("ascii"), r.code,
                     bool(r.available), r.max_align, r.lanes,
                     tuple(WasmArgument(a) for a in r.arguments[:r.count]))
        for r in rows[:count.value]
    )


def wasm_select(profile: Profile, mnemonic: str, *args: Operand, code: int = -1) -> Instruction:
    text = mnemonic.encode("ascii")
    buffers = abi.Buffers()
    key = abi.Name(buffers.address(text), len(text))
    ops = (abi.Operand * len(args))(*(op._raw(buffers) for op in args))
    return _payload(profile, Cursor(), abi.lib().va_wasm_select,
                    profile._raw(), key, _signed(code), ops, len(ops))


def wasm_depths(inst: Instruction) -> tuple[int, ...]:
    buffers = abi.Buffers()
    view = inst._raw(buffers)
    count = abi.Size()
    rc = abi.lib().va_wasm_depths(view, None, 0, count)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    rows = (abi.U32 * count.value)()
    vm.check(abi.lib().va_wasm_depths(view, rows, len(rows), count))
    return tuple(rows[:count.value])


def wasm_br_table(profile: Profile, arms: Iterable[int], default_depth: int) -> Instruction:
    vals = tuple(_uint(a, 32) for a in arms)
    arr = (abi.U32 * len(vals))(*vals)
    return _payload(profile, Cursor(), abi.lib().va_wasm_br_table,
                    profile._raw(), arr, len(arr), _uint(default_depth, 32))


def wasm_with_depths(inst: Instruction, values: Iterable[int]) -> Instruction:
    vals = tuple(_uint(v, 32) for v in values)
    arr = (abi.U32 * len(vals))(*vals)
    buffers = abi.Buffers()
    return _payload(inst.profile, inst.origin, abi.lib().va_wasm_with_depths,
                    inst._raw(buffers), arr, len(arr))


def wasm_with_labels(inst: Instruction, scope: Iterable[int], targets: Iterable[int]) -> Instruction:
    svals = tuple(_uint(v, 32) for v in scope)
    tvals = tuple(_uint(v, 32) for v in targets)
    sarr = (abi.U32 * len(svals))(*svals)
    tarr = (abi.U32 * len(tvals))(*tvals)
    buffers = abi.Buffers()
    return _payload(inst.profile, inst.origin, abi.lib().va_wasm_with_labels,
                    inst._raw(buffers), sarr, len(sarr), tarr, len(tarr))


def wasm_remap(inst: Instruction, edits: Iterable[WasmIndexEdit]) -> Instruction:
    rows = tuple(abi.WasmIndexEdit(int(WasmSpace(e.space)), _uint(e.old_index, 32), _uint(e.new_index, 32))
                 for e in edits)
    arr = (abi.WasmIndexEdit * len(rows))(*rows)
    buffers = abi.Buffers()
    return _payload(inst.profile, inst.origin, abi.lib().va_wasm_remap,
                    inst._raw(buffers), arr, len(arr))


def wasm_read(profile: Profile, source: Buffer) -> WasmModule:
    raw = _freeze(source)
    buffers = abi.Buffers()
    sp = vm.span(raw, buffers)
    info = abi.WasmModule(size=C.sizeof(abi.WasmModule))
    rc = abi.lib().va_wasm_read(profile._raw(), sp, info, None, 0, None, 0)
    if rc != Status.CAPACITY:
        vm.check(rc)
    sections = (abi.WasmSection * info.sections)()
    bodies = (abi.WasmBody * info.bodies)()
    vm.check(abi.lib().va_wasm_read(profile._raw(), sp, info, sections, len(sections), bodies, len(bodies)))
    return WasmModule(
        tuple(WasmSection(s.offset, s.len, s.payload_offset, s.payload_len, s.id) for s in sections),
        tuple(WasmBody(b.index, b.offset, b.len, b.locals_offset, b.locals_len,
                       b.expression_offset, b.expression_len) for b in bodies),
    )


def wasm_check_body(profile: Profile, source: Buffer, index: int) -> None:
    raw = _freeze(source)
    buffers = abi.Buffers()
    vm.check(abi.lib().va_wasm_check_body(profile._raw(), vm.span(raw, buffers), _uint(index, 32)))


def wasm_validate(profile: Profile, source: Buffer) -> WasmDiagnostic | None:
    """Return None when valid, or WasmDiagnostic describing the error."""
    raw = _freeze(source)
    buffers = abi.Buffers()
    diag = abi.WasmDiagnostic()
    rc = abi.lib().va_wasm_validate(profile._raw(), vm.span(raw, buffers), diag)
    if rc == Status.OK:
        return None
    if diag.valid:
        return _copy_diag(diag)
    vm.check(rc)
    return None


def wasm_replace(profile: Profile, source: Buffer, index: int, expression: Buffer,
                 check: WasmCheck = WasmCheck.TYPED) -> bytes:
    raw, expr = _freeze(source), _freeze(expression)
    buffers = abi.Buffers()
    diag = abi.WasmDiagnostic()
    fn = abi.lib().va_wasm_replace
    args = (profile._raw(), vm.span(raw, buffers), _uint(index, 32), vm.span(expr, buffers), int(WasmCheck(check)))
    needed = abi.Size()
    rc = fn(*args, None, 0, needed, diag)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return b""
    dst = (abi.U8 * needed.value)()
    vm.check(fn(*args, dst, len(dst), needed, diag))
    return bytes(dst[:needed.value])


def wasm_gc(subopcode: int) -> WasmGcOperator:
    out = abi.WasmGcOperator()
    vm.check(abi.lib().va_wasm_gc(_uint(subopcode, 32), out))
    return WasmGcOperator(C.string_at(out.name.data, out.name.len).decode("ascii"),
                          out.code, WasmGcShape(out.shape), out.pop, out.push)


def wasm_gc_immediate_of(inst: Instruction) -> WasmGcImmediate:
    buffers = abi.Buffers()
    out = abi.WasmGcImmediate()
    vm.check(abi.lib().va_wasm_gc_immediate_of(inst._raw(buffers), out))
    return WasmGcImmediate(
        WasmGcShape(out.shape), out.type_index, out.field, out.count, out.data, out.element,
        out.source_type, out.depth,
        WasmHeap(out.source.abstract_type, out.source.index, bool(out.source.nullable)),
        WasmHeap(out.target.abstract_type, out.target.index, bool(out.target.nullable)),
    )


def wasm_gc_make(profile: Profile, subopcode: int, arg: WasmGcImmediate) -> bytes:
    return vm.replacement(abi.lib().va_wasm_gc_make, profile._raw(), _uint(subopcode, 32), arg._raw())


def wasm_ref_eq(profile: Profile) -> bytes:
    return vm.replacement(abi.lib().va_wasm_ref_eq, profile._raw())


def wasm_catches(inst: Instruction) -> tuple[WasmCatch, ...]:
    buffers = abi.Buffers()
    view = inst._raw(buffers)
    count = abi.Size()
    rc = abi.lib().va_wasm_catches(view, None, 0, count)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    rows = (abi.WasmCatch * count.value)()
    vm.check(abi.lib().va_wasm_catches(view, rows, len(rows), count))
    return tuple(WasmCatch(WasmCatchKind(r.kind), r.tag, r.depth) for r in rows[:count.value])


def wasm_exception(profile: Profile, code: int, immediate: Operand | None = None,
                   clauses: Iterable[WasmCatch] = ()) -> bytes:
    buffers = abi.Buffers()
    rows = tuple(abi.WasmCatch(int(WasmCatchKind(c.kind)), _uint(c.tag, 32), _uint(c.depth, 32))
                 for c in clauses)
    arr = (abi.WasmCatch * len(rows))(*rows)
    return vm.replacement(abi.lib().va_wasm_exception, profile._raw(), _uint(code, 32),
                          abi.Operand() if immediate is None else immediate._raw(buffers), arr, len(arr))


def wasm_try_table(block: int | Buffer, clauses: Iterable[WasmCatch],
                   profile: Profile | None = None) -> Instruction:
    p = _wasm_profile(profile)
    op = Operand.signed(block) if isinstance(block, int) else Operand.raw(block)
    return wasm_from_encoding(p, wasm_exception(p, 31, op, clauses))


def wasm_throw(tag: int, profile: Profile | None = None) -> Instruction:
    p = _wasm_profile(profile)
    return wasm_from_encoding(p, wasm_exception(p, 8, Operand.index(_uint(tag, 32))))


def wasm_throw_ref(profile: Profile | None = None) -> Instruction:
    p = _wasm_profile(profile)
    return wasm_from_encoding(p, wasm_exception(p, 10, None))


def wasm_tag_types(profile: Profile, source: Buffer) -> tuple[int, ...]:
    raw = _freeze(source)
    buffers = abi.Buffers()
    sp = vm.span(raw, buffers)
    count = abi.Size()
    rc = abi.lib().va_wasm_tag_types(profile._raw(), sp, None, 0, count)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    rows = (abi.U32 * count.value)()
    vm.check(abi.lib().va_wasm_tag_types(profile._raw(), sp, rows, len(rows), count))
    return tuple(rows[:count.value])


def wasm_replace_tags(profile: Profile, source: Buffer, types: Iterable[int]) -> bytes:
    raw = _freeze(source)
    vals = tuple(_uint(t, 32) for t in types)
    arr = (abi.U32 * len(vals))(*vals)
    buffers = abi.Buffers()
    diag = abi.WasmDiagnostic()
    fn = abi.lib().va_wasm_replace_tags
    args = (profile._raw(), vm.span(raw, buffers), arr, len(arr))
    needed = abi.Size()
    rc = fn(*args, None, 0, needed, diag)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return b""
    dst = (abi.U8 * needed.value)()
    vm.check(fn(*args, dst, len(dst), needed, diag))
    return bytes(dst[:needed.value])


def wasm_atomic(subopcode: int) -> WasmAtomicOperator:
    out = abi.AtomicOperator()
    vm.check(abi.lib().va_wasm_atomic(_uint(subopcode, 32), out))
    return WasmAtomicOperator(
        C.string_at(out.name.data, out.name.len).decode("ascii"),
        out.code,
        (WasmStackType(out.inputs[0]), WasmStackType(out.inputs[1]), WasmStackType(out.inputs[2])),
        WasmStackType(out.result),
        WasmAtomicKind(out.kind),
        out.align,
    )


def wasm_simd(subopcode: int) -> WasmSimdOperator:
    out = abi.SimdOperator()
    vm.check(abi.lib().va_wasm_simd(_uint(subopcode, 32), out))
    return WasmSimdOperator(
        C.string_at(out.name.data, out.name.len).decode("ascii"),
        out.code,
        (WasmStackType(out.inputs[0]), WasmStackType(out.inputs[1]), WasmStackType(out.inputs[2])),
        WasmStackType(out.result),
        WasmSimdShape(out.shape),
        out.lanes,
        out.max_align,
    )


@dataclass(frozen=True, slots=True)
class WasmInst:
    """Owned 32-byte WebAssembly instruction record."""

    ip: int
    advance: int
    modifiers: int
    len: int
    opcode_offset: int
    code: int
    flow: Flow
    available: bool
    operand_count: int
    _raw: bytes = field(repr=False, compare=True)

    @classmethod
    def _copy(cls, row: abi.WasmInst) -> WasmInst:
        h = abi.WasmHeader()
        vm.check(abi.lib().va_wasm_inst_header(row, h))
        return cls(h.wasm_ip, h.wasm_advance, h.wasm_modifiers, h.wasm_len, h.wasm_opcode_offset,
                   h.wasm_code, Flow(h.wasm_flow), bool(h.wasm_available), h.wasm_operand_count,
                   bytes(row))

    def _native(self) -> abi.WasmInst:
        return abi.WasmInst.from_buffer_copy(self._raw)

    @classmethod
    def pack(cls, view: Instruction) -> WasmInst:
        buffers = abi.Buffers()
        out = abi.WasmInst()
        vm.check(abi.lib().va_wasm_inst_pack(view._raw(buffers), out))
        return cls._copy(out)

    @classmethod
    def from_bits(cls, words: Iterable[int]) -> WasmInst:
        vals = tuple(_uint(w) for w in words)
        if len(vals) != 4:
            raise ValueError("expected 4 u64 words")
        arr = (abi.U64 * 4)(*vals)
        out = abi.WasmInst()
        vm.check(abi.lib().va_wasm_inst_from_bits(arr, out))
        return cls._copy(out)

    def to_bits(self) -> tuple[int, int, int, int]:
        out = (abi.U64 * 4)()
        vm.check(abi.lib().va_wasm_inst_to_bits(self._native(), out))
        return (out[0], out[1], out[2], out[3])

    @property
    def operands(self) -> tuple[Operand, ...]:
        native = self._native()
        rows = (abi.Operand * 5)()
        count = abi.Size()
        needed = abi.Size()
        rc = abi.lib().va_wasm_inst_operands(native, rows, 5, count, None, 0, needed)
        if rc != Status.CAPACITY:
            vm.check(rc)
        storage = (abi.U8 * needed.value)() if needed.value else None
        vm.check(abi.lib().va_wasm_inst_operands(native, rows, 5, count, storage, needed.value, needed))
        return tuple(Operand._copy(rows[k]) for k in range(count.value))

    @property
    def mnemonic(self) -> str:
        name = abi.Name()
        vm.check(abi.lib().va_wasm_inst_mnemonic(self._native(), name))
        return C.string_at(name.data, name.len).decode("utf-8")

    @property
    def effects(self) -> Effects:
        out = abi.Effects()
        vm.check(abi.lib().va_wasm_inst_effects(self._native(), out))
        return Effects._copy(out)

    def expand(self, profile: Profile, data: Buffer | None = None) -> Instruction:
        native = self._native()
        owner = abi.Buffers()
        source = b"" if data is None else _freeze(data)
        addr = owner.address(source, 0) if source else None
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        needed = abi.Size()
        rc = abi.lib().va_wasm_inst_expand(profile._raw(), native, addr, len(source), None,
                                           None, 0, needed, out)
        if rc != Status.CAPACITY:
            vm.check(rc)
        storage = (abi.U8 * needed.value)() if needed.value else None
        out.size = C.sizeof(abi.Instruction)
        vm.check(abi.lib().va_wasm_inst_expand(profile._raw(), native, addr, len(source), None,
                                               storage, needed.value, needed, out))
        c = out.origin
        return Instruction._copy(out, profile, Cursor(c.ip, c.a, c.b, c.position))

    def format(self) -> str:
        return vm.replacement(abi.lib().va_wasm_inst_format, self._native()).decode("utf-8")

    def encode(self, ip: int | None = None) -> bytes:
        at = self.ip if ip is None else _uint(ip)
        return vm.replacement(abi.lib().va_wasm_inst_encode, self._native(), at)


class WasmAssembler(Assembler):
    """Label-aware block assembler for WebAssembly."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = _wasm_profile(profile)
        self.profile.validate()

    def instruction(self, mnemonic: str, *args: Operand, code: int = -1) -> None:
        self.emit(wasm_select(self.profile, mnemonic, *args, code=code))
