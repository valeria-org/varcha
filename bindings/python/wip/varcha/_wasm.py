"""Immutable WebAssembly modules, type checks, exceptions and GC operators."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Iterable, Mapping

from . import _abi as abi
from . import _vmabi as vm
from ._engine import (
    Buffer, Cursor, Decoder, Instruction, Operand, Profile, Status, Target, VarchaError,
    _freeze, _uint,
)


class _Operator(C.Structure):
    _fields_ = [("name", abi.Name), ("code", abi.U32), ("available", abi.U8),
                ("max_align", C.c_int8), ("lanes", abi.U8), ("count", abi.U8),
                ("arguments", abi.U8 * 4)]


class _IndexEdit(C.Structure):
    _fields_ = [("space", abi.U32), ("old_index", abi.U32), ("new_index", abi.U32)]


class _Catch(C.Structure):
    _fields_ = [("kind", abi.U32), ("tag", abi.U32), ("depth", abi.U32)]


class _Heap(C.Structure):
    _fields_ = [("abstract_type", abi.U32), ("index", abi.U32), ("nullable", abi.U32)]


class _GcOperator(C.Structure):
    _fields_ = [("name", abi.Name), ("code", abi.U32), ("shape", abi.U32),
                ("pop", abi.I32), ("push", abi.I32)]


class _GcImmediate(C.Structure):
    _fields_ = [("shape", abi.U32), ("type_index", abi.U32), ("field", abi.U32),
                ("count", abi.U32), ("data", abi.U32), ("element", abi.U32),
                ("source_type", abi.U32), ("depth", abi.U32), ("source", _Heap), ("target", _Heap)]


class _Module(C.Structure):
    _fields_ = [("size", abi.U32), ("sections", abi.Size), ("bodies", abi.Size)]


class _Section(C.Structure):
    _fields_ = [("offset", abi.Size), ("len", abi.Size), ("payload_offset", abi.Size),
                ("payload_len", abi.Size), ("id", abi.U8)]


class _Body(C.Structure):
    _fields_ = [("offset", abi.Size), ("len", abi.Size), ("locals_offset", abi.Size),
                ("locals_len", abi.Size), ("expression_offset", abi.Size),
                ("expression_len", abi.Size), ("index", abi.U32)]


class _Diagnostic(C.Structure):
    _fields_ = [("offset", abi.Size), ("function", abi.U32), ("section", abi.U8),
                ("has_function", abi.U8), ("replacement", abi.U8), ("valid", abi.U8)]

    def check(self, rc: int) -> None:
        if rc and self.valid:
            diagnostic = WasmDiagnostic(self.offset, self.section,
                                        self.function if self.has_function else None,
                                        bool(self.replacement))
            raise WasmValidationError(Status(rc), diagnostic)
        vm.check(rc)


def configure(dll: C.CDLL, path: Path) -> None:
    p, size = abi.P, abi.Size
    module = [abi.Profile, abi.Span]
    payload = [abi.Ptr, size, p(size), p(abi.Instruction)]
    for name, args in (
        ("va_wasm_from_encoding", [*module, p(abi.Instruction)]),
        ("va_wasm_operators", [abi.Profile, p(_Operator), size, p(size)]),
        ("va_wasm_select", [abi.Profile, abi.Name, abi.I32, p(abi.Operand), size, *payload]),
        ("va_wasm_depths", [p(abi.Instruction), p(abi.U32), size, p(size)]),
        ("va_wasm_br_table", [abi.Profile, p(abi.U32), size, abi.U32, *payload]),
        ("va_wasm_with_depths", [p(abi.Instruction), p(abi.U32), size, *payload]),
        ("va_wasm_with_labels", [p(abi.Instruction), p(abi.U32), size, p(abi.U32), size, *payload]),
        ("va_wasm_remap", [p(abi.Instruction), p(_IndexEdit), size, *payload]),
        ("va_wasm_read", [*module, p(_Module), p(_Section), size, p(_Body), size]),
        ("va_wasm_check_body", [*module, abi.U32]),
        ("va_wasm_validate", [*module, p(_Diagnostic)]),
        ("va_wasm_replace", [*module, abi.U32, abi.Span, abi.U32, abi.Ptr, size, p(size), p(_Diagnostic)]),
        ("va_wasm_tag_types", [*module, p(abi.U32), size, p(size)]),
        ("va_wasm_replace_tags", [*module, p(abi.U32), size, abi.Ptr, size, p(size), p(_Diagnostic)]),
        ("va_wasm_catches", [p(abi.Instruction), p(_Catch), size, p(size)]),
        ("va_wasm_exception", [abi.Profile, abi.U32, abi.Operand, p(_Catch), size,
                               abi.Ptr, size, p(size)]),
        ("va_wasm_gc", [abi.U32, p(_GcOperator)]),
        ("va_wasm_gc_immediate_of", [p(abi.Instruction), p(_GcImmediate)]),
        ("va_wasm_gc_make", [abi.Profile, abi.U32, _GcImmediate, abi.Ptr, size, p(size)]),
        ("va_wasm_ref_eq", [abi.Profile, abi.Ptr, size, p(size)]),
    ):
        if not hasattr(dll, name):
            raise ImportError(f"Varcha library at {path} lacks the required {name} entry point")
        fn = getattr(dll, name)
        fn.argtypes = args
        fn.restype = abi.I32


class WasmReference(IntEnum):
    """Abstract heap bytes, also the shorthand nullable reference types."""
    EXNREF = 0x69
    ARRAYREF = 0x6a
    STRUCTREF = 0x6b
    I31REF = 0x6c
    EQREF = 0x6d
    ANYREF = 0x6e
    EXTERNREF = 0x6f
    FUNCREF = 0x70
    NULLREF = 0x71
    NULLEXTERNREF = 0x72
    NULLFUNCREF = 0x73
    NULLEXNREF = 0x74


@dataclass(frozen=True, slots=True)
class WasmHeap:
    """Use a WasmReference for an abstract heap, an int for a concrete type index.

    Only cast branches carry a nullable bit in each heap descriptor.
    """
    heap: WasmReference | int
    nullable: bool = False
    # IntEnum(0x6e) compares equal to integer 110, but these have different
    # type spaces and different signed LEB33 wire encodings.
    _abstract: bool = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_abstract", isinstance(self.heap, WasmReference))
        if not self._abstract:
            object.__setattr__(self, "heap", _uint(self.heap, 32))
        if not isinstance(self.nullable, bool):
            raise TypeError("nullable must be bool")

    def _raw(self) -> _Heap:
        if self._abstract:
            return _Heap(self.heap, 0, self.nullable)
        return _Heap(0, self.heap, self.nullable)

    @classmethod
    def _from_abi(cls, raw: _Heap) -> WasmHeap:
        return cls(WasmReference(raw.abstract_type) if raw.abstract_type else raw.index,
                   bool(raw.nullable))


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


@dataclass(frozen=True, slots=True)
class WasmGcImmediate:
    """FB operator fields. COPY uses type_index for its destination.

    HEAP takes target only, with nullability determined by the subopcode.
    BRANCH takes depth and both heaps. Unused integer fields must be zero.
    """
    shape: WasmGcShape = WasmGcShape.NONE
    type_index: int = 0
    field: int = 0
    count: int = 0
    data: int = 0
    element: int = 0
    source_type: int = 0
    depth: int = 0
    source: WasmHeap | None = None
    target: WasmHeap | None = None

    def __post_init__(self) -> None:
        kind = WasmGcShape(self.shape)
        object.__setattr__(self, "shape", kind)
        for name in ("type_index", "field", "count", "data", "element", "source_type", "depth"):
            object.__setattr__(self, name, _uint(getattr(self, name), 32))
        for name, needed in (("source", kind == WasmGcShape.BRANCH),
                             ("target", kind in (WasmGcShape.BRANCH, WasmGcShape.HEAP))):
            value = getattr(self, name)
            if value is not None and not isinstance(value, WasmHeap):
                raise TypeError(f"{name} must be a WasmHeap")
            if needed != (value is not None):
                raise ValueError(f"{name} does not match the {kind.name} shape")

    def _raw(self) -> _GcImmediate:
        return _GcImmediate(self.shape, self.type_index, self.field, self.count,
                            self.data, self.element, self.source_type, self.depth,
                            self.source._raw() if self.source else _Heap(),
                            self.target._raw() if self.target else _Heap())


def _gc_immediate(i: Instruction) -> WasmGcImmediate:
    buffers, arg = abi.Buffers(), _GcImmediate()
    vm.check(abi.lib().va_wasm_gc_immediate_of(i._raw(buffers), arg))
    shape = WasmGcShape(arg.shape)
    source = WasmHeap._from_abi(arg.source) if shape == WasmGcShape.BRANCH else None
    target = (WasmHeap._from_abi(arg.target)
              if shape in (WasmGcShape.HEAP, WasmGcShape.BRANCH) else None)
    return WasmGcImmediate(shape, arg.type_index, arg.field, arg.count, arg.data,
                           arg.element, arg.source_type, arg.depth, source, target)


@dataclass(frozen=True, slots=True)
class WasmGcOperator:
    """Context-dependent stack counts are None."""
    name: str
    code: int
    shape: WasmGcShape
    pop: int | None
    push: int | None


def wasm_gc(subopcode: int) -> WasmGcOperator | None:
    """Look up a GC subopcode after prefix 0xfb, independent of the profile."""
    op = _GcOperator()
    status = abi.lib().va_wasm_gc(_uint(subopcode, 32), op)
    if status == Status.UNSUPPORTED:
        return None
    vm.check(status)
    return WasmGcOperator(C.string_at(op.name.data, op.name.len).decode(), op.code,
                          WasmGcShape(op.shape), None if op.pop < 0 else op.pop,
                          None if op.push < 0 else op.push)


def wasm_from_encoding(profile: Profile, wire: Buffer) -> Instruction:
    """Build a fresh instruction from one operator, without an original byte span."""
    if not isinstance(profile, Profile):
        raise TypeError("expected Profile")
    buffers = abi.Buffers()
    view = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_wasm_from_encoding(profile._raw(), vm.span(_freeze(wire), buffers), view))
    return Instruction._copy(view, profile, Cursor())


def _gc_build(profile: Profile | None, fn, *args) -> Instruction:
    p = profile if profile is not None else Profile.named(Target.WASM, "wasm-gc")
    if not isinstance(p, Profile):
        raise TypeError("expected Profile")
    wire = vm.replacement(fn, p._raw(), *args)
    return wasm_from_encoding(p, wire)


def wasm_gc_make(subopcode: int, arg: WasmGcImmediate = WasmGcImmediate(),
                 profile: Profile | None = None) -> Instruction:
    """Construct an FB-prefixed instruction, defaulting to the wasm-gc preset."""
    if not isinstance(arg, WasmGcImmediate):
        raise TypeError("expected WasmGcImmediate")
    return _gc_build(profile, abi.lib().va_wasm_gc_make, _uint(subopcode, 32), arg._raw())


def wasm_ref_eq(profile: Profile | None = None) -> Instruction:
    """Construct the unprefixed 0xd3 reference equality operator."""
    return _gc_build(profile, abi.lib().va_wasm_ref_eq)


class WasmCatchKind(IntEnum):
    CATCH = 0
    CATCH_REF = 1
    CATCH_ALL = 2
    CATCH_ALL_REF = 3


@dataclass(frozen=True, slots=True)
class WasmCatch:
    """One try_table clause. Depth zero refers to the enclosing label."""
    kind: WasmCatchKind
    depth: int
    tag: int | None = None

    def __post_init__(self) -> None:
        kind = WasmCatchKind(self.kind)
        if (kind < WasmCatchKind.CATCH_ALL) != (self.tag is not None):
            raise ValueError("only catch and catch_ref take a required tag")
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "depth", _uint(self.depth, 32))
        if self.tag is not None:
            object.__setattr__(self, "tag", _uint(self.tag, 32))


def _read_list(entry, fn, *args):
    n = abi.Size()
    rc = fn(*args, None, 0, n)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    result = (entry * n.value)()
    vm.check(fn(*args, result, len(result), n))
    return result


class WasmArgument(IntEnum):
    """Roles of effective operands, distinct from values on the Wasm stack."""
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


@dataclass(frozen=True, slots=True)
class WasmOperator:
    """Availability covers the opcode. Some operands need additional features."""
    profile: Profile
    mnemonic: str
    code: int
    available: bool
    arguments: tuple[WasmArgument, ...]
    max_align: int | None
    lanes: int | None

    def select(self, *operands: Operand) -> Instruction:
        """Construct this exact identity, including any nullability distinction."""
        return wasm_select(self.profile, self.mnemonic, *operands, code=self.code)


def wasm_operators(profile: Profile) -> tuple[WasmOperator, ...]:
    """Return all assigned forms in ascending ID order, including disabled ones."""
    if not isinstance(profile, Profile):
        raise TypeError("expected Profile")
    ops = _read_list(_Operator, abi.lib().va_wasm_operators, profile._raw())
    return tuple(WasmOperator(profile, C.string_at(o.name.data, o.name.len).decode(),
                              o.code, bool(o.available),
                              tuple(WasmArgument(a) for a in o.arguments[:o.count]),
                              o.max_align if o.max_align >= 0 else None, o.lanes or None)
                 for o in ops)


def wasm_select(profile: Profile, mnemonic: str, *operands: Operand,
                code: int | None = None) -> Instruction:
    """Build a checked operator. Specify the full ID for ref.test and ref.cast."""
    if not isinstance(profile, Profile) or not isinstance(mnemonic, str):
        raise TypeError("expected Profile and mnemonic")
    if not all(isinstance(op, Operand) for op in operands):
        raise TypeError("expected Operand values")
    buffers = abi.Buffers()
    text = mnemonic.encode()
    name = abi.Name(buffers.address(text), len(text))
    args = (abi.Operand * len(operands))(*(op._raw(buffers) for op in operands))
    return _operand_result(profile, Cursor(), abi.lib().va_wasm_select, profile._raw(), name,
                           -1 if code is None else _uint(code, 31), args, len(args))


class WasmSpace(IntEnum):
    """Module and function index spaces, independent of control label depths."""
    TYPE = 0
    FUNCTION = 1
    GLOBAL = 2
    LOCAL = 3
    TABLE = 4
    MEMORY = 5
    ELEMENT = 6
    DATA = 7
    TAG = 8


def _depths(i: Instruction) -> tuple[int, ...]:
    buffers = abi.Buffers()
    return tuple(_read_list(abi.U32, abi.lib().va_wasm_depths, i._raw(buffers)))


def _operand_result(profile: Profile, origin: Cursor, fn, *args) -> Instruction:
    view = abi.Instruction(size=C.sizeof(abi.Instruction))
    needed = abi.Size()
    rc = fn(*args, None, 0, needed, view)
    if rc == Status.CAPACITY:
        storage = (abi.U8 * needed.value)()
        vm.check(fn(*args, storage, len(storage), needed, view))
        if needed.value != len(storage):
            raise VarchaError(Status.CONTEXT)
    else:
        vm.check(rc)
    item = Instruction._copy(view, profile, origin)
    object.__setattr__(item, "_pristine", False)
    return item


def _depth_array(depths: Iterable[int]):
    values = tuple(_uint(d, 32) for d in depths)
    return (abi.U32 * len(values))(*values)


def wasm_br_table(arms: Iterable[int], default: int, profile: Profile | None = None) -> Instruction:
    """Build a br_table from its arm depths and a mandatory default label depth."""
    p = profile if profile is not None else Profile.named(Target.WASM, "core")
    if not isinstance(p, Profile):
        raise TypeError("expected Profile")
    values = _depth_array(arms)
    return _operand_result(p, Cursor(), abi.lib().va_wasm_br_table, p._raw(),
                           values, len(values), _uint(default, 32))


def _with_depths(i: Instruction, depths: Iterable[int]) -> Instruction:
    values = _depth_array(depths)
    buffers = abi.Buffers()
    return _operand_result(i.profile, i.origin, abi.lib().va_wasm_with_depths, i._raw(buffers),
                           values, len(values))


def _with_labels(i: Instruction, scope: Iterable[int], targets: Iterable[int]) -> Instruction:
    active, refs = _depth_array(scope), _depth_array(targets)
    buffers = abi.Buffers()
    return _operand_result(i.profile, i.origin, abi.lib().va_wasm_with_labels, i._raw(buffers),
                           active, len(active), refs, len(refs))


def _remap(i: Instruction, indices: Mapping[tuple[WasmSpace, int], int]) -> Instruction:
    if not isinstance(indices, Mapping):
        raise TypeError("expected a mapping of (space, old index) to new index")
    pairs = tuple(_IndexEdit(WasmSpace(_uint(space, 32)), _uint(old, 32), _uint(new, 32))
                  for (space, old), new in indices.items())
    edits = (_IndexEdit * len(pairs))(*pairs)
    buffers = abi.Buffers()
    return _operand_result(i.profile, i.origin, abi.lib().va_wasm_remap, i._raw(buffers),
                           edits, len(edits))


def _catches(i: Instruction) -> tuple[WasmCatch, ...]:
    buffers = abi.Buffers()
    entries = _read_list(_Catch, abi.lib().va_wasm_catches, i._raw(buffers))
    return tuple(WasmCatch(WasmCatchKind(c.kind), c.depth, c.tag if c.kind < 2 else None)
                 for c in entries)


def _exception(profile: Profile | None, code: int, op: Operand | None,
               clauses: Iterable[WasmCatch] = ()) -> Instruction:
    p = profile if profile is not None else Profile.named(Target.WASM, "wasm-exceptions")
    if not isinstance(p, Profile):
        raise TypeError("expected Profile")
    raw = []
    for c in clauses:
        if not isinstance(c, WasmCatch):
            raise TypeError("expected WasmCatch")
        raw.append(_Catch(c.kind, c.tag or 0, c.depth))
    table = (_Catch * len(raw))(*raw)
    buffers = abi.Buffers()
    arg = op._raw(buffers) if op is not None else abi.Operand()
    data = vm.replacement(abi.lib().va_wasm_exception, p._raw(), code, arg, table, len(table))
    return wasm_from_encoding(p, data)


def wasm_try_table(block: int | Buffer, clauses: Iterable[WasmCatch],
                   profile: Profile | None = None) -> Instruction:
    """Use -64 for empty, a signed block type or explicit reference bytes.

    With function references enabled, 0x63 or 0x64 can be followed by
    a concrete type index encoded as signed LEB33.
    """
    op = Operand.signed(block) if isinstance(block, int) else Operand.raw(block)
    return _exception(profile, 31, op, clauses)


def wasm_throw(tag: int, profile: Profile | None = None) -> Instruction:
    """Construct a throw with a tag index in the combined imported and defined space."""
    return _exception(profile, 8, Operand.index(_uint(tag, 32)))


def wasm_throw_ref(profile: Profile | None = None) -> Instruction:
    return _exception(profile, 10, None)


@dataclass(frozen=True, slots=True)
class WasmDiagnostic:
    """Module offset or a byte offset within the replacement expression or tag payload."""
    offset: int
    section: int
    function: int | None
    replacement: bool


class WasmValidationError(VarchaError):
    """Typed module validation failure. Function numbers exclude imports."""

    def __init__(self, status: Status, diagnostic: WasmDiagnostic) -> None:
        super().__init__(status, offset=diagnostic.offset)
        self.diagnostic = diagnostic
        where = f"section {diagnostic.section}"
        if diagnostic.function is not None:
            where += f", body {diagnostic.function}"
        source = "replacement" if diagnostic.replacement else "module"
        self.args = (f"{status.name.lower()} in {where} at {source} byte {self.offset}",)


@dataclass(frozen=True, slots=True)
class WasmSection:
    """All offsets are module-relative. The full span includes the section ID and length."""
    id: int
    offset: int
    length: int
    payload_offset: int
    payload_length: int
    _source: bytes = field(repr=False)

    @property
    def data(self) -> bytes:
        return self._source[self.offset:self.offset + self.length]

    @property
    def payload(self) -> bytes:
        return self._source[self.payload_offset:self.payload_offset + self.payload_length]


@dataclass(frozen=True, slots=True)
class WasmBody:
    """Defined function body with its size field, local declaration vector and expression."""
    index: int
    offset: int
    length: int
    locals_offset: int
    locals_length: int
    expression_offset: int
    expression_length: int
    profile: Profile
    _source: bytes = field(repr=False)

    @property
    def data(self) -> bytes:
        return self._source[self.offset:self.offset + self.length]

    @property
    def locals(self) -> bytes:
        return self._source[self.locals_offset:self.locals_offset + self.locals_length]

    @property
    def expression(self) -> bytes:
        return self._source[self.expression_offset:self.expression_offset + self.expression_length]

    def instructions(self) -> Decoder:
        """Decode raw operators with byte addresses relative to the expression."""
        return Decoder(self.profile, self.expression)


@dataclass(frozen=True, slots=True)
class WasmModule:
    """Snapshot of one complete module. Call validate() for profile-specific type checking."""
    profile: Profile
    data: bytes = field(repr=False)
    sections: tuple[WasmSection, ...]
    bodies: tuple[WasmBody, ...]

    @classmethod
    def parse(cls, data: Buffer, profile: Profile | None = None) -> WasmModule:
        """Check module framing and retain immutable bytes. The default profile is mvp."""
        p = profile if profile is not None else Profile.named(Target.WASM, "mvp")
        if not isinstance(p, Profile):
            raise TypeError("expected Profile")
        source = _freeze(data)
        buffers = abi.Buffers()
        view = _Module(size=C.sizeof(_Module))
        read = abi.lib().va_wasm_read
        args = (p._raw(), vm.span(source, buffers), view)
        rc = read(*args, None, 0, None, 0)
        if rc != Status.CAPACITY:
            vm.check(rc)
        sections = (_Section * view.sections)()
        bodies = (_Body * view.bodies)()
        if rc:
            vm.check(read(*args, sections, len(sections), bodies, len(bodies)))
        return cls(
            p, source,
            tuple(WasmSection(s.id, s.offset, s.len, s.payload_offset, s.payload_len, source)
                  for s in sections),
            tuple(WasmBody(b.index, b.offset, b.len, b.locals_offset, b.locals_len,
                           b.expression_offset, b.expression_len, p, source) for b in bodies),
        )

    def check_body(self, index: int) -> None:
        """Check operator framing and branch depths in a defined function on either profile."""
        buffers = abi.Buffers()
        vm.check(abi.lib().va_wasm_check_body(self.profile._raw(), vm.span(self.data, buffers),
                                               _uint(index, 32)))

    def validate(self) -> None:
        """Check every section and function using the selected profile."""
        buffers = abi.Buffers()
        diag = _Diagnostic()
        diag.check(abi.lib().va_wasm_validate(self.profile._raw(), vm.span(self.data, buffers),
                                               diag))

    def replace_checked(self, index: int, expression: Buffer) -> WasmModule:
        """Type-check the complete proposed module and return an independent snapshot."""
        return self._replace(index, expression, 2)

    def tag_types(self) -> tuple[int, ...]:
        """Return the type indices of defined tags, excluding imports."""
        buffers = abi.Buffers()
        return tuple(_read_list(abi.U32, abi.lib().va_wasm_tag_types, self.profile._raw(),
                                vm.span(self.data, buffers)))

    def replace_tags_checked(self, types: Iterable[int]) -> WasmModule:
        """Replace an existing tag section and type-check the complete proposed module."""
        buffers = abi.Buffers()
        diag = _Diagnostic()
        indices = tuple(_uint(t, 32) for t in types)
        raw = (abi.U32 * len(indices))(*indices)

        def write(dst, capacity: int, needed: abi.Size) -> int:
            return abi.lib().va_wasm_replace_tags(self.profile._raw(), vm.span(self.data, buffers),
                                                  raw, len(raw), dst, capacity, needed, diag)

        return type(self).parse(vm.replacement(write, check_status=diag.check), self.profile)

    def replace_expression(self, index: int, expression: Buffer) -> WasmModule:
        """Replace an expression with structural checks only. Include the final end operator."""
        return self._replace(index, expression, 0)

    def _replace(self, index: int, expression: Buffer, mode: int) -> WasmModule:
        buffers = abi.Buffers()
        diag = _Diagnostic()
        fn = abi.lib().va_wasm_replace

        def write(dst, capacity: int, needed: abi.Size) -> int:
            return fn(self.profile._raw(), source, ordinal, replacement, mode,
                      dst, capacity, needed, diag)

        source = vm.span(self.data, buffers)
        ordinal = _uint(index, 32)
        replacement = vm.span(_freeze(expression), buffers)
        data = vm.replacement(write, check_status=diag.check)
        return type(self).parse(data, self.profile)
