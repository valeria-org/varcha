"""CPython baseline wordcode, adaptive snapshots and code-object tables."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
import sys
from types import CodeType
from typing import Mapping

from . import _abi as abi
from ._engine import (Buffer, Cursor, Instruction, Operand, Profile, Status, Target,
                      VarchaError, _freeze, _uint, step)


class PythonEvent(IntEnum):
    """Event of the visible instruction, matching sys.monitoring.events."""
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


class PythonComparison(IntEnum):
    LESS = 0
    LESS_EQUAL = 1
    EQUAL = 2
    NOT_EQUAL = 3
    GREATER = 4
    GREATER_EQUAL = 5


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
    TARGET = 6


@dataclass(frozen=True, slots=True)
class PythonOperandSpec:
    """First operand meaning, name flag count and presence of a comparison mask."""
    kind: PythonOperandKind
    flags: int
    comparison_mask: bool


def python_operand_spec(profile: Profile, code: int) -> PythonOperandSpec:
    """Describe the logical operand shape of a physical CPython opcode."""
    if not isinstance(profile, Profile):
        raise TypeError("expected an explicit CPython Profile")
    out = abi.PythonOperands()
    status = abi.lib().va_python_operand_spec(profile._raw(), _uint(code, 8), out)
    if status:
        raise VarchaError(Status(status))
    return PythonOperandSpec(PythonOperandKind(out.kind), out.flags, bool(out.comparison_mask))


def python_compiler_window(profile: Profile, code: int, oparg: int = 0) -> tuple[int, int]:
    """Return CPython 3.12 compiler inputs and outputs, including retained values."""
    if not isinstance(profile, Profile):
        raise TypeError("expected an explicit CPython Profile")
    out = abi.PythonWindow()
    status = abi.lib().va_python_compiler_window(profile._raw(), _uint(code, 8),
                                                _uint(oparg, 32), out)
    if status:
        raise VarchaError(Status(status))
    return out.inputs, out.outputs


def python_canonical(instruction: Instruction) -> Instruction:
    """Check baseline selector domains and detach with the minimum prefix count."""
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    status = abi.lib().va_python_canonical(instruction._raw(buffers), out)
    if status:
        raise VarchaError(Status(status))
    return Instruction._copy(out, instruction.profile, instruction.origin)


def python_select(profile: Profile, mnemonic: str, *operands: Operand) -> Instruction:
    """Assemble by logical mnemonic and typed operands, validating selector domains."""
    if not isinstance(mnemonic, str) or not all(isinstance(op, Operand) for op in operands):
        raise TypeError("expected a mnemonic and Operand arguments")
    if len(operands) > 3:
        raise VarchaError(Status.OPERAND)
    raw = mnemonic.encode("utf-8")
    buffers = abi.Buffers()
    name = abi.Name(buffers.address(raw), len(raw))
    args = (abi.Operand * len(operands))(*(op._raw(buffers) for op in operands))
    return _assemble(abi.lib().va_python_select, profile, name, args, len(args))


def _assemble(fn, profile: Profile, *args: object) -> Instruction:
    if not isinstance(profile, Profile):
        raise TypeError("expected an explicit CPython Profile")
    instruction = abi.Instruction(size=C.sizeof(abi.Instruction))
    status = fn(profile._raw(), *args, instruction)
    if status:
        raise VarchaError(Status(status))
    return Instruction._copy(instruction, profile, Cursor())


def python_make(profile: Profile, code: int, oparg: int | None = None, *,
                target: int | None = None) -> Instruction:
    """Build baseline wordcode using a packed oparg or an absolute byte target."""
    if oparg is not None and target is not None:
        raise ValueError("supply either oparg or target")
    if target is not None:
        kind, value = 2, _uint(target)
    elif oparg is not None:
        kind, value = 1, _uint(oparg, 32)
    else:
        kind, value = 0, 0
    return _assemble(abi.lib().va_python_make, profile, _uint(code, 8), kind, value)


def python_compare(profile: Profile, predicate: PythonComparison) -> Instruction:
    """Build COMPARE_OP with the release's canonical specialization mask."""
    return _assemble(abi.lib().va_python_compare, profile, PythonComparison(predicate))


def python_load_attr(profile: Profile, index: int, *, method: bool = False,
                     receiver: PythonReceiver = PythonReceiver.OBJECT) -> Instruction:
    """Select LOAD_ATTR, LOAD_METHOD or LOAD_SUPER_ATTR with release-specific flags."""
    if not isinstance(method, bool):
        raise TypeError("expected bool for method")
    return _assemble(abi.lib().va_python_load_attr, profile, _uint(index, 32), method,
                     PythonReceiver(receiver))


def python_stack_io(profile: Profile, code: int, oparg: int = 0, *,
                    taken: bool | None = None) -> tuple[int, int] | None:
    """Return compiler (pop, push) counts or None for unknown or oversized counts."""
    if not isinstance(profile, Profile):
        raise TypeError("expected an explicit CPython Profile")
    if taken is not None and not isinstance(taken, bool):
        raise TypeError("expected bool or None for taken")
    out = abi.PythonStack()
    status = abi.lib().va_python_stack_io(profile._raw(), _uint(code, 8), _uint(oparg, 32),
                                         -1 if taken is None else taken, out)
    if status == Status.CONTEXT:
        return None
    if status:
        raise VarchaError(Status(status))
    return out.pop, out.push


@dataclass(frozen=True, slots=True)
class PythonCacheField:
    """Consecutive two-byte units of opaque runtime data."""
    name: str
    words: int


@dataclass(frozen=True, slots=True)
class PythonOpcode:
    """Physical slot, semantic family and inline fields in disassembly order."""
    code: int
    name: str
    baseline: int | None
    baseline_name: str | None
    cache_words: int | None
    fields: tuple[PythonCacheField, ...]


def python_opcode(profile: Profile, code: int) -> PythonOpcode | None:
    """Describe a physical slot. A hidden family has no known cache width."""
    op = abi.PythonOpcode()
    status = abi.lib().va_python_opcode_info(profile._raw(), _uint(code, 8), op)
    if status == Status.UNSUPPORTED:
        return None
    if status:
        raise VarchaError(Status(status))

    def name(n: abi.Name) -> str:
        return C.string_at(n.data, n.len).decode()

    if op.baseline == 0xffffffff:
        return PythonOpcode(op.code, name(op.name), None, None, None, ())
    fields = tuple(PythonCacheField(name(f.name), f.words) for f in op.fields[:op.cache_count])
    return PythonOpcode(op.code, name(op.name), op.baseline, name(op.baseline_name),
                        op.cache_words, fields)


def python_monitoring_event(profile: Profile, code: int, argument: int) -> PythonEvent | None:
    """Visible event at a known physical opcode or prefix, excluding cache data."""
    event = abi.U32()
    status = abi.lib().va_python_monitoring_event(
        profile._raw(), _uint(code, 8), _uint(argument, 8), event)
    if status:
        raise VarchaError(Status(status))
    return PythonEvent(event.value) if event.value else None


@dataclass(frozen=True, slots=True)
class PythonHandler:
    """Protected byte range [start, end), handler target and unwind state."""
    start: int
    end: int
    target: int
    depth: int
    lasti: bool


@dataclass(frozen=True, slots=True)
class PythonPosition:
    """Physical byte range [start, end) with optional source coordinates."""
    start: int
    end: int
    line: int | None
    end_line: int | None
    column: int | None
    end_column: int | None


@dataclass(frozen=True, slots=True)
class PythonMetadata:
    """Logical instruction count, exception handlers and physical position runs."""
    instructions: int
    handlers: tuple[PythonHandler, ...]
    positions: tuple[PythonPosition, ...]


def _span(data: bytes, buffers: abi.Buffers) -> abi.Span:
    return abi.Span(buffers.address(data), len(data))


def _coordinate(n: int) -> int | None:
    return None if n == -1 else n


def python_resolve_monitoring(profile: Profile, snapshot: Buffer, baseline: Buffer,
                              ip: int = 0) -> bytes:
    """Unwrap LINE/INSTRUCTION with the same code object's co_code.

    The result keeps all other runtime words and remains read-only. Retain
    the original snapshot separately for physical replay and event queries.
    """
    raw = _freeze(snapshot)
    buffers = abi.Buffers()
    data = (abi.U8 * len(raw))()
    size = abi.Size()
    status = abi.lib().va_python_resolve_monitoring(
        profile._raw(), _span(raw, buffers), _span(_freeze(baseline), buffers),
        _uint(ip), data, len(data), size)
    if status:
        raise VarchaError(Status(status))
    if size.value != len(raw):
        raise VarchaError(Status.CONTEXT)
    return bytes(data)


def python_deoptimize(instruction: Instruction) -> Instruction:
    """Convert one unedited adaptive instruction to a baseline snapshot."""
    buffers = abi.Buffers()
    source = instruction._raw(buffers)
    out = (abi.U8 * len(instruction.bytes))()
    size = abi.Size()
    status = abi.lib().va_python_deoptimize(source, out, len(out), size)
    if status:
        raise VarchaError(Status(status))
    baseline = Profile(Target.CPYTHON, instruction.profile.mode)
    result, _ = step(baseline, bytes(out), instruction.origin)
    if result is None or result.len != size.value or size.value != len(out):
        raise VarchaError(Status.CONTEXT)
    return result


def python_deoptimize_stream(profile: Profile, data: Buffer, ip: int = 0) -> bytes:
    """Clear inline caches and undo specializations while retaining every offset."""
    raw = _freeze(data)
    buffers = abi.Buffers()
    out = (abi.U8 * len(raw))()
    size = abi.Size()
    status = abi.lib().va_python_deoptimize_stream(
        profile._raw(), _span(raw, buffers), _uint(ip), out, len(out), size)
    if status:
        raise VarchaError(Status(status))
    if size.value != len(raw):
        raise VarchaError(Status.CONTEXT)
    return bytes(out)


@dataclass(frozen=True, slots=True)
class PythonCode:
    """Immutable CPython stream and its two raw tables. Offsets are bytes."""
    profile: Profile
    code: bytes
    exceptions: bytes
    locations: bytes
    first_line: int
    baseline: bytes | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.profile, Profile):
            raise TypeError("expected an explicit CPython Profile")
        object.__setattr__(self, "code", _freeze(self.code))
        object.__setattr__(self, "exceptions", _freeze(self.exceptions))
        object.__setattr__(self, "locations", _freeze(self.locations))
        object.__setattr__(self, "first_line", _uint(self.first_line, 32))
        if self.baseline is not None:
            if self.profile != Profile(Target.CPYTHON, 312, 3):
                raise VarchaError(Status.PROFILE)
            object.__setattr__(self, "baseline", _freeze(self.baseline))

    @classmethod
    def from_code(cls, code: CodeType, *, adaptive: bool = False,
                  monitored: bool = False) -> PythonCode:
        """Snapshot co_code or runtime wordcode. Monitoring also saves co_code."""
        if not isinstance(code, CodeType):
            raise TypeError("expected a code object such as function.__code__")
        version = sys.version_info[:2]
        if sys.implementation.name != "cpython" or version not in ((3, 11), (3, 12)):
            raise VarchaError(Status.PROFILE)
        if monitored and version != (3, 12):
            raise VarchaError(Status.PROFILE)
        suffix = "-monitored" if monitored else "-adaptive" if adaptive else ""
        profile = Profile.named(Target.CPYTHON, f"cpython{version[0]}{version[1]}{suffix}")
        raw = getattr(code, "_co_code_adaptive", None) if adaptive or monitored else code.co_code
        if raw is None:
            raise VarchaError(Status.PROFILE)
        return cls(profile, raw, code.co_exceptiontable, code.co_linetable,
                   code.co_firstlineno, code.co_code if monitored else None)

    def resolve_monitoring(self, baseline: Buffer | None = None) -> PythonCode:
        """Recover hidden families from matching co_code, preserving other snapshot words."""
        if baseline is None:
            baseline = self.baseline
        if baseline is None:
            raise VarchaError(Status.CONTEXT)
        data = python_resolve_monitoring(self.profile, self.code, baseline)
        return PythonCode(self.profile, data, self.exceptions, self.locations, self.first_line)

    def deoptimize(self) -> PythonCode:
        """Validate an adaptive code object and retain its tables at identical offsets."""
        if self.baseline is not None:
            return self.resolve_monitoring().deoptimize()
        buffers = abi.Buffers()
        original = self._raw(buffers)
        status = abi.lib().va_python_read(original, None, 0, None, 0, abi.PythonCounts())
        if status not in (Status.OK, Status.CAPACITY):
            raise VarchaError(Status(status))
        data = python_deoptimize_stream(self.profile, self.code)
        return PythonCode(Profile(Target.CPYTHON, self.profile.mode), data, self.exceptions,
                          self.locations, self.first_line)

    def _raw(self, buffers: abi.Buffers) -> abi.PythonCode:
        return abi.PythonCode(self.profile._raw(), _span(self.code, buffers),
                              _span(self.exceptions, buffers), _span(self.locations, buffers),
                              self.first_line)

    def read(self) -> PythonMetadata:
        """Validate both tables, grouped instructions, jumps and handler boundaries."""
        if self.baseline is not None:
            return self.resolve_monitoring().read()
        buffers = abi.Buffers()
        original = self._raw(buffers)
        counts = abi.PythonCounts()
        read = abi.lib().va_python_read
        status = read(original, None, 0, None, 0, counts)
        if status == Status.OK:
            return PythonMetadata(counts.instructions, (), ())
        if status != Status.CAPACITY:
            raise VarchaError(Status(status))
        handlers = (abi.PythonHandler * counts.handlers)()
        positions = (abi.PythonPosition * counts.positions)()
        status = read(original, handlers, len(handlers), positions, len(positions), counts)
        if status:
            raise VarchaError(Status(status))
        return PythonMetadata(
            counts.instructions,
            tuple(PythonHandler(h.start, h.end, h.target, h.depth, bool(h.lasti)) for h in handlers),
            tuple(PythonPosition(p.start, p.end, _coordinate(p.line), _coordinate(p.end_line),
                                 _coordinate(p.column), _coordinate(p.end_column))
                  for p in positions),
        )

    def splice(self, start: int, end: int, replacement: Buffer) -> PythonCode:
        """Replace baseline groups in [start, end) and rebuild jumps and tables.

        Byte offsets must fall on logical boundaries. Replacement jumps must
        stay inside the replacement. Inserted words have no source position.
        For adaptive snapshots call deoptimize() before editing.
        """
        buffers = abi.Buffers()
        bits = C.sizeof(abi.Size) * 8
        args = (self._raw(buffers), _uint(start, bits), _uint(end, bits),
                _span(_freeze(replacement), buffers))
        sizes = abi.PythonSpliceSizes()
        splice = abi.lib().va_python_splice
        status = splice(*args, None, 0, None, 0, None, 0, sizes)
        if status == Status.OK:
            return PythonCode(self.profile, b"", b"", b"", self.first_line)
        if status != Status.CAPACITY:
            raise VarchaError(Status(status))
        code = (abi.U8 * sizes.code)()
        exceptions = (abi.U8 * sizes.exceptions)()
        locations = (abi.U8 * sizes.locations)()
        status = splice(*args, code, len(code), exceptions, len(exceptions),
                        locations, len(locations), sizes)
        if status:
            raise VarchaError(Status(status))
        return PythonCode(self.profile, bytes(code), bytes(exceptions), bytes(locations),
                          self.first_line)

    def remap(self, replacement: Buffer, offsets: Mapping[int, int]) -> PythonCode:
        """Validate a replacement stream and rebuild both tables in a new snapshot.

        Map old to new byte offsets, including zero, the exclusive end, every table
        boundary and every handler target. Deleted source runs disappear. Every
        protected range must retain at least one word. The supplied bytes must
        already contain the desired jump operands.
        """
        data = _freeze(replacement)
        pairs = sorted((_uint(old), _uint(new)) for old, new in offsets.items())
        entries = (abi.Offset * len(pairs))()
        for i, (old, new) in enumerate(pairs):
            entries[i] = abi.Offset(old, new)
        buffers = abi.Buffers()
        original = self._raw(buffers)
        stream = _span(data, buffers)
        sizes = abi.PythonSizes()
        remap = abi.lib().va_python_remap
        status = remap(original, stream, entries, len(entries), None, 0, None, 0, sizes)
        if status == Status.OK:
            return PythonCode(self.profile, data, b"", b"", self.first_line)
        if status != Status.CAPACITY:
            raise VarchaError(Status(status))
        exceptions = (abi.U8 * sizes.exceptions)()
        locations = (abi.U8 * sizes.locations)()
        status = remap(original, stream, entries, len(entries), exceptions, len(exceptions),
                       locations, len(locations), sizes)
        if status:
            raise VarchaError(Status(status))
        return PythonCode(self.profile, data, bytes(exceptions), bytes(locations), self.first_line)
