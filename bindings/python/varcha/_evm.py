"""Legacy EVM and EOF helpers plus owned 32-byte EvmInst records."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Iterable

from . import _abi as abi
from . import _vmabi as vm
from ._engine import (Buffer, Cursor, Effects, Flow, Instruction, Operand, Profile, Status,
                      Target, VarchaError, _CompactInstMixin, _freeze, _uint)
from ._layout import Assembler, Label


class EvmKind(IntEnum):
    SIMPLE = 0
    DUP = 1
    SWAP = 2
    ADDRESS = 3
    JUMP_ADDRESS = 4


class EvmDependency(IntEnum):
    INDEPENDENT = 0
    JUMP = 1
    JUMPI = 2
    PC = 3
    CODESIZE = 4
    CODECOPY = 5
    DECLARED_JUMP_ADDRESS = 6
    SHORT_PUSH = 7


@dataclass(frozen=True, slots=True)
class EvmOp:
    name: str
    introduced: int
    available: bool
    depth: int
    pop: int
    push: int


@dataclass(frozen=True, slots=True)
class EvmStaticJump:
    push_offset: int
    jump_offset: int
    target: int
    raw_target: bytes
    kind: int
    has_target: bool
    status: int


@dataclass(frozen=True, slots=True)
class EvmBlockState:
    block_start: int
    reachable: bool
    entry_min: int
    entry_max: int
    underflow: bool
    overflow: bool
    joined: bool


@dataclass(frozen=True, slots=True)
class EvmStackAnalysis:
    block_count: int
    may_underflow: bool
    may_overflow: bool
    has_dynamic_jump: bool
    states: tuple[EvmBlockState, ...]


@dataclass(frozen=True, slots=True)
class EvmEofType:
    inputs: int
    outputs: int
    max_stack_height: int


@dataclass(frozen=True, slots=True)
class EvmEof:
    types: tuple[EvmEofType, ...]
    codes: tuple[bytes, ...]
    containers: tuple[bytes, ...]
    data: bytes
    data_offset: int


def _evm_profile(profile: Profile | None) -> Profile:
    return Profile.default(Target.EVM) if profile is None else profile


def evm_opcode(profile: Profile, opcode: int) -> EvmOp:
    out = abi.EvmOp()
    vm.check(abi.lib().va_evm_opcode(profile._raw(), _uint(opcode, 8), out))
    name = C.string_at(out.name.data, out.name.len).decode("ascii") if out.name.data and out.name.len else ""
    return EvmOp(name, out.introduced, bool(out.available), out.depth, out.pop, out.push)


def evm_make(profile: Profile, kind: EvmKind, value: int, *, width: int = 0) -> Instruction:
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_evm_make(profile._raw(), int(EvmKind(kind)), _uint(value), _uint(width, 8), out))
    return Instruction._copy(out, profile, Cursor())


def evm_select(profile: Profile, mnemonic: str, *args: Operand, ip: int = 0) -> Instruction:
    text = mnemonic.encode("ascii")
    buffers = abi.Buffers()
    key = abi.Name(buffers.address(text), len(text))
    ops = (abi.Operand * len(args))(*(op._raw(buffers) for op in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_evm_select(profile._raw(), key, _uint(ip), ops, len(ops), out))
    return Instruction._copy(out, profile, Cursor(_uint(ip)))


def evm_dependency(inst: Instruction) -> EvmDependency:
    buffers = abi.Buffers()
    out = abi.U8()
    vm.check(abi.lib().va_evm_dependency(inst._raw(buffers), C.addressof(out)))
    return EvmDependency(out.value)


def evm_declare_jump(inst: Instruction, *, automatic: bool = False) -> Instruction:
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_evm_declare_jump(inst._raw(buffers), 1 if automatic else 0, out))
    return Instruction._copy(out, inst.profile, inst.origin)


def evm_push(profile: Profile, data: Buffer, *, minimal: bool = False) -> Instruction:
    raw = _freeze(data)
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_evm_push(profile._raw(), buffers.address(raw), len(raw),
                                     1 if minimal else 0, out))
    return Instruction._copy(out, profile, Cursor())


def evm_value(inst: Instruction) -> bytes:
    buffers = abi.Buffers()
    out = (abi.U8 * 32)()
    vm.check(abi.lib().va_evm_value(inst._raw(buffers), out))
    return bytes(out)


def evm_is_jumpdest(code: Buffer, offset: int) -> bool:
    raw = _freeze(code)
    buffers = abi.Buffers()
    out = abi.U8()
    vm.check(abi.lib().va_evm_is_jumpdest(buffers.address(raw), len(raw), _uint(offset, 64), C.addressof(out)))
    return bool(out.value)


def evm_build_jumpdests(code: Buffer) -> bytes:
    raw = _freeze(code)
    buffers = abi.Buffers()
    return vm.replacement(abi.lib().va_evm_build_jumpdests, buffers.address(raw), len(raw))


def evm_validate_jumps(profile: Profile, code: Buffer) -> tuple[EvmStaticJump, ...]:
    raw = _freeze(code)
    buffers = abi.Buffers()
    addr = buffers.address(raw)
    needed = abi.Size()
    rc = abi.lib().va_evm_validate_jumps(profile._raw(), addr, len(raw), None, 0, needed)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    rows = (abi.EvmStaticJump * needed.value)()
    vm.check(abi.lib().va_evm_validate_jumps(profile._raw(), addr, len(raw), rows, len(rows), needed))
    return tuple(
        EvmStaticJump(r.push_offset, r.jump_offset, r.target, bytes(r.raw_target),
                      r.kind, bool(r.has_target), r.status)
        for r in rows[:needed.value]
    )


def evm_analyze_stack(profile: Profile, code: Buffer) -> EvmStackAnalysis:
    raw = _freeze(code)
    buffers = abi.Buffers()
    addr = buffers.address(raw)
    summary = abi.EvmStackAnalysis()
    needed = abi.Size()
    rc = abi.lib().va_evm_analyze_stack(profile._raw(), addr, len(raw), summary, None, 0, needed)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return EvmStackAnalysis(summary.block_count, bool(summary.may_underflow),
                                bool(summary.may_overflow), bool(summary.has_dynamic_jump), ())
    rows = (abi.EvmBlockState * needed.value)()
    vm.check(abi.lib().va_evm_analyze_stack(profile._raw(), addr, len(raw), summary,
                                            rows, len(rows), needed))
    states = tuple(
        EvmBlockState(r.block_start, bool(r.reachable), r.entry_min, r.entry_max,
                      bool(r.underflow), bool(r.overflow), bool(r.joined))
        for r in rows[:needed.value]
    )
    return EvmStackAnalysis(summary.block_count, bool(summary.may_underflow),
                            bool(summary.may_overflow), bool(summary.has_dynamic_jump), states)


def evm_parse_eof(source: Buffer) -> EvmEof:
    raw = _freeze(source)
    buffers = abi.Buffers()
    sp = vm.span(raw, buffers)
    info = abi.EvmEofInfo()
    data_span = abi.Span()
    rc = abi.lib().va_evm_parse_eof(sp, info, None, 0, None, 0, None, 0, data_span)
    if rc != Status.CAPACITY:
        vm.check(rc)
    types = (abi.EvmEofType * info.eof_types)()
    codes = (abi.Span * info.eof_codes)()
    containers = (abi.Span * info.eof_containers)()
    vm.check(abi.lib().va_evm_parse_eof(sp, info, types, len(types), codes, len(codes),
                                        containers, len(containers), data_span))
    return EvmEof(
        tuple(EvmEofType(t.eof_inputs, t.eof_outputs, t.max_stack_height) for t in types),
        tuple(C.string_at(s.data, s.len) if s.data and s.len else b"" for s in codes),
        tuple(C.string_at(s.data, s.len) if s.data and s.len else b"" for s in containers),
        C.string_at(data_span.data, data_span.len) if data_span.data and data_span.len else b"",
        info.eof_data_offset,
    )


def evm_validate_eof(source: Buffer) -> tuple[int, int] | None:
    """Return None when valid, or (error_code, error_detail) on validation error."""
    raw = _freeze(source)
    buffers = abi.Buffers()
    code, detail = abi.U32(), abi.Size()
    rc = abi.lib().va_evm_validate_eof(vm.span(raw, buffers), code, detail)
    if rc == Status.OK:
        return None
    if rc == Status.INVALID:
        return (code.value, detail.value)
    vm.check(rc)
    return None


@dataclass(frozen=True, slots=True)
class EvmInst(_CompactInstMixin):
    """Owned 32-byte legacy EVM instruction record."""

    _c_inst_type = abi.EvmInst
    _c_header_type = abi.EvmHeader
    _c_prefix = "va_evm_inst"

    ip: int
    advance: int
    len: int
    raw_len: int
    code: int
    fork: int
    flow: Flow
    available: bool
    is_short: bool
    operand_count: int
    _raw: bytes = field(repr=False, compare=True)

    @classmethod
    def _copy(cls, row: abi.EvmInst) -> EvmInst:
        h = cls._read_header(row)
        return cls(h.evm_ip, h.evm_advance, h.evm_len, h.evm_raw_len, h.evm_code, h.evm_fork,
                   Flow(h.evm_flow), bool(h.evm_available), bool(h.evm_short),
                   h.evm_operand_count, bytes(row))

    def push_value(self) -> bytes:
        out = (abi.U8 * 32)()
        vm.check(abi.lib().va_evm_inst_push_value(self._native(), out))
        return bytes(out)


class EvmAssembler(Assembler):
    """Label-aware block assembler for legacy EVM."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = _evm_profile(profile)
        self.profile.validate()

    def instruction(self, mnemonic: str, *args: Operand, ip: int = 0) -> None:
        self.emit(evm_select(self.profile, mnemonic, *args, ip=ip))

    def simple(self, opcode: int) -> None:
        self.emit(evm_make(self.profile, EvmKind.SIMPLE, opcode))

    def jump_to(self, label: Label, *, width: int = 0) -> None:
        self.reference(evm_make(self.profile, EvmKind.JUMP_ADDRESS, 0, width=width), 0, label)
