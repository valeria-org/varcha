"""Fork-specific legacy EVM construction. All opcode and width rules live in Rust."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, replace
from enum import IntEnum

from . import _abi as abi
from ._engine import (Buffer, Cursor, Instruction, Profile, Status, Target, VarchaError,
                      _freeze, _uint)
from ._layout import Assembler, Label


@dataclass(frozen=True, slots=True)
class EvmOpcode:
    name: str
    introduced: Profile
    available: bool
    depth: int
    pop: int
    push: int


class EvmDependency(IntEnum):
    JUMP = 1
    JUMPI = 2
    PC = 3
    CODESIZE = 4
    CODECOPY = 5
    JUMP_ADDRESS = 6
    SHORT_PUSH = 7


def evm_dependency(instruction: Instruction) -> EvmDependency | None:
    """Describe direct code-position dependencies without tracing stack values."""
    buffers = abi.Buffers()
    result = abi.U8()
    rc = abi.lib().va_evm_dependency(instruction._raw(buffers), result)
    if rc:
        raise VarchaError(Status(rc))
    return EvmDependency(result.value) if result.value else None


def evm_declare_jump(instruction: Instruction, *, automatic: bool = False) -> Instruction:
    """Mark a decoded PUSH as the destination of the immediately following JUMP/JUMPI."""
    buffers = abi.Buffers()
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_evm_declare_jump(instruction._raw(buffers), bool(automatic), result)
    if rc:
        raise VarchaError(Status(rc))
    # Keep the borrowed source span for layout but mark the instruction edited.
    return replace(Instruction._copy(result, instruction.profile, instruction.origin))


def evm_jump_address(address: int, profile: Profile | None = None, *, width: int = 0) -> Instruction:
    """Build a checked JUMP/JUMPI address. Width zero requests automatic sizing."""
    return _make(_profile(profile), 4, address, width)


def _profile(profile: Profile | None) -> Profile:
    return Profile.default(Target.EVM) if profile is None else profile


def evm_opcode(opcode: int, profile: Profile | None = None) -> EvmOpcode | None:
    """Return a known opcode descriptor, including the minimum required stack depth."""
    op = abi.EvmOp()
    status = abi.lib().va_evm_opcode(_profile(profile)._raw(), _uint(opcode, 8), op)
    if status == Status.UNSUPPORTED:
        return None
    if status:
        raise VarchaError(Status(status))
    name = C.string_at(op.name.data, op.name.len).decode()
    return EvmOpcode(name, Profile(Target.EVM, op.introduced), bool(op.available),
                     op.depth, op.pop, op.push)


def evm_is_jumpdest(code: Buffer, offset: int) -> bool:
    """Check a byte offset against code boundaries, skipping PUSH payloads."""
    data = _freeze(code)
    buffers = abi.Buffers()
    out = abi.U8()
    rc = abi.lib().va_evm_is_jumpdest(buffers.address(data), len(data),
                                     _uint(offset, 8 * C.sizeof(abi.Size)), out)
    if rc:
        raise VarchaError(Status(rc))
    return bool(out.value)


def _make(p: Profile, kind: int, value: int, width: int = 0) -> Instruction:
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_evm_make(p._raw(), kind, _uint(value), _uint(width, 8), result)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(result, p, Cursor())


def evm_simple(opcode: int, profile: Profile | None = None) -> Instruction:
    return _make(_profile(profile), 0, _uint(opcode, 8))


def evm_address(address: int, profile: Profile | None = None, *, width: int = 0) -> Instruction:
    """Explicit address PUSH. Width zero selects the shortest legal width during layout."""
    return _make(_profile(profile), 3, address, width)


def evm_push(value: int | Buffer, profile: Profile | None = None, *,
             minimal: bool | None = None) -> Instruction:
    """Integers default to minimal width. Byte buffers default to exact payloads."""
    p = _profile(profile)
    if isinstance(value, int):
        data = _uint(value, 256).to_bytes(32, "big")
        if minimal is None:
            minimal = True
    else:
        data = _freeze(value)
    buffers = abi.Buffers()
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_evm_push(p._raw(), buffers.address(data), len(data), bool(minimal), result)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(result, p, Cursor())


class EvmAssembler(Assembler):
    """Use fork-specific helpers or emit and reference with matching instructions."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = _profile(profile)
        evm_simple(0, self.profile)

    def _check(self, instruction: Instruction) -> None:
        if instruction.profile != self.profile:
            raise VarchaError(Status.PROFILE, statement=len(self._items))

    def emit(self, instruction: Instruction) -> None:
        self._check(instruction)
        super().emit(instruction)

    def reference(self, instruction: Instruction, operand: int, label: Label) -> None:
        self._check(instruction)
        super().reference(instruction, operand, label)

    def instruction(self, opcode: int) -> None:
        self.emit(evm_simple(opcode, self.profile))

    def push(self, value: int | Buffer, *, minimal: bool | None = None) -> None:
        self.emit(evm_push(value, self.profile, minimal=minimal))

    def push_label(self, label: Label, *, width: int = 0) -> None:
        self.reference(evm_address(0, self.profile, width=width), 0, label)

    def jump(self, label: Label, *, conditional: bool = False, width: int = 0) -> None:
        """Emit a checked PUSH and JUMP/JUMPI pair targeting a typed JUMPDEST."""
        self.reference(evm_jump_address(0, self.profile, width=width), 0, label)
        self.instruction(0x57 if conditional else 0x56)

    def dup(self, depth: int) -> None:
        self.emit(_make(self.profile, 1, depth))

    def swap(self, distance: int) -> None:
        self.emit(_make(self.profile, 2, distance))

    def jumpdest(self, label: Label) -> None:
        self.bind(label)
        self.instruction(0x5b)
