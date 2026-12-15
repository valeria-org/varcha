"""A64 MOPS forms, register roles and checked three-stage sequences."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from typing import Iterable

from . import _abi as abi
from ._engine import (
    Buffer, Cursor, Instruction, NeedMore, Operand, Profile, Status, Target, VarchaError,
    _arm64_examples, _arm64_make, _freeze, _profile, _uint,
)

ARM_MOPS_SBO = 1 << 44
_Group = tuple[Instruction, Instruction, Instruction]


class ArmMopsOperation(IntEnum):
    COPY_FORWARD = 0
    COPY = 1
    SET = 2
    SET_TAGGED = 3
    SET_TAGS = 4


class ArmMopsStage(IntEnum):
    PROLOGUE = 0
    MAIN = 1
    EPILOGUE = 2


class ArmMopsAccess(IntEnum):
    NORMAL = 0
    UNPRIVILEGED = 1
    NON_TEMPORAL = 2
    UNPRIVILEGED_NON_TEMPORAL = 3


def _optional(value: int | None) -> int:
    if value is None:
        return 255
    n = _uint(value, 8)
    if n == 255:
        raise VarchaError(Status.OPERAND)
    return n


@dataclass(frozen=True, slots=True)
class ArmMopsRegisters:
    """Architectural X numbers. Use source 31 for zero fill or None for SETGO."""
    destination: int
    count: int
    source: int | None = None

    def _raw(self) -> abi.ArmMopsRegisters:
        return abi.ArmMopsRegisters(_uint(self.destination, 8), _uint(self.count, 8),
                                    _optional(self.source), 0)


@dataclass(frozen=True, slots=True)
class ArmMopsForm:
    """A stage with its minimum option and extension masks."""
    name: str
    options: int
    extensions: int
    code: int
    operation: ArmMopsOperation
    stage: ArmMopsStage
    read_access: ArmMopsAccess | None
    write_access: ArmMopsAccess

    @classmethod
    def _copy(cls, raw: abi.ArmMopsForm) -> ArmMopsForm:
        return cls(C.string_at(raw.name.data, raw.name.len).decode(), raw.options, raw.extensions,
                   raw.code, ArmMopsOperation(raw.operation), ArmMopsStage(raw.stage),
                   None if raw.read_access == 255 else ArmMopsAccess(raw.read_access),
                   ArmMopsAccess(raw.write_access))

    def with_stage(self, stage: ArmMopsStage) -> ArmMopsForm:
        return arm_mops_select(self.operation, stage, self.read_access, self.write_access)

    def make(self, profile: Profile, *args: Operand, ip: int = 0) -> Instruction:
        return arm_mops_make(profile, self.code, *args, ip=ip)

    def build(self, profile: Profile, regs: ArmMopsRegisters, *, ip: int = 0) -> Instruction:
        return arm_mops_build(profile, self.code, regs, ip=ip)

    def sequence(self, profile: Profile, regs: ArmMopsRegisters, *, ip: int = 0) -> _Group:
        return arm_mops_sequence(profile, self.code, regs, ip=ip)


@dataclass(frozen=True, slots=True)
class ArmMopsInfo:
    """Xn maps to bit n. option_b_only is the subset written only by implementation B."""
    form: ArmMopsForm
    registers: ArmMopsRegisters
    gpr_read: int
    gpr_written: int
    option_b_only: int
    reads_data: bool
    writes_data: bool
    writes_tags: bool
    granule: int
    constrained: bool


def _query(i: Instruction) -> ArmMopsInfo | None:
    buffers = abi.Buffers()
    f = abi.ArmMopsInfo()
    rc = abi.lib().va_arm_mops_query(i._raw(buffers), f)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    r = f.registers
    regs = ArmMopsRegisters(r.destination, r.count, None if r.source == 255 else r.source)
    return ArmMopsInfo(ArmMopsForm._copy(f.form), regs, f.gpr_read, f.gpr_written, f.option_b_only,
                       bool(f.reads_data), bool(f.writes_data), bool(f.writes_tags),
                       f.granule, bool(f.constrained))


def arm_mops_examples() -> dict[int, Instruction]:
    """Return one editable template per stage key, on a supporting profile."""
    return _arm64_examples(abi.lib().va_arm_mops_at)


def arm_mops_select(operation: ArmMopsOperation, stage: ArmMopsStage,
                    read_access: ArmMopsAccess | None,
                    write_access: ArmMopsAccess = ArmMopsAccess.NORMAL) -> ArmMopsForm:
    """Only copy forms take a read access. Pass None for all set forms."""
    out = abi.ArmMopsForm()
    rc = abi.lib().va_arm_mops_select(_uint(operation, 8), _uint(stage, 8), _optional(read_access),
                                       _uint(write_access, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmMopsForm._copy(out)


def arm_mops_named(name: str) -> ArmMopsForm:
    """Look up a stage mnemonic, ignoring ASCII case."""
    out = abi.ArmMopsForm()
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    rc = abi.lib().va_arm_mops_named(key, out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmMopsForm._copy(out)


def arm_mops_from_code(code: int) -> ArmMopsForm:
    out = abi.ArmMopsForm()
    rc = abi.lib().va_arm_mops_from_code(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmMopsForm._copy(out)


def arm_mops_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Assemble from explicit operands in assembly order using base-only memory."""
    return _arm64_make(abi.lib().va_arm_mops_make, profile, code, args, ip)


def arm_mops_build(profile: Profile, code: int, regs: ArmMopsRegisters, *, ip: int = 0) -> Instruction:
    """Build one stage from architectural register numbers."""
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_mops_build(profile._raw(), _uint(ip), _uint(code, 32), regs._raw(), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


def _outputs() -> C.Array[abi.Instruction]:
    out = (abi.Instruction * 3)()
    for i in out:
        i.size = C.sizeof(abi.Instruction)
    return out


def _group(out: C.Array[abi.Instruction], profile: Profile) -> _Group:
    def stage(i: abi.Instruction) -> Instruction:
        return Instruction._copy(i, profile, Cursor(i.origin.ip, position=i.origin.position))
    return stage(out[0]), stage(out[1]), stage(out[2])


def arm_mops_sequence(profile: Profile, prologue: int, regs: ArmMopsRegisters,
                      *, ip: int = 0) -> _Group:
    """Produce all three stages at successive word addresses."""
    out = _outputs()
    rc = abi.lib().va_arm_mops_sequence(profile._raw(), _uint(ip), _uint(prologue, 32),
                                         regs._raw(), out)
    if rc:
        raise VarchaError(Status(rc))
    return _group(out, profile)


def arm_mops_decode_group(profile: Profile | Target, data: Buffer, ip: int = 0, *,
                          final_input: bool = True) -> _Group:
    """Validate the first 12 bytes, allowing feature-disabled forms for inspection."""
    p = _profile(profile)
    buffers = abi.Buffers()
    payload = _freeze(data)
    out = _outputs()
    needed = abi.Size()
    rc = abi.lib().va_arm_mops_decode_group(p._raw(), _uint(ip), buffers.address(payload),
                                             len(payload), bool(final_input), out, needed)
    if rc == Status.MORE:
        raise NeedMore(Status.MORE, needed=needed.value)
    if rc:
        raise VarchaError(Status(rc))
    return _group(out, p)


def _views(items: Iterable[Instruction], buffers: abi.Buffers) -> C.Array[abi.Instruction]:
    views = tuple(i._raw(buffers) for i in items)
    return (abi.Instruction * len(views))(*views)


def arm_mops_check_group(group: Iterable[Instruction]) -> None:
    """Verify one exact triplet including current edits, independently of feature gates."""
    buffers = abi.Buffers()
    views = _views(group, buffers)
    rc = abi.lib().va_arm_mops_check_group(views, len(views))
    if rc:
        raise VarchaError(Status(rc))


def arm_mops_encode_group(group: Iterable[Instruction], ip: int | None = None) -> bytes:
    """Encode the current triplet at its original or a new address."""
    buffers = abi.Buffers()
    views = _views(group, buffers)
    if ip is None:
        ip = views[0].origin.ip if views else 0
    out = C.create_string_buffer(12)
    needed = abi.Size()
    rc = abi.lib().va_arm_mops_encode_group(views, len(views), _uint(ip), out, len(out), needed)
    if rc:
        raise VarchaError(Status(rc), needed=needed.value)
    return out.raw[:needed.value]


def arm_mops_scan(items: Iterable[Instruction], *,
                  final_input: bool = True) -> tuple[int, ArmMopsForm] | None:
    """Check MOPS ordering within a stream. Nonfinal input can leave a pending stage."""
    buffers = abi.Buffers()
    views = _views(items, buffers)
    ip, code = abi.U64(), abi.U32()
    rc = abi.lib().va_arm_mops_scan(views, len(views), bool(final_input), ip, code)
    if rc:
        raise VarchaError(Status(rc))
    return (ip.value, arm_mops_from_code(code.value)) if code.value else None


@dataclass(frozen=True, slots=True)
class ArmMopsSequence:
    """Incremental immutable checker. Retains only the unfinished triplet."""
    _pending: tuple[Instruction, ...] = ()

    def advance(self, item: Instruction) -> ArmMopsSequence:
        items = (*self._pending, item)
        return ArmMopsSequence(items if arm_mops_scan(items, final_input=False) else ())

    def next(self) -> tuple[int, ArmMopsForm] | None:
        return arm_mops_scan(self._pending, final_input=False)

    def finish(self) -> None:
        arm_mops_scan(self._pending)
