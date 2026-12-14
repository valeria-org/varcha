"""Checked A64 SVE MOVPRFX pairs. All helpers see current operand edits."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum

from . import _abi as abi
from ._engine import ArmSvePolicy, Cursor, Instruction, Profile, Status, VarchaError, _uint


class ArmMovprfxVerdict(IntEnum):
    COMPATIBLE = 0
    REJECTED = 1
    UNVERIFIED = 2


class ArmMovprfxViolation(IntEnum):
    NONE = 0
    FOLLOWER = 1
    DESTINATION = 2
    SOURCE_OVERLAP = 3
    UNPREDICATED_REQUIRED = 4
    PREDICATE = 5
    ELEMENT_SIZE = 6


@dataclass(frozen=True, slots=True)
class ArmMovprfxInfo:
    """Only SOURCE_OVERLAP identifies a zero-based consumer operand slot."""

    verdict: ArmMovprfxVerdict
    violation: ArmMovprfxViolation
    operand: int | None


@dataclass(frozen=True, slots=True)
class ArmMovprfxKind:
    """Plain by default. MERGE and ZERO require 8/16/32/64 bits and P0..P7."""

    element_bits: int = 0
    policy: ArmSvePolicy = ArmSvePolicy.NONE
    predicate: int = 0

    def _raw(self) -> abi.ArmMovprfxKind:
        return abi.ArmMovprfxKind(_uint(self.element_bits, 16), _uint(self.policy, 8),
                                 _uint(self.predicate, 8))


def _call(name: str, *args: object) -> None:
    fn = getattr(abi.lib(), name, None)
    if fn is None:
        raise VarchaError(Status.UNSUPPORTED)
    rc = fn(*args)
    if rc:
        raise VarchaError(Status(rc))


def arm_movprfx_make(profile: Profile, kind: ArmMovprfxKind, dst: int, source: int,
                     *, ip: int = 0) -> Instruction:
    """Build a standalone prefix using numeric Z register indices."""
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    _call("va_arm_movprfx_make", profile._raw(), _uint(ip), kind._raw(),
          _uint(dst, 8), _uint(source, 8), out)
    return Instruction._copy(out, profile, Cursor(ip))


def arm_movprfx_prepend(kind: ArmMovprfxKind, source: int,
                        consumer: Instruction) -> tuple[Instruction, Instruction]:
    """Inherit the destination and check the new prefix at the preceding word."""
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    _call("va_arm_movprfx_prepend", kind._raw(), _uint(source, 8), consumer._raw(buffers), out)
    return Instruction._copy(out, consumer.profile, Cursor(out.origin.ip)), consumer


def arm_movprfx_query(prefix: Instruction, consumer: Instruction) -> ArmMovprfxInfo:
    """Classify adjacent instructions using the same enabled profile."""
    buffers = abi.Buffers()
    out = abi.ArmMovprfxInfo()
    _call("va_arm_movprfx_query", prefix._raw(buffers), consumer._raw(buffers), out)
    return ArmMovprfxInfo(ArmMovprfxVerdict(out.verdict), ArmMovprfxViolation(out.violation),
                          None if out.operand == 255 else out.operand)


def arm_movprfx_encode_pair(prefix: Instruction, consumer: Instruction) -> bytes:
    """Emit eight bytes. Rejected pairs raise CONTEXT and unverified pairs UNSUPPORTED."""
    buffers = abi.Buffers()
    out = C.create_string_buffer(8)
    needed = abi.Size()
    _call("va_arm_movprfx_encode_pair", prefix._raw(buffers), consumer._raw(buffers),
          out, len(out), needed)
    return out.raw[:needed.value]
