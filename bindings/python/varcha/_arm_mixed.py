"""A64 SIMD&FP register views, scalar assembly and mixed-precision selection."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum

from . import _abi as abi
from ._engine import Cursor, Instruction, Operand, Profile, Status, VarchaError, _uint


class ArmFpView(IntEnum):
    """Scalar, full-register and vector views of an A64 V register."""
    B = 0
    H = 1
    S = 2
    D = 3
    Q = 4
    V8B = 5
    V16B = 6
    V4H = 7
    V8H = 8
    V2S = 9
    V4S = 10
    V1D = 11
    V2D = 12
    V1Q = 13
    V2H = 14

    def reg(self, index: int) -> Operand:
        return arm_fp_register(self, index)

    def constant(self, value: float) -> Operand:
        """Return the raw H, S or D immediate for an exactly encodable FMOV value."""
        return arm_fp_constant(self, value)


def arm_fp_register(view: ArmFpView, index: int) -> Operand:
    """Create a checked register operand for one of V0 through V31."""
    out = abi.Operand()
    rc = abi.lib().va_arm_fp_register(_uint(view, 8), _uint(index, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_fp_identify(register: int) -> tuple[ArmFpView, int]:
    """Recover the A64 register view and physical V register number."""
    out = abi.ArmFpRef()
    rc = abi.lib().va_arm_fp_identify(_uint(register, 16), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmFpView(out.view), out.index


def arm_fp_constant(view: ArmFpView, value: float) -> Operand:
    """Build an exactly representable FMOV immediate. For FCMP zero use Operand.imm(0)."""
    fn = getattr(abi.lib(), "va_arm_fp_constant", None)
    if fn is None:
        raise VarchaError(Status.UNSUPPORTED)
    out = abi.Operand()
    rc = fn(_uint(view, 8), value, out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_fp_assemble(profile: Profile, name: str, *args: Operand,
                    condition: int | None = None, ip: int = 0) -> Instruction:
    """Select a scalar FP form. Supply a condition only for FCSEL, FCCMP and FCCMPE."""
    fn = getattr(abi.lib(), "va_arm_fp_assemble", None)
    if fn is None:
        raise VarchaError(Status.UNSUPPORTED)
    cc = -1 if condition is None else _uint(condition, 4)
    data = name.encode("utf-8")
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = fn(profile._raw(), _uint(ip), key, cc, operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


class ArmMixedOperation(IntEnum):
    FCVTNS = 1
    FCVTNU = 2
    FCVTPS = 3
    FCVTPU = 4
    FCVTMS = 5
    FCVTMU = 6
    FCVTZS = 7
    FCVTZU = 8
    FCVTAS = 9
    FCVTAU = 10
    SCVTF = 11
    UCVTF = 12
    LUTI2 = 13
    LUTI4 = 14
    FAMAX = 15
    FAMIN = 16
    FSCALE = 17
    FCVTN = 18
    FCVTN2 = 19
    F1CVTL = 20
    F1CVTL2 = 21
    F2CVTL = 22
    F2CVTL2 = 23
    BF1CVTL = 24
    BF1CVTL2 = 25
    BF2CVTL = 26
    BF2CVTL2 = 27
    FDOT = 28
    FMLALB = 29
    FMLALT = 30
    FMLALLBB = 31
    FMLALLBT = 32
    FMLALLTB = 33
    FMLALLTT = 34
    FMMLA = 35


class ArmMixedShape(IntEnum):
    PAIR = 1
    THREE = 2
    INDEXED = 3
    LOOKUP = 4


class ArmMixedDestination(IntEnum):
    REPLACE = 0
    ACCUMULATE = 1
    PRESERVE_LOW64 = 2
    MERGE_IF_ENABLED = 3


@dataclass(frozen=True, slots=True)
class ArmMixedRegisters:
    """Numbered V registers and the selected lane or lookup segment."""
    shape: ArmMixedShape
    d: int
    n: int
    m: int = 0
    index: int = 0

    @classmethod
    def pair(cls, d: int, n: int) -> ArmMixedRegisters:
        return cls(ArmMixedShape.PAIR, d, n)

    @classmethod
    def three(cls, d: int, n: int, m: int) -> ArmMixedRegisters:
        return cls(ArmMixedShape.THREE, d, n, m)

    @classmethod
    def indexed(cls, d: int, n: int, m: int, lane: int) -> ArmMixedRegisters:
        return cls(ArmMixedShape.INDEXED, d, n, m, lane)

    @classmethod
    def lookup(cls, d: int, first: int, indices: int, segment: int) -> ArmMixedRegisters:
        return cls(ArmMixedShape.LOOKUP, d, first, indices, segment)

    def _raw(self) -> abi.ArmMixedRegisters:
        return abi.ArmMixedRegisters(_uint(self.shape, 8), _uint(self.d, 8),
                                     _uint(self.n, 8), _uint(self.m, 8), _uint(self.index, 8))


@dataclass(frozen=True, slots=True)
class ArmMixedForm:
    """Fixed identity and metadata for a mixed-precision or packed lookup form."""
    name: str
    code: int
    feature: int
    operation: ArmMixedOperation
    shape: ArmMixedShape
    dst: ArmFpView
    src: ArmFpView
    destination: ArmMixedDestination
    uses_fpcr: bool
    uses_fpmr: bool
    element_bytes: int
    table_count: int
    segments: int
    extensions: int = 0

    @classmethod
    def _copy(cls, raw: abi.ArmMixedForm) -> ArmMixedForm:
        extension = C.c_uint64()
        rc = abi.lib().va_arm_mixed_extensions(raw.code, extension)
        if rc:
            raise VarchaError(Status(rc))
        return cls(C.string_at(raw.name.data, raw.name.len).decode(), raw.code, raw.feature,
                   ArmMixedOperation(raw.operation), ArmMixedShape(raw.shape),
                   ArmFpView(raw.dst), ArmFpView(raw.src), ArmMixedDestination(raw.destination),
                   bool(raw.uses_fpcr), bool(raw.uses_fpmr), raw.element_bytes,
                   raw.table_count, raw.segments, extension.value)

    @classmethod
    def select(cls, operation: ArmMixedOperation, dst: ArmFpView, src: ArmFpView, *,
               indexed: bool = False) -> ArmMixedForm:
        """Choose by Rd and Rn views. Set indexed for FDOT or FMLAL by element."""
        out = abi.ArmMixedForm()
        rc = abi.lib().va_arm_mixed_select(_uint(operation, 8), _uint(dst, 8),
                                            _uint(src, 8), _uint(indexed, 8), out)
        if rc:
            raise VarchaError(Status(rc))
        return cls._copy(out)

    @classmethod
    def from_code(cls, code: int) -> ArmMixedForm:
        out = abi.ArmMixedForm()
        rc = abi.lib().va_arm_mixed_from_code(_uint(code, 32), out)
        if rc:
            raise VarchaError(Status(rc))
        return cls._copy(out)

    def assemble(self, profile: Profile, registers: ArmMixedRegisters, *,
                 ip: int = 0) -> Instruction:
        """Build from checked register numbers with the views inferred by the form."""
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_arm_mixed_assemble(profile._raw(), _uint(ip), _uint(self.code, 32),
                                             registers._raw(), out)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(out, profile, Cursor(ip))

    def make(self, profile: Profile, *args: Operand, ip: int = 0) -> Instruction:
        """Build from explicit, fully typed operands, as returned by the decoder."""
        buffers = abi.Buffers()
        operands = (abi.Operand * len(args))(*(o._raw(buffers) for o in args))
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_arm_mixed_make(profile._raw(), _uint(ip), _uint(self.code, 32),
                                         operands, len(args), out)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(out, profile, Cursor(ip))


def arm_mixed_forms() -> dict[int, ArmMixedForm]:
    """Enumerate A64 mixed forms keyed by fixed instruction bits."""
    out = abi.ArmMixedForm()
    forms = {}
    index = 0
    while True:
        rc = abi.lib().va_arm_mixed_at(index, out)
        if rc == Status.END:
            return forms
        if rc:
            raise VarchaError(Status(rc))
        forms[out.code] = ArmMixedForm._copy(out)
        index += 1


def _query(i: Instruction) -> ArmMixedForm | None:
    buffers = abi.Buffers()
    out = abi.ArmMixedForm()
    rc = abi.lib().va_arm_mixed_query(i._raw(buffers), out)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmMixedForm._copy(out)
