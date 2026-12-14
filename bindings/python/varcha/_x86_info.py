"""Per-form x86 metadata in the style of iced's OpCodeInfo.

Every query derives the record again from the library's own recipes. It is
slow compared with decoding, so cache results where they are reused.
"""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag
from functools import lru_cache

from . import _abi as abi
from ._engine import (
    Cursor, Instruction, Profile, Status, Target, VarchaError, X86CpuidTest,
    _cpuid_groups, _profile, _uint,
)


class X86Encoding(IntEnum):
    LEGACY = 0
    REX2 = 1
    VEX = 2
    EVEX = 3
    XOP = 4
    D3NOW = 5
    MVEX = 6


class X86OpcodeMap(IntEnum):
    PRIMARY = 0
    MAP0F = 1
    MAP0F38 = 2
    MAP0F3A = 3
    MAP4 = 4
    MAP5 = 5
    MAP6 = 6
    MAP7 = 7
    XOP8 = 8
    XOP9 = 9
    XOPA = 10
    # 3DNow! (0F 0F), whose opcode is the trailing selector byte.
    MAP0F0F = 11


class X86MandatoryPrefix(IntEnum):
    """NONE: no prefix selects the form, or only an operand size does."""
    NONE = 0
    NP = 1
    P66 = 2
    PF3 = 3
    PF2 = 4


class X86WBit(IntEnum):
    W0 = 1
    W1 = 2
    IGNORED = 3


class X86VectorLength(IntEnum):
    L128 = 1
    L256 = 2
    L512 = 3
    IGNORED = 4


class X86RegisterClass(IntEnum):
    GPR8 = 1
    GPR16 = 2
    GPR32 = 3
    GPR64 = 4
    SEGMENT = 5
    CONTROL = 6
    DEBUG = 7
    TEST = 8
    ST = 9
    MMX = 10
    XMM = 11
    YMM = 12
    ZMM = 13
    OPMASK = 14
    BOUND = 15
    TILE = 16
    BLOCK_SCALE = 17


class X86Field(IntEnum):
    """Encoding field of a register. RM also marks the ModRM memory kinds."""
    REG = 1
    RM = 2
    VVVV = 3
    OPCODE = 4
    IS4 = 5


class X86OperandKind(IntEnum):
    REGISTER = 1
    REGISTER_OR_MEMORY = 2
    MEMORY = 3
    VECTOR_MEMORY = 4
    INDEXED_MEMORY = 5
    OFFSET = 6
    FIXED = 7
    IMPLICIT_MEMORY = 8
    IMMEDIATE = 9
    SIGN_EXTENDED = 10
    ONE = 11
    RELATIVE = 12
    FAR_POINTER = 13
    ABSOLUTE = 14


class X86OpFlags(IntFlag):
    NONE = 0
    LOCK = 1
    XACQUIRE = 1 << 1
    XRELEASE = 1 << 2
    REP = 1 << 3
    REPNE = 1 << 4
    BND = 1 << 5
    BROADCAST = 1 << 6
    ROUNDING = 1 << 7
    SAE = 1 << 8
    MASK = 1 << 9
    # A writemask other than k0 is mandatory.
    MASK_REQUIRED = 1 << 10
    ZEROING = 1 << 11
    # Requires CPL 0.
    PRIVILEGED = 1 << 12
    NDD = 1 << 13
    NF = 1 << 14
    ZU = 1 << 15


class X86OperandShape(IntEnum):
    REGISTER = 0
    MEMORY = 1


def _named(kind, value: int):
    # 255 marks a value that a later library added. Keep the raw number.
    try:
        return kind(value)
    except ValueError:
        return value


@dataclass(frozen=True, slots=True)
class X86OpOperand:
    """What a form accepts at one operand position.

    register_class names the register file of a register, register-or-memory
    or fixed operand and the index class of VSIB memory. width is the size in
    bits of an immediate, relative or far pointer operand. register is the
    register ID of a FIXED operand.
    """
    kind: X86OperandKind
    register_class: X86RegisterClass | None = None
    field: X86Field | None = None
    width: int | None = None
    register: int | None = None


@dataclass(frozen=True, slots=True)
class X86OpInfo:
    """OpCodeInfo-style description of one form in one mode.

    group and rm_group are ModRM opcode extensions and modrm a completely
    fixed ModRM byte. operand_size and address_size are set when they select
    the form. modes holds bit 0 for 16-bit, bit 1 for 32-bit and bit 2 for
    64-bit mode.
    """
    profile: Profile
    code: int
    mnemonic: str
    mode: int
    encoding: X86Encoding
    map: X86OpcodeMap
    prefix: X86MandatoryPrefix
    opcode: int
    group: int | None
    rm_group: int | None
    modrm: int | None
    operand_size: int | None
    address_size: int | None
    w: X86WBit | None
    l: X86VectorLength | None
    operands: tuple[X86OpOperand, ...]
    memory_bits: int
    broadcast_bits: int
    modes: int
    flags: X86OpFlags
    shape: X86OperandShape
    _raw: bytes = field(repr=False, compare=False)

    @property
    def mode16(self) -> bool:
        return bool(self.modes & 1)

    @property
    def mode32(self) -> bool:
        return bool(self.modes & 2)

    @property
    def mode64(self) -> bool:
        return bool(self.modes & 4)

    def _native(self) -> abi.X86OpInfo:
        return abi.X86OpInfo.from_buffer_copy(self._raw)

    def _text(self, fn) -> str:
        raw = self._native()
        needed = abi.Size()
        out = C.create_string_buffer(64)
        status = fn(raw, out, len(out), needed)
        if status == Status.CAPACITY:
            out = C.create_string_buffer(needed.value)
            status = fn(raw, out, len(out), needed)
        if status:
            raise VarchaError(Status(status), needed=needed.value)
        return out.raw[:needed.value].decode("utf-8")

    def op_code_string(self) -> str:
        """Opcode notation, for example ``EVEX.512.66.0F38.W0 50 /r``."""
        return self._text(abi.lib().va_x86_op_code_string)

    def instruction_string(self) -> str:
        """Instruction notation, for example ``VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst``."""
        return self._text(abi.lib().va_x86_instruction_string)

    def cpuid(self) -> tuple[tuple[X86CpuidTest, ...], ...] | None:
        """CPUID alternatives of the form, as Instruction.x86_cpuid reports them."""
        raw = self._native()
        return _cpuid_groups(lambda out, n, needed: abi.lib().va_x86_op_cpuid(raw, out, n, needed))

    @classmethod
    def _copy(cls, raw: abi.X86OpInfo) -> X86OpInfo:
        def operand(k: abi.X86OpKind) -> X86OpOperand:
            kind = _named(X86OperandKind, k.kind)
            register = k.reg if kind == X86OperandKind.FIXED else None
            return X86OpOperand(kind, _named(X86RegisterClass, k.register_class) if k.register_class else None,
                                _named(X86Field, k.field) if k.field else None, k.width or None, register)
        return cls(
            Profile._from_abi(raw.profile), raw.code,
            C.string_at(raw.mnemonic.data, raw.mnemonic.len).decode("utf-8"), raw.mode,
            _named(X86Encoding, raw.encoding), _named(X86OpcodeMap, raw.map),
            _named(X86MandatoryPrefix, raw.prefix), raw.opcode,
            None if raw.group == 255 else raw.group,
            None if raw.rm_group == 255 else raw.rm_group,
            raw.modrm if raw.has_modrm else None,
            raw.operand_size or None, raw.address_size or None,
            _named(X86WBit, raw.w) if raw.w else None,
            _named(X86VectorLength, raw.l) if raw.l else None,
            tuple(operand(raw.operands[k]) for k in range(raw.operand_count)),
            raw.memory_bits, raw.broadcast_bits, raw.modes, X86OpFlags(raw.flags),
            X86OperandShape(raw.shape), bytes(raw))


def x86_op_info(profile: Target | Profile, code: int) -> X86OpInfo:
    """Describe a form ID at the profile's native address size.

    Raises VarchaError with UNSUPPORTED if the profile does not recognize it.
    """
    p = _profile(profile)
    out = abi.X86OpInfo(size=C.sizeof(abi.X86OpInfo))
    status = abi.lib().va_x86_op_info_from_code(p._raw(), _uint(code, 32), out)
    if status:
        raise VarchaError(Status(status))
    return X86OpInfo._copy(out)


def _op_info_for(i: Instruction) -> X86OpInfo | None:
    buffers = abi.Buffers()
    out = abi.X86OpInfo(size=C.sizeof(abi.X86OpInfo))
    status = abi.lib().va_x86_op_info_for(i._raw(buffers), out)
    if status == Status.UNSUPPORTED:
        return None
    if status:
        raise VarchaError(Status(status))
    return X86OpInfo._copy(out)


@lru_cache(maxsize=32)
def _forms(p: Profile) -> tuple[int, ...]:
    count = abi.Size()
    # Sized above every current profile, so one walk normally suffices.
    codes = (abi.U32 * 16384)()
    status = abi.lib().va_x86_forms(p._raw(), codes, len(codes), count)
    if status == Status.CAPACITY:
        codes = (abi.U32 * count.value)()
        status = abi.lib().va_x86_forms(p._raw(), codes, len(codes), count)
    if status:
        raise VarchaError(Status(status))
    return tuple(codes[:count.value])


def x86_forms(profile: Target | Profile) -> tuple[int, ...]:
    """Every form ID that the profile recognizes and can build, in opcode key order.

    The first call per profile walks all opcode keys and takes about a
    second. Later calls return the cached tuple.
    """
    return _forms(_profile(profile))


def x86_representative(profile: Target | Profile, code: int,
                       shape: X86OperandShape = X86OperandShape.REGISTER) -> Instruction:
    """A checked representative of a form. Its profile enables every CPU feature."""
    p = _profile(profile)
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    status = abi.lib().va_x86_representative(p._raw(), _uint(code, 32), X86OperandShape(shape), out)
    if status:
        raise VarchaError(Status(status))
    return Instruction._copy(out, Profile._from_abi(out.profile), Cursor(out.origin.ip))


def x86_form_name(profile: Target | Profile, code: int, modifiers: int = 0) -> str | None:
    """Mnemonic of a form ID with its modifiers, or None if the profile lacks the form."""
    p = _profile(profile)
    name = abi.Name()
    status = abi.lib().va_x86_form_name(p._raw(), _uint(code, 32), _uint(modifiers), name)
    if status == Status.UNSUPPORTED:
        return None
    if status:
        raise VarchaError(Status(status))
    return C.string_at(name.data, name.len).decode("utf-8")


@dataclass(frozen=True)
class X86RegisterInfo:
    """Width in bits, class and index of a register ID. high_byte marks AH to BH."""
    register: int
    bits: int
    register_class: X86RegisterClass
    index: int
    high_byte: bool


def x86_register_info(register: int) -> X86RegisterInfo:
    """Describe a register ID, as Register::bits and RegisterClass::of in Rust."""
    out = abi.X86Register()
    status = abi.lib().va_x86_register_query(_uint(register, 16), out)
    if status:
        raise VarchaError(Status(status))
    return X86RegisterInfo(register, out.bits, X86RegisterClass(out.register_class), out.index,
                           bool(out.high_byte))
