"""Typed scalar and vector instruction selection over the Rust x86 backend."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from functools import lru_cache

from . import _abi as abi
from ._engine import Cursor, Instruction, Memory, Operand, Profile, Status, Target, VarchaError, _uint
from ._layout import Assembler, Label


class X86Modifiers(IntFlag):
    NONE = 0
    NF = 1
    LOCK = 2
    FULL_IMMEDIATE = 4
    NEAR = 8
    ZU = 16
    XACQUIRE = 32
    XRELEASE = 64
    OPERAND_OVERRIDE = 128
    REP = 256
    REPNE = 512
    ADDRESS_OVERRIDE = 1024
    BND = 2048
    BRANCH16 = 4096
    BRANCH32 = 1 << 20
    BRANCH64 = 1 << 21
    HINT_TAKEN = 1 << 28
    HINT_NOT_TAKEN = 1 << 29
    NOTRACK = 1 << 30
    # Require an APX EVEX encoding, like the {evex} pseudo prefix. The ordinary
    # operation, width and direction are chosen first, then promoted. It
    # requests neither NF nor a new data destination. Operations without an
    # EVEX form raise Status.OPERAND.
    EVEX = 1 << 31
    ES = 1 << 13
    CS = 1 << 14
    SS = 1 << 15
    DS = 1 << 17
    FS = 1 << 18
    GS = 1 << 19
    # Stack operand size for PUSH/POP, PUSHF/POPF and ENTER/LEAVE.
    STACK16 = 1 << 24
    STACK32 = 1 << 25
    STACK64 = 1 << 26

    @classmethod
    def default_flags(cls, rflags: int) -> X86Modifiers:
        """CCMP and CTEST fallback CF, ZF, SF and OF in RFLAGS positions."""
        if _uint(rflags, 32) & ~0x8c1:
            raise VarchaError(Status.OPERAND)
        return cls(rflags << 16)


def x86_gpr(index: int, width: int = 64) -> Operand:
    """General register index 0..31 at 8, 16, 32 or 64 bits."""
    out = abi.Operand()
    status = abi.lib().va_x86_gpr(_uint(index, 8), _uint(width, 16), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_high8(index: int) -> Operand:
    """Select AH, CH, DH or BH using indices 0 through 3."""
    out = abi.Operand()
    status = abi.lib().va_x86_high8(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_st(index: int) -> Operand:
    """Select ST(0) through ST(7), relative to x87 TOP."""
    out = abi.Operand()
    status = abi.lib().va_x86_st(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_mm(index: int) -> Operand:
    """Select MM0 through MM7."""
    out = abi.Operand()
    status = abi.lib().va_x86_mm(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_tmm(index: int) -> Operand:
    """Select TMM0 through TMM7. Tile shape depends on the active configuration."""
    out = abi.Operand()
    status = abi.lib().va_x86_tmm(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_cr(index: int, width: int = 64) -> Operand:
    """Control register field 0..15 at 32 bits or 0..31 at 64 bits, including reserved fields."""
    out = abi.Operand()
    status = abi.lib().va_x86_cr(_uint(index, 8), _uint(width, 16), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_dr(index: int, width: int = 64) -> Operand:
    """Debug register field 0..15 at 32 bits or 0..31 at 64 bits, including reserved fields."""
    out = abi.Operand()
    status = abi.lib().va_x86_dr(_uint(index, 8), _uint(width, 16), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_tr(index: int) -> Operand:
    """Historical 32-bit test-register field 0..7, including reserved fields."""
    out = abi.Operand()
    status = abi.lib().va_x86_tr(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_bnd(index: int) -> Operand:
    """Select BND0..3, or preserve a reserved MPX register field 4..15."""
    out = abi.Operand()
    status = abi.lib().va_x86_bnd(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_zmm(index: int) -> Operand:
    """Construct a ZMM register, including the upper register bank."""
    out = abi.Operand()
    status = abi.lib().va_x86_zmm(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_opmask(index: int) -> Operand:
    """Construct an explicit k0..k7 operand."""
    out = abi.Operand()
    status = abi.lib().va_x86_opmask(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


class MvexTransform(IntEnum):
    IDENTITY = 0
    BROADCAST_ONE = 1
    BROADCAST_FOUR = 2
    FLOAT16 = 3
    UINT8 = 4
    SINT8 = 5
    UINT16 = 6
    SINT16 = 7
    DCBA = 8
    CDAB = 9
    BADC = 10
    DACB = 11
    AAAA = 12
    BBBB = 13
    CCCC = 14
    DDDD = 15
    CONTROL = 16
    SAE = 17
    RN = 18
    RD = 19
    RU = 20
    RZ = 21
    RN_SAE = 22
    RD_SAE = 23
    RU_SAE = 24
    RZ_SAE = 25


@dataclass(frozen=True)
class MvexOptions:
    mask: int = 0
    transform: MvexTransform = MvexTransform.IDENTITY
    eviction: bool = False

    def _raw(self) -> abi.MvexOptions:
        return abi.MvexOptions(_uint(self.mask, 8), _uint(self.transform, 8),
                               _uint(self.eviction, 1), 0)


@dataclass(frozen=True)
class KncForm:
    """Checked machine form. The code selects a specific encoding and operand order."""
    name: str
    code: int
    opcode_map: int
    opcode: int
    pp: int
    w: bool
    group: int | None
    mvex: bool
    requires_mask: bool
    writes_mask: bool

    @staticmethod
    def _copy(v: abi.KncInfo) -> KncForm:
        return KncForm(C.string_at(v.name.data, v.name.len).decode(), v.code, v.opcode_map,
                       v.opcode, v.pp, bool(v.w), None if v.group == 255 else v.group,
                       bool(v.mvex), bool(v.requires_mask), bool(v.writes_mask))

    def build(self, *args: Operand | Memory | int, options: MvexOptions = MvexOptions(),
              profile: Profile | None = None) -> Instruction:
        if profile is None:
            profile = Profile.named(Target.X86, "x86-knc")
        buffers = abi.Buffers()
        operands = (abi.Operand * len(args))(*(_operand(v)._raw(buffers) for v in args))
        result = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_x86_knc_make(profile._raw(), _uint(self.code, 32), operands,
                                        len(args), options._raw(), result)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(result, profile, Cursor())


@lru_cache(maxsize=1)
def _knc_forms() -> tuple[KncForm, ...]:
    forms: list[KncForm] = []
    info = abi.KncInfo()
    while True:
        rc = abi.lib().va_x86_knc_at(len(forms), info)
        if rc == Status.END:
            return tuple(forms)
        if rc:
            raise VarchaError(Status(rc))
        forms.append(KncForm._copy(info))


def x86_knc_forms(name: str | None = None) -> tuple[KncForm, ...]:
    """List Knights Corner selectors. A mnemonic may have multiple directions or widths."""
    if name is None:
        return _knc_forms()
    key = name.lower()
    return tuple(f for f in _knc_forms() if f.name == key)


def x86_knc_info(i: Instruction) -> tuple[KncForm, MvexOptions] | None:
    """Inspect the original decoded or constructed form."""
    buffers = abi.Buffers()
    info = abi.KncInfo()
    rc = abi.lib().va_x86_knc_query(i._raw(buffers), info)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    o = info.options
    return KncForm._copy(info), MvexOptions(o.mask, MvexTransform(o.transform), bool(o.eviction))


def x86_select_knc(mnemonic: str, *args: Operand | Memory | int, profile: Profile | None = None,
                   options: MvexOptions = MvexOptions()) -> Instruction:
    """Select a Knights Corner form by published name. The shortest encoding wins.

    The default profile is x86-knc. A direct mask branch takes its short form.
    """
    if profile is None:
        profile = Profile.named(Target.X86, "x86-knc")
    buffers = abi.Buffers()
    raw = mnemonic.encode("utf-8")
    if not raw:
        raise VarchaError(Status.UNSUPPORTED)
    name = abi.Name(buffers.address(raw), len(raw))
    operands = (abi.Operand * len(args))(*(_operand(v)._raw(buffers) for v in args))
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_x86_select_knc(profile._raw(), name, operands, len(args), options._raw(),
                                      result)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(result, profile, Cursor())


class EvexRounding(IntEnum):
    NONE = 0
    NEAREST = 1
    DOWN = 2
    UP = 3
    TOWARD_ZERO = 4
    SAE = 5


class BsrAccess(IntEnum):
    NONE = 0
    INITIALIZE = 1
    WRITE_FULL = 2
    WRITE_HIGH = 3
    WRITE_LOW = 4
    READ_HIGH = 5
    READ_LOW = 6
    READ_GROUPS = 7


@dataclass(frozen=True)
class EvexOptions:
    mask: int = 0
    zeroing: bool = False
    broadcast: bool = False
    rounding: EvexRounding = EvexRounding.NONE

    def _raw(self):
        return abi.EvexOptions(_uint(self.mask, 8), _uint(self.zeroing, 8),
                               _uint(self.broadcast, 8), _uint(self.rounding, 8))


class VectorAddress(IntFlag):
    OVERRIDE = 32
    ES = 0x2600
    CS = 0x2e00
    SS = 0x3600
    DS = 0x3e00
    FS = 0x6400
    GS = 0x6500


class VectorPrefix(IntEnum):
    AUTO = 0
    LEGACY = 1
    VEX = 2
    EVEX = 3
    XOP = 4


@dataclass(frozen=True, slots=True)
class VectorCandidate:
    name: str
    code: int
    bits: int
    prefix: VectorPrefix


@dataclass(frozen=True, slots=True)
class VectorOptions:
    """Zero width infers the length. Set bits explicitly if multiple widths fit."""
    prefix: VectorPrefix = VectorPrefix.AUTO
    bits: int = 0
    evex: EvexOptions = EvexOptions()
    address: int = 0

    @staticmethod
    def of(i: Instruction) -> VectorOptions | None:
        """Recover constraints from an available catalog operation."""
        source = i._query_source()
        buffers = abi.Buffers()
        out = abi.VectorOptions()
        rc = abi.lib().va_x86_vector_options_query(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        o = out.evex
        evex = EvexOptions(o.mask, bool(o.zeroing), bool(o.broadcast), EvexRounding(o.rounding))
        return VectorOptions(VectorPrefix(out.prefix), out.bits, evex, out.address)

    def _raw(self):
        return abi.VectorOptions(_uint(self.address), self.evex._raw(), _uint(self.bits, 16),
                                 _uint(self.prefix, 8), 0)


@lru_cache(maxsize=1)
def _vector_candidates() -> tuple[VectorCandidate, ...]:
    size = abi.Size()
    rc = abi.lib().va_x86_vector_candidates(None, 0, size)
    if rc not in (Status.OK, Status.CAPACITY):
        raise VarchaError(Status(rc))
    data = (abi.VectorCandidate * size.value)()
    rc = abi.lib().va_x86_vector_candidates(data, len(data), size)
    if rc:
        raise VarchaError(Status(rc))
    return tuple(VectorCandidate(C.string_at(row.name.data, row.name.len).decode(),
                                 row.code, row.bits, VectorPrefix(row.prefix)) for row in data)


@lru_cache(maxsize=256)
def _vector_lookup(name: str) -> tuple[tuple[VectorCandidate, ...], int | None]:
    raw = name.encode("utf-8")
    if not raw:
        return (), None
    buffers = abi.Buffers()
    key = abi.Name(buffers.address(raw), len(raw))
    size, control = abi.Size(), abi.U16()
    lookup = abi.lib().va_x86_vector_lookup
    rc = lookup(key, None, 0, size, control)
    if rc == Status.UNSUPPORTED:
        return (), None
    if rc not in (Status.OK, Status.CAPACITY):
        raise VarchaError(Status(rc))
    data = (abi.VectorCandidate * size.value)()
    rc = lookup(key, data, len(data), size, control)
    if rc:
        raise VarchaError(Status(rc))
    forms = tuple(VectorCandidate(C.string_at(row.name.data, row.name.len).decode(),
                                 row.code, row.bits, VectorPrefix(row.prefix)) for row in data)
    return forms, None if control.value == 256 else control.value


def x86_vector_candidates(name: str | None = None) -> tuple[VectorCandidate, ...]:
    """Canonical catalog or forms for one spelling, including source-width aliases."""
    if name is None:
        return _vector_candidates()
    key = name.lower()
    matches = tuple(c for c in _vector_candidates() if c.name == key)
    return matches or _vector_lookup(name)[0]


def x86_vector_implicit_immediate(name: str) -> int | None:
    """Control byte supplied by a vector alias, or None for a known name without one."""
    forms, control = _vector_lookup(name)
    if not forms:
        raise VarchaError(Status.UNSUPPORTED)
    return control


def x86_select_vector(mnemonic: str, *args: Operand | Memory | int, profile: Profile | None = None,
                      options: VectorOptions = VectorOptions()) -> Instruction:
    """Select the shortest supported encoding for an unambiguous vector operation."""
    if profile is None:
        profile = Profile.default(Target.X86)
    buffers = abi.Buffers()
    raw = mnemonic.encode("utf-8")
    if not raw:
        raise VarchaError(Status.UNSUPPORTED)
    name = abi.Name(buffers.address(raw), len(raw))
    operands = (abi.Operand * len(args))(*(_operand(v)._raw(buffers) for v in args))
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_x86_select_vector(profile._raw(), name, operands, len(args),
                                         options._raw(), result)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(result, profile, Cursor())


@dataclass(frozen=True)
class VectorForm:
    """One AVX10, ACE or AMX-AVX512 encoding. The code selects direction and length."""
    name: str
    code: int
    bits: int
    avx10_version: int | None
    opcode_map: int
    opcode: int
    pp: int
    w: bool

    @staticmethod
    def _copy(v: abi.VectorInfo) -> VectorForm:
        return VectorForm(C.string_at(v.name.data, v.name.len).decode(), v.code, v.bits,
                          v.avx10_version or None, v.opcode_map, v.opcode, v.pp, bool(v.w))

    def build(self, *args: Operand | Memory | int, options: EvexOptions = EvexOptions(),
              profile: Profile | None = None) -> Instruction:
        if profile is None:
            profile = Profile.default(Target.X86)
        buffers = abi.Buffers()
        operands = (abi.Operand * len(args))(*(_operand(v)._raw(buffers) for v in args))
        result = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_x86_vector_make(profile._raw(), _uint(self.code, 32), operands,
                                           len(args), options._raw(), result)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(result, profile, Cursor())


@dataclass(frozen=True)
class ButterflyControl:
    twiddle_select: int
    pair_select: int
    gentleman_sande: bool
    reserved: int


@dataclass(frozen=True)
class VectorInfo:
    form: VectorForm
    options: EvexOptions
    bsr_access: BsrAccess
    scale_groups: tuple[int, int] | None
    butterfly: ButterflyControl | None
    scale_format: str | None
    reserved_scale: int
    source_pair: tuple[int, int] | None
    mxcsr_read: int
    mxcsr_written: int


@lru_cache(maxsize=1)
def _vector_forms() -> tuple[VectorForm, ...]:
    forms: list[VectorForm] = []
    v = abi.VectorInfo()
    while True:
        rc = abi.lib().va_x86_vector_at(len(forms), v)
        if rc == Status.END:
            return tuple(forms)
        if rc:
            raise VarchaError(Status(rc))
        forms.append(VectorForm._copy(v))


def x86_vector_forms(name: str | None = None, bits: int | None = None) -> tuple[VectorForm, ...]:
    """List AVX10 additions, ACE and shared AMX-AVX512 forms."""
    key = name.lower() if name is not None else None
    return tuple(f for f in _vector_forms() if (key is None or f.name == key)
                 and (bits is None or f.bits == bits))


def x86_vector_info(i: Instruction) -> VectorInfo | None:
    """Inspect the original decoded or constructed form."""
    buffers = abi.Buffers()
    v = abi.VectorInfo()
    rc = abi.lib().va_x86_vector_query(i._raw(buffers), v)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    o = v.options
    opts = EvexOptions(o.mask, bool(o.zeroing), bool(o.broadcast), EvexRounding(o.rounding))
    groups = (v.group_a, v.group_b) if v.bsr_access == BsrAccess.READ_GROUPS else None
    control = ButterflyControl(v.twiddle_select, v.pair_select, bool(v.gentleman_sande),
                               v.reserved_control) if v.butterfly else None
    pair = tuple(v.source_pair) if v.source_pair[0] else None
    return VectorInfo(VectorForm._copy(v), opts, BsrAccess(v.bsr_access), groups, control,
                      (None, "E8M0", "E5M3")[v.scale_format], v.reserved_scale,
                      pair, v.mxcsr_read, v.mxcsr_written)


def _vector_operand(func, *args):
    out = abi.Operand()
    rc = func(*args, out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def x86_xmm(index: int) -> Operand:
    return _vector_operand(abi.lib().va_x86_xmm, _uint(index, 8))


def x86_ymm(index: int) -> Operand:
    return _vector_operand(abi.lib().va_x86_ymm, _uint(index, 8))


def x86_bsr0() -> Operand:
    return _vector_operand(abi.lib().va_x86_bsr0)


def x86_segment(index: int) -> Operand:
    """Select ES, CS, SS, DS, FS or GS by index 0 through 5."""
    out = abi.Operand()
    status = abi.lib().va_x86_segment(_uint(index, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Operand._copy(out)


def x86_mnemonics() -> tuple[str, ...]:
    """Canonical names accepted by the scalar selector in this library."""
    name = abi.Name()
    names: list[str] = []
    while True:
        rc = abi.lib().va_x86_mnemonic_at(len(names), name)
        if rc == Status.END:
            return tuple(names)
        if rc:
            raise VarchaError(Status(rc))
        names.append(C.string_at(name.data, name.len).decode())


def _operand(value: Operand | Memory | int) -> Operand:
    if isinstance(value, Operand):
        return value
    if isinstance(value, Memory):
        return Operand.mem(value)
    if isinstance(value, int):
        return Operand.signed(value) if value < 0 else Operand.imm(value)
    raise TypeError("expected an operand, memory or immediate integer")


def x86_select(mnemonic: str, *args: Operand | Memory | int, profile: Profile | None = None,
               flags: X86Modifiers = X86Modifiers.NONE) -> Instruction:
    """Build without bytes. Use Operand.target for direct transfers and int for immediates."""
    if profile is None:
        profile = Profile.default(Target.X86)
    buffers = abi.Buffers()
    raw = mnemonic.encode("utf-8")
    if not raw:
        raise VarchaError(Status.UNSUPPORTED)
    name = abi.Name(buffers.address(raw), len(raw))
    operands = (abi.Operand * len(args))(*(_operand(v)._raw(buffers) for v in args))
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    status = abi.lib().va_x86_select(profile._raw(), name, operands, len(args), _uint(flags, 32), result)
    if status:
        raise VarchaError(Status(status))
    return Instruction._copy(result, profile, Cursor())


def x86_select_query(i: Instruction) -> tuple[str, X86Modifiers] | None:
    """The x86_select name and flags that rebuild a scalar instruction, or None.

    SIMD and Knights Corner forms have their own selectors and return None.
    """
    buffers = abi.Buffers()
    name = abi.Name()
    flags = abi.U32()
    rc = abi.lib().va_x86_select_query(i._query_source()._raw(buffers), name, flags)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return C.string_at(name.data, name.len).decode(), X86Modifiers(flags.value)


def _explicit_form(profile: Profile | None, build, *args) -> Instruction:
    if profile is None:
        profile = Profile.default(Target.X86)
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = build(profile._raw(), *args, result)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(result, profile, Cursor())


def x86_push_flags(bits: int, *, profile: Profile | None = None) -> Instruction:
    """Push 16, 32 or 64 bits of flags where permitted by the mode."""
    return _explicit_form(profile, abi.lib().va_x86_push_flags, _uint(bits, 8))


def x86_pop_flags(bits: int, *, profile: Profile | None = None) -> Instruction:
    """Pop 16, 32 or 64 bits of flags where permitted by the mode."""
    return _explicit_form(profile, abi.lib().va_x86_pop_flags, _uint(bits, 8))


def x86_retf(bits: int, release: int | None = None, *, profile: Profile | None = None) -> Instruction:
    """Far return with optional stack release. Zero emits the 16-bit immediate."""
    extra = None if release is None else abi.U16(_uint(release, 16))
    return _explicit_form(profile, abi.lib().va_x86_retf, _uint(bits, 8), extra)


def x86_mov_moffs(dst: Operand | Memory, src: Operand | Memory, address_bits: int,
                  *, profile: Profile | None = None) -> Instruction:
    """Select an absolute accumulator transfer, with explicit address width in bits."""
    buffers = abi.Buffers()
    return _explicit_form(profile, abi.lib().va_x86_mov_moffs, _uint(address_bits, 8),
                          _operand(dst)._raw(buffers), _operand(src)._raw(buffers))


def x86_reserved_nop(byte: int, dst: Operand | Memory, src: Operand, *,
                     profile: Profile | None = None) -> Instruction:
    """Second byte of a two-operand 0F hint under the FORCE_RESERVED_NOP dialect."""
    buffers = abi.Buffers()
    return _explicit_form(profile, abi.lib().va_x86_reserved_nop, _uint(byte, 8),
                          _operand(dst)._raw(buffers), _operand(src)._raw(buffers))


class X86Assembler(Assembler):
    """Select by mnemonic, retain decoded spans with emit or detach with exact."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = profile if profile is not None else Profile.default(Target.X86)
        x86_select("nop", profile=self.profile)

    def zero_bytes(self) -> None:
        """Append a zero-length data item without consuming an instruction byte."""
        self.data(b"")

    def vector(self, mnemonic: str, *args: Operand | Memory | int,
               options: VectorOptions = VectorOptions()) -> None:
        """Emit one vector instruction in Intel operand order."""
        try:
            self.emit(x86_select_vector(mnemonic, *args, profile=self.profile, options=options))
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc

    def knc(self, mnemonic: str, *args: Operand | Memory | int,
            options: MvexOptions = MvexOptions()) -> None:
        """Emit a Knights Corner form by published name. Use an x86-knc profile."""
        try:
            self.emit(x86_select_knc(mnemonic, *args, profile=self.profile, options=options))
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc

    def _select(self, name: str, args: tuple[Operand | Memory | int, ...],
                flags: X86Modifiers) -> Instruction:
        try:
            return x86_select(name, *args, profile=self.profile, flags=flags)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc

    def instruction(self, name: str, *args: Operand | Memory | int,
                    flags: X86Modifiers = X86Modifiers.NONE) -> None:
        self.emit(self._select(name, args, flags))

    def branch(self, name: str, label: Label, *, flags: X86Modifiers = X86Modifiers.NONE) -> None:
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        self.reference(self._select(name, (Operand.target(0),), flags), 0, label)

    def emit_reference(self, name: str, *args: Operand | Memory | int, operand: int, label: Label,
                       flags: X86Modifiers = X86Modifiers.NONE) -> None:
        """Select a scalar form by name, then bind one operand to a label.

        As Rust Assembler::emit_reference: a direct target, PC-relative
        memory, an absolute memory address, an address immediate or a far
        pointer offset. The placeholder value selects the form, so pass
        X86Modifiers.FULL_IMMEDIATE for an address immediate that a short
        sign-extended form cannot hold. Layout raises Status.RANGE when the
        field cannot hold the label's address.
        """
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        self.reference(self._select(name, args, flags), operand, label)

    def mov(self, dst: Operand | Memory, src: Operand | Memory | int) -> None:
        self.instruction("mov", dst, src)

    def add(self, dst: Operand | Memory, src: Operand | Memory | int) -> None:
        self.instruction("add", dst, src)

    def jz(self, label: Label) -> None:
        self.branch("jz", label)

    def jmp(self, label: Label) -> None:
        self.branch("jmp", label)

    def jmpabs(self, label: Label) -> None:
        """APX jump to an absolute 64-bit address."""
        self.branch("jmpabs", label)

    def ret(self) -> None:
        self.instruction("ret")
