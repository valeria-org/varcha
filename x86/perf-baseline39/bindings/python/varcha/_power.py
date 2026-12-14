"""Checked Power arithmetic, control, VLE, atomic and Matrix-Multiply Assist forms."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from functools import lru_cache

from . import _abi as abi
from ._abi import I32, P, U8, U16, U32, U64
from ._engine import (
    Cursor, Instruction, Operand, Profile, Status, Target, VarchaError,
    _instruction_examples, _uint,
)


class PowerDestination(IntEnum):
    RELATIVE = 0
    ABSOLUTE = 1
    LINK_REGISTER = 2
    COUNT_REGISTER = 3
    TARGET_REGISTER = 4


class PowerPrediction(IntEnum):
    NONE = 0
    RESERVED = 1
    LIKELY_NOT_TAKEN = 2
    LIKELY_TAKEN = 3


@dataclass(frozen=True, slots=True)
class PowerBranchInfo:
    """Branch controls. A missing test is ignored. A present CTR test decrements first."""
    destination: PowerDestination
    cr_set: bool | None
    ctr_zero: bool | None
    link_address: int | None
    prediction: PowerPrediction
    bh: int | None
    reserved_hint: bool
    return_hint: bool


class _Branch(C.Structure):
    _fields_ = [("link_address", U64), ("destination", U8), ("cr_test", U8),
                ("ctr_test", U8), ("prediction", U8), ("bh", U8),
                ("reserved_hint", U8), ("return_hint", U8), ("link", U8)]


class PowerExtendedFamily(IntEnum):
    DECIMAL = 1
    BINARY_QUAD = 2
    CONTROL = 3


class PowerSpecial(IntFlag):
    """Selected architectural state in the Power extended and system catalogs."""
    TAR = 1
    LR = 2
    CTR = 4
    MSR = 8
    SRR0 = 16
    SRR1 = 32
    EBBRR = 64
    BESCR = 128
    BHRB = 256
    HASHKEYR = 512
    HSRR0 = 1 << 10
    HSRR1 = 1 << 11
    USRR0 = 1 << 12
    USRR1 = 1 << 13
    PSSCR = 1 << 14
    HASHPKEYR = 1 << 15
    COPY_BUFFER = 1 << 16
    SLB = 1 << 17
    TLB = 1 << 18
    XER = 1 << 19
    MESSAGE = 1 << 20
    RESERVATION = 1 << 21
    AMOR = 1 << 22
    UAMOR = 1 << 23
    LPCR = 1 << 24
    LPIDR = 1 << 25
    TIME_BASE = 1 << 26


@dataclass(frozen=True, slots=True)
class PowerExtendedInfo:
    """FPR pairs are flagged by operand slot. Register masks include both members."""
    family: PowerExtendedFamily
    pair_operands: int
    round_to_odd: bool
    conditional_trap: bool
    reserved_hint: bool
    fpr_read: int
    fpr_written: int
    vsr_read: int
    vsr_written: int
    fpscr_read: int
    fpscr_written: int
    fpscr_undefined: int
    ctr_undefined: int
    special_read: PowerSpecial
    special_written: PowerSpecial


class _Extended(C.Structure):
    _fields_ = [("vsr_read", U64), ("vsr_written", U64), ("fpscr_read", U64),
                ("fpscr_written", U64), ("fpscr_undefined", U64), ("ctr_undefined", U64),
                ("fpr_read", U32), ("fpr_written", U32),
                ("special_read", U32), ("special_written", U32),
                ("family", U8), ("pair_operands", U8), ("round_to_odd", U8),
                ("conditional_trap", U8), ("reserved_hint", U8), ("reserved", U8 * 3)]


class PowerXer(IntFlag):
    """Architectural low-word masks for Power's fixed-point exception register."""
    SO = 1 << 31
    OV = 1 << 30
    CA = 1 << 29
    OV32 = 1 << 19
    CA32 = 1 << 18


@dataclass(frozen=True, slots=True)
class PowerAluInfo:
    """Always-undefined bits and data-dependent invalid results are reported separately."""
    result_undefined: int
    xer_read: PowerXer
    xer_written: PowerXer
    may_be_undefined: bool
    overflow_enabled: bool
    record: bool


class _Alu(C.Structure):
    _fields_ = [("result_undefined", U64), ("xer_read", U32), ("xer_written", U32),
                ("may_be_undefined", U8), ("overflow_enabled", U8), ("record", U8),
                ("reserved", U8 * 5)]


class PowerVleWidth(IntEnum):
    """VLE instruction size in bytes."""
    SHORT = 2
    LONG = 4


class PowerVleCondition(IntEnum):
    """Semantic branch conditions. Counter tests decrement CTR first."""
    ALWAYS = 0
    CLEAR = 1
    SET = 2
    COUNTER_NONZERO = 3
    COUNTER_ZERO = 4


class PowerVleGroup(IntEnum):
    """Register group selector in multiple volatile loads and stores."""
    GPR = 0
    SPR = 1
    SRR = 4
    CSRR = 5
    DSRR = 6
    MCSRR = 7


@dataclass(frozen=True, slots=True)
class PowerVleContext:
    """Implicit register group and direction. The memory operand gives the width."""
    group: PowerVleGroup
    load: bool


class PowerAtomicOp(IntEnum):
    LWAT = 582
    LDAT = 614
    STWAT = 710
    STDAT = 742


class PowerAtomicFunction(IntEnum):
    """Semantic function IDs. Use PowerAtomicInfo.fc for the encoded field."""
    ADD = 0
    XOR = 1
    OR = 2
    AND = 3
    MAXIMUM_UNSIGNED = 4
    MAXIMUM_SIGNED = 5
    MINIMUM_UNSIGNED = 6
    MINIMUM_SIGNED = 7
    SWAP = 8
    COMPARE_AND_SWAP_NOT_EQUAL = 9
    INCREMENT_BOUNDED = 10
    INCREMENT_EQUAL = 11
    DECREMENT_BOUNDED = 12
    STORE_TWIN = 13


class PowerMove(IntEnum):
    XXMFACC = 0
    XXMTACC = 1
    XXSETACCZ = 3


class PowerGer(IntEnum):
    """Power ISA XX3 selectors shared by both ordinary and masked GER forms."""
    XVI4GER8 = 35
    XVI4GER8PP = 34
    XVI8GER4 = 3
    XVI8GER4PP = 2
    XVI8GER4SPP = 99
    XVI16GER2 = 75
    XVI16GER2PP = 107
    XVI16GER2S = 43
    XVI16GER2SPP = 42
    XVBF16GER2 = 51
    XVBF16GER2PP = 50
    XVBF16GER2PN = 178
    XVBF16GER2NP = 114
    XVBF16GER2NN = 242
    XVF16GER2 = 19
    XVF16GER2PP = 18
    XVF16GER2PN = 146
    XVF16GER2NP = 82
    XVF16GER2NN = 210
    XVF32GER = 27
    XVF32GERPP = 26
    XVF32GERPN = 154
    XVF32GERNP = 90
    XVF32GERNN = 218
    XVF64GER = 59
    XVF64GERPP = 58
    XVF64GERPN = 186
    XVF64GERNP = 122
    XVF64GERNN = 250


@dataclass(frozen=True, slots=True)
class PowerMmaMasks:
    """XMSK and YMSK select rows and columns. Omit PMSK for rank one."""
    x: int
    y: int
    products: int | None = None

    def _raw(self) -> _Masks:
        return _Masks(_uint(self.x, 8), _uint(self.y, 8),
                      0 if self.products is None else _uint(self.products, 8),
                      self.products is not None)


@dataclass(frozen=True, slots=True)
class PowerAtomicInfo:
    """Read from EA + read_offset, write at EA. Sizes describe successful accesses."""
    operation: PowerAtomicOp
    function: PowerAtomicFunction
    fc: int
    element_bits: int
    returns_value: bool
    read_offset: int
    read_bytes: int
    write_bytes: int
    conditional_write: bool
    implicit_read: int


@dataclass(frozen=True, slots=True)
class PowerMmaInfo:
    """ACC and VSR bit masks include implicit transfers and invalidated aliases."""
    operation: PowerGer | PowerMove
    accumulator: int
    masks: PowerMmaMasks | None
    rank: int
    columns: int
    saturates: bool
    accumulates: bool
    floating_point: bool
    acc_read: int
    acc_written: int
    acc_undefined: int
    vsr_read: int
    vsr_written: int
    vsr_undefined: int

    @property
    def is_move(self) -> bool:
        """Distinguish move selectors from numerically overlapping GER selectors."""
        return isinstance(self.operation, PowerMove)


class _VleContext(C.Structure):
    _fields_ = [("group", U8), ("load", U8)]


class _Atomic(C.Structure):
    _fields_ = [("implicit_read", U32), ("operation", U16), ("element_bits", U16),
                ("function", U8), ("fc", U8), ("returns_value", U8), ("read_offset", C.c_int8),
                ("read_bytes", U8), ("write_bytes", U8), ("conditional_write", U8)]


class _Masks(C.Structure):
    _fields_ = [("x", U8), ("y", U8), ("products", U8), ("has_products", U8)]


class _Mma(C.Structure):
    _fields_ = [("vsr_read", U64), ("vsr_written", U64), ("vsr_undefined", U64),
                ("accumulator", U8), ("acc_read", U8), ("acc_written", U8), ("acc_undefined", U8),
                ("operation", U8), ("is_move", U8), ("rank", U8), ("columns", U8),
                ("saturates", U8), ("accumulates", U8), ("floating_point", U8),
                ("masked", U8), ("masks", _Masks)]


def _bind(*signatures) -> C.CDLL:
    # Bind each family on first use so earlier ABI 4 exports remain usable.
    dll = abi.lib()
    for name, args in signatures:
        fn = getattr(dll, name, None)
        if fn is None:
            raise ImportError(f"The Varcha native library lacks {name}. Install a matching build.")
        fn.argtypes, fn.restype = args, I32
    return dll


@lru_cache(maxsize=1)
def _classic_lib() -> C.CDLL:
    ins = P(abi.Instruction)
    return _bind(
        ("va_power_classic_at", [abi.Size, ins]),
        ("va_power_classic_select", [abi.Name, U8, P(U32)]),
        ("va_power_classic_make", [abi.Profile, U64, U32, P(abi.Operand), abi.Size, ins]),
        ("va_power_branch_query", [ins, P(_Branch)]),
    )


@lru_cache(maxsize=1)
def _extended_lib() -> C.CDLL:
    ins = P(abi.Instruction)
    return _bind(
        ("va_power_extended_at", [abi.Size, ins]),
        ("va_power_extended_select", [abi.Name, P(U32)]),
        ("va_power_extended_make", [abi.Profile, U64, U32, P(abi.Operand), abi.Size, ins]),
        ("va_power_extended_query", [ins, P(_Extended)]),
    )


@lru_cache(maxsize=1)
def _alu_lib() -> C.CDLL:
    ins = P(abi.Instruction)
    return _bind(
        ("va_power_alu_at", [abi.Size, ins]),
        ("va_power_alu_select", [abi.Name, P(U32)]),
        ("va_power_alu_make", [abi.Profile, U64, U32, P(abi.Operand), abi.Size, ins]),
        ("va_power_alu_query", [ins, P(_Alu)]),
    )


@lru_cache(maxsize=1)
def _vle_lib() -> C.CDLL:
    ins = P(abi.Instruction)
    return _bind(
        ("va_power_vle_make", [abi.Profile, U64, U32, P(abi.Operand), abi.Size, ins]),
        ("va_power_vle_branch", [abi.Profile, U64, U64, U8, U8, U8, U8, ins]),
        ("va_power_vle_context_query", [ins, P(_VleContext)]),
    )


@lru_cache(maxsize=1)
def _lib() -> C.CDLL:
    ins = P(abi.Instruction)
    return _bind(
        ("va_power_atomic", [abi.Profile, U64, U16, U8, U8, U8, ins]),
        ("va_power_move_acc", [abi.Profile, U64, U8, U8, ins]),
        ("va_power_ger", [abi.Profile, U64, U8, U8, U8, U8, P(_Masks), ins]),
        ("va_power_atomic_query", [ins, P(_Atomic)]),
        ("va_power_mma_query", [ins, P(_Mma)]),
    )


def _build(fn, preset: str, profile: Profile | None, ip: int, *args) -> Instruction:
    p = profile if profile is not None else Profile.named(Target.POWER, preset)
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = fn(p._raw(), _uint(ip), *args, out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, p, Cursor(ip))


def power_alu_examples() -> dict[int, Instruction]:
    """Return one checked example per fixed-point arithmetic and bit-operation ID."""
    return _instruction_examples(_alu_lib().va_power_alu_at)


def power_alu_select(name: str) -> int:
    """Look up a base mnemonic including the exact overflow and record suffixes."""
    return _select(_alu_lib().va_power_alu_select, name)


def _select(fn, name: str, *fields) -> int:
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = U32()
    rc = fn(key, *fields, out)
    if rc:
        raise VarchaError(Status(rc))
    return out.value


def power_alu_make(code: int, *args: Operand, profile: Profile | None = None,
                   ip: int = 0) -> Instruction:
    """Build a checked fixed-point instruction. ADDPCIS takes an absolute target."""
    return _make_operands(_alu_lib().va_power_alu_make, "power10", profile, ip, code, args)


def power_classic_examples() -> dict[int, Instruction]:
    """One example per classic scalar and POWER10 scalar prefix identity."""
    return _instruction_examples(_classic_lib().va_power_classic_at)


def power_classic_select(name: str, *, prefix_relative: bool = False) -> int:
    """Select an exact base spelling. Set prefix_relative only for R=1 prefixes."""
    if not isinstance(prefix_relative, bool):
        raise TypeError("expected a Boolean prefix_relative selector")
    return _select(_classic_lib().va_power_classic_select, name, prefix_relative)


def power_classic_make(code: int, *args: Operand, profile: Profile | None = None,
                       ip: int = 0) -> Instruction:
    """Construct a classic scalar operation with checked addresses and operands."""
    return _make_operands(_classic_lib().va_power_classic_make, "power10", profile, ip, code, args)


def power_extended_examples() -> dict[int, Instruction]:
    """Return one example per decimal, binary quad and Book I control form."""
    return _instruction_examples(_extended_lib().va_power_extended_at)


def power_extended_select(name: str) -> int:
    """Look up the exact base spelling, including any Rc, RO, EX or LK suffix."""
    return _select(_extended_lib().va_power_extended_select, name)


def power_extended_make(code: int, *args: Operand, profile: Profile | None = None,
                        ip: int = 0) -> Instruction:
    """Construct a checked operation. FPR IDs are 64..95 and VR IDs 96..127."""
    return _make_operands(_extended_lib().va_power_extended_make, "power10", profile, ip, code, args)


def _make_operands(fn, preset, profile, ip, code, args) -> Instruction:
    if any(not isinstance(arg, Operand) for arg in args):
        raise TypeError("expected Operand arguments")
    buffers = abi.Buffers()
    ops = (abi.Operand * len(args))(*(arg._raw(buffers) for arg in args))
    return _build(fn, preset, profile, ip, _uint(code, 32), ops, len(args))


def power_vle_make(code: int, *args: Operand, profile: Profile | None = None,
                   ip: int = 0) -> Instruction:
    """Rebuild a VLE form from its code and exact operand list, deriving all effects."""
    return _make_operands(_vle_lib().va_power_vle_make, "vle", profile, ip, code, args)


def power_vle_branch(target: int, width: PowerVleWidth,
                     condition: PowerVleCondition = PowerVleCondition.ALWAYS, bi: int = 0, *,
                     link: bool = False, profile: Profile | None = None, ip: int = 0) -> Instruction:
    """Construct a direct VLE branch. Use a CR bit for CLEAR or SET and zero otherwise."""
    if not isinstance(width, PowerVleWidth) or not isinstance(condition, PowerVleCondition):
        raise TypeError("expected PowerVleWidth and PowerVleCondition")
    if not isinstance(link, bool):
        raise TypeError("expected a Boolean link selector")
    return _build(_vle_lib().va_power_vle_branch, "vle", profile, ip,
                  _uint(target), width, condition, _uint(bi, 8), link)


def power_atomic(operation: PowerAtomicOp, rt_rs: int, ra: int, function: PowerAtomicFunction,
                 profile: Profile | None = None, *, ip: int = 0) -> Instruction:
    """Construct a POWER9 atomic. RA=0 denotes the constant zero address."""
    if not isinstance(operation, PowerAtomicOp) or not isinstance(function, PowerAtomicFunction):
        raise TypeError("expected PowerAtomicOp and PowerAtomicFunction")
    return _build(_lib().va_power_atomic, "power9", profile, ip, operation,
                  _uint(rt_rs, 8), _uint(ra, 8), function)


def power_move_acc(operation: PowerMove, accumulator: int, profile: Profile | None = None, *,
                   ip: int = 0) -> Instruction:
    """Transfer or clear one of the eight POWER10 MMA accumulators."""
    if not isinstance(operation, PowerMove):
        raise TypeError("expected PowerMove")
    return _build(_lib().va_power_move_acc, "power10", profile, ip, operation,
                  _uint(accumulator, 8))


def power_ger(operation: PowerGer, accumulator: int, xa: int, xb: int,
              profile: Profile | None = None, *, masks: PowerMmaMasks | None = None,
              ip: int = 0) -> Instruction:
    """Construct a POWER10 outer product. Any explicit masks select a prefixed pair."""
    if not isinstance(operation, PowerGer):
        raise TypeError("expected PowerGer")
    if masks is not None and not isinstance(masks, PowerMmaMasks):
        raise TypeError("expected PowerMmaMasks or None")
    return _build(_lib().va_power_ger, "power10", profile, ip, operation,
                  _uint(accumulator, 8), _uint(xa, 8), _uint(xb, 8),
                  None if masks is None else masks._raw())


def _query(i: Instruction, fn, out) -> bool:
    if i.profile.target != Target.POWER:
        return False
    source = i if i._pristine else i.normalized()
    buffers = abi.Buffers()
    rc = fn(source._raw(buffers), out)
    if rc == Status.UNSUPPORTED:
        return False
    if rc:
        raise VarchaError(Status(rc))
    return True


def vle_context(i: Instruction) -> PowerVleContext | None:
    m = _VleContext()
    if not _query(i, _vle_lib().va_power_vle_context_query, m):
        return None
    return PowerVleContext(PowerVleGroup(m.group), bool(m.load))


def branch_info(i: Instruction) -> PowerBranchInfo | None:
    m = _Branch()
    if not _query(i, _classic_lib().va_power_branch_query, m):
        return None
    tests = (None, False, True)
    return PowerBranchInfo(PowerDestination(m.destination), tests[m.cr_test], tests[m.ctr_test],
                           m.link_address if m.link else None, PowerPrediction(m.prediction),
                           None if m.bh == 255 else m.bh, bool(m.reserved_hint), bool(m.return_hint))


def extended_info(i: Instruction) -> PowerExtendedInfo | None:
    m = _Extended()
    if not _query(i, _extended_lib().va_power_extended_query, m):
        return None
    return PowerExtendedInfo(PowerExtendedFamily(m.family), m.pair_operands, bool(m.round_to_odd),
                             bool(m.conditional_trap), bool(m.reserved_hint),
                             m.fpr_read, m.fpr_written, m.vsr_read, m.vsr_written, m.fpscr_read,
                             m.fpscr_written, m.fpscr_undefined, m.ctr_undefined, PowerSpecial(m.special_read),
                             PowerSpecial(m.special_written))


def alu_info(i: Instruction) -> PowerAluInfo | None:
    m = _Alu()
    if not _query(i, _alu_lib().va_power_alu_query, m):
        return None
    return PowerAluInfo(m.result_undefined, PowerXer(m.xer_read), PowerXer(m.xer_written),
                        bool(m.may_be_undefined), bool(m.overflow_enabled), bool(m.record))


def atomic_info(i: Instruction) -> PowerAtomicInfo | None:
    m = _Atomic()
    if not _query(i, _lib().va_power_atomic_query, m):
        return None
    return PowerAtomicInfo(PowerAtomicOp(m.operation), PowerAtomicFunction(m.function),
                           m.fc, m.element_bits, bool(m.returns_value), m.read_offset,
                           m.read_bytes, m.write_bytes, bool(m.conditional_write), m.implicit_read)


def mma_info(i: Instruction) -> PowerMmaInfo | None:
    m = _Mma()
    if not _query(i, _lib().va_power_mma_query, m):
        return None
    op = PowerMove(m.operation) if m.is_move else PowerGer(m.operation)
    masks = None
    if m.masked:
        masks = PowerMmaMasks(m.masks.x, m.masks.y,
                              m.masks.products if m.masks.has_products else None)
    return PowerMmaInfo(op, m.accumulator, masks, m.rank, m.columns,
                        bool(m.saturates), bool(m.accumulates), bool(m.floating_point),
                        m.acc_read, m.acc_written, m.acc_undefined,
                        m.vsr_read, m.vsr_written, m.vsr_undefined)
