"""Standard MIPS32/64, microMIPS and MIPS16e forms, register effects and delayed pairs."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from enum import IntEnum
from functools import lru_cache
from typing import Iterable, TypeVar

from . import _abi as abi
from . import _vmabi as vm
from ._abi import U8, U16, U32
from ._engine import Buffer, Cursor, Flow, Instruction, Operand, Profile, Status, Target, VarchaError, _freeze, _uint
from ._layout import Assembler, Label


class Mips16Form(IntEnum):
    """Base encoding IDs. Use code(extended=True) to request an EXTEND prefix."""
    ADDIU_SP = 0
    ADDIU_PC = 0x0800
    B = 0x1000
    JAL = 0x18000000
    JALX = 0x1C000000
    BEQZ = 0x2000
    BNEZ = 0x2800
    SLL = 0x3000
    SRL = 0x3002
    SRA = 0x3003
    ADDIU3 = 0x4000
    ADDIU = 0x4800
    SLTI = 0x5000
    SLTIU = 0x5800
    BTEQZ = 0x6000
    BTNEZ = 0x6100
    SW_RA = 0x6200
    ADJUST_SP = 0x6300
    RESTORE = 0x6400
    SAVE = 0x6480
    MOVE_TO = 0x6500
    MOVE_FROM = 0x6700
    LI = 0x6800
    CMPI = 0x7000
    LB = 0x8000
    LH = 0x8800
    LW_SP = 0x9000
    LW = 0x9800
    LBU = 0xA000
    LHU = 0xA800
    LW_PC = 0xB000
    SB = 0xC000
    SH = 0xC800
    SW_SP = 0xD000
    SW = 0xD800
    ADDU = 0xE001
    SUBU = 0xE003
    JR = 0xE800
    JR_RA = 0xE820
    JALR = 0xE840
    JRC = 0xE880
    JRC_RA = 0xE8A0
    JALRC = 0xE8C0
    SDBBP = 0xE801
    SLT = 0xE802
    SLTU = 0xE803
    SLLV = 0xE804
    BREAK = 0xE805
    SRLV = 0xE806
    SRAV = 0xE807
    CMP = 0xE80A
    NEG = 0xE80B
    AND = 0xE80C
    OR = 0xE80D
    XOR = 0xE80E
    NOT = 0xE80F
    MFHI = 0xE810
    MFLO = 0xE812
    ZEB = 0xE811
    ZEH = 0xE831
    SEB = 0xE891
    SEH = 0xE8B1
    MULT = 0xE818
    MULTU = 0xE819
    DIV = 0xE81A
    DIVU = 0xE81B

    def code(self, extended: bool = False) -> int:
        if not _flag(extended):
            return int(self)
        for info in mips16_forms():
            if info.form is self and info.extended_code is not None:
                return info.extended_code
        raise VarchaError(Status.OPERAND)


class Mips16Test(IntEnum):
    ALWAYS = 0
    ZERO = 1
    NONZERO = 2
    T_ZERO = 3
    T_NONZERO = 4


@dataclass(frozen=True, slots=True)
class Mips16FormInfo:
    form: Mips16Form
    name: str
    size: int
    extended_code: int | None


@dataclass(frozen=True, slots=True)
class Mips16Frame:
    """GPR masks surrounding a byte count, in SAVE operand order."""
    arguments: int
    bytes: int
    registers: int


@dataclass(frozen=True, slots=True)
class Mips16Transfer:
    reg: int
    offset: int


@dataclass(frozen=True, slots=True)
class Mips16Access:
    """Register masks, memory byte counts and transfers relative to incoming SP."""
    gpr_read: int
    gpr_written: int
    hi_read: bool
    lo_read: bool
    hi_written: bool
    lo_written: bool
    memory_read: int
    memory_written: int
    reads_pc: bool
    exchange: bool
    mode_from_register: bool
    link: int | None
    slot_origin: int | None
    stack_adjustment: int | None
    frame: Mips16Frame | None
    transfers: tuple[Mips16Transfer, ...]


def _flag(value: bool) -> int:
    if not isinstance(value, bool):
        raise TypeError("expected a bool")
    return int(value)


def _copy(out: abi.Instruction, p: Profile) -> Instruction:
    c = out.origin
    return Instruction._copy(out, p, Cursor(c.ip, c.a, c.b, c.position))


def _build(fn, profile: Profile | None, ip: int, *args) -> Instruction:
    p = profile if profile is not None else Profile.named(Target.MIPS, "mips16")
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = fn(p._raw(), _uint(ip), *args, out)
    if rc:
        raise VarchaError(Status(rc))
    return _copy(out, p)


def _operands(args: tuple[Operand, ...], buffers: abi.Buffers) -> C.Array:
    if len(args) > 4:
        raise VarchaError(Status.OPERAND)
    if any(not isinstance(arg, Operand) for arg in args):
        raise TypeError("expected Operand arguments")
    return (abi.Operand * len(args))(*(arg._raw(buffers) for arg in args))


@lru_cache(maxsize=1)
def mips16_forms() -> tuple[Mips16FormInfo, ...]:
    """Return all base forms and their optional extended encoding IDs."""
    forms: list[Mips16FormInfo] = []
    out = abi.Mips16FormInfo()
    while True:
        rc = abi.lib().va_mips16_form_at(len(forms), out)
        if rc == Status.END:
            return tuple(forms)
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(out.name.data, out.name.len).decode("ascii")
        forms.append(Mips16FormInfo(Mips16Form(out.code), name, out.size, out.extended_code or None))


class MipsBank(IntEnum):
    """Standard register banks outside GPRs and COP1."""
    HWR = 168
    CP0 = 200
    CP2 = 232
    CP2_CONTROL = 264
    SHADOW = 296
    CP2_CONDITION = 328

    def id(self, index: int) -> int:
        result = U16()
        rc = abi.lib().va_mips_bank_id(self, _uint(index, 8), result)
        if rc:
            raise VarchaError(Status(rc))
        return result.value

    @classmethod
    def register(cls, reg_id: int) -> tuple[MipsBank, int]:
        bank, index = U16(), U8()
        rc = abi.lib().va_mips_bank_register(_uint(reg_id, 16), bank, index)
        if rc:
            raise VarchaError(Status(rc))
        return cls(bank.value), index.value


class MipsPcRelative(IntEnum):
    """Release 6 data addresses for standard or microMIPS, plus legacy micro ADDIUPC."""
    ADDIUPC = 0xEC000000
    LWPC = 0xEC080000
    LWUPC = 0xEC100000
    LDPC = 0xEC180000
    AUIPC = 0xEC1E0000
    ALUIPC = 0xEC1F0000

    def build(self, rt: int, target: int, *, profile: Profile, ip: int = 0) -> Instruction:
        """Use an absolute data address, including for AUIPC and ALUIPC."""
        return _build(abi.lib().va_mips_pc_relative, profile, ip, self,
                      _uint(rt, 8), _uint(target))


@dataclass(frozen=True, slots=True)
class _ScalarAccess:
    """Potential accesses, with full widths for merges and zero width for hints.

    register_mask names list, pair and paired-reservation data GPRs. The
    read and write masks include address generation and omit constant $0.
    """
    gpr_read: int
    gpr_written: int
    register_mask: int
    memory_bits: int
    element_bits: int
    count: int
    memory_read: bool
    memory_written: bool
    partial: bool
    unpredictable: bool


@dataclass(frozen=True, slots=True)
class MipsStandardAccess(_ScalarAccess):
    """Standard MIPS GPR and memory masks, including implicit link writes."""


@dataclass(frozen=True, slots=True)
class MipsMicroAccess(_ScalarAccess):
    """MicroMIPS GPR and memory masks, including register pairs and lists."""


_ScalarResult = TypeVar("_ScalarResult", MipsStandardAccess, MipsMicroAccess)


def _scalar_effects(i: Instruction, result: type[_ScalarResult]) -> _ScalarResult | None:
    buffers = abi.Buffers()
    d = abi.MipsMicroAccess()
    query = abi.lib().va_mips_micro_effects if result is MipsMicroAccess else abi.lib().va_mips_standard_effects
    rc = query(i._raw(buffers), d)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return result(d.gpr_read, d.gpr_written, d.register_mask, d.memory_bits,
                  d.element_bits, d.count, bool(d.memory_read), bool(d.memory_written),
                  bool(d.partial), bool(d.unpredictable))


def mips_micro_make(code: int, *args: Operand, profile: Profile, ip: int = 0) -> Instruction:
    """Rebuild a microMIPS form without incoming delay-slot state."""
    buffers = abi.Buffers()
    return _build(abi.lib().va_mips_micro_make, profile, ip, _uint(code, 32),
                  _operands(args, buffers), len(args))


def mips_micro_multiple(code: int, mask: int, base: int, displacement: int, *,
                        profile: Profile, ip: int = 0) -> Instruction:
    """Build a list load or store from its architectural GPR mask and byte offset."""
    if not isinstance(displacement, int) or isinstance(displacement, bool):
        raise TypeError("expected an integer byte displacement")
    if not -32768 <= displacement < 32768:
        raise ValueError("displacement outside signed 16-bit range")
    return _build(abi.lib().va_mips_micro_multiple, profile, ip, _uint(code, 32),
                  _uint(mask, 32), _uint(base, 8), displacement)


def mips_standard_make(code: int, *args: Operand, profile: Profile, ip: int = 0) -> Instruction:
    """Rebuild a standard MIPS32 or MIPS64 form from a code and typed operands."""
    buffers = abi.Buffers()
    return _build(abi.lib().va_mips_standard_make, profile, ip, _uint(code, 32),
                  _operands(args, buffers), len(args))


def mips16_make(code: int, *args: Operand, profile: Profile | None = None,
                ip: int = 0) -> Instruction:
    """Build the exact form, using an extended ID for an EXTEND instruction."""
    buffers = abi.Buffers()
    return _build(abi.lib().va_mips16_make, profile, ip, _uint(code, 32),
                  _operands(args, buffers), len(args))


def mips16_branch(target: int, test: Mips16Test = Mips16Test.ALWAYS, reg: int = 0, *,
                  extended: bool = False, profile: Profile | None = None, ip: int = 0) -> Instruction:
    """Build a no-delay branch. Only ZERO and NONZERO take an explicit GPR."""
    if not isinstance(test, Mips16Test):
        raise TypeError("expected Mips16Test")
    return _build(abi.lib().va_mips16_branch, profile, ip, _uint(target), test,
                  _uint(reg, 8), _flag(extended))


def mips16_jump(target: int, *, exchange: bool = False, profile: Profile | None = None,
                ip: int = 0) -> Instruction:
    """Build JAL or JALX to a word-aligned, untagged address."""
    return _build(abi.lib().va_mips16_jump, profile, ip, _uint(target), _flag(exchange))


def mips16_register_jump(source: int, *, link: bool = False, no_delay: bool = False,
                         profile: Profile | None = None, ip: int = 0) -> Instruction:
    """Build JR, JALR, JRC or JALRC using an architectural GPR number."""
    return _build(abi.lib().va_mips16_register_jump, profile, ip, _uint(source, 8),
                  _flag(link), _flag(no_delay))


def mips16_stack(frame: Mips16Frame, *, restore: bool = False, extended: bool = False,
                 profile: Profile | None = None, ip: int = 0) -> Instruction:
    """Build SAVE or RESTORE with exact width and checked register lists."""
    if not isinstance(frame, Mips16Frame):
        raise TypeError("expected Mips16Frame")
    raw = abi.Mips16Frame(_uint(frame.arguments, 32), _uint(frame.registers, 32), _uint(frame.bytes, 16))
    return _build(abi.lib().va_mips16_stack, profile, ip, raw, _flag(restore), _flag(extended))


def mips16_with_slot(jump: Instruction, code: int, *args: Operand) -> tuple[Instruction, Instruction]:
    """Return a fresh jump and its short follower. Pass them together to layout."""
    buffers = abi.Buffers()
    head = abi.Instruction(size=C.sizeof(abi.Instruction))
    slot = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_mips16_with_slot(jump._raw(buffers), _uint(code, 32), _operands(args, buffers),
                                    len(args), head, slot)
    if rc:
        raise VarchaError(Status(rc))
    return _copy(head, jump.profile), _copy(slot, jump.profile)


def _effects(i: Instruction) -> Mips16Access | None:
    buffers = abi.Buffers()
    a = abi.Mips16Access()
    rc = abi.lib().va_mips16_effects(i._raw(buffers), a)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    frame = Mips16Frame(a.frame.arguments, a.frame.bytes, a.frame.registers) if a.has_frame else None
    transfers = tuple(Mips16Transfer(t.reg, t.offset) for t in a.transfers[:a.transfer_count])
    return Mips16Access(a.gpr_read, a.gpr_written, bool(a.hi_read), bool(a.lo_read),
                        bool(a.hi_written), bool(a.lo_written), a.memory_read, a.memory_written,
                        bool(a.reads_pc), bool(a.exchange), bool(a.mode_from_register),
                        a.link if a.has_link else None, a.slot_origin if a.has_slot_origin else None,
                        a.stack_adjustment if a.has_stack_adjustment else None, frame, transfers)


class Mips16e2Form(IntEnum):
    """Fixed two-halfword forms. The optional MT controls use the MT profile by default."""
    ADDIU_GP = 0xF0000020
    LUI = 0xF0006820
    ORI = 0xF0006840
    ANDI = 0xF0006860
    XORI = 0xF0006880
    LW_GP = 0xF0009020
    LH_GP = 0xF0009040
    LB_GP = 0xF0009060
    LHU_GP = 0xF0009080
    LBU_GP = 0xF00090A0
    SW_GP = 0xF000D020
    SH_GP = 0xF000D040
    SB_GP = 0xF000D060
    LL = 0xF00090C0
    LWL = 0xF00090E0
    LWR = 0xF01090E0
    SC = 0xF000D0C0
    SWL = 0xF000D0E0
    SWR = 0xF010D0E0
    PREF = 0xF000D080
    CACHE = 0xF000D0A0
    EXT = 0xF0203008
    INS = 0xF0203004
    INS_ZERO = 0xF0003004
    MOVN = 0xF020300A
    MOVN_ZERO = 0xF000300A
    MOVZ = 0xF0203006
    MOVZ_ZERO = 0xF0003006
    MOVTN = 0xF020301A
    MOVTN_ZERO = 0xF000301A
    MOVTZ = 0xF0203016
    MOVTZ_ZERO = 0xF0003016
    EHB = 0xF0C03010
    PAUSE = 0xF1403018
    SYNC = 0xF0003014
    RDHWR = 0xF000300C
    MFC0 = 0xF0006700
    MTC0 = 0xF0016700
    DI = 0xF006670C
    DI_REG = 0xF002670C
    EI = 0xF007670C
    EI_REG = 0xF003670C
    DMT = 0xF0266701
    DMT_REG = 0xF0226701
    EMT = 0xF0276701
    EMT_REG = 0xF0236701
    DVPE = 0xF0266700
    DVPE_REG = 0xF0226700
    EVPE = 0xF0276700
    EVPE_REG = 0xF0236700

    def _profile(self, profile: Profile | None) -> Profile:
        if profile is not None:
            return profile
        mt = next(info.requires_mt for info in mips16e2_forms() if info.form is self)
        return Profile.named(Target.MIPS, "mips16e2-mt" if mt else "mips16e2")

    def example(self, profile: Profile | None = None, *, ip: int = 0) -> Instruction:
        """Construct with all variable encoding fields zero."""
        return _build(abi.lib().va_mips16e2_example, self._profile(profile), ip, self)

    def make(self, *args: Operand, profile: Profile | None = None, ip: int = 0) -> Instruction:
        """Build from exact operands. CP0 and HWR selectors use Operand.index()."""
        return mips16_make(self, *args, profile=self._profile(profile), ip=ip)


class Mips16e2Condition(IntEnum):
    ALWAYS = 0
    ZERO = 1
    NONZERO = 2


class Mips16e2Control(IntEnum):
    NONE = 0
    READ_CP0 = 1
    WRITE_CP0 = 2
    UPDATE_CP0 = 3
    READ_HWR = 4


class Mips16e2Reservation(IntEnum):
    NONE = 0
    LOAD_LINKED = 1
    STORE_CONDITIONAL = 2
    WAIT_FOR_CLEAR = 3


class Mips16e2Merge(IntEnum):
    NONE = 0
    LEFT = 1
    RIGHT = 2


class Mips16e2AddressUse(IntEnum):
    NONE = 0
    CACHE = 1
    PREFETCH = 2


class Mips16e2Barrier(IntEnum):
    NONE = 0
    EXECUTION = 1
    MEMORY = 2


@dataclass(frozen=True, slots=True)
class Mips16e2FormInfo:
    form: Mips16e2Form
    name: str
    requires_mt: bool


@dataclass(frozen=True, slots=True)
class Mips16e2Detail:
    """Extra effects. Index merge_bytes with the low two effective address bits."""
    conditional_gpr: int
    condition: Mips16e2Condition
    condition_register: int | None
    control: Mips16e2Control
    register_id: int | None
    select: int | None
    reservation: Mips16e2Reservation
    merge: Mips16e2Merge
    merge_bytes: tuple[int, ...]
    address_use: Mips16e2AddressUse
    hint: int | None
    barrier: Mips16e2Barrier
    sync_type: int | None
    minimum_read: int
    minimum_written: int


@lru_cache(maxsize=1)
def mips16e2_forms() -> tuple[Mips16e2FormInfo, ...]:
    """Return all MIPS16e2 additions and their optional MT requirement."""
    forms: list[Mips16e2FormInfo] = []
    out = abi.Mips16e2FormInfo()
    while True:
        rc = abi.lib().va_mips16e2_form_at(len(forms), out)
        if rc == Status.END:
            return tuple(forms)
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(out.name.data, out.name.len).decode("ascii")
        forms.append(Mips16e2FormInfo(Mips16e2Form(out.code), name, bool(out.requires_mt)))


def _e2_effects(i: Instruction) -> Mips16e2Detail | None:
    buffers = abi.Buffers()
    d = abi.Mips16e2Detail()
    rc = abi.lib().va_mips16e2_effects(i._raw(buffers), d)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return Mips16e2Detail(
        d.conditional_gpr, Mips16e2Condition(d.condition), d.condition_register if d.condition else None,
        Mips16e2Control(d.control), d.register_id if d.control else None,
        d.select if d.control in (1, 2, 3) else None, Mips16e2Reservation(d.reservation),
        Mips16e2Merge(d.merge), tuple(d.merge_bytes) if d.merge else (),
        Mips16e2AddressUse(d.address_use), d.hint if d.address_use else None,
        Mips16e2Barrier(d.barrier), d.sync_type if d.barrier == Mips16e2Barrier.MEMORY else None,
        d.minimum_read, d.minimum_written,
    )

def mips_select(profile: Profile, mnemonic: str, *args: Operand, ip: int = 0) -> Instruction:
    """Select and round-trip verify a MIPS, microMIPS, or MIPS16e/MIPS16e2 instruction."""
    text = mnemonic.encode("ascii")
    buffers = abi.Buffers()
    key = abi.Name(buffers.address(text), len(text))
    ops = (abi.Operand * len(args))(*(arg._raw(buffers) for arg in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_mips_select(profile._raw(), _uint(ip), key, ops, len(ops), out))
    return Instruction._copy(out, profile, Cursor(_uint(ip)))


def mips_decode_state(
    profile: Profile,
    data: Buffer,
    cursor: Cursor,
    *,
    final_input: bool = True,
) -> tuple[MipsInst, Cursor]:
    """Decode one MIPS record preserving incoming/outgoing delay-slot cursor state."""
    raw = _freeze(data)
    owner = abi.Buffers()
    addr = owner.address(raw, 0)
    state = cursor._raw()
    out = abi.MipsInst()
    needed = abi.Size()
    rc = abi.lib().va_mips_decode_state(
        profile._raw(), addr, len(raw), bool(final_input), state, out, needed
    )
    if rc:
        from ._engine import NeedMore
        error = NeedMore if rc == Status.MORE else VarchaError
        raise error(Status(rc), offset=cursor.position, needed=needed.value, ip=cursor.ip)
    return MipsInst._copy(out), Cursor(state.ip, state.a, state.b, state.position)


@dataclass(frozen=True, slots=True)
class MipsInst:
    """Owned 32-byte MIPS instruction record."""

    ip: int
    advance: int
    next_ip: int
    modifiers: int
    len: int
    code: int
    flow: Flow
    available: bool
    operand_count: int
    state: tuple[int, int]
    wire_bytes: bytes
    _raw: bytes = field(repr=False, compare=True)

    @classmethod
    def _copy(cls, row: abi.MipsInst) -> MipsInst:
        h = abi.MipsHeader()
        vm.check(abi.lib().va_mips_inst_header(row, h))
        return cls(
            h.mips_ip, h.mips_advance, h.mips_next_ip, h.mips_modifiers, h.mips_len, h.mips_code,
            Flow(h.mips_flow), bool(h.mips_available), h.mips_operand_count,
            (h.mips_state_a, h.mips_state_b), bytes(h.mips_wire[:h.mips_len]), bytes(row),
        )

    def _native(self) -> abi.MipsInst:
        return abi.MipsInst.from_buffer_copy(self._raw)

    @property
    def profile(self) -> Profile:
        out = abi.Profile()
        vm.check(abi.lib().va_mips_inst_profile(self._native(), out))
        return Profile(Target(out.target), out.mode, out.options, out.extensions,
                       out.extensions_1, out.extensions_2)

    @classmethod
    def pack(cls, view: Instruction) -> MipsInst:
        buffers = abi.Buffers()
        out = abi.MipsInst()
        vm.check(abi.lib().va_mips_inst_pack(view._raw(buffers), out))
        return cls._copy(out)

    @classmethod
    def from_bits(cls, words: Iterable[int]) -> MipsInst:
        vals = tuple(_uint(w) for w in words)
        if len(vals) != 4:
            raise ValueError("expected 4 u64 words")
        arr = (abi.U64 * 4)(*vals)
        out = abi.MipsInst()
        vm.check(abi.lib().va_mips_inst_from_bits(arr, out))
        return cls._copy(out)

    def to_bits(self) -> tuple[int, int, int, int]:
        out = (abi.U64 * 4)()
        vm.check(abi.lib().va_mips_inst_to_bits(self._native(), out))
        return (out[0], out[1], out[2], out[3])

    @property
    def operands(self) -> tuple[Operand, ...]:
        rows = (abi.Operand * 5)()
        count = abi.Size()
        vm.check(abi.lib().va_mips_inst_operands(self._native(), rows, 5, count))
        return tuple(Operand._copy(rows[k]) for k in range(count.value))

    @property
    def mnemonic(self) -> str:
        name = abi.Name()
        vm.check(abi.lib().va_mips_inst_mnemonic(self._native(), name))
        return C.string_at(name.data, name.len).decode("utf-8")

    @property
    def effects(self):
        from ._engine import Effects
        out = abi.Effects()
        vm.check(abi.lib().va_mips_inst_effects(self._native(), out))
        return Effects._copy(out)

    def expand(self, profile: Profile, data: Buffer | None = None) -> Instruction:
        owner = abi.Buffers()
        source = b"" if data is None else _freeze(data)
        addr = owner.address(source, 0) if source else None
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        vm.check(abi.lib().va_mips_inst_expand(profile._raw(), self._native(), addr, len(source), None, out))
        c = out.origin
        return Instruction._copy(out, profile, Cursor(c.ip, c.a, c.b, c.position))

    def format(self) -> str:
        return vm.replacement(abi.lib().va_mips_inst_format, self._native()).decode("utf-8")

    def encode(self, ip: int | None = None) -> bytes:
        at = self.ip if ip is None else _uint(ip)
        return vm.replacement(abi.lib().va_mips_inst_encode, self._native(), at)


class MipsAssembler(Assembler):
    """Label-aware block assembler for standard MIPS, microMIPS, and MIPS16e/MIPS16e2."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = Profile.default(Target.MIPS) if profile is None else profile
        self.profile.validate()

    def instruction(self, mnemonic: str, *args: Operand, ip: int = 0) -> None:
        self.emit(mips_select(self.profile, mnemonic, *args, ip=ip))

    def branch(self, mnemonic: str, label: Label, *args: Operand, ip: int = 0) -> None:
        selected = mips_select(self.profile, mnemonic, *args, Operand.target(0), ip=ip)
        self.reference(selected, len(selected.operands) - 1, label)
