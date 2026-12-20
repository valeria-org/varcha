"""A32, T32 and 16-bit Thumb value objects and typed builders over the C ABI.

Stage 2 wires this module into ``_abi.py`` (declaring the ``ctypes`` structs
and function prototypes listed at the bottom), ``_engine.py`` (attaching the
``Instruction`` query methods), and ``__init__.py`` (re-exporting public names).
Note the E1 field rename ``feature`` -> ``options`` on ``VfpInfo`` /
``NeonInfo`` (matching ``bindings/c/src/arm_media.rs``).
"""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from typing import Iterable

from . import _abi as abi
from ._engine import (
    Buffer, Cursor, Instruction, Operand, Profile, Status, Target, VarchaError,
    _freeze, _uint,
)

ARM_USER_BANK = 1 << 38
ARM_EXCEPTION_RETURN = 1 << 39
ARM_BANKED_SP = 1 << 41
ARM_APSR_NZCV = 512
ARM_FPSCR_QC = 1 << 27


class ArmShift32(IntEnum):
    LSL = 0
    LSR = 1
    ASR = 2
    ROR = 3


class ArmBranch32(IntEnum):
    B = 0x0A00_0000
    BL = 0x0B00_0000
    BLX_IMM = 0xFA00_0000
    BX = 0x012F_FF10
    BLX = 0x012F_FF30
    BXJ = 0x012F_FF20
    B_COND_W = 0xF000_8000
    B_W = 0xF000_9000
    BL_T = 0xF000_D000
    BLX_T = 0xF000_C000
    BXJ_T = 0xF3C0_8F00


class ArmPredicateKind(IntEnum):
    IT = 1
    VPT = 2
    VPST = 3
    SCALAR = 4
    VECTOR = 5


class ArmRBarrierKind(IntEnum):
    DMB = 0
    DSB = 1
    DFB = 2


class ArmRDomain(IntEnum):
    NSH = 0
    ISH = 1
    OSH = 2
    SY = 3


class ArmRAccess(IntEnum):
    LD = 1
    ST = 2
    ALL = 3


class ArmRScope(IntEnum):
    ALL_LEVELS = 0
    SAME_VMID = 1
    OWN_EL = 2


class ArmStatusAction(IntEnum):
    READ = 0
    WRITE = 1
    IMMEDIATE = 2


class ArmStatusBank(IntEnum):
    CURRENT = 0
    SAVED = 1
    BANKED = 2
    MAINLINE = 3


class ArmPrefetchHint(IntEnum):
    PLD = 0
    PLDW = 1
    PLI = 2


class ArmTransferAddress(IntEnum):
    DECREMENT_AFTER = 0
    INCREMENT_AFTER = 1
    DECREMENT_BEFORE = 2
    INCREMENT_BEFORE = 3


class ArmThumbMemKind(IntEnum):
    STRB = 0
    LDRB = 1
    STRH = 2
    LDRH = 3
    STR = 4
    LDR = 5
    LDRSB = 6
    LDRSH = 7
    STRD = 8
    LDRD = 9


class ArmThumbMemAddress(IntEnum):
    OFFSET = 0
    PRE = 1
    POST = 2
    REGISTER = 3
    UNPRIVILEGED = 4
    LITERAL = 5


class ArmThumbMemStack(IntEnum):
    PUSH = 1
    POP = 2


class ArmStructureKind(IntEnum):
    MULTIPLE = 0
    LANE = 1
    REPLICATE = 2


class ArmStructureUpdate(IntEnum):
    NONE = 0
    IMMEDIATE = 1
    REGISTER = 2


class ArmCdeBank(IntEnum):
    CORE = 0
    PAIR = 1
    S = 2
    D = 3
    Q = 4


class ArmLoopCache(IntEnum):
    NONE = 0
    COUNTED = 1
    FOREVER = 2
    FUTURE = 3


class ArmMcpKind(IntEnum):
    CDP = 0
    MCR = 1
    MRC = 2
    MCRR = 3
    MRRC = 4
    LDC = 5
    STC = 6


class ArmMcpAddress(IntEnum):
    REGISTERS = 0
    OFFSET = 1
    PRE = 2
    POST = 3
    UNINDEXED = 4
    LITERAL = 5


class ArmMstateRegister(IntEnum):
    FPSCR = 1
    FPSCR_NZCVQC = 2
    VPR = 12
    P0 = 13
    FPCXT_NS = 14
    FPCXT_S = 15


def _text(name: abi.Name) -> str:
    return C.string_at(name.data, name.len).decode() if name.len else ""


def _operands(args: Iterable[Operand]) -> tuple[C.Array[abi.Operand], abi.Buffers]:
    items = tuple(args)
    buffers = abi.Buffers()
    arr = (abi.Operand * len(items))(*(a._raw(buffers) for a in items))
    return arr, buffers


def _make(fn, profile: Profile, code: int, args: tuple[Operand, ...], *,
          origin: Cursor | None = None, condition: int | None = None) -> Instruction:
    at = Cursor() if origin is None else origin
    arr, _ = _operands(args)
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    if condition is None:
        rc = fn(profile._raw(), at._raw(), _uint(code, 32), arr, len(arr), out)
    else:
        rc = fn(profile._raw(), at._raw(), _uint(code, 32), _uint(condition, 8), arr, len(arr), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, at)


def _examples_by_mode(fn, mode: int) -> dict[int, Instruction]:
    out: dict[int, Instruction] = {}
    index = 0
    while True:
        item = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = fn(_uint(mode, 32), index, item)
        if rc == Status.END:
            return out
        if rc:
            raise VarchaError(Status(rc))
        p = Profile(Target.ARM, mode, item.profile.options, item.profile.extensions,
                    item.profile.extensions_1, item.profile.extensions_2)
        out[item.code] = Instruction._copy(item, p, Cursor())
        index += 1


def _examples(fn) -> dict[int, Instruction]:
    out: dict[int, Instruction] = {}
    index = 0
    while True:
        item = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = fn(index, item)
        if rc == Status.END:
            return out
        if rc:
            raise VarchaError(Status(rc))
        p = Profile(Target.ARM, item.profile.mode, item.profile.options,
                    item.profile.extensions, item.profile.extensions_1,
                    item.profile.extensions_2)
        out[item.code] = Instruction._copy(item, p, Cursor())
        index += 1


@dataclass(frozen=True, slots=True)
class ArmMediaForm:
    name: str
    a32_code: int | None
    t32_code: int
    requires_dsp: bool

    def make(self, profile: Profile, *args: Operand, condition: int = 14,
             origin: Cursor | None = None) -> Instruction:
        code = self.a32_code if profile.mode == 32 else self.t32_code
        if code is None:
            raise VarchaError(Status.UNSUPPORTED)
        return _make(abi.lib().va_arm_media_make, profile, code, args,
                     origin=origin, condition=condition)


@dataclass(frozen=True, slots=True)
class ArmVfpInfo:
    options: int
    predicable: bool
    immediate: float | None
    writeback: int | None


@dataclass(frozen=True, slots=True)
class ArmNeonInfo:
    suffix: str
    options: int
    a32_code: int
    t32_code: int
    undefined_registers: int
    allows_it: bool
    immediate: float | None


@dataclass(frozen=True, slots=True)
class ArmControl32Form:
    name: str
    code: int
    arity: int
    allows_predicate: bool
    available: bool
    no_effect: bool

    @classmethod
    def _copy(cls, raw) -> ArmControl32Form:
        return cls(_text(raw.name), raw.code, raw.arity, bool(raw.allows_predicate),
                   bool(raw.available), bool(raw.no_effect))

    def make(self, profile: Profile, *args: Operand, condition: int = 14,
             origin: Cursor | None = None) -> Instruction:
        return arm_control32_make(profile, self.code, *args, condition=condition, origin=origin)


@dataclass(frozen=True, slots=True)
class ArmRBarrier:
    kind: ArmRBarrierKind
    option: int
    reserved_option: bool
    optional: bool
    domain: ArmRDomain
    access: ArmRAccess
    scope: ArmRScope


@dataclass(frozen=True, slots=True)
class ArmPrefetchOp:
    hint: ArmPrefetchHint
    address: int = 0
    base: int = 0
    index: int = 0
    subtract: bool = False
    shift: ArmShift32 = ArmShift32.LSL
    amount: int = 0
    displacement: int = 0
    target: int = 0


@dataclass(frozen=True, slots=True)
class ArmPrefetchInfo:
    op: ArmPrefetchOp
    gpr_read: int
    negative_zero: bool


@dataclass(frozen=True, slots=True)
class ArmStatus:
    name: str
    code: int
    register_id: int
    action: ArmStatusAction
    bank: ArmStatusBank
    selector: int
    mask: int
    requires_dsp: bool
    requires_security: bool
    requires_pacbti: bool

    @classmethod
    def _copy(cls, raw) -> ArmStatus:
        return cls(_text(raw.name), raw.code, raw.register_id, ArmStatusAction(raw.action),
                   ArmStatusBank(raw.bank), raw.selector, raw.mask, bool(raw.requires_dsp),
                   bool(raw.requires_security), bool(raw.requires_pacbti))

    def make(self, profile: Profile, *args: Operand, condition: int = 14,
             origin: Cursor | None = None) -> Instruction:
        return arm_status_make(profile, self.code, *args, condition=condition, origin=origin)


@dataclass(frozen=True, slots=True)
class ArmThumbForm:
    name: str
    code: int
    _fn_name: str

    def make(self, profile: Profile, *args: Operand, origin: Cursor | None = None) -> Instruction:
        return _make(getattr(abi.lib(), self._fn_name), profile, self.code, args, origin=origin)


@dataclass(frozen=True, slots=True)
class ArmThumbMemOp:
    kind: ArmThumbMemKind
    rt: int
    address: ArmThumbMemAddress = ArmThumbMemAddress.OFFSET
    base: int = 0
    displacement: int = 0
    rt2: int | None = None
    index: int = 0
    lsl: int = 0
    target: int = 0

    def _raw(self):
        pair = self.kind in (ArmThumbMemKind.LDRD, ArmThumbMemKind.STRD)
        if pair and self.rt2 is None:
            raise ValueError("LDRD/STRD requires rt2")
        return abi.ArmThumbMemRequest(
            int(self.kind), int(self.address), _uint(self.rt, 8),
            0 if self.rt2 is None else _uint(self.rt2, 8),
            _uint(self.base, 8), _uint(self.index, 8), _uint(self.lsl, 8), 0,
            int(self.displacement), _uint(self.target, 32),
        )

    def make(self, profile: Profile, *, origin: Cursor | None = None) -> Instruction:
        return arm_thumb_mem_make(profile, self, origin=origin)


@dataclass(frozen=True, slots=True)
class ArmThumbMemInfo:
    op: ArmThumbMemOp
    gpr_read: int
    gpr_written: int
    writeback: int | None
    bytes: int
    load: bool
    signed_load: bool
    stack: ArmThumbMemStack | None
    negative_zero: bool
    constrained: bool


@dataclass(frozen=True, slots=True)
class ArmPredicateInfo:
    next: Cursor
    kind: ArmPredicateKind
    slots_after: int
    condition: int | None
    vector_then: bool | None
    invert_p0: bool


@dataclass(frozen=True, slots=True)
class ArmStructureForm:
    kind: ArmStructureKind
    load: bool
    fields: int
    element_bits: int
    registers: int
    stride: int = 1
    alignment_bits: int = 0
    update: ArmStructureUpdate = ArmStructureUpdate.NONE

    def _raw(self):
        return abi.ArmStructureForm(
            _uint(self.alignment_bits, 16), int(self.kind), int(self.update),
            int(bool(self.load)), _uint(self.fields, 8), _uint(self.element_bits, 8),
            _uint(self.registers, 8), _uint(self.stride, 8), (0, 0, 0),
        )

    def code(self, mode: int) -> int:
        out = abi.U32()
        rc = abi.lib().va_arm_structure_select(_uint(mode, 32), self._raw(), out)
        if rc:
            raise VarchaError(Status(rc))
        return out.value

    def make(self, profile: Profile, start_reg: int, base: int, *, index: int | None = None,
             lane: int | None = None, origin: Cursor | None = None) -> Instruction:
        code = self.code(profile.mode)
        mem = arm_structure_memory(code, base, index)
        args: list[Operand] = [arm_neon_register(64, start_reg), Operand.imm(lane or 0), mem]
        if self.kind == ArmStructureKind.LANE and lane is None:
            raise VarchaError(Status.OPERAND)
        if self.kind != ArmStructureKind.LANE and lane is not None:
            raise VarchaError(Status.OPERAND)
        if self.kind == ArmStructureKind.MULTIPLE:
            args = [arm_neon_register(64, start_reg), Operand.imm(self.registers), mem]
        elif self.kind == ArmStructureKind.REPLICATE:
            args = [arm_neon_register(64, start_reg), Operand.imm(self.registers), mem]
        return arm_structure_make(profile, code, *args, origin=origin)


@dataclass(frozen=True, slots=True)
class ArmStructureInfo:
    form: ArmStructureForm
    a32_code: int
    t32_code: int
    register_mask: int
    transfer_bytes: int


@dataclass(frozen=True, slots=True)
class ArmCdeInfo:
    s_read: int
    s_written: int
    gpr_read: int
    gpr_written: int
    immediate: int
    coprocessor: int
    bank: ArmCdeBank
    class_id: int
    accumulate: bool
    immediate_bits: int
    mask_before: int
    mask_after: int
    constrained: bool
    p0_read: bool


@dataclass(frozen=True, slots=True)
class ArmLoopInfo:
    gpr_read: int
    gpr_written: int
    conditional_gpr_write: int
    cache: ArmLoopCache
    cache_read: bool
    ltpsize_read: bool
    ltpsize_write: int | None
    conditional_ltpsize_write: bool
    link_bytes: int
    set_bti: bool
    constrained: bool
    element_bits: int
    needs_mve: bool
    allows_it: bool


@dataclass(frozen=True, slots=True)
class ArmMcpInfo:
    gpr_read: int
    gpr_written: int
    coprocessor: int
    kind: ArmMcpKind
    address: ArmMcpAddress
    second: bool
    long_transfer: bool
    writeback: bool
    constrained: bool
    reserved_cp: bool


@dataclass(frozen=True, slots=True)
class ArmMstateInfo:
    s_read: int
    s_written: int
    fpscr_read: int
    fpscr_written: int
    vpr_read: int
    vpr_written: int
    gpr_read: int
    gpr_written: int
    memory_bytes: int
    register: ArmMstateRegister | None
    sfpa_read: bool
    sfpa_written: bool
    fpdscr_ns_read: bool
    memory_read: bool
    memory_written: bool
    secure_only: bool
    privileged: bool
    requires_v81: bool
    context_dependent: bool
    inactive_nop: bool
    constrained: bool


@dataclass(frozen=True, slots=True)
class ArmMveInfo:
    gpr_read: int
    gpr_written: int
    q_read: int
    q_written: int
    p0_read: bool
    p0_written: bool
    may_set_qc: bool
    floating_point: bool
    mask_before: int
    mask_after: int
    constrained: bool
    element_bits: int


@dataclass(frozen=True, slots=True)
class ArmTransferInfo:
    addressing: ArmTransferAddress
    base: int
    index: int | None
    load: bool
    gpr_read: int
    gpr_written: int
    user_read: int
    user_written: int
    unknown_store: int
    reads_spsr: bool
    restores_cpsr: bool
    bytes: int
    writeback: int | None
    displacement: int | None


def arm_media_forms() -> dict[str, ArmMediaForm]:
    out: dict[str, ArmMediaForm] = {}
    index = 0
    while True:
        raw = abi.ArmMediaForm()
        rc = abi.lib().va_arm_media_at(index, raw)
        if rc == Status.END:
            return out
        if rc:
            raise VarchaError(Status(rc))
        name = _text(raw.name)
        out[name] = ArmMediaForm(name, raw.a32_code or None, raw.t32_code, bool(raw.requires_dsp))
        index += 1


def arm_coprocessor_examples(mode: int) -> dict[int, Instruction]:
    return _examples_by_mode(abi.lib().va_arm_coprocessor_at, mode)


def arm_coprocessor_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                         origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_coprocessor_make, profile, code, args,
                 origin=origin, condition=condition)


def arm_vfp_examples(mode: int) -> dict[int, Instruction]:
    return _examples_by_mode(abi.lib().va_arm_vfp_at, mode)


def arm_vfp_register(bits: int, index: int) -> Operand:
    out = abi.Operand()
    rc = abi.lib().va_arm_vfp_register(_uint(bits, 8), _uint(index, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_vfp_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                 origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_vfp_make, profile, code, args,
                 origin=origin, condition=condition)


def arm_vfp_info(i: Instruction) -> ArmVfpInfo | None:
    buffers = abi.Buffers()
    out = abi.ArmVfpInfo()
    rc = abi.lib().va_arm_vfp_query(i._raw(buffers), out)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmVfpInfo(
        out.options, bool(out.predicable),
        out.immediate if out.has_immediate else None,
        out.writeback if out.has_list else None,
    )


def arm_neon_examples(mode: int) -> dict[int, Instruction]:
    return _examples_by_mode(abi.lib().va_arm_neon_at, mode)


def arm_neon_register(bits: int, index: int) -> Operand:
    out = abi.Operand()
    rc = abi.lib().va_arm_neon_register(_uint(bits, 8), _uint(index, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_neon_make(profile: Profile, code: int, *args: Operand,
                  origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_neon_make, profile, code, args, origin=origin)


def arm_neon_info(i: Instruction) -> ArmNeonInfo | None:
    buffers = abi.Buffers()
    out = abi.ArmNeonInfo()
    rc = abi.lib().va_arm_neon_query(i._raw(buffers), out)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmNeonInfo(
        _text(out.suffix), out.options, out.a32_code, out.t32_code,
        out.undefined_registers, bool(out.allows_it),
        out.immediate if out.has_immediate else None,
    )


def arm_thumb16_examples(profile: Profile) -> dict[int, Instruction]:
    out: dict[int, Instruction] = {}
    index = 0
    while True:
        item = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_arm_thumb16_at(profile._raw(), index, item)
        if rc == Status.END:
            return out
        if rc:
            raise VarchaError(Status(rc))
        out[item.code] = Instruction._copy(item, profile, Cursor())
        index += 1


def arm_thumb16_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                     origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_thumb16_make, profile, code, args,
                 origin=origin, condition=condition)


def arm_control32_forms(profile: Profile) -> dict[int, ArmControl32Form]:
    out: dict[int, ArmControl32Form] = {}
    index = 0
    while True:
        raw = abi.ArmControl32Form()
        rc = abi.lib().va_arm_control32_at(profile._raw(), index, raw)
        if rc == Status.END:
            return out
        if rc:
            raise VarchaError(Status(rc))
        form = ArmControl32Form._copy(raw)
        out[form.code] = form
        index += 1


def arm_control32_from_code(profile: Profile, code: int) -> ArmControl32Form:
    raw = abi.ArmControl32Form()
    rc = abi.lib().va_arm_control32_from_code(profile._raw(), _uint(code, 32), raw)
    if rc:
        raise VarchaError(Status(rc))
    return ArmControl32Form._copy(raw)


def arm_control32_named(profile: Profile, name: str, arity: int | None = None) -> ArmControl32Form:
    raw = abi.ArmControl32Form()
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    rc = abi.lib().va_arm_control32_named(profile._raw(), key, -1 if arity is None else arity, raw)
    if rc:
        raise VarchaError(Status(rc))
    return ArmControl32Form._copy(raw)


def arm_control32_form(i: Instruction) -> ArmControl32Form | None:
    buffers = abi.Buffers()
    raw = abi.ArmControl32Form()
    rc = abi.lib().va_arm_control32_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmControl32Form._copy(raw)


def arm_control32_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                       origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_control32_make, profile, code, args,
                 origin=origin, condition=condition)


def arm_r_barrier(i: Instruction, el: int, hcr_bsu: int, implemented: bool) -> ArmRBarrier:
    buffers = abi.Buffers()
    raw = abi.ArmRBarrier()
    rc = abi.lib().va_arm_r_barrier_query(
        i._raw(buffers), _uint(el, 8), _uint(hcr_bsu, 8), int(implemented), raw
    )
    if rc:
        raise VarchaError(Status(rc))
    return ArmRBarrier(
        ArmRBarrierKind(raw.kind), raw.option, bool(raw.reserved_option),
        bool(raw.optional), ArmRDomain(raw.domain), ArmRAccess(raw.access),
        ArmRScope(raw.scope),
    )


def arm_prefetch_make(profile: Profile, op: ArmPrefetchOp, *, condition: int = 14,
                      origin: Cursor | None = None) -> Instruction:
    at = Cursor() if origin is None else origin
    raw = abi.ArmPrefetch(
        int(op.hint), int(op.address), _uint(op.base, 8), _uint(op.index, 8),
        int(bool(op.subtract)), int(op.shift), _uint(op.amount, 8), 0,
        int(op.displacement), _uint(op.target, 32),
    )
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_prefetch_make(profile._raw(), at._raw(), raw, _uint(condition, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, at)


def arm_prefetch_info(i: Instruction) -> ArmPrefetchInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmPrefetchInfo()
    rc = abi.lib().va_arm_prefetch_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    o = raw.op
    return ArmPrefetchInfo(
        ArmPrefetchOp(ArmPrefetchHint(o.hint), o.address, o.base, o.index, bool(o.subtract),
                      ArmShift32(o.shift), o.amount, o.displacement, o.target),
        raw.gpr_read, bool(raw.negative_zero),
    )


def arm_adr32(profile: Profile, rd: int, target: int, *, condition: int = 14,
              origin: Cursor | None = None) -> Instruction:
    at = Cursor() if origin is None else origin
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_adr32(profile._raw(), at._raw(), _uint(condition, 8),
                                _uint(rd, 8), _uint(target, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, at)


def arm_branch32_make(profile: Profile, code: int, target_or_reg: Operand, *, condition: int = 14,
                      origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_branch32_make, profile, code, (target_or_reg,),
                 origin=origin, condition=condition)


def arm_predicate(i: Instruction) -> ArmPredicateInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmPredicateInfo()
    rc = abi.lib().va_arm_predicate_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmPredicateInfo(
        Cursor(raw.next.ip, raw.next.a, raw.next.b, raw.next.position),
        ArmPredicateKind(raw.kind), raw.slots_after,
        None if raw.condition == 255 else raw.condition,
        None if raw.vector_then == 255 else bool(raw.vector_then),
        bool(raw.invert_p0),
    )


def arm_predicate_encode_group(group: Iterable[Instruction], ip: int | None = None) -> bytes:
    buffers = abi.Buffers()
    views = tuple(i._raw(buffers) for i in group)
    arr = (abi.Instruction * len(views))(*views)
    if ip is None:
        ip = views[0].origin.ip if views else 0
    out = C.create_string_buffer(20)
    needed = abi.Size()
    rc = abi.lib().va_arm_predicate_encode_group(arr, len(arr), _uint(ip), out, len(out), needed)
    if rc:
        raise VarchaError(Status(rc), needed=needed.value)
    return out.raw[:needed.value]


def arm_status_forms(profile: Profile) -> dict[int, ArmStatus]:
    out: dict[int, ArmStatus] = {}
    index = 0
    while True:
        raw = abi.ArmStatusForm()
        rc = abi.lib().va_arm_status_at(profile._raw(), index, raw)
        if rc == Status.END:
            return out
        if rc:
            raise VarchaError(Status(rc))
        form = ArmStatus._copy(raw)
        out[form.code] = form
        index += 1


def arm_status_info(i: Instruction) -> ArmStatus | None:
    buffers = abi.Buffers()
    raw = abi.ArmStatusForm()
    rc = abi.lib().va_arm_status_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmStatus._copy(raw)


def arm_status_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                    origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_status_make, profile, code, args,
                 origin=origin, condition=condition)


def arm_thumb_imm_forms() -> dict[str, ArmThumbForm]:
    out: dict[str, ArmThumbForm] = {}
    index = 0
    while True:
        raw = abi.ArmThumbImmForm()
        rc = abi.lib().va_arm_thumb_imm_at(index, raw)
        if rc == Status.END:
            return out
        if rc:
            raise VarchaError(Status(rc))
        name = _text(raw.name)
        out[name] = ArmThumbForm(name, raw.code, "va_arm_thumb_imm_make")
        index += 1


def arm_thumb_imm_make(profile: Profile, code: int, *args: Operand,
                       origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_thumb_imm_make, profile, code, args, origin=origin)


def arm_thumb_shift_forms() -> dict[str, ArmThumbForm]:
    out: dict[str, ArmThumbForm] = {}
    index = 0
    while True:
        raw = abi.ArmThumbImmForm()
        rc = abi.lib().va_arm_thumb_shift_at(index, raw)
        if rc == Status.END:
            return out
        if rc:
            raise VarchaError(Status(rc))
        name = _text(raw.name)
        out[name] = ArmThumbForm(name, raw.code, "va_arm_thumb_shift_make")
        index += 1


def arm_thumb_shift_make(profile: Profile, code: int, *args: Operand,
                         origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_thumb_shift_make, profile, code, args, origin=origin)


def arm_thumb_mem_make(profile: Profile, op: ArmThumbMemOp, *,
                       origin: Cursor | None = None) -> Instruction:
    at = Cursor() if origin is None else origin
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_thumb_mem_make(profile._raw(), at._raw(), op._raw(), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, at)


def arm_thumb_mem_info(i: Instruction) -> ArmThumbMemInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmThumbMemInfo()
    rc = abi.lib().va_arm_thumb_mem_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    r = raw.op
    kind = ArmThumbMemKind(r.kind)
    pair = kind in (ArmThumbMemKind.LDRD, ArmThumbMemKind.STRD)
    op = ArmThumbMemOp(kind, r.rt, ArmThumbMemAddress(r.address), r.base,
                       r.displacement, r.rt2 if pair else None, r.index, r.lsl, r.target)
    return ArmThumbMemInfo(
        op, raw.gpr_read, raw.gpr_written,
        raw.writeback if raw.updates_base else None,
        raw.bytes, bool(raw.load), bool(raw.signed_load),
        ArmThumbMemStack(raw.stack) if raw.stack else None,
        bool(raw.negative_zero), bool(raw.constrained),
    )


def arm_structure_examples(mode: int) -> dict[int, Instruction]:
    return _examples_by_mode(abi.lib().va_arm_structure_at, mode)


def arm_structure_memory(code: int, base: int, index: int | None = None) -> Operand:
    out = abi.Operand()
    rc = abi.lib().va_arm_structure_memory(
        _uint(code, 32), _uint(base, 8), 255 if index is None else _uint(index, 8), out
    )
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_structure_make(profile: Profile, code: int, *args: Operand,
                       origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_structure_make, profile, code, args, origin=origin)


def arm_structure_info(i: Instruction) -> ArmStructureInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmStructureInfo()
    rc = abi.lib().va_arm_structure_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    f = raw.form
    return ArmStructureInfo(
        ArmStructureForm(ArmStructureKind(f.kind), bool(f.load), f.fields, f.element_bits,
                         f.registers, f.stride, f.alignment_bits, ArmStructureUpdate(f.update)),
        raw.a32_code, raw.t32_code, raw.register_mask, raw.transfer_bytes,
    )


def arm_cde_examples() -> dict[int, Instruction]:
    return _examples(abi.lib().va_arm_cde_at)


def arm_cde_select(bank: ArmCdeBank, class_id: int, accumulate: bool) -> int:
    out = abi.U32()
    rc = abi.lib().va_arm_cde_select(int(bank), _uint(class_id, 8), int(bool(accumulate)), out)
    if rc:
        raise VarchaError(Status(rc))
    return out.value


def arm_cde_make(profile: Profile, code: int, *args: Operand,
                 origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_cde_make, profile, code, args, origin=origin)


def arm_cde_info(i: Instruction) -> ArmCdeInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmCdeInfo()
    rc = abi.lib().va_arm_cde_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmCdeInfo(
        raw.s_read, raw.s_written, raw.gpr_read, raw.gpr_written, raw.immediate,
        raw.coprocessor, ArmCdeBank(raw.bank), raw.class_id, bool(raw.accumulate),
        raw.immediate_bits, raw.mask_before, raw.mask_after,
        bool(raw.constrained), bool(raw.p0_read),
    )


def arm_loop_examples() -> dict[int, Instruction]:
    return _examples(abi.lib().va_arm_loop_at)


def arm_loop_make(profile: Profile, code: int, *args: Operand,
                  origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_loop_make, profile, code, args, origin=origin)


def arm_loop_info(i: Instruction) -> ArmLoopInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmLoopInfo()
    rc = abi.lib().va_arm_loop_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmLoopInfo(
        raw.gpr_read, raw.gpr_written, raw.conditional_gpr_write,
        ArmLoopCache(raw.cache), bool(raw.cache_read), bool(raw.ltpsize_read),
        None if raw.ltpsize_write == 255 else raw.ltpsize_write,
        bool(raw.conditional_ltpsize_write), raw.link_bytes, bool(raw.set_bti),
        bool(raw.constrained), raw.element_bits, bool(raw.needs_mve), bool(raw.allows_it),
    )


def arm_mcp_examples() -> dict[int, Instruction]:
    return _examples(abi.lib().va_arm_mcp_at)


def arm_mcp_select(kind: ArmMcpKind, second: bool, long_transfer: bool,
                   address: ArmMcpAddress) -> int:
    out = abi.U32()
    rc = abi.lib().va_arm_mcp_select(
        int(kind), int(bool(second)), int(bool(long_transfer)), int(address), out
    )
    if rc:
        raise VarchaError(Status(rc))
    return out.value


def arm_mcp_make(profile: Profile, code: int, *args: Operand,
                 origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_mcp_make, profile, code, args, origin=origin)


def arm_mcp_info(i: Instruction) -> ArmMcpInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmMcpInfo()
    rc = abi.lib().va_arm_mcp_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmMcpInfo(
        raw.gpr_read, raw.gpr_written, raw.coprocessor, ArmMcpKind(raw.kind),
        ArmMcpAddress(raw.address), bool(raw.second), bool(raw.long_transfer),
        bool(raw.writeback), bool(raw.constrained), bool(raw.reserved_cp),
    )


def arm_mstate_examples() -> dict[int, Instruction]:
    return _examples(abi.lib().va_arm_mstate_at)


def arm_mstate_make(profile: Profile, code: int, *args: Operand,
                    origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_mstate_make, profile, code, args, origin=origin)


def arm_mstate_info(i: Instruction) -> ArmMstateInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmMstateInfo()
    rc = abi.lib().va_arm_mstate_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmMstateInfo(
        raw.s_read, raw.s_written, raw.fpscr_read, raw.fpscr_written,
        raw.vpr_read, raw.vpr_written, raw.gpr_read, raw.gpr_written,
        raw.memory_bytes, ArmMstateRegister(raw.selector) if raw.selector else None,
        bool(raw.sfpa_read), bool(raw.sfpa_written), bool(raw.fpdscr_ns_read),
        bool(raw.memory_read), bool(raw.memory_written), bool(raw.secure_only),
        bool(raw.privileged), bool(raw.requires_v81), bool(raw.context_dependent),
        bool(raw.inactive_nop), bool(raw.constrained),
    )


def arm_mve_examples() -> dict[int, Instruction]:
    return _examples(abi.lib().va_arm_mve_at)


def arm_mve_make(profile: Profile, code: int, *args: Operand,
                 origin: Cursor | None = None) -> Instruction:
    return _make(abi.lib().va_arm_mve_make, profile, code, args, origin=origin)


def arm_mve_info(i: Instruction) -> ArmMveInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmMveInfo()
    rc = abi.lib().va_arm_mve_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmMveInfo(
        raw.gpr_read, raw.gpr_written, raw.q_read, raw.q_written,
        bool(raw.p0_read), bool(raw.p0_written), bool(raw.may_set_qc),
        bool(raw.floating_point), raw.mask_before, raw.mask_after,
        bool(raw.constrained), raw.element_bits,
    )


def arm_transfer_info(i: Instruction) -> ArmTransferInfo | None:
    buffers = abi.Buffers()
    raw = abi.ArmTransferInfo()
    rc = abi.lib().va_arm_transfer_query(i._raw(buffers), raw)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmTransferInfo(
        ArmTransferAddress(raw.addressing), raw.base,
        None if raw.index == 255 else raw.index, bool(raw.load),
        raw.gpr_read, raw.gpr_written, raw.user_read, raw.user_written,
        raw.unknown_store, bool(raw.reads_spsr), bool(raw.restores_cpsr),
        raw.bytes, raw.writeback if raw.has_writeback else None,
        raw.displacement if raw.has_displacement else None,
    )


def arm_table_target(i: Instruction, table: Buffer, index: int) -> int:
    buffers = abi.Buffers()
    payload = _freeze(table)
    out = abi.U32()
    rc = abi.lib().va_arm_table_target(
        i._raw(buffers), buffers.address(payload), len(payload), _uint(index), out
    )
    if rc:
        raise VarchaError(Status(rc))
    return out.value
