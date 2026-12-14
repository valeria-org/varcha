"""Inactive engine additions and instruction methods. See ../README.md."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field, replace
from enum import IntEnum, IntFlag
from operator import index
from typing import TYPE_CHECKING, Iterable, Iterator, Literal, Mapping, overload

from . import _abi as abi

if TYPE_CHECKING:
    from ._arm_mixed import ArmMixedForm
    from ._arm_mops import ArmMopsInfo
    from ._mips import Mips16Access, Mips16e2Detail, MipsMicroAccess, MipsStandardAccess
    from ._power import PowerAluInfo, PowerAtomicInfo, PowerBranchInfo, PowerExtendedInfo, PowerMmaInfo, PowerVleContext
    from ._power_system import PowerSystemInfo
    from ._cil import CilPrefix, CilSignature, CilToken, CilTokenSite
    from ._wasm import WasmCatch, WasmGcImmediate, WasmSpace


class Target(IntEnum):
    MIPS = 3
    POWER = 4
    EVM = 5
    LUA = 6
    CPYTHON = 7
    WASM = 8
    CIL = 9


@dataclass(frozen=True, slots=True)
class PowerIntegerEffects:
    """Bit n names GPR n. Dynamic string counts give a union of possible accesses."""
    gpr_read: int
    gpr_written: int
    gpr_undefined: int
    byte_count_from_xer: bool


@dataclass(frozen=True, slots=True)
class PowerFpEffects:
    gpr_read: int
    gpr_written: int
    fpr_read: int
    fpr_written: int
    fpscr_read: int
    fpscr_written: int
    fpscr_undefined: int


@dataclass(frozen=True, slots=True)
class PowerVectorEffects:
    """VSR bits 32 to 63 alias VR0 to VR31. The low half overlaps the FPRs."""
    gpr_read: int
    gpr_written: int
    vsr_read: int
    vsr_written: int
    vscr_read: int
    vscr_written: int
    fpscr_read: int
    fpscr_written: int
    fpscr_undefined: int


class MipsFcsrField(IntFlag):
    RM = 3
    FLAGS = 0x7c
    ENABLES = 0xf80
    CAUSE = 0x3f000
    NAN2008 = 1 << 18
    ABS2008 = 1 << 19
    IMPLEMENTATION = 3 << 21
    FS = 1 << 24
    FCC = 0xfe800000


class MipsFpException(IntFlag):
    INEXACT = 1
    UNDERFLOW = 2
    OVERFLOW = 4
    DIV_ZERO = 8
    INVALID = 16


class MipsFpRounding(IntEnum):
    NONE = 0
    CURRENT = 1
    NEAREST_EVEN = 2
    TOWARD_ZERO = 3
    TOWARD_POSITIVE = 4
    TOWARD_NEGATIVE = 5
    IMPLEMENTATION = 6


@dataclass(frozen=True, slots=True)
class MipsFcsrEffects:
    """Physical FCSR fields and potential IEEE exception classes."""
    read: MipsFcsrField
    written: MipsFcsrField
    conditional: MipsFcsrField
    exceptions: MipsFpException
    rounding: MipsFpRounding


class MipsFpKind(IntEnum):
    WORD = 1
    DOUBLE = 2
    PAIR = 3
    FCC = 4
    CONTROL = 5


@dataclass(frozen=True, slots=True)
class MipsFpRegister:
    id: int
    kind: MipsFpKind
    index: int
    name: str | None

    @classmethod
    def from_id(cls, register: int) -> MipsFpRegister:
        detail = abi.MipsRegister()
        rc = abi.lib().va_mips_fp_register(_uint(register, 16), detail)
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(detail.name.data, detail.name.len).decode() if detail.name.len else None
        return cls(detail.id, MipsFpKind(detail.kind), detail.index, name)

    @classmethod
    def fpr(cls, profile: Profile, index: int, bits: int) -> MipsFpRegister:
        """Check register pairing under the profile's FPR model."""
        register = abi.U16()
        rc = abi.lib().va_mips_fpr(profile._raw(), _uint(index, 8), _uint(bits, 16), register)
        if rc:
            raise VarchaError(Status(rc))
        return cls.from_id(register.value)


@dataclass(frozen=True, slots=True)
class MipsFpEffects:
    """Physical register masks. A pair marks both adjacent FPR bits."""
    fpr_read: int
    fpr_written: int
    gpr_read: int
    gpr_written: int
    control_read: int
    control_written: int
    fcc_read: int
    fcc_written: int


@dataclass(frozen=True, slots=True)
class ArmVfpInfo:
    """Optional feature, predicate support, numerical constant and signed list update."""
    feature: int
    predicable: bool
    immediate: float | None
    writeback: int | None


def arm_vfp_register(bits: int, index: int) -> Operand:
    """Return an S (16 or 32 bits) or D (64 bits) register operand."""
    out = abi.Operand()
    rc = abi.lib().va_arm_vfp_register(_uint(bits, 8), _uint(index, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_coprocessor_examples(mode: int) -> dict[int, Instruction]:
    """Editable CP14 and CP15 transfers for A32 (32) or wide Thumb (16)."""
    return _arm32_examples(mode, abi.lib().va_arm_coprocessor_at)


def arm_coprocessor_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                         origin: Cursor = Cursor()) -> Instruction:
    """MCR/MRC operand 3 is Operand.index((CRn << 4) | CRm)."""
    return _arm_conditional_make(abi.lib().va_arm_coprocessor_make, profile, code, args,
                                 condition, origin)


def arm_vfp_examples(mode: int) -> dict[int, Instruction]:
    """Editable A-profile examples for A32 (32) or wide Thumb (16)."""
    return _arm32_examples(mode, abi.lib().va_arm_vfp_at)


def _arm32_examples(mode: int, read) -> dict[int, Instruction]:
    entries = {}
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    at = 0
    while True:
        rc = read(_uint(mode, 32), at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        entries[out.code] = Instruction._copy(out, Profile._from_abi(out.profile), Cursor())
        at += 1


def arm_vfp_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                 origin: Cursor = Cursor()) -> Instruction:
    """Use a form code in the selected execution state. For Thumb IT pass the incoming cursor."""
    return _arm_conditional_make(abi.lib().va_arm_vfp_make, profile, code, args, condition, origin)


def _arm_conditional_make(build, profile: Profile, code: int, args: tuple[Operand, ...],
                          condition: int, origin: Cursor) -> Instruction:
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = build(profile._raw(), origin._raw(), _uint(code, 32), _uint(condition, 8),
               operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, origin)


class ArmStatusAction(IntEnum):
    READ = 0
    WRITE = 1
    IMMEDIATE = 2


class ArmStatusBank(IntEnum):
    CURRENT = 0
    SAVED = 1
    BANKED = 2
    MAINLINE = 3


@dataclass(frozen=True, slots=True)
class ArmStatusForm:
    """A32 or Thumb MRS/MSR form, including its fixed register view."""
    name: str
    code: int
    register_id: int
    action: ArmStatusAction
    bank: ArmStatusBank
    selector: int
    mask: int
    requires_dsp: bool
    requires_security: bool = False
    requires_pacbti: bool = False

    @classmethod
    def _copy(cls, f: abi.ArmStatusForm) -> ArmStatusForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        return cls(name, f.code, f.register_id, ArmStatusAction(f.action),
                   ArmStatusBank(f.bank), f.selector, f.mask, bool(f.requires_dsp),
                   bool(f.requires_security), bool(f.requires_pacbti))

    def make(self, profile: Profile, value: Operand, *, condition: int = 14,
             origin: Cursor = Cursor()) -> Instruction:
        """Insert the fixed status register around a GPR or expanded A32 immediate."""
        reg = Operand.reg(self.register_id)
        args = (value, reg) if self.action == ArmStatusAction.READ else (reg, value)
        return arm_status_make(profile, self.code, *args, condition=condition, origin=origin)


def arm_status_forms(profile: Profile) -> dict[int, ArmStatusForm]:
    """Profile-specific keys, including Mainline writes that require DSP."""
    entries = {}
    out = abi.ArmStatusForm()
    p = profile._raw()
    at = 0
    while True:
        rc = abi.lib().va_arm_status_at(p, at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        entries[out.code] = ArmStatusForm._copy(out)
        at += 1


def arm_status_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                    origin: Cursor = Cursor()) -> Instruction:
    """Supply both operands in assembly order. Thumb takes its condition from origin."""
    return _arm_conditional_make(abi.lib().va_arm_status_make, profile, code, args, condition, origin)


ARM_FPSCR_QC = 1 << 15


@dataclass(frozen=True, slots=True)
class ArmNeonInfo:
    """Data-processing selector and D-register mask for arbitrary outcomes."""
    suffix: str
    feature: int
    a32_code: int
    t32_code: int
    allows_it: bool
    undefined_registers: int
    immediate: float | None


def arm_neon_register(bits: int, index: int) -> Operand:
    """Select S (32), D (64) or Q (128) by register width and index."""
    out = abi.Operand()
    rc = abi.lib().va_arm_neon_register(_uint(bits, 8), _uint(index, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_neon_examples(mode: int) -> dict[int, Instruction]:
    """Editable A-profile Advanced SIMD data processing examples for mode 32 or 16."""
    return _arm32_examples(mode, abi.lib().va_arm_neon_at)


class ArmLoopCache(IntEnum):
    """Potential change to LO_BRANCH_INFO, conditional on execution state."""
    NONE = 0
    COUNTED = 1
    FOREVER = 2
    CLEAR_LOOP = 3
    FUTURE = 4


@dataclass(frozen=True, slots=True)
class ArmLoopInfo:
    """Physical register masks and potential branch cache and FPSCR state changes."""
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


def arm_loop_examples() -> dict[int, Instruction]:
    """Low-overhead loops and deferred branches, keyed by Thumb form code."""
    return _instruction_examples(abi.lib().va_arm_loop_at)


class ArmBranch32(IntEnum):
    """A32 branch forms followed by the five wide Thumb forms."""

    B = 0x0A000000
    BL = 0x0B000000
    BLX_IMM = 0xFA000000
    BX = 0x012FFF10
    BLX = 0x012FFF30
    BXJ = 0x012FFF20
    B_COND_W = 0xF0008000
    B_W = 0xF0009000
    BL_T = 0xF000D000
    BLX_T = 0xF000C000
    BXJ_T = 0xF3C08F00


class ArmPredicateKind(IntEnum):
    IT = 1
    VPT = 2
    VPST = 3
    SCALAR = 4
    VECTOR = 5


@dataclass(frozen=True, slots=True)
class ArmPredicateInfo:
    next: Cursor
    kind: ArmPredicateKind
    slots_after: int
    condition: int | None
    vector_then: bool | None
    invert_p0: bool


def arm_branch32_make(profile: Profile, code: int, arg: Operand, *, condition: int = 14,
                      origin: Cursor = Cursor()) -> Instruction:
    """Build an A32 or wide T32 branch from a target address or a register."""
    return _arm_conditional_make(abi.lib().va_arm_branch32_make, profile, code, (arg,), condition, origin)


def arm_predicate_encode_group(group: Iterable[Instruction], ip: int | None = None) -> bytes:
    """Validate and encode one complete IT, VPT or VPST group."""
    buffers = abi.Buffers()
    items = tuple(i._raw(buffers) for i in group)
    views = (abi.Instruction * len(items))(*items)
    if ip is None:
        ip = views[0].origin.ip if views else 0
    out = C.create_string_buffer(20)
    needed = abi.Size()
    rc = abi.lib().va_arm_predicate_encode_group(views, len(views), _uint(ip), out, len(out), needed)
    if rc:
        raise VarchaError(Status(rc), needed=needed.value)
    return out.raw[:needed.value]


def arm_thumb16_examples(profile: Profile) -> dict[int, Instruction]:
    """Return one editable example per available two-byte Thumb form at IP zero."""
    raw = profile._raw()
    return _instruction_examples(lambda n, out: abi.lib().va_arm_thumb16_at(raw, n, out))


def arm_thumb16_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                     origin: Cursor = Cursor()) -> Instruction:
    """Use condition 0..13 for B (0xd000), 14 otherwise. IT takes two immediates."""
    return _arm_conditional_make(abi.lib().va_arm_thumb16_make, profile, code, args, condition, origin)


def arm_loop_make(profile: Profile, code: int, *args: Operand,
                  origin: Cursor = Cursor()) -> Instruction:
    """Use absolute even target addresses. BFCSEL's final operand is a condition in 0..13."""
    return _arm32_make(abi.lib().va_arm_loop_make, profile, code, args, origin)


class ArmMstateRegister(IntEnum):
    FPSCR = 1
    FPSCR_NZCVQC = 2
    VPR = 12
    P0 = 13
    FPCXT_NS = 14
    FPCXT_S = 15


@dataclass(frozen=True, slots=True)
class ArmMstateInfo:
    """M-profile context effects. Lazy memory_bytes is an upper bound."""
    register: ArmMstateRegister | None
    s_read: int
    s_written: int
    fpscr_read: int
    fpscr_written: int
    vpr_read: int
    vpr_written: int
    gpr_read: int
    gpr_written: int
    memory_bytes: int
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


def arm_mstate_examples() -> dict[int, Instruction]:
    """Typed Thumb M-profile status and context examples indexed by form code."""
    return _instruction_examples(abi.lib().va_arm_mstate_at)


def arm_mstate_make(profile: Profile, code: int, *args: Operand,
                    origin: Cursor = Cursor()) -> Instruction:
    """Build a status or context instruction with optional IT state in origin.a."""
    return _arm32_make(abi.lib().va_arm_mstate_make, profile, code, args, origin)


ARM_APSR_NZCV = 704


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


@dataclass(frozen=True, slots=True)
class ArmMcpInfo:
    """Mainline generic coprocessor fields. Memory counts are implementation-defined."""
    coprocessor: int
    kind: ArmMcpKind
    address: ArmMcpAddress
    second: bool
    long_transfer: bool
    writeback: bool
    gpr_read: int
    gpr_written: int
    constrained: bool
    reserved_cp: bool


def arm_mcp_examples() -> dict[int, Instruction]:
    """Editable examples using generic coprocessor zero."""
    return _instruction_examples(abi.lib().va_arm_mcp_at)


def arm_mcp_select(kind: ArmMcpKind, second: bool = False, long_transfer: bool = False,
                   address: ArmMcpAddress = ArmMcpAddress.REGISTERS) -> int:
    """Select the operation, optional 2 and L suffixes and transfer address kind."""
    code = abi.U32()
    status = abi.lib().va_arm_mcp_select(_uint(kind, 8), _uint(second, 8),
                                          _uint(long_transfer, 8), _uint(address, 8), code)
    if status:
        raise VarchaError(Status(status))
    return code.value


def arm_mcp_make(profile: Profile, code: int, *args: Operand,
                 origin: Cursor = Cursor()) -> Instruction:
    """Begin with index(cp). Use index((CRn << 4) | CRm) for CDP and MCR/MRC."""
    return _arm32_make(abi.lib().va_arm_mcp_make, profile, code, args, origin)


class ArmCdeBank(IntEnum):
    CORE = 0
    PAIR = 1
    S = 2
    D = 3
    Q = 4


@dataclass(frozen=True, slots=True)
class ArmCdeInfo:
    """CDEv1 operands and physical masks. Each S bit is one 32-bit register."""
    coprocessor: int
    bank: ArmCdeBank
    class_id: int
    accumulate: bool
    immediate: int
    immediate_bits: int
    gpr_read: int
    gpr_written: int
    s_read: int
    s_written: int
    mask_before: int
    mask_after: int
    p0_read: bool
    constrained: bool


def arm_cde_examples() -> dict[int, Instruction]:
    """Editable CDEv1 examples using coprocessor zero."""
    return _instruction_examples(abi.lib().va_arm_cde_at)


def arm_cde_select(bank: ArmCdeBank, class_id: int, accumulate: bool = False) -> int:
    """Select CX or VCX class 1, 2 or 3. PAIR uses one even destination operand."""
    code = abi.U32()
    status = abi.lib().va_arm_cde_select(_uint(bank, 8), _uint(class_id, 8), _uint(accumulate, 8), code)
    if status:
        raise VarchaError(Status(status))
    return code.value


def arm_cde_make(profile: Profile, code: int, *args: Operand,
                 origin: Cursor = Cursor()) -> Instruction:
    """Pass index(cp), destination, optional source registers and imm(selector)."""
    return _arm32_make(abi.lib().va_arm_cde_make, profile, code, args, origin)


@dataclass(frozen=True, slots=True)
class ArmMveInfo:
    """Physical register masks and incoming and outgoing predicate state."""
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


def arm_mve_examples() -> dict[int, Instruction]:
    """Typed MVE examples indexed by form code."""
    return _instruction_examples(abi.lib().va_arm_mve_at)


def arm_mve_make(profile: Profile, code: int, *args: Operand,
                 origin: Cursor = Cursor()) -> Instruction:
    """Build a Thumb MVE instruction. Pass the incoming VPT state in origin.b."""
    return _arm32_make(abi.lib().va_arm_mve_make, profile, code, args, origin)


def arm_neon_make(profile: Profile, code: int, *args: Operand,
                  origin: Cursor = Cursor()) -> Instruction:
    """Use a state-specific form key. Pass a Thumb IT predicate in the incoming cursor."""
    return _arm32_make(abi.lib().va_arm_neon_make, profile, code, args, origin)


def _arm32_make(build, profile: Profile, code: int, args: tuple[Operand, ...],
                origin: Cursor) -> Instruction:
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = build(profile._raw(), origin._raw(), _uint(code, 32), operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, origin)


class ArmStructureKind(IntEnum):
    MULTIPLE = 0
    LANE = 1
    REPLICATE = 2


class ArmStructureUpdate(IntEnum):
    NONE = 0
    IMMEDIATE = 1
    REGISTER = 2


@dataclass(frozen=True, slots=True)
class ArmStructureForm:
    """VLDn or VSTn selector. Registers and stride count D registers."""
    kind: ArmStructureKind
    load: bool
    fields: int
    element_bits: int
    registers: int
    stride: int = 1
    alignment_bits: int = 0
    update: ArmStructureUpdate = ArmStructureUpdate.NONE

    def code(self, mode: int) -> int:
        """Check the shape and select the form ID for mode 32 or 16."""
        f = abi.ArmStructureForm(
            _uint(self.alignment_bits, 16), _uint(self.kind, 8), _uint(self.update, 8),
            _uint(self.load, 8), _uint(self.fields, 8), _uint(self.element_bits, 8),
            _uint(self.registers, 8), _uint(self.stride, 8))
        out = abi.U32()
        rc = abi.lib().va_arm_structure_select(_uint(mode, 32), f, out)
        if rc:
            raise VarchaError(Status(rc))
        return out.value

    def make(self, profile: Profile, first: int, base: int, *, index: int | None = None,
             lane: int | None = None, origin: Cursor = Cursor()) -> Instruction:
        """Supply the first D number, base GPR number and any post-index GPR or lane."""
        code = self.code(profile.mode)
        args = (arm_neon_register(64, first), Operand.imm(self.registers),
                arm_structure_memory(code, base, index))
        if lane is not None:
            args += (Operand.imm(lane),)
        return arm_structure_make(profile, code, *args, origin=origin)


@dataclass(frozen=True, slots=True)
class ArmStructureInfo:
    """Register-list geometry, state-specific keys and total memory traffic."""
    form: ArmStructureForm
    a32_code: int
    t32_code: int
    register_mask: int
    transfer_bytes: int


def arm_structure_examples(mode: int) -> dict[int, Instruction]:
    """Editable A-profile Advanced SIMD structure transfers, keyed by form ID."""
    return _arm32_examples(mode, abi.lib().va_arm_structure_at)


def arm_structure_memory(code: int, base: int, index: int | None = None) -> Operand:
    """Select the transfer width and writeback. Pass index=0 for register R0."""
    out = abi.Operand()
    rm = -1 if index is None else _uint(index, 8)
    rc = abi.lib().va_arm_structure_memory(_uint(code, 32), _uint(base, 8), rm, out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_structure_make(profile: Profile, code: int, *args: Operand,
                       origin: Cursor = Cursor()) -> Instruction:
    """Assemble from first D, count, memory and optional lane operands."""
    return _arm32_make(abi.lib().va_arm_structure_make, profile, code, args, origin)


@dataclass(frozen=True, slots=True)
class ArmThumbImmForm:
    """Wide Thumb integer data-processing operation with an immediate."""
    name: str
    code: int

    def make(self, profile: Profile, *args: Operand, origin: Cursor = Cursor()) -> Instruction:
        return arm_thumb_imm_make(profile, self.code, *args, origin=origin)


def arm_thumb_imm_forms() -> dict[str, ArmThumbImmForm]:
    """Enumerate wide Thumb immediate forms by their unpredicated spelling."""
    out = abi.ArmThumbImmForm()
    entries = {}
    at = 0
    while True:
        rc = abi.lib().va_arm_thumb_imm_at(at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(out.name.data, out.name.len).decode()
        entries[name] = ArmThumbImmForm(name, out.code)
        at += 1


def arm_thumb_imm_make(profile: Profile, code: int, *args: Operand,
                       origin: Cursor = Cursor()) -> Instruction:
    """Use an absolute target for ADR.W and expanded unsigned immediates otherwise."""
    return _arm32_make(abi.lib().va_arm_thumb_imm_make, profile, code, args, origin)


@dataclass(frozen=True, slots=True)
class ArmThumbShiftForm:
    """Wide Thumb data processing with an optional immediate shift on Rm."""
    name: str
    code: int

    def make(self, profile: Profile, *args: Operand, origin: Cursor = Cursor()) -> Instruction:
        return arm_thumb_shift_make(profile, self.code, *args, origin=origin)


def arm_thumb_shift_forms() -> dict[str, ArmThumbShiftForm]:
    """List base operations. The MOV and MOVS entries include shift aliases."""
    out = abi.ArmThumbImmForm()
    entries = {}
    at = 0
    while True:
        rc = abi.lib().va_arm_thumb_shift_at(at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(out.name.data, out.name.len).decode()
        entries[name] = ArmThumbShiftForm(name, out.code)
        at += 1


def arm_thumb_shift_make(profile: Profile, code: int, *args: Operand,
                         origin: Cursor = Cursor()) -> Instruction:
    """Pass registers, then optional kind and count immediates. RRX uses (3, 0)."""
    return _arm32_make(abi.lib().va_arm_thumb_shift_make, profile, code, args, origin)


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
    READS = 1
    WRITES = 2
    ALL = 3


class ArmRScope(IntEnum):
    SAME_VMID = 0
    EL2 = 1
    ALL_LEVELS = 2


@dataclass(frozen=True, slots=True)
class ArmRBarrier:
    """Encoded selector and effective ordering if this Armv8-R barrier executes."""
    kind: ArmRBarrierKind
    option: int
    reserved_option: bool
    optional: bool
    domain: ArmRDomain
    access: ArmRAccess
    scope: ArmRScope


@dataclass(frozen=True, slots=True)
class ArmControl32Form:
    """A control, exception or hint encoding selected for one execution state."""
    name: str
    code: int
    arity: int
    allows_predicate: bool
    available: bool = True
    no_effect: bool = False

    @classmethod
    def _copy(cls, raw: abi.ArmControl32Form) -> ArmControl32Form:
        return cls(C.string_at(raw.name.data, raw.name.len).decode(), raw.code,
                   raw.arity, bool(raw.allows_predicate), bool(raw.available), bool(raw.no_effect))

    def make(self, profile: Profile, *args: Operand, condition: int = 14,
             origin: Cursor = Cursor()) -> Instruction:
        return arm_control32_make(profile, self.code, *args, condition=condition, origin=origin)


def arm_control32_forms(profile: Profile) -> dict[int, ArmControl32Form]:
    """Index by form key because CPSIE and CPSID have more than one arity."""
    result = {}
    out = abi.ArmControl32Form()
    at = 0
    while True:
        rc = abi.lib().va_arm_control32_at(profile._raw(), at, out)
        if rc == Status.END:
            return result
        if rc:
            raise VarchaError(Status(rc))
        result[out.code] = ArmControl32Form._copy(out)
        at += 1


def arm_control32_named(profile: Profile, name: str, arity: int = 0) -> ArmControl32Form:
    """Select by case-insensitive spelling including any width suffix and operand count."""
    out = abi.ArmControl32Form()
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    rc = abi.lib().va_arm_control32_named(profile._raw(), key, _uint(arity, C.sizeof(abi.Size)*8), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmControl32Form._copy(out)


def arm_control32_from_code(profile: Profile, code: int) -> ArmControl32Form:
    out = abi.ArmControl32Form()
    rc = abi.lib().va_arm_control32_from_code(profile._raw(), _uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmControl32Form._copy(out)


def arm_control32_make(profile: Profile, code: int, *args: Operand, condition: int = 14,
                       origin: Cursor = Cursor()) -> Instruction:
    """Pass an A32 condition or supply the incoming Thumb IT state in origin.a."""
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_control32_make(profile._raw(), origin._raw(), _uint(code, 32),
                                        _uint(condition, 8), operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, origin)


def arm_adr32(profile: Profile, rd: int, target: int, *, condition: int = 14,
              origin: Cursor = Cursor()) -> Instruction:
    """Assemble A32 ADR from R0–R14 and an absolute 32-bit target."""
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_adr32(profile._raw(), origin._raw(), _uint(condition, 8),
                               _uint(rd, 8), _uint(target, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, origin)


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
    NONE = 0
    PUSH = 1
    POP = 2


@dataclass(frozen=True, slots=True)
class ArmThumbMemOp:
    """Wide Thumb integer transfer. Use byte displacements or an absolute literal target."""
    kind: ArmThumbMemKind
    rt: int
    address: ArmThumbMemAddress = ArmThumbMemAddress.OFFSET
    base: int = 0
    displacement: int = 0
    rt2: int | None = None
    index: int = 0
    lsl: int = 0
    target: int = 0

    def _raw(self) -> abi.ArmThumbMemOp:
        pair = self.kind in (ArmThumbMemKind.LDRD, ArmThumbMemKind.STRD)
        if pair != (self.rt2 is not None):
            raise ValueError("rt2 must be supplied exactly for LDRD or STRD")
        d = index(self.displacement)
        if not -(1 << 31) <= d < 1 << 31:
            raise OverflowError(f"{d} does not fit i32")
        return abi.ArmThumbMemOp(_uint(self.kind, 8), _uint(self.address, 8), _uint(self.rt, 8),
                                 0 if self.rt2 is None else _uint(self.rt2, 8), _uint(self.base, 8),
                                 _uint(self.index, 8), _uint(self.lsl, 8), 0, d, _uint(self.target, 32))

    def make(self, profile: Profile, *, origin: Cursor = Cursor()) -> Instruction:
        return arm_thumb_mem_make(profile, self, origin=origin)


@dataclass(frozen=True, slots=True)
class ArmThumbMemInfo:
    """GPR masks include SP and PC. None for writeback means no base update."""
    op: ArmThumbMemOp
    gpr_read: int
    gpr_written: int
    writeback: int | None
    bytes: int
    load: bool
    signed_load: bool
    stack: ArmThumbMemStack
    negative_zero: bool
    constrained: bool


def arm_thumb_mem_make(profile: Profile, op: ArmThumbMemOp, *, origin: Cursor = Cursor()) -> Instruction:
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_thumb_mem_make(profile._raw(), origin._raw(), op._raw(), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, origin)


class ArmPrefetchHint(IntEnum):
    PLD = 0
    PLDW = 1
    PLI = 2


class ArmPrefetchAddress(IntEnum):
    IMMEDIATE = 0
    LITERAL = 1
    REGISTER = 2


class ArmShift32(IntEnum):
    LSL = 0
    LSR = 1
    ASR = 2
    ROR = 3


@dataclass(frozen=True, slots=True)
class ArmPrefetchOp:
    """Zero unused fields. A32 ROR by zero is RRX. Literal targets are absolute."""
    hint: ArmPrefetchHint
    address: ArmPrefetchAddress
    base: int = 0
    index: int = 0
    subtract: bool = False
    shift: ArmShift32 = ArmShift32.LSL
    amount: int = 0
    displacement: int = 0
    target: int = 0

    @classmethod
    def immediate(cls, hint: ArmPrefetchHint, base: int, displacement: int = 0) -> ArmPrefetchOp:
        return cls(hint, ArmPrefetchAddress.IMMEDIATE, base, displacement=displacement)

    @classmethod
    def literal(cls, hint: ArmPrefetchHint, target: int) -> ArmPrefetchOp:
        return cls(hint, ArmPrefetchAddress.LITERAL, target=target)

    @classmethod
    def register(cls, hint: ArmPrefetchHint, base: int, index: int, *, subtract: bool = False,
                 shift: ArmShift32 = ArmShift32.LSL, amount: int = 0) -> ArmPrefetchOp:
        return cls(hint, ArmPrefetchAddress.REGISTER, base, index, subtract, shift, amount)

    def _raw(self) -> abi.ArmPrefetchOp:
        displacement = index(self.displacement)
        if not -(1 << 31) <= displacement < 1 << 31:
            raise OverflowError(f"{displacement} does not fit i32")
        return abi.ArmPrefetchOp(_uint(self.hint, 8), _uint(self.address, 8),
                                 _uint(self.base, 8), _uint(self.index, 8),
                                 _uint(self.subtract, 8), _uint(self.shift, 8),
                                 _uint(self.amount, 8), 0, displacement, _uint(self.target, 32))

    def code(self, profile: Profile) -> int:
        """Check the form. Literal distance depends on origin and is checked by make."""
        out = abi.U32()
        rc = abi.lib().va_arm_prefetch_select(profile._raw(), self._raw(), out)
        if rc:
            raise VarchaError(Status(rc))
        return out.value

    def make(self, profile: Profile, *, origin: Cursor = Cursor()) -> Instruction:
        return arm_prefetch_make(profile, self, origin=origin)


@dataclass(frozen=True, slots=True)
class ArmPrefetchInfo:
    """Each gpr_read bit selects Rn. Bit 15 denotes PC. Fresh assembly uses positive zero."""
    op: ArmPrefetchOp
    gpr_read: int
    negative_zero: bool


def arm_prefetch_make(profile: Profile, op: ArmPrefetchOp, *, origin: Cursor = Cursor()) -> Instruction:
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_prefetch_make(profile._raw(), origin._raw(), op._raw(), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, origin)


@dataclass(frozen=True, slots=True)
class ArmMediaForm:
    """A32 and wide T32 integer media, multiply, saturation and bitfield forms."""
    name: str
    a32_code: int | None
    t32_code: int
    requires_dsp: bool

    def make(self, profile: Profile, *args: Operand, condition: int = 14,
             origin: Cursor = Cursor()) -> Instruction:
        """Use an A32 condition or supply the incoming Thumb IT state via origin."""
        code = self.a32_code if profile.mode == 32 else self.t32_code
        if code is None:
            raise VarchaError(Status.UNSUPPORTED)
        buffers = abi.Buffers()
        operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_arm_media_make(profile._raw(), origin._raw(), _uint(code, 32),
                                          _uint(condition, 8), operands, len(args), out)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(out, profile, origin)


def arm_media_forms() -> dict[str, ArmMediaForm]:
    """Operations by base name, independent of execution state and condition."""
    entries = {}
    out = abi.ArmMediaForm()
    at = 0
    while True:
        rc = abi.lib().va_arm_media_at(at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(out.name.data, out.name.len).decode()
        entries[name] = ArmMediaForm(name, out.a32_code or None, out.t32_code, bool(out.requires_dsp))
        at += 1


ARM_USER_BANK = 1 << 38


ARM_EXCEPTION_RETURN = 1 << 39


ARM_BANKED_SP = 1 << 41


class ArmTransferAddress(IntEnum):
    DECREMENT_AFTER = 0
    INCREMENT_AFTER = 1
    DECREMENT_BEFORE = 2
    INCREMENT_BEFORE = 3


@dataclass(frozen=True, slots=True)
class ArmTransferInfo:
    """AArch32 register lists and exception state transfers.

    Bit n is register n. User-mode accesses are separate logical masks.
    SRS uses the SP of banked_sp. Offsets and writeback are in bytes.
    """
    addressing: ArmTransferAddress
    base: int
    banked_sp: int | None
    load: bool
    gpr_read: int
    gpr_written: int
    user_read: int
    user_written: int
    unknown_store: int
    reads_spsr: bool
    restores_cpsr: bool
    bytes: int
    first_offset: int
    writeback: int


class StackType(IntEnum):
    ADDRESS = 1
    I32 = 2
    I64 = 3
    F32 = 4
    F64 = 5
    V128 = 6


class SimdShape(IntEnum):
    PLAIN = 0
    VECTOR = 1
    SHUFFLE = 2
    LANE = 3
    MEMORY = 4


@dataclass(frozen=True, slots=True)
class SimdOperator:
    name: str
    code: int
    inputs: tuple[StackType, ...]
    result: StackType | None
    shape: SimdShape
    lanes: int | None
    max_align: int | None


def wasm_simd(subopcode: int) -> SimdOperator | None:
    """Look up a vector instruction by its unsigned subopcode after 0xfd."""
    op = abi.SimdOperator()
    status = abi.lib().va_wasm_simd(_uint(subopcode, 32), C.byref(op))
    if status == Status.UNSUPPORTED:
        return None
    if status:
        raise VarchaError(Status(status))
    return SimdOperator(C.string_at(op.name.data, op.name.len).decode(), op.code,
                        tuple(StackType(t) for t in op.inputs if t),
                        StackType(op.result) if op.result else None,
                        SimdShape(op.shape), op.lanes or None,
                        op.max_align if op.shape == SimdShape.MEMORY else None)


class AtomicKind(IntEnum):
    NOTIFY = 0
    WAIT32 = 1
    WAIT64 = 2
    FENCE = 3
    LOAD = 4
    STORE = 5
    ADD = 6
    SUB = 7
    AND = 8
    OR = 9
    XOR = 10
    XCHG = 11
    CMPXCHG = 12


@dataclass(frozen=True, slots=True)
class AtomicOperator:
    """Atomic signature. Alignment is a required log2 byte exponent or None for fence."""
    name: str
    code: int
    inputs: tuple[StackType, ...]
    result: StackType | None
    kind: AtomicKind
    align: int | None


def wasm_atomic(subopcode: int) -> AtomicOperator | None:
    """Look up a wire subopcode following 0xfe, independent of the active profile."""
    op = abi.AtomicOperator()
    status = abi.lib().va_wasm_atomic(_uint(subopcode, 32), C.byref(op))
    if status == Status.UNSUPPORTED:
        return None
    if status:
        raise VarchaError(Status(status))
    return AtomicOperator(C.string_at(op.name.data, op.name.len).decode(), op.code,
                          tuple(StackType(t) for t in op.inputs if t),
                          StackType(op.result) if op.result else None,
                          AtomicKind(op.kind), None if op.align == 255 else op.align)


class Instruction:
    def cil_switch_targets(self) -> tuple[int, ...]:
        """Read every switch arm as an absolute destination at this IP."""
        from ._cil import _switch_targets
        return _switch_targets(self)

    def with_cil_switch_targets(self, targets: Iterable[int]) -> Instruction:
        """Replace switch arms, keeping the original source span for relocation."""
        from ._cil import _with_targets
        return _with_targets(self, targets)

    def wasm_depths(self) -> tuple[int, ...]:
        """Effective label depths, including br_table's default or one per catch."""
        from ._wasm import _depths
        return _depths(self)

    def with_wasm_depths(self, depths: Iterable[int]) -> Instruction:
        """Replace label depths. A br_table can resize, with the final depth as default."""
        from ._wasm import _with_depths
        return _with_depths(self, depths)

    def with_wasm_labels(self, scope: Iterable[int], targets: Iterable[int]) -> Instruction:
        """Use active symbolic IDs, function first. Omit a try_table's own label for its catches."""
        from ._wasm import _with_labels
        return _with_labels(self, scope, targets)

    def wasm_remap(self, indices: Mapping[tuple[WasmSpace, int], int]) -> Instruction:
        """Replace selected (space, index) pairs, preserving label depths and field ordinals."""
        from ._wasm import _remap
        return _remap(self, indices)

    def wasm_gc_immediate(self) -> WasmGcImmediate:
        """Return the effective fields of an FB-prefixed Wasm GC operator."""
        from ._wasm import _gc_immediate
        return _gc_immediate(self)

    def wasm_catches(self) -> tuple[WasmCatch, ...]:
        """Return the clauses of this Wasm try_table in wire order."""
        from ._wasm import _catches
        return _catches(self)

    def cil_prefixes(self) -> tuple[CilPrefix, ...]:
        """Inspect grouped prefixes in wire order, or a single standalone prefix."""
        from ._cil import _prefixes
        return _prefixes(self)

    def with_cil_prefixes(self, prefixes: Iterable[CilPrefix]) -> Instruction:
        """Attach or replace grouped prefixes. An empty iterable removes the group."""
        from ._cil import _with_prefixes
        return _with_prefixes(self, prefixes)

    def cil_token_sites(self) -> tuple[CilTokenSite, ...]:
        """Offsets relative to the effective instruction, including grouped prefixes."""
        from ._cil import _sites
        return _sites(self)

    def with_cil_tokens(self, values: Iterable[int]) -> Instruction:
        """Replace references in cil_tokens() order, preserving the original span."""
        from ._cil import _with_tokens
        return _with_tokens(self, values)

    def cil_tokens(self) -> tuple[CilToken, ...]:
        """Validate metadata references and enumerate them in wire order."""
        from . import _vmabi as vm
        from ._cil import CilToken, CilTokenKind
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        count = abi.Size()
        fn = abi.lib().va_cil_tokens
        rc = fn(view, None, 0, count)
        if rc != Status.CAPACITY:
            vm.check(rc)
            return ()
        out = (vm.CilToken * count.value)()
        vm.check(fn(view, out, len(out), count))
        return tuple(CilToken(t.value, CilTokenKind(t.kind)) for t in out)

    def cil_effects(self, callee: CilSignature | None = None, *,
                    owner: CilSignature | None = None, height: int | None = None) -> Effects:
        """Resolve stack counts using supplied call-site, return or leave context."""
        from . import _vmabi as vm
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.Effects()
        vm.check(abi.lib().va_cil_effects(view, callee._raw() if callee is not None else None,
                                         owner._raw() if owner is not None else None,
                                         -1 if height is None else _uint(height, 16), out))
        return Effects._copy(out)

    def evm_value(self) -> int:
        """Return the unsigned stack value of this PUSH, including final zero padding."""
        buffers = abi.Buffers()
        view = self._raw(buffers)
        out = (abi.U8 * 32)()
        status = abi.lib().va_evm_value(view, out)
        if status:
            raise VarchaError(Status(status))
        return int.from_bytes(bytes(out), "big")

    def mips16_effects(self) -> Mips16Access | None:
        """Check effective MIPS16e fields, including incoming slot state and frame transfers."""
        from ._mips import _effects
        return _effects(self)

    def mips_micro_effects(self) -> MipsMicroAccess | None:
        """Expand microMIPS register pairs, lists and memory access widths."""
        from ._mips import MipsMicroAccess, _scalar_effects
        return _scalar_effects(self, MipsMicroAccess)

    def mips_standard_effects(self) -> MipsStandardAccess | None:
        """Expand standard MIPS GPR and memory accesses, including implicit links."""
        from ._mips import MipsStandardAccess, _scalar_effects
        return _scalar_effects(self, MipsStandardAccess)

    def mips16e2_effects(self) -> Mips16e2Detail | None:
        """Return conditional, partial memory, reservation and control details for MIPS16e2."""
        from ._mips import _e2_effects
        return _e2_effects(self)

    def mips_fcsr_effects(self) -> MipsFcsrEffects | None:
        """Return encoded and implicit FCSR fields, or None outside the MIPS FPU."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.MipsFcsr()
        status = abi.lib().va_mips_fcsr_effects(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return MipsFcsrEffects(MipsFcsrField(out.read), MipsFcsrField(out.written),
                               MipsFcsrField(out.conditional), MipsFpException(out.exceptions),
                               MipsFpRounding(out.rounding))

    def mips_fp_effects(self) -> MipsFpEffects | None:
        """Return FPR, GPR, control and condition register masks for an FP instruction."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.MipsFp()
        status = abi.lib().va_mips_fp_effects(view, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return MipsFpEffects(out.fpr_read, out.fpr_written, out.gpr_read, out.gpr_written,
                             out.control_read, out.control_written, out.fcc_read, out.fcc_written)

    def arm_vfp_info(self) -> ArmVfpInfo | None:
        """AArch32 FP and transfer metadata, including a signed byte count on list transfers."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmVfpInfo()
        status = abi.lib().va_arm_vfp_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmVfpInfo(f.feature, bool(f.predicable),
                          f.immediate if f.has_immediate else None, f.writeback if f.has_list else None)

    def arm_neon_info(self) -> ArmNeonInfo | None:
        """AArch32 Advanced SIMD data processing, dispatch keys and undefined D-registers."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmNeonInfo()
        status = abi.lib().va_arm_neon_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        suffix = C.string_at(f.suffix.data, f.suffix.len).decode()
        return ArmNeonInfo(suffix, f.feature, f.a32_code, f.t32_code, bool(f.allows_it),
                           f.undefined_registers, f.immediate if f.has_immediate else None)

    def arm_status_info(self) -> ArmStatusForm | None:
        """Describe MRS/MSR selectors and byte masks in the current execution state."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmStatusForm()
        status = abi.lib().va_arm_status_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmStatusForm._copy(f)

    def arm_structure_info(self) -> ArmStructureInfo | None:
        """Describe VLD1–VLD4 and VST1–VST4 lists, alignment, memory and writeback."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmStructureInfo()
        status = abi.lib().va_arm_structure_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        m = f.form
        form = ArmStructureForm(ArmStructureKind(m.kind), bool(m.load), m.fields, m.element_bits,
                                m.registers, m.stride, m.alignment_bits, ArmStructureUpdate(m.update))
        return ArmStructureInfo(form, f.a32_code, f.t32_code, f.register_mask, f.transfer_bytes)

    def arm_r_barrier(self, el: int, hcr_bsu: int, implemented: bool) -> ArmRBarrier | None:
        """Supply EL (0..2), HCR.BSU (0..3) and optional barrier support on Armv8-R."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.ArmRBarrier()
        rc = abi.lib().va_arm_r_barrier_query(
            source._raw(buffers), _uint(el, 8), _uint(hcr_bsu, 8), _uint(implemented, 8), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmRBarrier(ArmRBarrierKind(out.kind), out.option, bool(out.reserved_option),
                           bool(out.optional), ArmRDomain(out.domain), ArmRAccess(out.access),
                           ArmRScope(out.scope))

    def arm_control32_form(self) -> ArmControl32Form | None:
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.ArmControl32Form()
        rc = abi.lib().va_arm_control32_query(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmControl32Form._copy(out)

    def arm_thumb_mem_info(self) -> ArmThumbMemInfo | None:
        """Inspect one wide Thumb integer load or store, including the paired forms."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.ArmThumbMemInfo()
        rc = abi.lib().va_arm_thumb_mem_query(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        f = out.op
        kind = ArmThumbMemKind(f.kind)
        pair = kind in (ArmThumbMemKind.LDRD, ArmThumbMemKind.STRD)
        op = ArmThumbMemOp(kind, f.rt, ArmThumbMemAddress(f.address), f.base, f.displacement,
                           f.rt2 if pair else None, f.index, f.lsl, f.target)
        return ArmThumbMemInfo(op, out.gpr_read, out.gpr_written,
                               out.writeback if out.updates_base else None,
                               out.bytes, bool(out.load), bool(out.signed_load),
                               ArmThumbMemStack(out.stack), bool(out.negative_zero), bool(out.constrained))

    def arm_prefetch_info(self) -> ArmPrefetchInfo | None:
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.ArmPrefetchInfo()
        rc = abi.lib().va_arm_prefetch_query(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        f = out.op
        op = ArmPrefetchOp(ArmPrefetchHint(f.hint), ArmPrefetchAddress(f.address), f.base,
                           f.index, bool(f.subtract), ArmShift32(f.shift), f.amount,
                           f.displacement, f.target)
        return ArmPrefetchInfo(op, out.gpr_read, bool(out.negative_zero))

    def arm_loop_info(self) -> ArmLoopInfo | None:
        """Return the effective low-overhead loop or Branch Future effects."""
        buffers = abi.Buffers()
        f = abi.ArmLoopInfo()
        status = abi.lib().va_arm_loop_query(self._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmLoopInfo(f.gpr_read, f.gpr_written, f.conditional_gpr_write, ArmLoopCache(f.cache),
                           bool(f.cache_read), bool(f.ltpsize_read),
                           None if f.ltpsize_write == 255 else f.ltpsize_write,
                           bool(f.conditional_ltpsize_write), f.link_bytes, bool(f.set_bti),
                           bool(f.constrained), f.element_bits, bool(f.needs_mve), bool(f.allows_it))

    def arm_mstate_info(self) -> ArmMstateInfo | None:
        """Return Thumb M-profile status and context masks, including disabled forms."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmMstateInfo()
        status = abi.lib().va_arm_mstate_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmMstateInfo(ArmMstateRegister(f.selector) if f.selector else None,
                             f.s_read, f.s_written, f.fpscr_read, f.fpscr_written, f.vpr_read, f.vpr_written,
                             f.gpr_read, f.gpr_written, f.memory_bytes, bool(f.sfpa_read), bool(f.sfpa_written),
                             bool(f.fpdscr_ns_read), bool(f.memory_read), bool(f.memory_written),
                             bool(f.secure_only), bool(f.privileged), bool(f.requires_v81),
                             bool(f.context_dependent), bool(f.inactive_nop), bool(f.constrained))

    def arm_mcp_info(self) -> ArmMcpInfo | None:
        """Generic coprocessor selectors, register masks and unavailable field reasons."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmMcpInfo()
        status = abi.lib().va_arm_mcp_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmMcpInfo(f.coprocessor, ArmMcpKind(f.kind), ArmMcpAddress(f.address),
                          bool(f.second), bool(f.long_transfer), bool(f.writeback),
                          f.gpr_read, f.gpr_written, bool(f.constrained), bool(f.reserved_cp))

    def arm_cde_info(self) -> ArmCdeInfo | None:
        """CDEv1 selectors and masks. Custom result values are implementation-defined."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmCdeInfo()
        status = abi.lib().va_arm_cde_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmCdeInfo(f.coprocessor, ArmCdeBank(f.bank), f.class_id, bool(f.accumulate),
                          f.immediate, f.immediate_bits, f.gpr_read, f.gpr_written, f.s_read,
                          f.s_written, f.mask_before, f.mask_after, bool(f.p0_read), bool(f.constrained))

    def arm_predicate(self) -> ArmPredicateInfo | None:
        """Inspect the current Thumb group state, including validated operand edits."""
        buffers = abi.Buffers()
        f = abi.ArmPredicateInfo()
        status = abi.lib().va_arm_predicate_query(self._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        after = Cursor(f.next.ip, f.next.a, f.next.b, f.next.position)
        return ArmPredicateInfo(after, ArmPredicateKind(f.kind), f.slots_after,
                                None if f.condition == 255 else f.condition,
                                None if f.vector_then == 255 else bool(f.vector_then), bool(f.invert_p0))

    def with_arm_predicate(self, it: int = 0, vpt: int = 0) -> Instruction:
        """Reinterpret this Thumb slot under a new incoming IT or VPT state."""
        buffers = abi.Buffers()
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        origin = replace(self.origin, a=_uint(it), b=_uint(vpt))
        status = abi.lib().va_arm_predicate_with_state(self._raw(buffers), origin.a, origin.b, out)
        if status:
            raise VarchaError(Status(status))
        rebuilt = self._copy(out, self.profile, origin)
        if not self._pristine:
            object.__setattr__(rebuilt, "_pristine", False)
        return rebuilt

    def arm_mve_info(self) -> ArmMveInfo | None:
        """Return MVE register masks and predicate state for a supported instruction."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmMveInfo()
        status = abi.lib().va_arm_mve_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmMveInfo(f.gpr_read, f.gpr_written, f.q_read, f.q_written, bool(f.p0_read), bool(f.p0_written),
                          bool(f.may_set_qc), bool(f.floating_point), f.mask_before, f.mask_after,
                          bool(f.constrained), f.element_bits)

    def arm_transfer_info(self) -> ArmTransferInfo | None:
        """Return AArch32 LDM, STM, PUSH, POP, RFE or SRS transfer details."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.ArmTransferInfo()
        status = abi.lib().va_arm_transfer_query(view, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmTransferInfo(
            ArmTransferAddress(out.addressing), out.base,
            None if out.banked_sp == 255 else out.banked_sp, bool(out.load),
            out.gpr_read, out.gpr_written, out.user_read, out.user_written, out.unknown_store,
            bool(out.reads_spsr), bool(out.restores_cpsr), out.bytes, out.first_offset, out.writeback)

    def arm_table_target(self, entry: int) -> int | None:
        """Compute a TBB/TBH target from a supplied entry without reading target memory."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.U32()
        status = abi.lib().va_arm_table_target(view, _uint(entry, 16), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return out.value

    def power_vle_context(self) -> PowerVleContext | None:
        """Return the implicit group of a VLE volatile transfer, or None for other forms."""
        from ._power import vle_context
        return vle_context(self)

    def power_system_info(self) -> PowerSystemInfo | None:
        """Return architectural access requirements for Power system forms."""
        from ._power_system import system_info
        return system_info(self)

    def power_branch_info(self) -> PowerBranchInfo | None:
        """Return branch source, predicates, prediction and link metadata, including BCTAR."""
        from ._power import branch_info
        return branch_info(self)

    def power_extended_info(self) -> PowerExtendedInfo | None:
        """Return decimal, binary quad or Book I control details where available."""
        from ._power import extended_info
        return extended_info(self)

    def power_alu_info(self) -> PowerAluInfo | None:
        """Return fixed-point XER and result masks, or None outside the ALU catalog."""
        from ._power import alu_info
        return alu_info(self)

    def power_atomic_info(self) -> PowerAtomicInfo | None:
        """Defined Power LAT/STAT semantics, or None for reserved FC or other forms."""
        from ._power import atomic_info
        return atomic_info(self)

    def power_mma_info(self) -> PowerMmaInfo | None:
        """POWER10 accumulator, mask and VSR dependencies for moves and outer products."""
        from ._power import mma_info
        return mma_info(self)

    def power_integer_effects(self) -> PowerIntegerEffects | None:
        """Return GPR masks including implicit ranges and register pairs."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.PowerInteger()
        status = abi.lib().va_power_integer_effects(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return PowerIntegerEffects(out.gpr_read, out.gpr_written, out.gpr_undefined,
                                   bool(out.byte_count_from_xer))

    def power_vector_effects(self) -> PowerVectorEffects | None:
        """Return the aliased register and status masks of a Power vector operation."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        value = source._raw(buffers)
        out = abi.PowerVector()
        status = abi.lib().va_power_vector_effects(C.byref(value), C.byref(out))
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return PowerVectorEffects(out.gpr_read, out.gpr_written, out.vsr_read, out.vsr_written,
                                  out.vscr_read, out.vscr_written, out.fpscr_read, out.fpscr_written,
                                  out.fpscr_undefined)

    def power_fp_effects(self) -> PowerFpEffects | None:
        """Potential GPR, FPR and FPSCR accesses on a scalar Power FP operation."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        value = source._raw(buffers)
        out = abi.PowerFp()
        status = abi.lib().va_power_fp_effects(C.byref(value), C.byref(out))
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return PowerFpEffects(out.gpr_read, out.gpr_written, out.fpr_read, out.fpr_written,
                              out.fpscr_read, out.fpscr_written, out.fpscr_undefined)

    def normalized(self, ip: int | None = None) -> Instruction:
        """Recompute all metadata from the edited encoding at its new location."""
        origin = self.origin if ip is None else replace(self.origin, ip=ip)
        wire = self.encode(origin.ip)
        i, _ = step(self.profile, wire, origin)
        if i is None:
            raise VarchaError(Status.INVALID)
        if self.profile.target == Target.LUA and i.len != len(wire):
            # A bare Lua 5.1 stream cannot infer a CLOSURE's capture count.
            # The encoder just validated these bindings as one complete
            # operand. Preserve the same grouping as the chunk reader.
            if self.profile.mode != 51 or i.code != (51 << 8 | 36) or i.len != 4:
                raise VarchaError(Status.CONTEXT)
            effects = replace(i.effects, reads=i.effects.reads | 4) if i.effects else None
            i = replace(i, operands=(*i.operands, Operand.raw(wire[4:])),
                        bytes=wire, advance=len(wire), effects=effects)
            object.__setattr__(i, "_pristine", True)
        return i

    def _format_source(self) -> Instruction:
        if self._pristine:
            return self
        # A detached MIPS16e slot can mean a different PC-relative address.
        # Let the native checker compare effective fields to the incoming state.
        if self.profile.target == Target.MIPS and self.profile.options & 4:
            return replace(self, bytes=b"") if self.bytes else self
        # A declared jump PUSH keeps its source bytes for relocation. Decoding
        # them again would erase the symbolic target and automatic width.
        if self.profile.target == Target.EVM and self.modifiers:
            return self
        # A constructed branch may still need layout before it can encode.
        symbolic = self.profile.target in (Target.X86, Target.EVM, Target.CIL, Target.CPYTHON,
                                           Target.WASM, Target.LUA) and not self.bytes
        return self if symbolic else self.normalized()
