"""Value objects and stream API over the shared Varcha engine."""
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

Buffer = bytes | bytearray | memoryview


class Status(IntEnum):
    OK = 0
    MORE = 1
    TRUNCATED = 2
    INVALID = 3
    UNSUPPORTED = 4
    PROFILE = 5
    OPERAND = 6
    RANGE = 7
    CAPACITY = 8
    SCRATCH = 9
    CONTEXT = 10
    UNBOUND = 11
    OVERLAP = 12
    ALIGNMENT = 13
    OVERFLOW = 14
    ARGUMENT = 15
    END = 16


class Target(IntEnum):
    X86 = 1
    ARM = 2
    MIPS = 3
    POWER = 4
    EVM = 5
    LUA = 6
    CPYTHON = 7
    WASM = 8
    CIL = 9


class X87StackEffect(IntEnum):
    UNCHANGED = 0
    PUSH = 1
    CONDITIONAL_PUSH = 2
    POP = 3
    POP_TWICE = 4
    INCREMENT_TOP = 5
    DECREMENT_TOP = 6
    RESET = 7
    RESTORE = 8


class X86CPU(IntEnum):
    ARCHITECTURAL = 0
    INTEL_13900P = 1
    RYZEN_7700X = 2
    INTEL_13900E = 3
    RYZEN_3900X = 4
    XEON_SILVER_4110 = 5
    INTEL_9600KF_HYPERVISOR = 6


class X86Access(IntEnum):
    READ = 1
    WRITE = 2
    READ_WRITE = 3
    CONDITIONAL_READ = 4
    CONDITIONAL_WRITE = 5
    READ_CONDITIONAL_WRITE = 6
    CONDITIONAL_READ_WRITE = 7
    ADDRESS = 8


class X86Role(IntEnum):
    OPERAND = 0
    ADDRESS_BASE = 1
    ADDRESS_INDEX = 2
    SEGMENT = 3
    MASK = 4
    IMPLICIT = 5
    STACK = 6
    STRING = 7


class X86Unknown(IntFlag):
    REGISTERS = 1
    MEMORY = 2
    STACK = 4
    CONDITION = 8
    WIDTH = 16
    INVALID_USAGE = 32


@dataclass(frozen=True)
class X86Use:
    location: Operand
    access: X86Access
    role: X86Role
    slot: int | None
    zero_extends_to: int | None
    segment: int | None
    address_bits: int
    vsib_bits: int


@dataclass(frozen=True)
class X86Usage:
    effects: Effects
    uses: tuple[X86Use, ...]
    stack_delta: int | None
    unknown: X86Unknown


class X86Lock(IntEnum):
    ABSENT = 0
    ALLOWED = 1
    FORBIDDEN = 2


class X86Hint(IntEnum):
    DEFINED = 1
    RESERVED = 2
    INVALID_OPERAND = 3
    INACTIVE = 4


class X86Hle(IntEnum):
    XACQUIRE = 1
    XRELEASE = 2


class X86StringOp(IntEnum):
    INS = 0
    OUTS = 1
    MOVS = 2
    CMPS = 3
    STOS = 4
    LODS = 5
    SCAS = 6


class X86Repeat(IntEnum):
    ONCE = 0
    REP = 1
    REPE = 2
    REPNE = 3
    UNSPECIFIED_F2 = 4


class X86PadLockModel(IntEnum):
    UNION = 0
    VIA = 1
    ZHAOXIN = 2

    def features(self, edx: int) -> tuple[int, int]:
        """Return present and enabled extension masks from CPUID.C0000001H:EDX."""
        present, enabled = abi.U64(), abi.U64()
        status = abi.lib().va_x86_padlock_features(self, _uint(edx, 32), present, enabled)
        if status:
            raise VarchaError(Status(status))
        return present.value, enabled.value


class X86PadLockOp(IntEnum):
    MONTMUL = 0
    XSHA1 = 1
    XSHA256 = 2
    XSHA384 = 3
    XSHA512 = 4
    SM3 = 5
    MONTMUL2 = 6
    XMODEXP = 7
    XSTORE = 8
    XCRYPTECB = 9
    XCRYPTCBC = 10
    XCRYPTCTR = 11
    XCRYPTCFB = 12
    XCRYPTOFB = 13
    SM4 = 14
    XRNG2 = 15
    SM2 = 16


@dataclass(frozen=True, slots=True)
class X86PadLockAccess:
    """Bit n names GPR family n. Memory masks name the ES-relative pointers."""
    gpr_read: int
    gpr_written: int
    memory_read: int
    memory_written: int


@dataclass(frozen=True, slots=True)
class X86PadLockInfo:
    operation: X86PadLockOp
    extension: int
    repeat: X86Repeat
    address_bits: int
    access: X86PadLockAccess | None


@dataclass(frozen=True, slots=True)
class X86D3NowInfo:
    extension: int
    selector: int


@dataclass(frozen=True, slots=True)
class X86Legacy38Implicit:
    """Bit n names XMMn. Writes include conditional updates and clobbers."""
    reads_eax: bool
    xmm_reads: int
    xmm_writes: int


@dataclass(frozen=True, slots=True)
class PowerIntegerEffects:
    """Bit n names GPR n. Dynamic string counts give a union of possible accesses."""
    gpr_read: int
    gpr_written: int
    gpr_undefined: int
    byte_count_from_xer: bool


@dataclass(frozen=True, slots=True)
class X86StringInfo:
    """Implicit register IDs, segment prefix byte and normal iteration bounds."""
    operation: X86StringOp
    repeat: X86Repeat
    element_bits: int
    address_bits: int
    source_index: int | None
    destination_index: int | None
    counter: int | None
    source_segment: int | None
    step: int
    iterations: tuple[int, int] | None


class X86VmxState(IntEnum):
    UNKNOWN = 0
    OUTSIDE = 1
    ROOT = 2
    NON_ROOT = 3
    ROOT_COMPATIBILITY = 4


class X86Fault(IntEnum):
    INVALID_OPCODE = 6
    GENERAL_PROTECTION = 13


@dataclass(frozen=True, slots=True)
class X86Diagnostics:
    lock: X86Lock
    hint: X86Hint | None
    hle: X86Hle | None
    requires_ring0: bool
    fault: X86Fault | None
    invalid_operand: bool
    invalid_mode: bool


@dataclass(frozen=True, slots=True)
class X86Observation:
    """CPU-specific rules for otherwise undefined flags. All masks use RFLAGS positions."""
    set: int
    cleared: int
    from_prior: int
    from_product: int
    width: int
    guard_mask: int
    source: str
    from_result: int = 0
    overflow_operand_mask: int = 0
    overflow_carry: bool = False
    overflow_invert: bool = False


@dataclass(frozen=True, slots=True)
class X86Detail:
    read: int
    written: int
    cleared: int
    set: int
    undefined_flags: int
    may_preserve: int
    definitely_overwritten: int
    observed_set: int
    observed_clear: int
    guard_mask: int
    prefix_len: int
    opcode: tuple[int, int]
    modrm: int | None
    sib: int | None
    displacement: tuple[int, int] | None
    immediate: tuple[int, int] | None
    immediate2: tuple[int, int] | None
    source: str | None


class Kind(IntEnum):
    NONE = 0
    REG = 1
    IMM = 2
    SIGNED = 3
    TARGET = 4
    MEM = 5
    BYTES = 6
    INDEX = 7
    DEPTH = 8


class Flow(IntEnum):
    NEXT = 0
    BRANCH = 1
    CONDITIONAL = 2
    CALL = 3
    RETURN = 4
    INDIRECT = 5
    TRAP = 6
    STOP = 7


class Syntax(IntEnum):
    DEFAULT = 0
    INTEL = 1
    GAS = 2
    NASM = 3
    MASM = 4
    FAST = 5


class Radix(IntEnum):
    NATIVE = 0
    DECIMAL = 1
    HEX = 2


class TokenRole(IntEnum):
    SPACE = 0
    PUNCTUATION = 1
    MNEMONIC = 2
    PREFIX = 3
    REGISTER = 4
    IMMEDIATE = 5
    DISPLACEMENT = 6
    SCALE = 7
    ADDRESS = 8
    SYMBOL = 9
    INDEX = 10
    DEPTH = 11
    DECORATOR = 12
    KEYWORD = 13
    BYTES = 14
    OPERATOR = 15


@dataclass(frozen=True, slots=True)
class Token:
    """A UTF-8 byte offset and original operand index, independent of display order."""
    role: TokenRole
    text: str
    offset: int
    operand: int | None


@dataclass(frozen=True, slots=True)
class Formatted:
    text: str
    tokens: tuple[Token, ...]


@dataclass(frozen=True, slots=True)
class Symbol:
    name: str
    addend: int = 0


class VarchaError(ValueError):
    def __init__(self, status: Status, *, offset: int | None = None,
                 statement: int | None = None, needed: int = 0) -> None:
        self.status = Status(status)
        self.offset = offset
        self.statement = statement
        self.needed = needed
        self.partial: tuple[Instruction | Summary, ...] = ()
        detail = self.status.name.lower().replace("_", " ")
        if offset is not None:
            detail += f" at byte {offset}"
        if statement is not None:
            detail += f" at statement {statement}"
        if needed:
            detail += f" (needed {needed})"
        super().__init__(detail)


class NeedMore(VarchaError):
    """Retry with additional input. The cursor stays at the incomplete instruction."""


def abi_version() -> int:
    return abi.lib().va_version()


def instruction_size() -> int:
    return abi.lib().va_instruction_size()


def _uint(n: int, bits: int = 64) -> int:
    n = index(n)
    if not 0 <= n < 1 << bits:
        raise OverflowError(f"{n} does not fit u{bits}")
    return n


def _signed(n: int) -> int:
    n = index(n)
    if not -(1 << 63) <= n < 1 << 63:
        raise OverflowError(f"{n} does not fit i64")
    return n


def _freeze(data: Buffer) -> bytes:
    return data if type(data) is bytes else memoryview(data).tobytes()


@dataclass(frozen=True, slots=True)
class Profile:
    target: Target
    mode: int
    options: int = 0
    extensions: int = 0
    extensions_hi: int = 0
    extensions_2: int = 0

    @classmethod
    def _from_abi(cls, p: abi.Profile) -> Profile:
        return cls(Target(p.target), p.mode, p.options, p.extensions, p.extensions_hi, p.extensions_2)

    @classmethod
    def default(cls, target: Target) -> Profile:
        p = abi.Profile()
        status = abi.lib().va_default(Target(target), C.byref(p))
        if status:
            raise VarchaError(Status(status))
        return cls._from_abi(p)

    @classmethod
    def named(cls, target: Target, name: str) -> Profile:
        """Select a built-in configuration by its target-local name."""
        try:
            return presets(target)[name]
        except KeyError:
            raise VarchaError(Status.PROFILE) from None

    def _raw(self) -> abi.Profile:
        return abi.Profile(Target(self.target), 0, _uint(self.mode, 32), _uint(self.options),
                           _uint(self.extensions), _uint(self.extensions_hi), _uint(self.extensions_2))


@dataclass(frozen=True, slots=True)
class X86Processor:
    """Named feature baseline with independent flag evidence."""
    name: str
    vendor: str
    profile: Profile
    flags: X86CPU
    archive: str | None


def x86_processors(mode: int = 64) -> dict[str, X86Processor]:
    """Discover model baselines for 16, 32 or 64 bits, including mode-dependent features."""
    mode = _uint(mode, 32)

    def text(field):
        return C.string_at(field.data, field.len).decode()

    entries = {}
    value = abi.X86Processor()
    while True:
        rc = abi.lib().va_x86_processor_at_mode(len(entries), mode, value)
        if rc == Status.END:
            return entries
        if rc != Status.OK:
            raise VarchaError(Status(rc))
        p = value.profile
        name = text(value.name)
        entries[name] = X86Processor(name, text(value.vendor),
                                     Profile._from_abi(p),
                                     X86CPU(value.flags), text(value.archive) or None)


def presets(target: Target) -> dict[str, Profile]:
    """Return a fresh mapping of names to built-in profiles."""
    entries = {}
    name = abi.Name()
    value = abi.Profile()
    while True:
        rc = abi.lib().va_preset_at(Target(target), len(entries), C.byref(name), C.byref(value))
        if rc == Status.END:
            return entries
        if rc != Status.OK:
            raise VarchaError(Status(rc))
        entries[C.string_at(name.data, name.len).decode()] = Profile._from_abi(value)


def profile_options(target: Target) -> dict[str, int]:
    """Return target-specific option bits. Legal combinations depend on the mode."""
    return _bits(target, abi.lib().va_option_at, abi.U64())


def profile_extensions(target: Target) -> dict[str, int]:
    """Return additional features stored in Profile.extensions."""
    return _bits(target, abi.lib().va_extension_at, abi.U64())


def profile_extensions_hi(target: Target) -> dict[str, int]:
    """Return additional features stored in Profile.extensions_hi."""
    return _bits(target, abi.lib().va_extension_hi_at, abi.U64())


def profile_extensions_2(target: Target) -> dict[str, int]:
    """Return additional features stored in Profile.extensions_2."""
    return _bits(target, abi.lib().va_extension_2_at, abi.U64())


def _bits(target, query, bit):
    entries = {}
    name = abi.Name()
    while True:
        rc = query(Target(target), len(entries), C.byref(name), C.byref(bit))
        if rc == Status.END:
            return entries
        if rc != Status.OK:
            raise VarchaError(Status(rc))
        entries[C.string_at(name.data, name.len).decode()] = bit.value


def _profile(profile: Target | Profile) -> Profile:
    return profile if isinstance(profile, Profile) else Profile.default(profile)


@dataclass(frozen=True, slots=True)
class Cursor:
    ip: int = 0
    a: int = 0
    b: int = 0
    position: int = 0

    def _raw(self) -> abi.Cursor:
        return abi.Cursor(_uint(self.ip), _uint(self.a), _uint(self.b),
                          _uint(self.position, C.sizeof(abi.Size) * 8))


@dataclass(frozen=True, slots=True)
class Effects:
    read: int
    written: int
    cleared: int
    set: int
    undefined_flags: int
    pop: int | None
    push: int | None
    reads: int
    writes: int

    @classmethod
    def _copy(cls, f: abi.Effects) -> Effects:
        return cls(f.read, f.written, f.cleared, f.set, f.undefined_flags,
                   f.pop if f.pop >= 0 else None, f.push if f.push >= 0 else None,
                   f.reads, f.writes)


@dataclass(frozen=True, slots=True)
class X86Conditional:
    condition: int
    default_flags: int
    taken: bool
    effects: Effects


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
class ArmVectorEffects:
    """V registers on A64. Each AArch32 Q operand occupies a pair of D-register bits."""
    vector_read: int
    vector_written: int
    gpr_read: int
    gpr_written: int


@dataclass(frozen=True, slots=True)
class ArmBranch64Form:
    """A64 branch descriptor. compare_bits is set for CMPBR comparisons."""
    name: str
    code: int
    feature: int
    uses_condition: bool
    compare_bits: int | None

    def make(self, profile: Profile, *args: Operand, condition: int | None = None,
             ip: int = 0) -> Instruction:
        """Supply absolute target addresses and a condition only for B.cond and BC.cond."""
        return _arm64_conditional(abi.lib().va_arm_branch64_make, profile, self.code, args,
                                  condition, ip)


def arm_branch64_forms() -> dict[int, ArmBranch64Form]:
    """Base, HBC and CMPBR branches keyed by stable form ID."""
    entries = {}
    out = abi.ArmBranch64Form()
    at = 0
    while True:
        rc = abi.lib().va_arm_branch64_at(at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(out.name.data, out.name.len).decode()
        entries[out.code] = ArmBranch64Form(name, out.code, out.feature, bool(out.uses_condition),
                                             out.compare_bits or None)
        at += 1


def arm_compare_branch(profile: Profile, name: str, lhs: int, rhs: Operand, target: int,
                       *, ip: int = 0) -> Instruction:
    """Assemble CMPBR with a register ID on the left and a register or immediate on the right."""
    data = name.encode("utf-8")
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_compare_branch(profile._raw(), _uint(ip), key, _uint(lhs, 16),
                                          rhs._raw(buffers), _uint(target), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


@dataclass(frozen=True, slots=True)
class ArmPAuthForm:
    """One dedicated A64 pointer authentication encoding."""
    name: str
    code: int
    feature: int
    arity: int
    is_load: bool
    writeback: bool
    has_label: bool

    @classmethod
    def _copy(cls, f: abi.ArmPAuthForm) -> ArmPAuthForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        return cls(name, f.code, f.feature, f.arity, bool(f.is_load),
                   bool(f.writeback), bool(f.has_label))

    def make(self, profile: Profile, *args: Operand, ip: int = 0) -> Instruction:
        """Supply modifiers as registers or absolute target operands according to the form."""
        return arm_pauth_make(profile, self.code, *args, ip=ip)

    def example(self) -> Instruction:
        """An editable example with its feature selected and an explicit origin."""
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_arm_pauth_example(_uint(self.code, 32), out)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(out, Profile._from_abi(out.profile), Cursor(out.origin.ip))


@dataclass(frozen=True, slots=True)
class ArmPAuthInfo:
    """Physical register access. Bit 31 represents SP. XZR contributes no bit."""
    feature: int
    gpr_read: int
    gpr_written: int
    gpr_read_if_pacm: int
    read_bytes: int
    pc_read: bool
    pc_read_if_pacm: bool
    pacm_written: bool
    exception_return: bool
    inactive_hint: bool


def arm_pauth_forms() -> dict[int, ArmPAuthForm]:
    """Dedicated encodings keyed by form ID. HINT aliases use arm_pauth_hints()."""
    out = abi.ArmPAuthForm()
    forms = {}
    at = 0
    while True:
        rc = abi.lib().va_arm_pauth_at(at, out)
        if rc == Status.END:
            return forms
        if rc:
            raise VarchaError(Status(rc))
        forms[out.code] = ArmPAuthForm._copy(out)
        at += 1


def arm_pauth_from_code(code: int) -> ArmPAuthForm:
    """Resolve a fixed form ID without interpreting any operand bits."""
    out = abi.ArmPAuthForm()
    rc = abi.lib().va_arm_pauth_from_code(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmPAuthForm._copy(out)


def arm_pauth_named(name: str, *, writeback: bool = False) -> ArmPAuthForm:
    """Look up a dedicated form by spelling. The two loads support writeback."""
    data = name.encode("utf-8")
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = abi.ArmPAuthForm()
    rc = abi.lib().va_arm_pauth_named(key, _uint(writeback, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmPAuthForm._copy(out)


def arm_pauth_hints() -> dict[str, int]:
    """Assigned HINT spellings and the selectors accepted by arm_hint_make."""
    out = abi.ArmPAuthHint()
    hints = {}
    at = 0
    while True:
        rc = abi.lib().va_arm_pauth_hint_at(at, out)
        if rc == Status.END:
            return hints
        if rc:
            raise VarchaError(Status(rc))
        hints[C.string_at(out.name.data, out.name.len).decode()] = out.selector
        at += 1


def arm_pauth_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Construct an A64 pointer authentication form from its exact code and operands."""
    return _arm64_make(abi.lib().va_arm_pauth_make, profile, code, args, ip)


@dataclass(frozen=True)
class ArmIntegerForm:
    name: str
    code: int
    feature: int
    conditional: bool

    def make(self, profile: Profile, *args: Operand, condition: int | None = None,
             ip: int = 0) -> Instruction:
        """Assemble this A64 form. Conditions are required exactly for select and compare."""
        return _arm64_conditional(abi.lib().va_arm_integer_make, profile, self.code, args,
                                  condition, ip)


def _arm64_conditional(build, profile: Profile, code: int, args: tuple[Operand, ...],
                       condition: int | None, ip: int) -> Instruction:
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    cond = -1 if condition is None else _uint(condition, 8)
    rc = build(profile._raw(), _uint(ip), _uint(code, 32), cond, operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


def arm_hint_make(profile: Profile, selector: int, *, ip: int = 0) -> Instruction:
    """Create one of the 128 A64 architectural hint encodings."""
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_hint_make(profile._raw(), _uint(ip), _uint(selector, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


def arm_integer_forms() -> dict[int, ArmIntegerForm]:
    """Integer forms available for typed construction, keyed by wire form ID."""
    entries = {}
    out = abi.ArmIntegerForm()
    at = 0
    while True:
        rc = abi.lib().va_arm_integer_at(at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(out.name.data, out.name.len).decode()
        entries[out.code] = ArmIntegerForm(name, out.code, out.feature, bool(out.conditional))
        at += 1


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


@dataclass(frozen=True, slots=True)
class ArmLoadInfo:
    """GPR families 0..30, SP in bit 31. Pairs count both elements."""
    gpr_read: int
    gpr_written: int
    read_bytes: int
    written_bytes: int
    prefetch: bool
    constrained: bool = False


def arm_load_examples() -> dict[int, Instruction]:
    """Editable examples of the A64 integer transfer forms, by code."""
    return _arm64_examples(abi.lib().va_arm_load_at)


class ArmSystemArguments(IntEnum):
    OMITTED = 0
    SOURCE = 1
    DESTINATION = 2
    PAIR = 3


@dataclass(frozen=True, slots=True)
class ArmSystemOp:
    """A64 system alias. The selector key is distinct from the instruction's base code."""
    name: str
    option: str
    code: int
    arguments: ArmSystemArguments
    nxs: bool

    @staticmethod
    def _copy(raw: abi.ArmSystemOp) -> ArmSystemOp:
        name = C.string_at(raw.name.data, raw.name.len).decode("ascii")
        option = C.string_at(raw.option.data, raw.option.len).decode("ascii") if raw.option.len else ""
        return ArmSystemOp(name, option, raw.code, ArmSystemArguments(raw.arguments), bool(raw.nxs))

    @property
    def keyword(self) -> str:
        return self.option + ("nxs" if self.nxs else "")

    def make(self, profile: Profile, rt: int, *, ip: int = 0) -> Instruction:
        """Use architectural X numbers 0..31, or 31 for omitted registers."""
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_arm_system_op_make(profile._raw(), _uint(ip), _uint(self.code, 32),
                                             _uint(rt, 8), out)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(out, profile, Cursor(ip))


def arm_system_operations() -> dict[int, ArmSystemOp]:
    """Enumerate named SYS, SYSL and SYSP operations by selector key."""
    read = abi.lib().va_arm_system_op_at
    forms = {}
    raw = abi.ArmSystemOp()
    while True:
        rc = read(len(forms), raw)
        if rc == Status.END:
            return forms
        if rc:
            raise VarchaError(Status(rc))
        if raw.code in forms:
            raise ValueError("duplicate A64 system operation")
        forms[raw.code] = ArmSystemOp._copy(raw)


def arm_system64_examples() -> dict[int, Instruction]:
    """A64 system operations, including required feature bits on each example profile."""
    return _arm64_examples(abi.lib().va_arm_system64_at)


def _arm64_examples(read) -> dict[int, Instruction]:
    return _instruction_examples(read)


def _instruction_examples(read) -> dict[int, Instruction]:
    entries = {}
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    at = 0
    while True:
        rc = read(at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        entries[out.code] = Instruction._copy(out, Profile._from_abi(out.profile), Cursor(0))
        at += 1


def arm_system64_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Build an A64 system operation. SYSP uses Operand.index((CRn << 4) | CRm)."""
    return _arm64_make(abi.lib().va_arm_system64_make, profile, code, args, ip)


def arm_load_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Assemble a single, paired or literal transfer with an explicit memory operand."""
    return _arm64_make(abi.lib().va_arm_load_make, profile, code, args, ip)


def _arm64_make(build, profile: Profile, code: int, args: tuple[Operand, ...], ip: int) -> Instruction:
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = build(profile._raw(), _uint(ip), _uint(code, 32), operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


ARM_MTE_SBZ = 1 << 43


class ArmMteOperation(IntEnum):
    ADDG = 1
    SUBG = 2
    SUBP = 3
    SUBPS = 4
    IRG = 5
    GMI = 6
    LDG = 7
    STG = 8
    STZG = 9
    ST2G = 10
    STZ2G = 11
    STGP = 12
    LDGM = 13
    STGM = 14
    STZGM = 15


class ArmMteAddress(IntEnum):
    NO_OFFSET = 0
    POST_INDEX = 1
    OFFSET = 2
    PRE_INDEX = 3


class ArmMteTags(IntEnum):
    NONE = 0
    LOAD = 1
    STORE = 2
    STORE_ADDRESS = 3
    LOAD_PACKED = 4
    STORE_PACKED = 5
    STORE_LOW_NIBBLE = 6


class ArmMteBlock(IntEnum):
    NONE = 0
    ONE = 1
    TWO = 2
    GMID = 3
    DCZID = 4


class ArmMteDataWrite(IntEnum):
    NONE = 0
    ZERO = 1
    PAIR = 2


@dataclass(frozen=True, slots=True)
class ArmMteForm:
    """A standalone A64 memory tagging form and its minimum feature bit."""
    name: str
    feature: int
    code: int
    operation: ArmMteOperation
    address: ArmMteAddress

    @classmethod
    def _copy(cls, raw: abi.ArmMteForm) -> ArmMteForm:
        return cls(C.string_at(raw.name.data, raw.name.len).decode(), raw.feature, raw.code,
                   ArmMteOperation(raw.operation), ArmMteAddress(raw.address))

    def memory(self, base: int, displacement: int = 0) -> Operand:
        return arm_mte_memory(self.code, base, displacement)

    def make(self, profile: Profile, *args: Operand, ip: int = 0) -> Instruction:
        return arm_mte_make(profile, self.code, *args, ip=ip)


@dataclass(frozen=True, slots=True)
class ArmMteInfo:
    """SP uses bit 31. None denotes a runtime block size. Data counts exclude tags."""
    form: ArmMteForm
    gpr_read: int
    gpr_written: int
    tags: ArmMteTags
    block: ArmMteBlock
    data_write: ArmMteDataWrite
    reads_exclude: bool
    privileged: bool
    constrained: bool
    granules: int | None
    written_bytes: int | None


def arm_mte_examples() -> dict[int, Instruction]:
    """Editable templates by form key, each with its minimum option enabled."""
    return _arm64_examples(abi.lib().va_arm_mte_at)


def arm_mte_select(operation: ArmMteOperation,
                   address: ArmMteAddress = ArmMteAddress.NO_OFFSET) -> ArmMteForm:
    """Choose OFFSET for LDG. Only single, double and pair stores take all three modes."""
    out = abi.ArmMteForm()
    rc = abi.lib().va_arm_mte_select(_uint(operation, 8), _uint(address, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmMteForm._copy(out)


def arm_mte_from_code(code: int) -> ArmMteForm:
    out = abi.ArmMteForm()
    rc = abi.lib().va_arm_mte_from_code(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmMteForm._copy(out)


def arm_mte_memory(code: int, base: int, displacement: int = 0) -> Operand:
    """Use register IDs 32..62 or 64 for SP. Displacements are signed bytes."""
    out = abi.Operand()
    rc = abi.lib().va_arm_mte_memory(_uint(code, 32), _uint(base, 16), _signed(displacement), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_mte_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Build explicit operands. IRG defaults its last operand to XZR."""
    return _arm64_make(abi.lib().va_arm_mte_make, profile, code, args, ip)


class ArmSmeState(IntFlag):
    SM = 1
    ZA = 2


class ArmSmeOrientation(IntEnum):
    NONE = 0
    HORIZONTAL = 1
    VERTICAL = 2


class ArmSmeRegister(IntEnum):
    ZA = 688
    ZT0 = 689


class ArmSmeOp(IntEnum):
    SMSTART = 0xD503417F
    SMSTOP = 0xD503407F
    ZERO = 0xC0080000
    ZERO_ZT0 = 0xC0480001
    ADDSVL = 0x04205800
    ADDSPL = 0x04605800
    RDSVL = 0x04BF5800


@dataclass(frozen=True)
class ArmSmeChange:
    state: ArmSmeState
    reset_sve: bool
    zero_za: bool
    invalidate_za: bool


@dataclass(frozen=True)
class ArmSmeInfo:
    """ZA masks use the sixteen Q tiles. Check feature and extensions in separate
    profile words. Compare the runtime streaming length with minimum_svl in bits."""
    feature: int
    vector_read: int
    vector_written: int
    gpr_read: int
    gpr_written: int
    predicate_read: int
    predicate_written: int
    za_read: int
    za_written: int
    zt0_read: bool
    zt0_written: bool
    element_bits: tuple[int, ...]
    registers: tuple[int, ...]
    stride: tuple[int, ...]
    state_required: ArmSmeState
    state_written: ArmSmeState
    state_value: ArmSmeState
    orientation: ArmSmeOrientation
    za_bits: int
    za_slices: int
    vgx: int
    memory_bits: int
    memory_vectors: int
    scaled: bool
    non_temporal: bool
    transfer_bytes: int | None
    byte_offset: int | None
    extensions: int = 0
    minimum_svl: int = 128


class ArmSmeOuterLayout(IntEnum):
    PREDICATED = 0
    QUARTER = 1
    SPARSE = 2


@dataclass(frozen=True, slots=True)
class ArmSmeOuterArgs:
    """Register numbers. Groups take the first Z number. Leave unused control fields zero."""
    layout: ArmSmeOuterLayout
    za: int
    zn: int
    zm: int
    pn: int = 0
    pm: int = 0
    zk: int = 0
    index: int = 0

    @classmethod
    def predicated(cls, za: int, zn: int, zm: int, pn: int, pm: int) -> ArmSmeOuterArgs:
        return cls(ArmSmeOuterLayout.PREDICATED, za, zn, zm, pn=pn, pm=pm)

    @classmethod
    def quarter(cls, za: int, zn: int, zm: int) -> ArmSmeOuterArgs:
        return cls(ArmSmeOuterLayout.QUARTER, za, zn, zm)

    @classmethod
    def sparse(cls, za: int, zn: int, zm: int, zk: int, index: int) -> ArmSmeOuterArgs:
        return cls(ArmSmeOuterLayout.SPARSE, za, zn, zm, zk=zk, index=index)

    def _raw(self) -> abi.ArmSmeOuterArgs:
        return abi.ArmSmeOuterArgs(*(_uint(v, 8) for v in (
            self.layout, self.za, self.zn, self.zm, self.pn, self.pm, self.zk, self.index)))


@dataclass(frozen=True, slots=True)
class ArmSmeOuterForm:
    """One fixed ZA outer-product encoding, independent of profile availability."""
    name: str
    code: int
    feature: int
    extensions: int
    layout: ArmSmeOuterLayout
    tile_bits: int
    source_bits: int
    left_count: int
    right_count: int

    @classmethod
    def _copy(cls, f: abi.ArmSmeOuterForm) -> ArmSmeOuterForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        return cls(name, f.code, f.feature, f.extensions, ArmSmeOuterLayout(f.layout),
                   f.tile_bits, f.source_bits, f.left_count, f.right_count)

    def make(self, profile: Profile, args: ArmSmeOuterArgs, *, ip: int = 0) -> Instruction:
        if arm_sme_outer_from_code(self.code) != self:
            raise VarchaError(Status.OPERAND)
        return arm_sme_outer_make(profile, self.code, args, ip=ip)


def arm_sme_outer_forms() -> dict[int, ArmSmeOuterForm]:
    """Predicated, quarter-tile and sparse outer products keyed by form ID."""
    out = abi.ArmSmeOuterForm()
    forms = {}
    at = 0
    while True:
        rc = abi.lib().va_arm_sme_outer_at(at, out)
        if rc == Status.END:
            return forms
        if rc:
            raise VarchaError(Status(rc))
        forms[out.code] = ArmSmeOuterForm._copy(out)
        at += 1


def arm_sme_outer_from_code(code: int) -> ArmSmeOuterForm:
    """Resolve a fixed outer-product ID with all variable operand fields clear."""
    out = abi.ArmSmeOuterForm()
    rc = abi.lib().va_arm_sme_outer_from_code(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmSmeOuterForm._copy(out)


def arm_sme_outer_make(profile: Profile, code: int, args: ArmSmeOuterArgs, *,
                       ip: int = 0) -> Instruction:
    """Check the selected form, profile, group starts, tile and controls."""
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_sme_outer_make(profile._raw(), _uint(ip), _uint(code, 32),
                                         args._raw(), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


def arm_sme_tile(index: int) -> Operand:
    out = abi.Operand()
    rc = abi.lib().va_arm_sme_tile(_uint(index, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_sme_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Use a decoded matrix code or an ArmSmeOp value."""
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_sme_make(profile._raw(), _uint(ip), _uint(code, 32),
                                   operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


class ArmSveKind(IntEnum):
    PTRUE = 0
    WHILELO_W = 1
    WHILELO_X = 2
    INDEX_IMM = 3
    COUNT = 4
    INCREMENT = 5
    ADD = 6
    ADD_MERGE = 7
    SEL = 8
    SADDLB = 9
    SADDLT = 10
    LD1 = 11
    LD1_INDEX = 12
    ST1 = 13
    ST1_INDEX = 14

    def form(self, element_bits: int) -> int:
        """Return a Varcha form ID for this element size, using result width for widening."""
        code = abi.U32()
        rc = abi.lib().va_arm_sve_form(self.value, _uint(element_bits, 16), code)
        if rc:
            raise VarchaError(Status(rc))
        return code.value


def _arm_scalable_register(index: int, predicate: bool) -> Operand:
    out = abi.Operand()
    rc = abi.lib().va_arm_sve_register(_uint(index, 8), predicate, out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_z(index: int) -> Operand:
    """Return a scalable Z register in the range 0 to 31."""
    return _arm_scalable_register(index, False)


def arm_p(index: int) -> Operand:
    """Return a predicate register in the range 0 to 15."""
    return _arm_scalable_register(index, True)


def arm_sve_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Rebuild any decoded SVE form or use ArmSveKind.form to select a common one."""
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_sve_make(profile._raw(), _uint(ip), _uint(code, 32),
                                   operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


class ArmSvePolicy(IntEnum):
    NONE = 0
    MERGE = 1
    ZERO = 2
    SELECT = 3
    FILTER = 4


class ArmSveFpField(IntEnum):
    """Kinds of numeric values accepted by ArmSveFpForm.make."""
    Z = 1
    PAIR = 2
    PREDICATE = 3
    SCALAR = 4
    VECTOR128 = 5
    LANE = 6
    DEGREES = 7
    UNSIGNED = 8
    FLOAT_BITS = 9


@dataclass(frozen=True, slots=True)
class ArmSveFpForm:
    """One exact SVE FP layout. Reads and writes are operand masks."""
    name: str
    code: int
    fields: tuple[ArmSveFpField, ...]
    element_bits: tuple[int, ...]
    policy: ArmSvePolicy
    reads: int
    writes: int
    lanes: int
    reads_fpmr: bool
    feature: int
    extensions: int
    streaming_feature: int
    streaming_extensions: int

    @classmethod
    def _copy(cls, f: abi.ArmSveFpForm) -> ArmSveFpForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        fields = tuple(ArmSveFpField(kind) for kind in f.fields if kind)
        return cls(name, f.code, fields, tuple(f.element_bits[:len(fields)]),
                   ArmSvePolicy(f.policy), f.reads, f.writes, f.lanes, bool(f.reads_fpmr),
                   f.feature, f.extensions, f.streaming_feature, f.streaming_extensions)

    def make(self, profile: Profile, *values: int, ip: int = 0) -> Instruction:
        """Use register numbers, repeating tied registers. PAIR uses the even first Z."""
        if arm_sve_fp_from_code(self.code) != self:
            raise VarchaError(Status.OPERAND)
        return arm_sve_fp_make(profile, self.code, *values, ip=ip)


def arm_sve_fp_forms() -> dict[int, ArmSveFpForm]:
    """Floating-point layouts keyed by normalized form identity."""
    out = abi.ArmSveFpForm()
    forms = {}
    at = 0
    while True:
        rc = abi.lib().va_arm_sve_fp_at(at, out)
        if rc == Status.END:
            return forms
        if rc:
            raise VarchaError(Status(rc))
        forms[out.code] = ArmSveFpForm._copy(out)
        at += 1


def arm_sve_fp_from_code(code: int) -> ArmSveFpForm:
    out = abi.ArmSveFpForm()
    rc = abi.lib().va_arm_sve_fp_from_code(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmSveFpForm._copy(out)


def arm_sve_fp_make(profile: Profile, code: int, *values: int, ip: int = 0) -> Instruction:
    """Provide one number per field. FLOAT_BITS takes exact IEEE element bits."""
    if len(values) > 5:
        raise VarchaError(Status.OPERAND)
    args = (abi.U64 * len(values))(*(_uint(v) for v in values))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_sve_fp_make(profile._raw(), _uint(ip), _uint(code, 32),
                                      args, len(values), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


class ArmSveAddress(IntEnum):
    NONE = 0
    SCALAR = 1
    SCALED = 2
    VECTOR_OFFSET = 3
    VECTOR_BASE = 4
    VECTOR_SCALAR = 5
    IMMEDIATE = 6


class ArmSveExtend(IntEnum):
    NONE = 0
    UXTW = 1
    SXTW = 2


@dataclass(frozen=True, slots=True)
class ArmSveInfo:
    """Predicate policy and register masks for one A64 scalable operation.

    The transfer size counts all lanes before predication and faults. For
    gather and scatter the contiguous footprint is unknown. The index
    extension and the signedness of the loaded data are independent.
    The offset resolves a MUL VL displacement. Both use bytes and stay None
    when the vector length is unknown or the field does not apply.
    """
    feature: int
    element_bits: tuple[int, int, int, int]
    immediate_shift: int
    policy: ArmSvePolicy
    vector_read: int
    vector_written: int
    predicate_read: int
    predicate_written: int
    gpr_read: int
    gpr_written: int
    ffr_read: bool
    ffr_written: bool
    first_fault: bool
    address: ArmSveAddress
    registers: int
    memory_bits: int
    divisor: int
    footprint: int | None
    byte_offset: int | None
    transfer_bytes: int | None
    address_bits: int
    extend: ArmSveExtend
    signed_load: bool
    non_temporal: bool
    extensions: int = 0
    streaming_feature: int = 0
    streaming_extensions: int = 0
    prefetch: int | None = None
    replicate_bytes: int = 0
    minimum_vl: int = 128


def arm_sve_extra_examples() -> dict[int, Instruction]:
    """Templates for LUT, crypto, counts, quad reductions, pointer and pairwise operations."""
    return _arm64_examples(abi.lib().va_arm_sve_extra_at)


def arm_sve_unary_examples() -> dict[int, Instruction]:
    """Predicated Z-register unary and filter templates with their minimum profiles."""
    return _arm64_examples(abi.lib().va_arm_sve_unary_at)


def arm_sve_unary_select(name: str, dst: int, src: int, policy: ArmSvePolicy) -> int:
    """Select an operation by destination and source lane widths in bits."""
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = abi.U32()
    rc = abi.lib().va_arm_sve_unary_select(key, _uint(dst, 16), _uint(src, 16),
                                          _uint(policy, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return out.value


class ArmSvePermShape(IntEnum):
    PLAIN = 0
    SXTW = 1
    UXTW = 2
    DESTRUCTIVE = 3
    CONSTRUCTIVE = 4
    TABLE_PAIR = 5
    TO_PREDICATE = 6
    TO_VECTOR = 7


@dataclass(frozen=True, slots=True)
class ArmSvePerm:
    """Exact selector and vector length requirements of a permutation form."""
    element_bits: int
    shape: ArmSvePermShape
    minimum_vl_bits: int
    alternative_extensions: int


def arm_sve_perm_examples() -> dict[int, Instruction]:
    """Templates including list counts, tied operands and zero indices."""
    return _arm64_examples(abi.lib().va_arm_sve_perm_at)


def arm_sve_perm_info(code: int) -> ArmSvePerm | None:
    """Return layout for permutation, mask and vector ADR codes, else None."""
    out = abi.ArmSvePerm()
    rc = abi.lib().va_arm_sve_perm_info(_uint(code, 32), out)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmSvePerm(out.element_bits, ArmSvePermShape(out.shape), out.minimum_vl_bits,
                      out.alternative_extensions)


def arm_sve_perm_select(name: str, element_bits: int,
                        shape: ArmSvePermShape = ArmSvePermShape.PLAIN) -> int:
    """Select a form code for arm_sve_make by canonical spelling and shape."""
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = abi.U32()
    rc = abi.lib().va_arm_sve_perm_select(key, _uint(element_bits, 16), _uint(shape, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return out.value


def arm_sve_transfer_examples() -> dict[int, Instruction]:
    """All supported SVE loads, stores and prefetches on minimum profiles."""
    return _arm64_examples(abi.lib().va_arm_sve_transfer_at)


def arm_sve_transfer_select(name: str, element_bits: int, address: ArmSveAddress, *,
                            address_bits: int = 0, extend: ArmSveExtend = ArmSveExtend.NONE,
                            scale: int = 0, predicate: bool = False) -> int:
    """Match the data lane width, address shape and exact index multiplier.

    Use element_bits=0 for prefetch and whole-register forms. Set predicate
    only for whole P transfers. Address bits specify Z address lanes.
    """
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    shape = abi.ArmSveShape(_uint(element_bits, 16), _uint(address, 8), _uint(address_bits, 8),
                            _uint(extend, 8), _uint(scale, 8), _uint(predicate, 8), 0)
    out = abi.U32()
    rc = abi.lib().va_arm_sve_transfer_select(key, shape, out)
    if rc:
        raise VarchaError(Status(rc))
    return out.value


def arm_sve_memory(code: int, base: int, index: int = 0, displacement: int = 0) -> Operand:
    """Use register IDs and the printed displacement in bytes or MUL VL units."""
    out = abi.Operand()
    rc = abi.lib().va_arm_sve_memory(_uint(code, 32), _uint(base, 16), _uint(index, 16),
                                     _signed(displacement), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_sve_transfer_build(profile: Profile, code: int, first: int, pg: int | None,
                           address: Operand, *, ip: int = 0) -> Instruction:
    """Supply a Z or P number or PRF hint, and a governing P number when present."""
    if pg is not None and _uint(pg, 8) == 255:
        raise VarchaError(Status.OPERAND)
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_sve_transfer_build(profile._raw(), _uint(ip), _uint(code, 32),
                                             _uint(first, 8), 255 if pg is None else pg,
                                             address._raw(buffers), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


def arm_sve_intx_examples() -> dict[int, Instruction]:
    """Templates for unpredicated SVE multiply, widening and related integer groups."""
    return _arm64_examples(abi.lib().va_arm_sve_intx_at)


def arm_sve_intx_select(name: str, destination_bits: int, source_bits: int, *,
                        indexed: bool = False) -> int:
    """Select by destination and first input widths, plus a bracketed index if present."""
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = abi.U32()
    rc = abi.lib().va_arm_sve_intx_select(key, _uint(destination_bits, 16),
                                          _uint(source_bits, 16), _uint(indexed, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return out.value


ARM_ATOMIC_SBO = 1 << 37
ARM_USER_BANK = 1 << 38
ARM_EXCEPTION_RETURN = 1 << 39
ARM_UNPRIVILEGED = 1 << 40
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


class ArmAtomicOperation(IntEnum):
    LOAD = 0
    STORE = 1
    LOAD_EXCLUSIVE = 2
    STORE_EXCLUSIVE = 3
    COMPARE_SWAP = 4
    SWAP = 5
    ADD = 6
    CLEAR = 7
    XOR = 8
    SET = 9
    SIGNED_MAX = 10
    SIGNED_MIN = 11
    UNSIGNED_MAX = 12
    UNSIGNED_MIN = 13
    LOAD_UNSCALED = 14
    STORE_UNSCALED = 15
    LOAD_SIGNED_WORD = 16
    LOAD_SIGNED_DOUBLE = 17


class ArmAtomicOrder(IntEnum):
    RELAXED = 0
    ACQUIRE = 1
    RELEASE = 2
    ACQ_REL = 3
    ACQUIRE_PC = 4
    LIMITED_ACQUIRE = 5
    LIMITED_RELEASE = 6


@dataclass(frozen=True, slots=True)
class ArmAtomicInfo:
    """Arm static transfer properties, including discarded A64 reads.

    Feature is the minimum profile option bit or zero for a baseline transfer.
    Conditional writes can leave the old value in memory. Constrained marks
    a register restriction or a Should-Be-One violation.
    """
    operation: ArmAtomicOperation
    order: ArmAtomicOrder
    effective_order: ArmAtomicOrder
    element_bits: int
    elements: int
    conditional_write: bool
    constrained: bool
    feature: int


@dataclass(frozen=True, slots=True)
class ArmOrderedInfo:
    """Static FEAT_LRCPC3 and FEAT_LSCP properties. Zero destinations retain ordering."""
    order: ArmAtomicOrder
    effective_order: ArmAtomicOrder
    element_bits: int
    elements: int
    writeback: bool
    constrained: bool
    tagchecked: bool
    gpr_read: int
    gpr_written: int
    vector_read: int
    vector_written: int


def arm_ordered_examples() -> dict[int, Instruction]:
    """The 24 FEAT_LRCPC3 transfers and three FEAT_LSCP pairs."""
    return _arm64_examples(abi.lib().va_arm_ordered_at)


def arm_ordered_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Use byte displacements. A D-lane transfer includes list length and lane."""
    return _arm64_make(abi.lib().va_arm_ordered_make, profile, code, args, ip)


class ArmLsuiAddress(IntEnum):
    """BASE selects atomic and exclusive forms. Pairs use the other four modes."""
    BASE = 0
    NON_TEMPORAL = 1
    POST_INDEX = 2
    OFFSET = 3
    PRE_INDEX = 4


@dataclass(frozen=True, slots=True)
class ArmLsuiInfo:
    """A64 unprivileged accesses. Byte counts describe potential memory traffic."""
    operation: ArmAtomicOperation
    order: ArmAtomicOrder
    effective_order: ArmAtomicOrder
    element_bits: int
    elements: int
    address: ArmLsuiAddress
    read_bytes: int
    written_bytes: int
    vector: bool
    writeback: bool
    non_temporal: bool
    conditional_write: bool
    constrained: bool
    tagchecked: bool
    extensions: int
    gpr_read: int
    gpr_written: int
    vector_read: int
    vector_written: int


def arm_lsui_examples() -> dict[int, Instruction]:
    """All 64 FEAT_LSUI transfers with their minimum profiles."""
    return _arm64_examples(abi.lib().va_arm_lsui_at)


def arm_lsui_select(operation: ArmAtomicOperation, order: ArmAtomicOrder, element_bits: int,
                    elements: int = 1, address: ArmLsuiAddress = ArmLsuiAddress.BASE) -> int:
    """Select a form ID. Use two elements for CASPT and ordinary X or Q pairs."""
    code = abi.U32()
    status = abi.lib().va_arm_lsui_select(_uint(operation, 8), _uint(order, 8),
                                          _uint(element_bits, 8), _uint(elements, 8),
                                          _uint(address, 8), code)
    if status:
        raise VarchaError(Status(status))
    return code.value


def arm_lsui_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Use architectural operand order and memory with per-element width and byte offset."""
    return _arm64_make(abi.lib().va_arm_lsui_make, profile, code, args, ip)


@dataclass(frozen=True, slots=True)
class ArmRcwInfo:
    """Static Read-Check-Write properties. SP is bit 31 in the GPR masks."""
    operation: ArmAtomicOperation
    order: ArmAtomicOrder
    effective_order: ArmAtomicOrder
    element_bits: int
    elements: int
    conditional_write: bool
    constrained: bool
    tagchecked: bool
    soft: bool
    extensions: int
    gpr_read: int
    gpr_written: int


def arm_rcw_examples() -> dict[int, Instruction]:
    """A64 Read-Check-Write examples with the required extension bits."""
    return _arm64_examples(abi.lib().va_arm_rcw_at)


def arm_rcw_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Supply explicit registers including both successors for paired CAS."""
    return _arm64_make(abi.lib().va_arm_rcw_make, profile, code, args, ip)


def arm_rcw_registers(profile: Profile, code: int, first: int, second: int, base: int,
                      *, ip: int = 0) -> Instruction:
    """Use register numbers 0..31. For paired CAS pass even pair starts."""
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_rcw_registers(profile._raw(), _uint(ip), _uint(code, 32),
                                        _uint(first, 8), _uint(second, 8), _uint(base, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


class ArmFpAtomicOperation(IntEnum):
    ADD = 0
    MAX = 1
    MIN = 2
    MAX_NUM = 3
    MIN_NUM = 4


class ArmFpAtomicPrecision(IntEnum):
    BF16 = 0
    F16 = 1
    F32 = 2
    F64 = 3


class ArmFpAtomicAccess(IntEnum):
    LOAD = 0
    LOAD_ACQUIRE = 1
    LOAD_RELEASE = 2
    LOAD_ACQ_REL = 3
    STORE = 4
    STORE_RELEASE = 5


@dataclass(frozen=True, slots=True)
class ArmFpAtomicInfo:
    """Atomic FP arithmetic. Bit 31 represents SP in gpr_read and V31 in V masks."""
    code: int
    operation: ArmFpAtomicOperation
    precision: ArmFpAtomicPrecision
    access: ArmFpAtomicAccess
    order: ArmAtomicOrder
    element_bits: int
    returns_old: bool
    tagchecked: bool
    reads_fpcr: bool
    writes_fpsr: bool
    extensions: int
    gpr_read: int
    v_read: int
    v_written: int


def arm_fpatomic_examples() -> dict[int, Instruction]:
    """A64 LSFE examples with source V0, optional result V1 and base X2."""
    return _arm64_examples(abi.lib().va_arm_fpatomic_at)


def arm_fpatomic_select(operation: ArmFpAtomicOperation, precision: ArmFpAtomicPrecision,
                        access: ArmFpAtomicAccess) -> int:
    """Return the canonical form code for an LSFE operation, precision and access."""
    code = abi.U32()
    status = abi.lib().va_arm_fpatomic_select(_uint(operation, 8), _uint(precision, 8),
                                               _uint(access, 8), code)
    if status:
        raise VarchaError(Status(status))
    return code.value


def arm_fpatomic_registers(profile: Profile, code: int, source: int, destination: int | None,
                           base: int, *, ip: int = 0) -> Instruction:
    """Use data register numbers 0..31 or None for a store result. Base 31 is SP."""
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    result = -1 if destination is None else _uint(destination, 8)
    status = abi.lib().va_arm_fpatomic_registers(profile._raw(), _uint(ip), _uint(code, 32),
                                                  _uint(source, 8), result, _uint(base, 8), out)
    if status:
        raise VarchaError(Status(status))
    return Instruction._copy(out, profile, Cursor(ip))


def arm_fpatomic_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Supply scalar FP source, optional result and base-only memory in assembly order."""
    return _arm64_make(abi.lib().va_arm_fpatomic_make, profile, code, args, ip)


class ArmAmxBank(IntFlag):
    """Apple AMX matrix register banks, independent of A64 X and V registers."""
    X = 1
    Y = 2
    Z = 4


class ArmAmxAccess(IntEnum):
    LOAD = 1
    STORE = 2


@dataclass(frozen=True, slots=True)
class ArmAmxEffects:
    """Possible bank dependencies and memory access before resolving Xt."""
    reads: ArmAmxBank
    writes: ArmAmxBank
    undefined: ArmAmxBank
    memory: ArmAmxAccess | None


@dataclass(frozen=True, slots=True)
class ArmAmxTransfer:
    """M1 descriptor with adjacent row and interleaved half where applicable."""
    address: int
    bytes: int
    access: ArmAmxAccess
    bank: ArmAmxBank
    first: int
    second: int | None
    half: int | None


@dataclass(frozen=True, slots=True)
class ArmSystemRegister:
    id: int
    name: str | None
    op0: int
    op1: int
    crn: int
    crm: int
    op2: int

    @classmethod
    def from_id(cls, register: int, *, read: bool = True,
                profile: Profile | None = None) -> ArmSystemRegister:
        """Resolve an A64 selector. A profile enables its selected vendor aliases."""
        detail = abi.ArmSystem()
        register = _uint(register, 16)
        if profile is None:
            rc = abi.lib().va_arm_system_register(register, bool(read), detail)
        else:
            rc = abi.lib().va_arm_system_register_for(profile._raw(), register, bool(read), detail)
        return cls._result(rc, detail)

    @classmethod
    def from_name(cls, profile: Profile, name: str, *, read: bool = True) -> ArmSystemRegister:
        """Look up a symbolic MRS or MSR register under the supplied A64 profile."""
        data = name.encode("utf-8")
        key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
        detail = abi.ArmSystem()
        rc = abi.lib().va_arm_system_register_named(profile._raw(), bool(read), key, detail)
        return cls._result(rc, detail)

    @property
    def pair_name(self) -> str | None:
        """Return the MRRS/MSRR spelling, if assigned."""
        detail = abi.ArmSystem()
        rc = abi.lib().va_arm_system_pair_register(_uint(self.id, 16), detail)
        return self._result(rc, detail).name

    @classmethod
    def _result(cls, rc: int, detail: abi.ArmSystem) -> ArmSystemRegister:
        if rc:
            raise VarchaError(Status(rc))
        name = C.string_at(detail.name.data, detail.name.len).decode() if detail.name.len else None
        return cls(detail.id, name, *detail.fields)

    @classmethod
    def from_fields(cls, op0: int, op1: int, crn: int, crm: int, op2: int, *,
                    read: bool = True, profile: Profile | None = None) -> ArmSystemRegister:
        register = abi.U16()
        fields = [_uint(v, 8) for v in (op0, op1, crn, crm, op2)]
        rc = abi.lib().va_arm_system_id(*fields, register)
        if rc:
            raise VarchaError(Status(rc))
        return cls.from_id(register.value, read=read, profile=profile)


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


@dataclass(frozen=True, slots=True)
class Memory:
    base: int = 0
    index: int = 0
    scale: int = 0
    displacement: int = 0
    width: int = 0
    target: int | None = None


@dataclass(frozen=True, slots=True)
class Operand:
    kind: Kind
    value: int | bytes | Memory

    def __post_init__(self) -> None:
        kind = Kind(self.kind)
        object.__setattr__(self, "kind", kind)
        if kind == Kind.NONE:
            raise ValueError("omit unused operands")
        if kind == Kind.BYTES:
            if not isinstance(self.value, bytes):
                raise TypeError("use Operand.raw for a mutable buffer")
        elif kind == Kind.MEM:
            if not isinstance(self.value, Memory):
                raise TypeError("memory operand requires Memory")
        elif not isinstance(self.value, int):
            raise TypeError("expected an integer operand")

    @classmethod
    def reg(cls, number: int) -> Operand:
        return cls(Kind.REG, number)

    @classmethod
    def imm(cls, value: int) -> Operand:
        return cls(Kind.IMM, value)

    @classmethod
    def signed(cls, value: int) -> Operand:
        return cls(Kind.SIGNED, value)

    @classmethod
    def target(cls, address: int) -> Operand:
        return cls(Kind.TARGET, address)

    @classmethod
    def mem(cls, memory: Memory) -> Operand:
        return cls(Kind.MEM, memory)

    @classmethod
    def raw(cls, data: Buffer) -> Operand:
        return cls(Kind.BYTES, _freeze(data))

    @classmethod
    def index(cls, value: int) -> Operand:
        return cls(Kind.INDEX, value)

    @classmethod
    def depth(cls, value: int) -> Operand:
        return cls(Kind.DEPTH, value)

    def _raw(self, buffers: abi.Buffers) -> abi.Operand:
        op = abi.Operand(kind=self.kind)
        v = self.value
        if isinstance(v, bytes):
            op.data, op.len = buffers.address(v), len(v)
        elif isinstance(v, Memory):
            op.base, op.index, op.width = _uint(v.base, 16), _uint(v.index, 16), _uint(v.width, 16)
            op.scale, op.displacement = _uint(v.scale, 8), _signed(v.displacement)
            if v.target is not None:
                op.has_target, op.value = 1, _uint(v.target)
        else:
            op.value = _signed(v) if self.kind == Kind.SIGNED else _uint(v)
        return op

    @classmethod
    def _copy(cls, raw: abi.Operand) -> Operand:
        kind = Kind(raw.kind)
        if kind == Kind.MEM:
            return cls.mem(Memory(raw.base, raw.index, raw.scale, raw.displacement,
                                  raw.width, raw.value if raw.has_target else None))
        if kind == Kind.BYTES:
            return cls.raw(C.string_at(raw.data, raw.len) if raw.len else b"")
        if kind == Kind.SIGNED:
            return cls.signed(C.c_int64(raw.value).value)
        return cls(kind, raw.value)


@dataclass(frozen=True, slots=True)
class Instruction:
    """Immutable instruction. Construct by numeric form ID or edit a decoded snapshot."""

    profile: Profile
    code: int
    operands: tuple[Operand, ...] = ()
    modifiers: int = 0
    origin: Cursor = Cursor()
    advance: int = 0
    opcode_offset: int = 0
    bytes: bytes = b""
    available: bool = True
    mnemonic: str = ""
    flow: Flow | None = None
    effects: Effects | None = None
    _pristine: bool = field(default=False, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        ops = tuple(self.operands)
        if len(ops) > 5 or any(not isinstance(op, Operand) for op in ops):
            raise ValueError("expected up to five operands")
        object.__setattr__(self, "operands", ops)
        object.__setattr__(self, "bytes", _freeze(self.bytes))

    @classmethod
    def build(cls, profile: Target | Profile, code: int, *operands: Operand,
              ip: int = 0, modifiers: int = 0, advance: int = 0) -> Instruction:
        return cls(_profile(profile), code, operands, modifiers, Cursor(ip), advance)

    @property
    def ip(self) -> int:
        return self.origin.ip

    @property
    def len(self) -> int:
        return len(self.bytes)

    def edit(self, *, code: int | None = None, operands: Iterable[Operand] | None = None,
             modifiers: int | None = None) -> Instruction:
        """Keep the original span for relocation. Derived metadata can be refreshed via normalized()."""
        return replace(self, code=self.code if code is None else code,
                       operands=self.operands if operands is None else tuple(operands),
                       modifiers=self.modifiers if modifiers is None else modifiers,
                       effects=None, flow=self.flow if code is None else None,
                       mnemonic=self.mnemonic if code is None else "")

    def with_operand(self, slot: int, value: Operand) -> Instruction:
        ops = list(self.operands)
        ops[slot] = value
        return self.edit(operands=ops)

    def _raw(self, buffers: abi.Buffers) -> abi.Instruction:
        raw = abi.Instruction(size=C.sizeof(abi.Instruction), code=_uint(self.code, 32),
                              profile=self.profile._raw(), origin=self.origin._raw(),
                              advance=_uint(self.advance), modifiers=_uint(self.modifiers),
                              bytes=buffers.address(self.bytes), len=len(self.bytes),
                              opcode_offset=_uint(self.opcode_offset, C.sizeof(abi.Size) * 8),
                              flow=int(self.flow or 0), available=bool(self.available))
        for k, op in enumerate(self.operands):
            raw.operands[k] = op._raw(buffers)
        return raw

    @classmethod
    def _copy(cls, i: abi.Instruction, profile: Profile, origin: Cursor) -> Instruction:
        effects = Effects._copy(i.effects)
        operands = tuple(Operand._copy(op) for op in i.operands if op.kind)
        insn = cls(profile, i.code, operands, i.modifiers, origin, i.advance,
                   i.opcode_offset, C.string_at(i.bytes, i.len), bool(i.available),
                   i.mnemonic.decode("utf-8"), Flow(i.flow), effects)
        object.__setattr__(insn, "_pristine", bool(i.len))
        return insn

    def replay(self) -> bytes:
        if not self._pristine:
            raise VarchaError(Status.CONTEXT)
        return self.bytes

    def encode(self, ip: int | None = None) -> bytes:
        buffers = abi.Buffers()
        view = self._raw(buffers)
        return _output(abi.lib().va_encode, view, _uint(self.ip if ip is None else ip))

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

    def x86_legacy38_implicit(self) -> X86Legacy38Implicit | None:
        """Return modeled implicit register accesses for a legacy 0F 38 form."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.X86Legacy38Info()
        status = abi.lib().va_x86_legacy38_implicit(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X86Legacy38Implicit(bool(out.reads_eax), out.xmm_reads, out.xmm_writes)

    def x86_d3now_info(self) -> X86D3NowInfo | None:
        """Return the assigned trailing opcode and its profile extension."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.X86D3NowInfo()
        status = abi.lib().va_x86_d3now_query(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X86D3NowInfo(out.extension, out.selector)

    def x86_padlock_info(self, model: X86PadLockModel = X86PadLockModel.UNION) -> X86PadLockInfo | None:
        """Return implicit access masks when the operation has known semantics."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.X86PadLockInfo()
        status = abi.lib().va_x86_padlock_query_for(source._raw(buffers), X86PadLockModel(model), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        access = (X86PadLockAccess(out.gpr_read, out.gpr_written, out.memory_read,
                                   out.memory_written) if out.known_access else None)
        return X86PadLockInfo(X86PadLockOp(out.operation), out.extension, X86Repeat(out.repeat),
                              out.address_bits, access)

    def x86_string_info(self, count: int, rflags: int = 0) -> X86StringInfo | None:
        """Describe one string operation for the incoming count and RFLAGS.

        The step is signed. Iteration bounds assume normal completion.
        F2 on a non-comparison has no portable bounds.
        """
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        s = abi.X86StringInfo()
        status = abi.lib().va_x86_string_query(view, _uint(count), _uint(rflags, 32), s)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X86StringInfo(X86StringOp(s.operation), X86Repeat(s.repeat), s.element_bits,
                             s.address_bits, s.source_index or None, s.destination_index or None,
                             s.counter or None, s.source_segment or None, s.step,
                             (s.minimum, s.maximum) if s.known_bounds else None)

    def x86_usage(self) -> X86Usage:
        """Return ordered uses and nominal stack change in bytes. Check unknown for limitations."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        summary, n = abi.X86UsageInfo(), abi.Size()
        query = abi.lib().va_x86_usage
        status = query(view, summary, None, 0, n)
        if status not in (Status.OK, Status.CAPACITY):
            raise VarchaError(Status(status))
        entries = (abi.X86Use * n.value)()
        if n.value:
            status = query(view, summary, entries, len(entries), n)
            if status:
                raise VarchaError(Status(status))
        uses = tuple(X86Use(Operand._copy(e.location), X86Access(e.access), X86Role(e.role),
                            None if e.slot == 255 else e.slot, e.zero_extends_to or None,
                            e.segment or None, e.address_bits, e.vsib_bits) for e in entries)
        return X86Usage(Effects._copy(summary.effects), uses,
                        summary.stack_delta if summary.has_stack_delta else None,
                        X86Unknown(summary.unknown))

    def x86_diagnostics(self, cpl: int | None = None, *, monitor_user: bool | None = None,
                        vmx: X86VmxState = X86VmxState.UNKNOWN, in_smm: bool | None = None,
                        rsm_cpl0_only: bool | None = None) -> X86Diagnostics:
        """Check the profile's LOCK, hint and selected privilege rules.

        None leaves the CPL unknown. A clear requires_ring0 flag leaves other
        privilege checks open, as does a missing fault.
        """
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        d = abi.X86Diagnostics()
        level = -1 if cpl is None else _uint(cpl, 8)
        vmx = X86VmxState(vmx)
        if monitor_user is None and not vmx and in_smm is None and rsm_cpl0_only is None:
            status = abi.lib().va_x86_diagnose(view, level, d)
        else:
            def fact(value):
                if value is None:
                    return 0
                if type(value) is not bool:
                    raise TypeError("expected bool or None for execution state")
                return int(value) + 1
            if not hasattr(abi.lib(), "va_x86_diagnose_with"):
                raise VarchaError(Status.UNSUPPORTED)
            state = abi.X86PrivilegeState(fact(monitor_user), vmx, fact(in_smm), fact(rsm_cpl0_only))
            status = abi.lib().va_x86_diagnose_with(view, level, state, d)
        if status:
            raise VarchaError(Status(status))
        return X86Diagnostics(X86Lock(d.lock), X86Hint(d.hint) if d.hint else None,
                              X86Hle(d.hle) if d.hle else None, bool(d.requires_ring0),
                              X86Fault(d.fault) if d.fault else None,
                              bool(d.invalid_operand), bool(d.invalid_mode))

    def x86_details(self, cpu: X86CPU = X86CPU.ARCHITECTURAL,
                    cl: int | None = None) -> X86Detail:
        """Architectural flags, separate CPU observations and encoded byte spans."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        d = abi.X86Detail()
        status = abi.lib().va_x86_details(view, X86CPU(cpu),
                                          -1 if cl is None else _uint(cl, 8), d)
        if status:
            raise VarchaError(Status(status))
        return X86Detail(
            d.read, d.written, d.cleared, d.set, d.undefined_flags, d.may_preserve,
            d.definitely_overwritten, d.observed_set, d.observed_clear, d.guard_mask,
            d.prefix_len, (d.opcode_offset, d.opcode_len),
            None if d.modrm == 255 else d.modrm, None if d.sib == 255 else d.sib,
            (d.displacement, d.displacement_len) if d.displacement_len else None,
            (d.immediate, d.immediate_len) if d.immediate_len else None,
            (d.immediate2, d.immediate2_len) if d.immediate2_len else None,
            C.string_at(d.source, d.source_len).decode() if d.source_len else None)

    def x86_observe(self, cpu: X86CPU, *, cl: int | None = None, prior: int | None = None,
                    product: int | None = None, result: int | None = None,
                    operand: int | None = None) -> X86Observation | None:
        """Resolve measured undefined flags. Omitted inputs retain their dependencies."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        value = source._raw(buffers)
        dll = abi.lib()
        args = (value, X86CPU(cpu), -1 if cl is None else _uint(cl, 8),
                None if prior is None else abi.U32(_uint(prior, 32)),
                None if product is None else abi.U64(_uint(product, 64)))
        inputs = abi.X86OperandObservation()
        extended = inputs.result
        dest = None if result is None else abi.U64(_uint(result, 64))
        if hasattr(dll, "va_x86_observe_operand"):
            original = None if operand is None else abi.U64(_uint(operand, 64))
            status = dll.va_x86_observe_operand(*args, dest, original, inputs)
        elif operand is not None:
            raise VarchaError(Status.UNSUPPORTED)
        elif hasattr(dll, "va_x86_observe_result"):
            status = dll.va_x86_observe_result(*args, dest, extended)
        elif result is None:
            status = dll.va_x86_observe(*args, extended.flags)
        else:
            raise VarchaError(Status.UNSUPPORTED)
        out = extended.flags
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X86Observation(out.set, out.cleared, out.from_prior, out.from_product, out.width,
                                out.guard_mask, C.string_at(out.source.data, out.source.len).decode(),
                                extended.from_result, inputs.overflow_operand_mask,
                                bool(inputs.overflow_carry), bool(inputs.overflow_invert))

    def x87_stack(self) -> X87StackEffect | None:
        """Effect on the x87 stack pointer after successful execution."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        value = source._raw(buffers)
        out = abi.U32()
        status = abi.lib().va_x87_stack(value, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X87StackEffect(out.value)

    def x86_conditional(self, rflags: int) -> X86Conditional | None:
        """Select the CCMP or CTEST path for the supplied input flags."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        value = source._raw(buffers)
        out = abi.Conditional()
        status = abi.lib().va_x86_conditional(C.byref(value), _uint(rflags, 32), C.byref(out))
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X86Conditional(out.condition, out.default_flags, bool(out.taken), Effects._copy(out.effects))

    def x86_conditional_move(self, rflags: int) -> Effects | None:
        """Refine APX CMOVcc or CFCMOVcc accesses under known input flags."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.Effects()
        status = abi.lib().va_x86_conditional_move(view, _uint(rflags, 32), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return Effects._copy(out)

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

    def arm_vector_effects(self) -> ArmVectorEffects | None:
        """Return register masks for Arm vector and floating-point operations."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.ArmVector()
        status = abi.lib().va_arm_vector_effects(view, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmVectorEffects(out.vector_read, out.vector_written, out.gpr_read, out.gpr_written)

    def arm_mixed_form(self) -> ArmMixedForm | None:
        """Return the A64 mixed SIMD&FP form, including checked edits."""
        from ._arm_mixed import _query
        return _query(self if self._pristine else self.normalized())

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

    def arm_system_op(self) -> ArmSystemOp | None:
        """Look up a lossless A64 system operation alias after any edits."""
        buffers = abi.Buffers()
        source = self if self._pristine else self.normalized()
        out = abi.ArmSystemOp()
        rc = abi.lib().va_arm_system_op_query(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmSystemOp._copy(out)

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

    def arm_pauth_info(self) -> ArmPAuthInfo | None:
        """Describe dedicated forms and assigned HINTs, including inactive aliases."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmPAuthInfo()
        rc = abi.lib().va_arm_pauth_query(source._raw(buffers), f)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmPAuthInfo(f.feature, f.gpr_read, f.gpr_written, f.gpr_read_if_pacm,
                            f.read_bytes, bool(f.pc_read), bool(f.pc_read_if_pacm),
                            bool(f.pacm_written), bool(f.exception_return), bool(f.inactive_hint))

    def arm_ordered_info(self) -> ArmOrderedInfo | None:
        """Register use, ordering and constraints of an ordered transfer."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmOrderedInfo()
        status = abi.lib().va_arm_ordered_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmOrderedInfo(ArmAtomicOrder(f.order), ArmAtomicOrder(f.effective_order),
                            f.element_bits, f.elements, bool(f.writeback), bool(f.constrained),
                            bool(f.tagchecked), f.gpr_read, f.gpr_written, f.vector_read, f.vector_written)

    def arm_lsui_info(self) -> ArmLsuiInfo | None:
        """Return unprivileged LSUI transfer properties, also for disabled encodings."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmLsuiInfo()
        status = abi.lib().va_arm_lsui_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmLsuiInfo(ArmAtomicOperation(f.operation), ArmAtomicOrder(f.order),
                           ArmAtomicOrder(f.effective_order), f.element_bits, f.elements,
                           ArmLsuiAddress(f.address), f.read_bytes, f.written_bytes,
                           bool(f.vector), bool(f.writeback), bool(f.non_temporal),
                           bool(f.conditional_write), bool(f.constrained), bool(f.tagchecked),
                           f.extensions, f.gpr_read, f.gpr_written, f.vector_read, f.vector_written)

    def arm_rcw_info(self) -> ArmRcwInfo | None:
        """Inspect the encoded and effective order, including disabled transfers."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmRcwInfo()
        status = abi.lib().va_arm_rcw_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmRcwInfo(ArmAtomicOperation(f.operation), ArmAtomicOrder(f.order),
                          ArmAtomicOrder(f.effective_order), f.element_bits, f.elements,
                          bool(f.conditional_write), bool(f.constrained), bool(f.tagchecked),
                          bool(f.soft), f.extensions, f.gpr_read, f.gpr_written)

    def arm_fpatomic_info(self) -> ArmFpAtomicInfo | None:
        """Return LSFE register and FP control effects, including disabled transfers."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmFpAtomicInfo()
        status = abi.lib().va_arm_fpatomic_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmFpAtomicInfo(f.code, ArmFpAtomicOperation(f.operation),
                               ArmFpAtomicPrecision(f.precision), ArmFpAtomicAccess(f.access),
                               ArmAtomicOrder(f.order), f.element_bits, bool(f.returns_old),
                               bool(f.tagchecked), bool(f.reads_fpcr), bool(f.writes_fpsr),
                               f.extensions, f.gpr_read, f.v_read, f.v_written)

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

    def arm_load_info(self) -> ArmLoadInfo | None:
        """Register use and byte counts of A64 integer transfers, including prefetch."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmLoadInfo()
        status = abi.lib().va_arm_load_query(source._raw(buffers), f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmLoadInfo(f.gpr_read, f.gpr_written, f.read_bytes, f.written_bytes,
                           bool(f.prefetch), bool(f.constrained))

    def arm_mops_info(self) -> ArmMopsInfo | None:
        """Return A64 memory operation roles and possible GPR writes for one stage."""
        from ._arm_mops import _query
        return _query(self if self._pristine or not self.bytes else self.normalized())

    def arm_mte_info(self) -> ArmMteInfo | None:
        """Inspect allocation tags and ordinary data separately, including disabled forms."""
        source = self if self._pristine or not self.bytes else self.normalized()
        buffers = abi.Buffers()
        f = abi.ArmMteInfo()
        rc = abi.lib().va_arm_mte_query(source._raw(buffers), f)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmMteInfo(ArmMteForm._copy(f.form), f.gpr_read, f.gpr_written,
                          ArmMteTags(f.tags), ArmMteBlock(f.block), ArmMteDataWrite(f.data_write),
                          bool(f.reads_exclude), bool(f.privileged), bool(f.constrained),
                          None if f.granules == 255 else f.granules,
                          None if f.written_bytes == 255 else f.written_bytes)

    def arm_sme_info(self, svl_bits: int = 0) -> ArmSmeInfo | None:
        """Static SME details. svl_bits scales transfer sizes independently of minimum_svl."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        detail = abi.ArmSmeInfoEx()
        raw = source._raw(buffers)
        status = abi.lib().va_arm_sme_query_ex(raw, _uint(svl_bits, 16), detail)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        minimum = abi.U16()
        status = abi.lib().va_arm_sme_minimum_svl(raw, minimum)
        if status:
            raise VarchaError(Status(status))
        f = detail.info
        return ArmSmeInfo(
            f.feature, f.vector_read, f.vector_written, f.gpr_read, f.gpr_written,
            f.predicate_read, f.predicate_written, f.za_read, f.za_written,
            bool(f.zt0_read), bool(f.zt0_written), tuple(f.element_bits), tuple(f.registers),
            tuple(f.stride), ArmSmeState(f.state_required), ArmSmeState(f.state_written),
            ArmSmeState(f.state_value), ArmSmeOrientation(f.orientation), f.za_bits,
            f.za_slices, f.vgx, f.memory_bits, f.memory_vectors, bool(f.scaled),
            bool(f.non_temporal), f.transfer_bytes or None,
            f.byte_offset if f.scaled and svl_bits else None, detail.extensions, minimum.value)

    def arm_sme_outer_form(self) -> ArmSmeOuterForm | None:
        """Return the ZA outer-product descriptor, including for unavailable decoded words."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.ArmSmeOuterForm()
        status = abi.lib().va_arm_sme_outer_query(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmSmeOuterForm._copy(out)

    def arm_sme_transition(self, incoming: int) -> ArmSmeChange:
        """Check SVCR.SM and SVCR.ZA and report changes on successful execution."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        t = abi.ArmSmeChange()
        status = abi.lib().va_arm_sme_transition(source._raw(buffers), _uint(incoming, 8), t)
        if status:
            raise VarchaError(Status(status))
        return ArmSmeChange(ArmSmeState(t.state), bool(t.reset_sve), bool(t.zero_za), bool(t.invalidate_za))

    def arm_sve_fp_form(self) -> ArmSveFpForm | None:
        """Return the FP layout, including for unavailable decoded words."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        out = abi.ArmSveFpForm()
        status = abi.lib().va_arm_sve_fp_query(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmSveFpForm._copy(out)

    def arm_sve_info(self, vl_bits: int = 0) -> ArmSveInfo | None:
        """Inspect SVE or SVE2. Pass 0 or a vector length of 128 to 2048 bits in steps of 128."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        detail = abi.ArmSveInfoEx()
        status = abi.lib().va_arm_sve_query_ex(source._raw(buffers), _uint(vl_bits, 16), detail)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        out = detail.info
        hint = None if detail.prefetch == 255 else detail.prefetch
        address = ArmSveAddress(out.address)
        return ArmSveInfo(
            out.feature, tuple(out.element_bits), out.immediate_shift, ArmSvePolicy(out.policy),
            out.vector_read, out.vector_written, out.predicate_read, out.predicate_written,
            out.gpr_read, out.gpr_written, bool(out.ffr_read), bool(out.ffr_written),
            bool(out.first_fault), address, out.registers, out.memory_bits, out.divisor,
            out.footprint or None,
            out.byte_offset if vl_bits and address == ArmSveAddress.SCALED else None,
            out.transfer_bytes if vl_bits and hint is not None else out.transfer_bytes or None,
            out.address_bits, ArmSveExtend(out.extend), bool(out.signed_load), bool(out.non_temporal),
            detail.extensions, detail.streaming_feature, detail.streaming_extensions, hint,
            detail.replicate_bytes, detail.minimum_vl)

    def arm_atomic_info(self) -> ArmAtomicInfo | None:
        """Return Arm exclusive, ordered or atomic details even for disabled encodings."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.ArmAtomicInfo()
        status = abi.lib().va_arm_atomic_query(view, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmAtomicInfo(ArmAtomicOperation(out.operation), ArmAtomicOrder(out.order),
                             ArmAtomicOrder(out.effective_order), out.element_bits, out.elements,
                             bool(out.conditional_write), bool(out.constrained), out.feature)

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

    def arm_amx_effects(self) -> ArmAmxEffects | None:
        """Return Apple AMX bank and memory effects, even for a disabled form."""
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.ArmAmx()
        status = abi.lib().va_arm_amx_effects(view, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmAmxEffects(ArmAmxBank(out.reads), ArmAmxBank(out.writes),
                             ArmAmxBank(out.undefined), ArmAmxAccess(out.memory) if out.memory else None)

    def arm_amx_transfer(self, xt_value: int) -> ArmAmxTransfer | None:
        """Interpret an Apple M1 AMX load or store descriptor without accessing memory.

        XZR supplies zero regardless of the passed register value.
        """
        source = self if self._pristine else self.normalized()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.ArmAmxMemory()
        status = abi.lib().va_arm_amx_transfer(view, _uint(xt_value), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmAmxTransfer(out.address, out.bytes, ArmAmxAccess(out.access),
                              ArmAmxBank(out.bank), out.first,
                              None if out.second == 255 else out.second,
                              None if out.half == 255 else out.half)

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

    def format(self, syntax: Syntax = Syntax.DEFAULT) -> str:
        source = self._format_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        return _output(abi.lib().va_format, view, Syntax(syntax)).decode("utf-8")

    def render(self, syntax: Syntax = Syntax.DEFAULT, *, radix: Radix = Radix.NATIVE,
               symbols: Mapping[int, str | Symbol] | None = None,
               uppercase_mnemonics: bool = False, uppercase_registers: bool = False,
               aliases: bool = True, tokens: bool = True) -> Formatted:
        """Return formatted text with optional tokens and inline address names.

        Name keys match only explicit destinations, PC-relative memory and switch
        targets. Token offsets count UTF-8 bytes. Symbols are emitted verbatim.
        """
        source = self._format_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        flags = (int(bool(uppercase_mnemonics)) | (int(bool(uppercase_registers)) << 1) |
                 (int(not aliases) << 2) | (int(not tokens) << 3))
        items = sorted((_uint(address), symbol) for address, symbol in
                       (symbols.items() if symbols is not None else ()))
        table = (abi.AddressName * len(items))()
        for k, (address, entry) in enumerate(items):
            symbol = Symbol(entry) if isinstance(entry, str) else entry
            name = symbol.name.encode("utf-8")
            table[k] = abi.AddressName(address, _signed(symbol.addend), abi.Span(buffers.address(name), len(name)))
        options = abi.FormatOptions(C.sizeof(abi.FormatOptions), Syntax(syntax), Radix(radix),
                                    flags, table, len(table))
        counts = abi.RenderCounts()
        render = abi.lib().va_render
        status = render(view, options, None, 0, None, 0, counts)
        if status not in (Status.CAPACITY, Status.OK):
            raise VarchaError(Status(status))
        buf = (abi.U8 * counts.bytes)()
        spans = (abi.Token * counts.tokens)()
        status = render(view, options, buf, len(buf), spans, len(spans), counts)
        if status:
            raise VarchaError(Status(status))
        raw = bytes(buf)
        parts = tuple(Token(TokenRole(p.role), raw[p.offset:p.offset + p.len].decode("utf-8"),
                            p.offset, None if p.operand == -1 else p.operand) for p in spans)
        return Formatted(raw.decode("utf-8"), parts)

    def __str__(self) -> str:
        return self.format()


def _output(fn, view: abi.Instruction, param: int) -> bytes:
    needed = abi.Size()
    out = C.create_string_buffer(96)
    status = fn(C.byref(view), param, out, len(out), C.byref(needed))
    if status == Status.CAPACITY:
        out = C.create_string_buffer(needed.value)
        status = fn(C.byref(view), param, out, len(out), C.byref(needed))
    if status:
        raise VarchaError(Status(status), needed=needed.value)
    return out.raw[:needed.value]


def _step(profile: Profile, payload: bytes, offset: int, cursor: Cursor,
          final_input: bool) -> tuple[Instruction | None, Cursor]:
    # Keep the byte owner pinned locally even while ctypes releases the GIL.
    buffers = abi.Buffers()
    address = buffers.address(payload, offset)
    state = cursor._raw()
    item = abi.Instruction(size=C.sizeof(abi.Instruction))
    needed = abi.Size()
    status = abi.lib().va_step(profile._raw(), address, len(payload) - offset, bool(final_input),
                               C.byref(state), C.byref(item), C.byref(needed))
    if status == Status.END:
        return None, cursor
    if status:
        error = NeedMore if status == Status.MORE else VarchaError
        raise error(Status(status), offset=cursor.position, needed=needed.value)
    return Instruction._copy(item, profile, cursor), Cursor(state.ip, state.a, state.b, state.position)


def step(profile: Target | Profile, data: Buffer, cursor: Cursor = Cursor(), *,
         final_input: bool = True) -> tuple[Instruction | None, Cursor]:
    """Decode from the beginning of data. Cursor.position tracks the absolute stream offset."""
    return _step(_profile(profile), _freeze(data), 0, cursor, final_input)


def decode(profile: Target | Profile, data: Buffer, ip: int = 0) -> Instruction | None:
    return step(profile, data, Cursor(ip))[0]


@dataclass(slots=True)
class InstructionSlot:
    instruction: Instruction | None = None


@dataclass(frozen=True, slots=True)
class Summary:
    """A stream index entry with no input references or operand storage."""

    position: int
    ip: int
    length: int
    advance: int
    code: int
    flow: Flow
    available: bool

    @classmethod
    def _copy(cls, row: abi.Summary) -> Summary:
        return cls(row.position, row.ip, row.len, row.advance, row.code, Flow(row.flow),
                   bool(row.available))


class Decoder(Iterator[Instruction]):
    """Single-consumer stream with immutable snapshots and checked restart boundaries."""

    def __init__(self, profile: Target | Profile, data: Buffer, ip: int = 0,
                 *, final_input: bool = True) -> None:
        self.profile = _profile(profile)
        self._data = _freeze(data)
        self._base = _uint(ip)
        self._cursor = Cursor(self._base)
        self._final = final_input
        self._failed = False

    @property
    def cursor(self) -> Cursor:
        return self._cursor

    @property
    def ip(self) -> int:
        return self._cursor.ip

    @property
    def position(self) -> int:
        return self._cursor.position

    @property
    def can_decode(self) -> bool:
        return self.position < len(self._data)

    def decode(self) -> Instruction | None:
        i, self._cursor = _step(self.profile, self._data, self.position, self._cursor, self._final)
        return i

    def batch(self, limit: int = 64) -> tuple[Instruction, ...]:
        """Return at most limit snapshots. On errors, exc.partial holds the complete prefix."""
        return self._batch(limit, False)

    def scan(self, limit: int = 256) -> tuple[Summary, ...]:
        """Advance as in batch(), returning only immutable stream index entries."""
        return self._batch(limit, True)

    @overload
    def _batch(self, limit: int, compact: Literal[False]) -> tuple[Instruction, ...]: ...

    @overload
    def _batch(self, limit: int, compact: Literal[True]) -> tuple[Summary, ...]: ...

    def _batch(self, limit: int, compact: bool) -> tuple[Instruction | Summary, ...]:
        remaining = len(self._data) - self.position
        capacity = min(_uint(limit, C.sizeof(abi.Size) * 8), max(1, remaining))
        if not capacity:
            return ()
        dll = abi.lib()
        fn, slot = (dll.va_scan, abi.Summary) if compact else (dll.va_batch, abi.Instruction)
        views = (slot * capacity)()
        owner = abi.Buffers()
        address = owner.address(self._data, self.position)
        state = self.cursor._raw()
        count, needed = abi.Size(), abi.Size()
        status = fn(self.profile._raw(), address, remaining, bool(self._final), state,
                    views, C.sizeof(slot), capacity, count, needed)
        complete: tuple[Instruction | Summary, ...]
        if compact:
            complete = tuple(Summary._copy(views[k]) for k in range(count.value))
        else:
            def snapshot(row: abi.Instruction) -> Instruction:
                c = row.origin
                return Instruction._copy(row, self.profile, Cursor(c.ip, c.a, c.b, c.position))
            complete = tuple(snapshot(views[k]) for k in range(count.value))
        self._cursor = Cursor(state.ip, state.a, state.b, state.position)
        if status not in (Status.OK, Status.END):
            error = NeedMore if status == Status.MORE else VarchaError
            exc = error(Status(status), offset=self.position, needed=needed.value)
            exc.partial = complete
            raise exc
        return complete

    def decode_out(self, slot: InstructionSlot) -> bool:
        i = self.decode()
        if i is None:
            return False
        slot.instruction = i
        return True

    def __next__(self) -> Instruction:
        if self._failed:
            raise StopIteration
        try:
            item = self.decode()
        except VarchaError:
            self._failed = True
            raise
        if item is None:
            raise StopIteration
        return item

    def feed(self, data: Buffer, *, final_input: bool = False) -> None:
        if self._final:
            raise ValueError("create a decoder with final_input=False to append data")
        self._data += _freeze(data)
        self._final = final_input
        self._failed = False

    def seek(self, position: int) -> None:
        if not 0 <= position <= len(self._data):
            raise VarchaError(Status.RANGE, offset=position)
        probe = Cursor(self._base)
        while probe.position < position:
            _, probe = _step(self.profile, self._data, probe.position, probe, self._final)
        if probe.position != position:
            raise VarchaError(Status.ALIGNMENT, offset=position)
        self._cursor = probe
        self._failed = False
