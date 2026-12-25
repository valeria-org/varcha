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
    from ._x86_info import X86OpInfo
    from ._arm_mops import ArmMopsInfo
    from ._cil import CilPrefix, CilSignature, CilToken, CilTokenSite
    from ._evm import EvmInst
    from ._lua import LuaInst
    from ._cpython import CpythonInst
    from ._wasm import WasmInst
    from ._riscv import RiscvInst
    from ._mips import Mips16Access, Mips16e2Detail, MipsInst, MipsMicroAccess, MipsStandardAccess
    from ._power import (PowerAluInfo, PowerAtomicInfo, PowerBranchInfo, PowerExtendedInfo,
                         PowerInst, PowerMmaInfo, PowerSystemInfo, PowerVleContext)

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
    RISCV = 10


class X87C1Source(IntEnum):
    NONE = 0
    ROUNDING = 1
    STACK_OVERFLOW = 2
    STACK_FAULT = 3
    SIGN = 4
    QUOTIENT = 5
    RESTORED = 6
    UNSPECIFIED = 7


@dataclass(frozen=True, slots=True)
class X87Condition:
    """Nominal status-word masks. if_complete requires the output C2 to be clear."""
    C0 = 0x100
    C1 = 0x200
    C2 = 0x400
    C3 = 0x4000
    ALL = 0x4700

    read: int
    written: int
    cleared: int
    undefined: int
    if_complete: int
    c1: X87C1Source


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

    @classmethod
    def _copy(cls, e: abi.X86Use) -> X86Use:
        return cls(Operand._copy(e.location), X86Access(e.access), X86Role(e.role),
                   None if e.slot == 255 else e.slot, e.zero_extends_to or None,
                   e.segment or None, e.address_bits, e.vsib_bits)

    def virtual_address(self, values: Mapping[int | tuple[int, int, int], int],
                        element: int = 0) -> int:
        """Resolve this nominal memory use with caller-supplied register values.

        Use register IDs for scalar inputs and segment bases, supplying zero
        for flat segments. A VSIB key is (register ID, lane, width in bits).
        Missing inputs raise VarchaError with Status.CONTEXT.
        """
        buffers = abi.Buffers()
        entry = abi.X86Use(location=self.location._raw(buffers), segment=_uint(self.segment or 0, 16),
                           address_bits=_uint(self.address_bits, 8), vsib_bits=_uint(self.vsib_bits, 8))
        rows = (abi.X86AddressValue * len(values))()
        for row, (key, value) in zip(rows, values.items(), strict=True):
            if isinstance(key, tuple):
                reg, lane, bits = key
                if bits not in (32, 64):
                    raise ValueError("VSIB elements must be 32 or 64 bits")
            else:
                reg, lane, bits = key, 0, 0
            row.reg, row.element = _uint(reg, 16), _uint(lane, 8)
            row.element_bits, row.value = _uint(bits, 8), _uint(value)
        result = abi.U64()
        status = abi.lib().va_x86_virtual_address(entry, _uint(element, 8), rows, len(rows), result)
        if status:
            raise VarchaError(Status(status))
        return result.value

    def effective_address(self, values: Mapping[int | tuple[int, int, int], int],
                          element: int = 0) -> int:
        """Resolve the same expression before adding any segment base."""
        return replace(self, segment=None).virtual_address(values, element)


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
    extensions: int
    repeat: X86Repeat
    address_bits: int
    access: X86PadLockAccess | None


@dataclass(frozen=True, slots=True)
class X86D3NowInfo:
    extensions: int
    selector: int


@dataclass(frozen=True, slots=True)
class X86Legacy38Implicit:
    """Bit n names XMMn. Writes include conditional updates and clobbers."""
    reads_eax: bool
    xmm_reads: int
    xmm_writes: int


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
class X86CpuidTest:
    """One CPUID field comparison on a caller-supplied register value."""
    leaf: int
    subleaf: int
    register: str
    mask: int
    value: int
    at_least: bool

    def matches(self, raw: int) -> bool:
        field = _uint(raw, 32) & self.mask
        return field >= self.value if self.at_least else field == self.value


def _cpuid_groups(query) -> tuple[tuple[X86CpuidTest, ...], ...] | None:
    """Group flattened native CPUID tests. None means no classification."""
    out = (abi.X86CpuidTest * 5)()
    needed = abi.Size()
    status = query(out, len(out), needed)
    if status == Status.UNSUPPORTED:
        return None
    if status == Status.CAPACITY:
        out = (abi.X86CpuidTest * needed.value)()
        status = query(out, len(out), needed)
    if status:
        raise VarchaError(Status(status))
    groups: list[list[X86CpuidTest]] = []
    for t in out[:needed.value]:
        if t.group == len(groups):
            groups.append([])
        reg = ("eax", "ebx", "ecx", "edx")[t.register]
        groups[t.group].append(X86CpuidTest(t.leaf, t.subleaf, reg, t.mask, t.value, bool(t.at_least)))
    return tuple(tuple(group) for group in groups)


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
    """CPU-specific rules. Flag masks use RFLAGS positions, operand masks use input bits."""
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
    carry_operand_mask: int = 0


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


def _x86_spans(d: abi.X86Detail | abi.X86FieldSummary) -> tuple[
        int, tuple[int, int], int | None, int | None,
        tuple[int, int] | None, tuple[int, int] | None, tuple[int, int] | None]:
    return (
        d.prefix_len, (d.opcode_offset, d.opcode_len),
        None if d.modrm == 255 else d.modrm, None if d.sib == 255 else d.sib,
        (d.displacement, d.displacement_len) if d.displacement_len else None,
        (d.immediate, d.immediate_len) if d.immediate_len else None,
        (d.immediate2, d.immediate2_len) if d.immediate2_len else None,
    )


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


class X86NumberBase(IntEnum):
    HEX = 0
    DECIMAL = 1
    OCTAL = 2
    BINARY = 3


class X86Immediates(IntEnum):
    NATURAL = 0
    SIGNED = 1
    UNSIGNED = 2


class X86MemorySize(IntEnum):
    ALWAYS = 0
    DEFAULT = 1
    MINIMAL = 2
    NEVER = 3


# Bit n of va_x86_format_options.flags, in the order of the C header.
_X86_FLAGS = (
    "uppercase_prefixes", "uppercase_mnemonics", "uppercase_registers", "uppercase_keywords",
    "uppercase_decorators", "space_after_operand_separator", "space_after_memory_bracket",
    "space_between_memory_add_operators", "space_between_memory_mul_operators",
    "scale_before_index", "always_show_scale", "always_show_segment_register",
    "show_zero_displacements", "leading_zeros", "uppercase_hex", "small_hex_numbers_in_decimal",
    "add_leading_zero_to_hex_numbers", "branch_leading_zeros", "signed_memory_displacements",
    "displacement_leading_zeros", "rip_relative_addresses", "show_branch_size", "use_pseudo_ops",
    "show_symbol_address", "gas_naked_registers", "gas_show_mnemonic_size_suffix",
    "gas_space_after_memory_operand_comma", "masm_add_ds_prefix32",
    "masm_symbol_displ_in_brackets", "masm_displ_in_brackets",
    "nasm_show_sign_extended_immediate_size", "prefer_st0", "show_useless_prefixes",
    "no_aliases", "decimal_symbol_addends",
)
_X86_TEXT = (
    "hex_prefix", "hex_suffix", "decimal_prefix", "decimal_suffix", "octal_prefix",
    "octal_suffix", "binary_prefix", "binary_suffix", "digit_separator",
)
_X86_GROUPS = ("hex_group", "decimal_group", "octal_group", "binary_group")


class X86FormatOptions:
    """x86 listing options with every field of Rust's ``x86::FormatOptions``.

    ``X86FormatOptions(Syntax.MASM)`` starts from the defaults of a syntax,
    which reproduce ``Instruction.format``. Keyword arguments change fields,
    as in ``X86FormatOptions(Syntax.INTEL, uppercase_mnemonics=True)``.
    ``conditions`` holds one spelling index for each of b, ae, e, ne, be, a,
    p, np, l, ge, le and g, where 0 is the default name.
    """

    __slots__ = ("syntax", *_X86_FLAGS, "first_operand_char_index", "tab_size", *_X86_TEXT,
                 *_X86_GROUPS, "number_base", "immediates", "memory_size", "conditions")

    def __init__(self, syntax: Syntax = Syntax.DEFAULT, **changes: object) -> None:
        raw = abi.X86FormatOptions(size=C.sizeof(abi.X86FormatOptions))
        status = abi.lib().va_x86_format_defaults(Syntax(syntax), raw)
        if status:
            raise VarchaError(Status(status))
        self.syntax = Syntax(raw.syntax)
        for n, name in enumerate(_X86_FLAGS):
            setattr(self, name, bool(raw.flags >> n & 1))
        self.first_operand_char_index = raw.first_operand_char_index
        self.tab_size = raw.tab_size
        for name in _X86_TEXT:
            span = getattr(raw, name)
            setattr(self, name, C.string_at(span.data, span.len).decode() if span.len else "")
        for name in _X86_GROUPS:
            setattr(self, name, getattr(raw, name))
        self.number_base = X86NumberBase(raw.number_base)
        self.immediates = X86Immediates(raw.immediates)
        self.memory_size = X86MemorySize(raw.memory_size)
        self.conditions = tuple(raw.conditions)
        for name, value in changes.items():
            if name not in self.__slots__:
                raise TypeError(f"unknown x86 format option {name!r}")
            setattr(self, name, value)

    def __repr__(self) -> str:
        fields = ", ".join(f"{n}={getattr(self, n)!r}" for n in self.__slots__)
        return f"X86FormatOptions({fields})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, X86FormatOptions) and all(
            getattr(self, n) == getattr(other, n) for n in self.__slots__)

    def _raw(self, buffers: abi.Buffers) -> abi.X86FormatOptions:
        raw = abi.X86FormatOptions(size=C.sizeof(abi.X86FormatOptions))
        raw.syntax = Syntax(self.syntax)
        raw.flags = sum(1 << n for n, name in enumerate(_X86_FLAGS) if getattr(self, name))
        raw.first_operand_char_index = _u32(self.first_operand_char_index)
        raw.tab_size = _u32(self.tab_size)
        for name in _X86_TEXT:
            text = str(getattr(self, name)).encode()
            setattr(raw, name, abi.Span(buffers.address(text), len(text)))
        for name in _X86_GROUPS:
            setattr(raw, name, _u8(getattr(self, name)))
        raw.number_base = X86NumberBase(self.number_base)
        raw.immediates = X86Immediates(self.immediates)
        raw.memory_size = X86MemorySize(self.memory_size)
        if len(self.conditions) != 12:
            raise ValueError("conditions needs 12 spelling indices")
        for k, value in enumerate(self.conditions):
            raw.conditions[k] = _u8(value)
        return raw


def _u32(value: object) -> int:
    value = int(value)  # type: ignore[call-overload]
    if not 0 <= value <= 0xFFFF_FFFF:
        raise ValueError("expected an unsigned 32-bit value")
    return value


def _u8(value: object) -> int:
    value = int(value)  # type: ignore[call-overload]
    if not 0 <= value <= 0xFF:
        raise ValueError("expected an unsigned 8-bit value")
    return value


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
                 statement: int | None = None, needed: int = 0, ip: int | None = None) -> None:
        self.status = Status(status)
        self.ip = ip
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
    extensions_1: int = 0
    extensions_2: int = 0

    @classmethod
    def _from_abi(cls, p: abi.Profile) -> Profile:
        return cls(Target(p.target), p.mode, p.options, p.extensions, p.extensions_1, p.extensions_2)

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

    def validate(self) -> None:
        """Check the target mode and feature combination without decoding input."""
        rc = abi.lib().va_check_profile(self._raw())
        if rc:
            raise VarchaError(Status(rc))

    def _raw(self) -> abi.Profile:
        mode = _uint(self.mode, 32)
        return abi.Profile(Target(self.target), 0, mode, _uint(self.options),
                           _uint(self.extensions), _uint(self.extensions_1), _uint(self.extensions_2))


@dataclass(frozen=True, slots=True)
class X86Processor:
    """Named feature baseline with independent flag evidence."""
    name: str
    vendor: str
    profile: Profile
    flags: X86CPU
    archive: str | None


class X86Generation(IntEnum):
    """The processor generation that introduced a form, oldest first. FEATURE
    covers every later form, which CPUID feature flags describe."""
    I8086 = 0
    I80186 = 1
    I80286 = 2
    I80386 = 3
    I80486 = 4
    CPUID = 5
    FEATURE = 6


@dataclass(frozen=True, slots=True)
class X86GenerationInfo:
    """excluded_by is the extensions_2 bit that removes the generation's
    additions, profile_bits the bits of a processor of that generation."""
    generation: X86Generation
    name: str
    excluded_by: int
    profile_bits: int


def x86_generations() -> tuple[X86GenerationInfo, ...]:
    """Every generation with its name and profile bits."""
    out: list[X86GenerationInfo] = []
    info = abi.X86GenerationInfo()
    while True:
        rc = abi.lib().va_x86_generation_at(len(out), info)
        if rc == Status.END:
            return tuple(out)
        if rc:
            raise VarchaError(Status(rc))
        out.append(X86GenerationInfo(X86Generation(len(out)),
                                     C.string_at(info.name.data, info.name.len).decode(),
                                     info.excluded_by, info.profile_bits))


def x86_form_generation(profile: Profile, code: int) -> X86Generation:
    """The generation of a form ID under the profile's mode."""
    out = abi.U32()
    rc = abi.lib().va_x86_form_generation(profile._raw(), _uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return X86Generation(out.value)


def x86_profile_generation(profile: Profile) -> X86Generation:
    """The newest generation a profile admits. FEATURE without generation bits."""
    out = abi.U32()
    rc = abi.lib().va_x86_profile_generation(profile._raw(), out)
    if rc:
        raise VarchaError(Status(rc))
    return X86Generation(out.value)


@dataclass(frozen=True, slots=True)
class X86GenerationModel:
    """A processor before CPUID, or the 80486 that added it."""
    name: str
    generation: X86Generation
    profile: Profile


def x86_generation_models(mode: int = 16) -> dict[str, X86GenerationModel]:
    """Models that run at a mode, with their decode profiles. The 8086 to
    80286 models are 16-bit only."""
    mode = _uint(mode, 32)
    entries: dict[str, X86GenerationModel] = {}
    value = abi.X86GenerationModel()
    k = 0
    while True:
        rc = abi.lib().va_x86_generation_model_at(k, mode, value)
        k += 1
        if rc == Status.END:
            return entries
        if rc == Status.PROFILE:
            continue
        if rc:
            raise VarchaError(Status(rc))
        name = _profile_name(value.name, entries, "x86 generation model")
        entries[name] = X86GenerationModel(name, X86Generation(value.generation),
                                           Profile._from_abi(value.profile))


def _profile_name(field, entries, kind):
    if not field.data or not field.len:
        raise ValueError(f"empty {kind} name")
    name = C.string_at(field.data, field.len).decode()
    if name in entries:
        raise ValueError(f"duplicate {kind} name {name!r}")
    return name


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
        name = _profile_name(value.name, entries, "x86 processor")
        if p.target != Target.X86 or p.mode != mode:
            raise ValueError(f"unexpected x86 processor profile for {name!r}")
        entries[name] = X86Processor(name, text(value.vendor),
                                     Profile._from_abi(p),
                                     X86CPU(value.flags), text(value.archive) or None)


def presets(target: Target) -> dict[str, Profile]:
    """Return a fresh mapping of names to built-in profiles."""
    entries = {}
    name = abi.Name()
    value = abi.Profile()
    index = 0
    while True:
        rc = abi.lib().va_preset_at(Target(target), index, C.byref(name), C.byref(value))
        index += 1
        if rc == Status.END:
            return entries
        if rc != Status.OK:
            raise VarchaError(Status(rc))
        key = _profile_name(name, entries, "preset")
        if value.target != target:
            raise ValueError(f"unexpected target for preset {key!r}")
        entries[key] = Profile._from_abi(value)


def profile_options(target: Target) -> dict[str, int]:
    """Return target-specific option bits. Legal combinations depend on the mode."""
    return _bits(target, abi.lib().va_option_at, abi.U64())


def profile_extensions(target: Target) -> dict[str, int]:
    """Return additional features stored in Profile.extensions."""
    return _bits(target, abi.lib().va_extension_at, abi.U64())


def profile_extensions_1(target: Target) -> dict[str, int]:
    """Return additional features stored in Profile.extensions_1."""
    return _bits(target, abi.lib().va_extension_1_at, abi.U64())


def profile_extensions_2(target: Target) -> dict[str, int]:
    """Return additional features stored in Profile.extensions_2."""
    return _bits(target, abi.lib().va_extension_2_at, abi.U64())


def _bits(target, query, bit):
    entries = {}
    name = abi.Name()
    used = 0
    index = 0
    while True:
        rc = query(Target(target), index, C.byref(name), C.byref(bit))
        if rc == Status.END:
            return entries
        if rc != Status.OK:
            raise VarchaError(Status(rc))
        key = _profile_name(name, entries, "feature")
        if bit.value.bit_count() != 1 or used & bit.value:
            raise ValueError(f"invalid or repeated feature bit for {key!r}")
        entries[key] = bit.value
        used |= bit.value
        index += 1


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
class ArmVectorEffects:
    """A64 register masks. Bit n identifies vector register Vn or general register n."""
    vector_read: int
    vector_written: int
    gpr_read: int
    gpr_written: int


class ArmFpcrRead(IntEnum):
    """FPCR use in the A64 instruction operation, assuming execution is permitted."""
    NONE = 0
    CONDITIONAL = 1
    ALWAYS = 2


class ArmFpsr(IntFlag):
    """A64 cumulative FP exceptions and SIMD saturation in their FPSR positions."""
    IOC = 1
    DZC = 2
    OFC = 4
    UFC = 8
    IXC = 16
    IDC = 128
    QC = 1 << 27


@dataclass(frozen=True, slots=True)
class ArmSaturation:
    """A64 saturation effects. Both lane ranges have length lanes.
    The input starts in operand 1 and the result in operand 0. An indexed
    last register supplies a single element. QC accumulates across operations.
    """
    options: int
    available: bool
    registers: ArmVectorEffects
    fpsr_may_set: ArmFpsr
    source_bits: int
    result_bits: int
    lanes: int
    source_start: int
    result_start: int
    indexed_lane: int | None
    accumulator: bool


@dataclass(frozen=True, slots=True)
class ArmFpStatus:
    """Nominal state. The flag mask is an upper bound on cumulative updates.
    merge_operand supplies upper V bits only if Arm's IsMerging holds.
    """
    options: int
    available: bool
    fpcr_read: ArmFpcrRead
    fpsr_may_set: ArmFpsr
    merge_operand: int | None

    @staticmethod
    def _from_raw(out: abi.ArmFpStatus) -> ArmFpStatus:
        return ArmFpStatus(out.options, bool(out.available), ArmFpcrRead(out.fpcr_read),
                           ArmFpsr(out.fpsr_may_set),
                           None if out.merge_operand == 255 else out.merge_operand)


class ArmFpmr(IntFlag):
    """Field masks in FPMR. An instruction can use part of a scale field."""
    F8S1 = 7
    F8S2 = 7 << 3
    F8D = 7 << 6
    OSM = 1 << 14
    OSC = 1 << 15
    LSCALE = 127 << 16
    NSCALE = 255 << 24
    LSCALE2 = 63 << 32


@dataclass(frozen=True, slots=True)
class ArmFpControls:
    """Scalar or fixed-width FP controls. An unresolved exception mask
    is None. A zero mask rules out cumulative floating-point exceptions.
    """
    options: int
    extensions: int
    available: bool
    fpcr_read: ArmFpcrRead
    fpmr_read: ArmFpmr
    fpsr_may_set: ArmFpsr | None
    merge_operand: int | None


class ArmStreaming(IntEnum):
    """Legality of a fixed-width SIMD&FP form in Streaming SVE mode."""
    LEGAL = 1
    REQUIRES_FA64 = 2
    REQUIRES_FA64_OR_FPRCVT = 3


class ArmEffectCategory(IntEnum):
    REGISTERS = 0
    MEMORY = 1
    FLAGS = 2
    FP_STATUS = 3
    PREDICATES = 4
    MATRIX = 5


class ArmCoverageKind(IntEnum):
    NONE = 0
    KNOWN = 1
    UNKNOWN = 2


class ArmEffectSource(IntEnum):
    """The query that reports a category. OPERANDS means the instruction's
    operand roles, NZCV effects and fixed system register operands."""
    OPERANDS = 1
    SCALAR64 = 2
    SIMD = 3
    FP_CONTROLS = 4
    SATURATION = 5
    STREAMING = 6
    LOAD = 7
    FPATOMIC = 8
    MOPS = 9
    MTE = 10
    PAUTH = 11
    SVE = 12
    SME = 13
    SVE_FP_CONTROLS = 14
    SME_FP_CONTROLS = 15
    APPLE = 16


class ArmEffectGap(IntEnum):
    """Why a category stays unknown. See backends/arm/EFFECTS.md."""
    EXCEPTION = 1
    SYSTEM_OPERATION = 2
    HINT = 3
    VENDOR = 4
    UNCLASSIFIED = 5


@dataclass(frozen=True, slots=True)
class ArmCoverage:
    kind: ArmCoverageKind
    source: ArmEffectSource | None = None
    gap: ArmEffectGap | None = None


@dataclass(frozen=True, slots=True)
class ArmEffectAudit:
    """Coverage of each effect category for one A64 form."""
    registers: ArmCoverage
    memory: ArmCoverage
    flags: ArmCoverage
    fp_status: ArmCoverage
    predicates: ArmCoverage
    matrix: ArmCoverage

    def get(self, category: ArmEffectCategory) -> ArmCoverage:
        return getattr(self, ArmEffectCategory(category).name.lower())

    @property
    def complete(self) -> bool:
        return all(self.get(c).kind != ArmCoverageKind.UNKNOWN for c in ArmEffectCategory)

    @classmethod
    def _copy(cls, raw: abi.ArmEffectAudit) -> ArmEffectAudit:
        def entry(k: int) -> ArmCoverage:
            kind = ArmCoverageKind(raw.coverage[k])
            detail = raw.detail[k]
            if kind == ArmCoverageKind.KNOWN:
                return ArmCoverage(kind, source=ArmEffectSource(detail))
            if kind == ArmCoverageKind.UNKNOWN:
                return ArmCoverage(kind, gap=ArmEffectGap(detail))
            return ArmCoverage(kind)
        return cls(*(entry(c) for c in ArmEffectCategory))


class X86EffectCategory(IntEnum):
    REGISTERS = 0
    MEMORY = 1
    STACK = 2
    FLAGS = 3
    X87 = 4
    MXCSR = 5


class X86CoverageKind(IntEnum):
    NONE = 0
    KNOWN = 1
    UNKNOWN = 2


class X86EffectSource(IntEnum):
    """The query that reports a category: x86_usage, the flags in
    Instruction.effects and x86_details, the x87 queries, or x86_mxcsr."""
    USAGE = 1
    FLAGS = 2
    X87 = 3
    MXCSR = 4


class X86EffectGap(IntEnum):
    """Why a category stays unknown. See backends/x86/EFFECTS.md."""
    INTERRUPT = 1
    FAR_TRANSFER = 2
    SYSTEM_CALL = 3
    VM_TRANSFER = 4
    ENCLAVE = 5
    SMM = 6
    XSTATE = 7
    TRANSACTION = 8
    SNP = 9
    MSR_LIST = 10
    BOUNDS_TABLE = 11
    BIT_STRING = 12
    TILE = 13
    LWP = 14
    HIDDEN_STATE = 15
    SHADOW_STACK = 16
    PADLOCK = 17
    HISTORICAL = 18
    REPEAT_F2 = 19
    KNC = 20
    CACHE_LINE = 21
    UNCLASSIFIED = 22


@dataclass(frozen=True, slots=True)
class X86Coverage:
    kind: X86CoverageKind
    source: X86EffectSource | None = None
    gap: X86EffectGap | None = None


@dataclass(frozen=True, slots=True)
class X86EffectAudit:
    """Coverage of each effect category for one x86 form."""
    registers: X86Coverage
    memory: X86Coverage
    stack: X86Coverage
    flags: X86Coverage
    x87: X86Coverage
    mxcsr: X86Coverage

    def get(self, category: X86EffectCategory) -> X86Coverage:
        return getattr(self, X86EffectCategory(category).name.lower())

    @property
    def complete(self) -> bool:
        return all(self.get(c).kind != X86CoverageKind.UNKNOWN for c in X86EffectCategory)

    @classmethod
    def _copy(cls, raw: abi.X86EffectAudit) -> X86EffectAudit:
        def entry(c: abi.X86Coverage) -> X86Coverage:
            kind = X86CoverageKind(c.kind)
            if kind == X86CoverageKind.KNOWN:
                return X86Coverage(kind, source=X86EffectSource(c.detail))
            if kind == X86CoverageKind.UNKNOWN:
                return X86Coverage(kind, gap=X86EffectGap(c.detail))
            return X86Coverage(kind)
        return cls(*(entry(getattr(raw, c.name.lower())) for c in X86EffectCategory))


class X86MxcsrFlag(IntFlag):
    """MXCSR exception flags. Each mask bit sits seven positions higher."""
    IE = 1
    DE = 2
    ZE = 4
    OE = 8
    UE = 16
    PE = 32


@dataclass(frozen=True, slots=True)
class X86Mxcsr:
    """MXCSR uses of one SSE, AVX or AVX-512 floating-point form.

    rounding means RC selects the rounding, daz that DAZ applies to the
    inputs and ftz that FTZ applies to tiny results, also under SAE.
    VCVTPS2PH can underflow but ignores FTZ. image is the access of a
    whole-register transfer such as LDMXCSR or FXSAVE.
    """
    rounding: bool
    daz: bool
    ftz: bool
    exceptions: X86MxcsrFlag
    image: X86Access | None


@dataclass(frozen=True, slots=True)
class X87State:
    """x87 control word, tag word and exception status uses beside TOP and C0-C3."""
    control: X86Access | None
    tags: X86Access | None
    status: X86Access | None
    top_reset: bool


class X86OperationFamily(IntEnum):
    SYSTEM = 0
    STATE = 1
    DESCRIPTOR = 2
    MSR = 3
    MPX = 4
    FIXED01 = 5
    HISTORICAL = 6
    CYRIX = 7
    KEY_LOCKER = 8
    AMX = 9


@dataclass(frozen=True, slots=True)
class X86Traits:
    """Structural facts of an x86 record.

    far_pointer is (selector, offset) of a direct far CALL or JMP. condition
    is the code of Jcc, SETcc, CMOVcc and their APX forms, and
    condition_reads the RFLAGS bits it tests.
    """
    far_pointer: tuple[int, int] | None
    far_offset_bits: int | None
    loaded_segment: int | None
    amx_pair: tuple[int, int] | None
    operand_bits: int
    condition: int | None
    condition_reads: int
    address_bits: int
    jmpabs: bool
    xbegin: bool
    xop: bool
    simd0f: bool
    amx: bool

    @property
    def inverse_condition(self) -> int | None:
        return None if self.condition is None else self.condition ^ 1

    @classmethod
    def _copy(cls, t: abi.X86Traits) -> X86Traits:
        def optional(value: int) -> int | None:
            return value or None
        return cls((t.far_selector, t.far_offset) if t.far_pointer else None,
                   optional(t.far_offset_bits), optional(t.loaded_segment),
                   (t.amx_pair[0], t.amx_pair[1]) if t.amx_pair[0] else None,
                   t.operand_bits, None if t.condition == 255 else t.condition,
                   t.condition_reads, t.address_bits, bool(t.jmpabs), bool(t.xbegin),
                   bool(t.xop), bool(t.simd0f), bool(t.amx))


class X86AddressField(IntEnum):
    """How an x86 operand holds an absolute address that a reference can bind."""
    MEMORY = 1
    IMMEDIATE = 2
    FAR_OFFSET = 3


@dataclass(frozen=True, slots=True)
class X86Address:
    """An operand's absolute address, as Rust x86::address_operand.

    MEMORY is a ModRM disp16 or disp32 address or an accumulator moffs
    without base or index, reduced to the address size. IMMEDIATE is the
    operand-size value of an immediate field. FAR_OFFSET is the offset of a
    direct far pointer, whose selector stays.
    """
    field: X86AddressField
    address: int


# Form ID of an MSR (immediate) word with an unallocated PSTATE selector.
# It decodes as an unavailable trap. Encoding raises Status.PROFILE, or
# Status.INVALID once the record is marked available.
ARM_UNALLOCATED_PSTATE = 0xD5004000


@dataclass(frozen=True, slots=True)
class ArmFpLaneInputs:
    """Input masks for one output. Bit j identifies lane j of the named operand."""
    vd: int
    vn: int
    vm: int


class ArmBf16Op(IntEnum):
    DOT = 0
    MATRIX = 1
    BOTTOM = 2
    TOP = 3


@dataclass(frozen=True, slots=True)
class ArmFpBf16:
    """BF16 products. Vd uses 32-bit lanes. Vn and Vm use 16-bit lanes."""
    status: ArmFpStatus
    registers: ArmVectorEffects
    operation: ArmBf16Op
    result_lanes: int
    indexed_lane: int | None
    inputs: tuple[ArmFpLaneInputs, ...]


@dataclass(frozen=True, slots=True)
class ArmFpComplex:
    """FCADD and FCMLA. Lane counts and masks refer to individual components."""
    status: ArmFpStatus
    registers: ArmVectorEffects
    rotation: int
    element_bits: int
    result_lanes: int
    indexed_lane: int | None
    accumulator: bool
    inputs: tuple[ArmFpLaneInputs, ...]


class ArmFpLayout(IntEnum):
    ELEMENTWISE = 0
    PAIRWISE = 1
    ACROSS = 2


@dataclass(frozen=True, slots=True)
class ArmFpArithmetic:
    """Fixed-width Advanced SIMD FP arithmetic, estimates and comparisons.

    Registers describe unconditional dependencies. See status.merge_operand
    for upper V bits read under FPCR control. source_lanes counts Vn elements
    and indexed_lane identifies a broadcast lane of Vm if present.
    """
    status: ArmFpStatus
    registers: ArmVectorEffects
    layout: ArmFpLayout
    element_bits: int
    source_lanes: int
    result_lanes: int
    indexed_lane: int | None
    accumulator: bool
    compare_zero: bool


class ArmFpRounding(IntEnum):
    """BFLOAT uses FPCR unless effective AH forces nearest-even and suppresses exceptions."""
    FPCR = 0
    NEAREST_EVEN = 1
    NEAREST_AWAY = 2
    POSITIVE_INFINITY = 3
    NEGATIVE_INFINITY = 4
    ZERO = 5
    ODD = 6
    BFLOAT = 7


@dataclass(frozen=True, slots=True)
class ArmFpConversion:
    """Advanced SIMD conversion, rounding or widening product.
    Registers include unconditional dependencies. See status.merge_operand
    for upper V bits read under FPCR control. Scale counts fractional bits.
    """
    status: ArmFpStatus
    registers: ArmVectorEffects
    rounding: ArmFpRounding
    source_bits: int
    result_bits: int
    lanes: int
    source_start: int
    result_start: int
    indexed_lane: int | None
    accumulator: bool
    scale: int
    integer_limit: int


@dataclass(frozen=True, slots=True)
class ArmFpInfo:
    """Scalar FP data dependencies, encoded condition and optional test outcome."""
    registers: ArmVectorEffects
    effects: Effects
    condition: int | None
    condition_passed: bool | None


@dataclass(frozen=True, slots=True)
class ArmBranch64Form:
    """A64 branch descriptor. compare_bits is set for CMPBR comparisons."""
    name: str
    code: int
    options: int
    uses_condition: bool
    compare_bits: int | None

    def make(self, profile: Profile, *args: Operand, condition: int | None = None,
             ip: int = 0) -> Instruction:
        """Supply absolute target addresses and a condition only for B.cond and BC.cond."""
        return _arm64_conditional(abi.lib().va_arm_branch64_make, profile, self.code, args,
                                  condition, ip)

    def example(self) -> Instruction:
        """An editable example at IP zero whose profile enables this form's feature."""
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_arm_branch64_example(_uint(self.code, 32), out)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(out, Profile._from_abi(out.profile), Cursor(out.origin.ip))


class X86Decoded(IntFlag):
    """Decoded x86 modifier bits in Instruction.modifiers and X86Inst.modifiers.

    They differ from the X86Modifiers selection flags. SEGMENT holds the
    segment or hint prefix byte. SCC and DFV hold the CCMP and CTEST source
    condition plus one and the default flags.
    """
    NONE = 0
    NF = 1
    NDD = 2
    REX2 = 4
    EVEX = 8
    LOCK = 16
    ADDRESS_OVERRIDE = 32
    REL_IP_OVERRIDE = 64
    SEGMENT = 0xFF00
    MASK = 7 << 16
    ZEROING = 1 << 19
    BROADCAST = 1 << 20
    ROUNDING = 7 << 21
    PPX = 1 << 24
    ZU = 1 << 25
    SCC = 15 << 28
    DFV = 15 << 32
    HINT_F2 = 1 << 36
    HINT_F3 = 1 << 37
    HINT_66 = 1 << 38
    INVALID_ENCODING = 1 << 62
    INVALID_LOCK = 1 << 63


class ArmDecoded(IntFlag):
    """Decoded A64 modifier bits in Instruction.modifiers.

    The Should-Be-Zero, Should-Be-One and unprivileged bits have their own
    ARM_* constants.
    """
    NONE = 0
    WRITEBACK = 1 << 8
    POST_INDEX = 1 << 9
    PAGE = 1 << 11
    SCALABLE = 1 << 14
    LINK = 1 << 15
    INDEXED = 1 << 28
    COPY_UNUSED = 31 << 32
    MATRIX = 1 << 42


def _branch64_form(out: abi.ArmBranch64Form) -> ArmBranch64Form:
    name = C.string_at(out.name.data, out.name.len).decode()
    return ArmBranch64Form(name, out.code, out.options, bool(out.uses_condition), out.compare_bits or None)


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
        entries[out.code] = _branch64_form(out)
        at += 1


def arm_branch64_from_code(code: int) -> ArmBranch64Form | None:
    """The branch catalog entry of a decoded A64 form ID, or None."""
    out = abi.ArmBranch64Form()
    rc = abi.lib().va_arm_branch64_from_code(_uint(code, 32), out)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return _branch64_form(out)


def arm_integer_from_code(code: int) -> ArmIntegerForm | None:
    """The integer catalog entry of a decoded A64 form ID, or None."""
    out = abi.ArmIntegerForm()
    rc = abi.lib().va_arm_integer_from_code(_uint(code, 32), out)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    name = C.string_at(out.name.data, out.name.len).decode()
    return ArmIntegerForm(name, out.code, out.options, bool(out.conditional))


@dataclass(frozen=True, slots=True)
class ArmCryptoForm:
    """A64 crypto or CRC32 operation. options is the required option bit."""
    name: str
    code: int
    options: int

    @classmethod
    def _copy(cls, out: abi.ArmCryptoForm) -> ArmCryptoForm:
        return cls(C.string_at(out.name.data, out.name.len).decode(), out.code, out.options)

    def make(self, profile: Profile, *args: Operand, ip: int = 0) -> Instruction:
        """Assemble with operands in printed order, as arm_crypto_make does."""
        return arm_crypto_make(profile, self.code, *args, ip=ip)


def arm_crypto_forms() -> dict[int, ArmCryptoForm]:
    """Every A64 crypto and CRC32 operation keyed by form ID."""
    entries = {}
    out = abi.ArmCryptoForm()
    at = 0
    while True:
        rc = abi.lib().va_arm_crypto_at(at, out)
        if rc == Status.END:
            return entries
        if rc:
            raise VarchaError(Status(rc))
        entries[out.code] = ArmCryptoForm._copy(out)
        at += 1


def arm_crypto_from_code(code: int) -> ArmCryptoForm | None:
    """The crypto or CRC32 operation of a decoded A64 form ID, or None."""
    out = abi.ArmCryptoForm()
    rc = abi.lib().va_arm_crypto_from_code(_uint(code, 32), out)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmCryptoForm._copy(out)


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
    options: int
    arity: int
    is_load: bool
    writeback: bool
    has_label: bool

    @classmethod
    def _copy(cls, f: abi.ArmPAuthForm) -> ArmPAuthForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        return cls(name, f.code, f.options, f.arity, bool(f.is_load),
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
    options: int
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


ARM_SYSTEM_SBZ = 1 << 45
ARM_INTEGER_SBO = 1 << 48
ARM_FP_SBZ = 1 << 49


@dataclass(frozen=True)
class ArmIntegerForm:
    name: str
    code: int
    options: int
    conditional: bool

    def make(self, profile: Profile, *args: Operand, condition: int | None = None,
             ip: int = 0) -> Instruction:
        """Assemble this A64 form. Conditions are required exactly for select and compare."""
        return _arm64_conditional(abi.lib().va_arm_integer_make, profile, self.code, args,
                                  condition, ip)


def arm_w(index: int) -> Operand:
    """W0 through W30, or WZR for index 31."""
    return Operand.reg(_uint(index, 5))


def arm_x(index: int) -> Operand:
    """X0 through X30, or XZR for index 31."""
    return Operand.reg(32 + _uint(index, 5))


def arm_sp() -> Operand:
    """64-bit stack pointer, distinct from XZR."""
    return Operand.reg(64)


def arm_wsp() -> Operand:
    """32-bit stack pointer, distinct from WZR."""
    return Operand.reg(65)


class ArmAddressingKind(IntEnum):
    PLAIN = 0
    PRE_INDEX = 1
    POST_INDEX = 2
    INDEX = 3


class ArmExtend(IntEnum):
    """Register index extension, numbered as the A64 option field."""
    UXTW = 2
    LSL = 3
    SXTW = 6
    SXTX = 7


@dataclass(frozen=True, slots=True)
class ArmAddressing:
    """Explicit transfer addressing for arm_select.

    PRE_INDEX and POST_INDEX choose the base-updating form. INDEX chooses a
    register offset with an explicit extend, shifted by the element size if
    shifted is set. The addressing never comes from the operands.
    """
    kind: ArmAddressingKind = ArmAddressingKind.PLAIN
    extend: ArmExtend | None = None
    shifted: bool = False

    @classmethod
    def pre_index(cls) -> ArmAddressing:
        return cls(ArmAddressingKind.PRE_INDEX)

    @classmethod
    def post_index(cls) -> ArmAddressing:
        return cls(ArmAddressingKind.POST_INDEX)

    @classmethod
    def index(cls, extend: ArmExtend, shifted: bool = False) -> ArmAddressing:
        return cls(ArmAddressingKind.INDEX, ArmExtend(extend), bool(shifted))

    def _raw(self) -> abi.ArmAddressing:
        kind = ArmAddressingKind(self.kind)
        if (kind == ArmAddressingKind.INDEX) != (self.extend is not None) or \
                (self.shifted and kind != ArmAddressingKind.INDEX):
            raise VarchaError(Status.OPERAND)
        extend = 0 if self.extend is None else ArmExtend(self.extend)
        return abi.ArmAddressing(kind, extend, int(bool(self.shifted)), 0)


def arm_select(mnemonic: str, *args: Operand | Memory | int, profile: Profile | None = None,
               condition: int | None = None, ip: int = 0,
               addressing: ArmAddressing | None = None) -> Instruction:
    """Select a checked A64 instruction by name. Integers are unsigned immediates.

    Memory uses raw register numbers, width in bits per element and byte
    displacements. Set scale=1 for an unshifted index (including W0).
    Use Operand.target for absolute addresses. Supply the condition separately
    for conditional selects, compares, B.cond and BC.cond. Pass addressing
    for writeback or an explicitly extended index. A request matching two
    forms raises VarchaError with Status.CONTEXT.
    """
    if not isinstance(mnemonic, str):
        raise TypeError("expected a mnemonic string")
    if profile is None:
        profile = Profile.default(Target.ARM)
    dll = abi.lib()
    if not hasattr(dll, "va_arm_select"):
        raise VarchaError(Status.UNSUPPORTED)
    operands = tuple(a if isinstance(a, Operand) else
                     Operand.mem(a) if isinstance(a, Memory) else Operand.imm(_uint(a))
                     for a in args)
    build = dll.va_arm_select
    if addressing is not None:
        raw = addressing._raw()

        def build(p, at, name, cond, ops, count, out):
            return dll.va_arm_select_with(p, at, name, cond, ops, count, raw, out)
    return _arm64_conditional(build, profile, mnemonic, operands, condition, ip)


def arm_select_arranged(mnemonic: str, *args: Operand | Memory | int,
                        arrangement: ArmArrangement, profile: Profile | None = None,
                        ip: int = 0) -> Instruction:
    """Select an SVE or SME form by name, operands and element arrangement.

    Integers are unsigned immediates. Exactly one form must match: several
    raise VarchaError with Status.CONTEXT.
    """
    if not isinstance(mnemonic, str):
        raise TypeError("expected a mnemonic string")
    if not isinstance(arrangement, ArmArrangement):
        raise TypeError("expected an ArmArrangement")
    if profile is None:
        profile = Profile.default(Target.ARM)
    operands = tuple(a if isinstance(a, Operand) else
                     Operand.mem(a) if isinstance(a, Memory) else Operand.imm(_uint(a))
                     for a in args)
    raw = arrangement._raw()
    dll = abi.lib()

    def build(p, at, name, cond, ops, count, out):
        return dll.va_arm_select_arranged(p, at, name, ops, count, C.byref(raw), out)
    return _arm64_conditional(build, profile, mnemonic, operands, None, ip)


def arm_scalable_forms(name: str | None = None) -> tuple[int, ...]:
    """SVE and SME form IDs with a canonical name, or all of them, sorted by name and ID."""
    buffers = abi.Buffers()
    key = None
    if name is not None:
        raw = name.encode("utf-8")
        key = C.byref(abi.Name(buffers.address(raw), len(raw)))
    dll = abi.lib()
    needed = abi.Size()
    rc = dll.va_arm_scalable_forms(key, None, 0, needed)
    if rc not in (Status.OK, Status.CAPACITY):
        raise VarchaError(Status(rc))
    codes = (abi.U32 * needed.value)()
    rc = dll.va_arm_scalable_forms(key, codes, len(codes), needed)
    if rc:
        raise VarchaError(Status(rc))
    return tuple(codes)


def arm_sme_tile_index(register: int) -> int:
    """The tile number of a ZA tile register ID."""
    out = abi.U8()
    rc = abi.lib().va_arm_sme_tile_index(_uint(register, 16), out)
    if rc:
        raise VarchaError(Status(rc))
    return out.value


def _arm64_conditional(build, profile: Profile, code: int | str, args: tuple[Operand, ...],
                       condition: int | None, ip: int) -> Instruction:
    buffers = abi.Buffers()
    operands = (abi.Operand * len(args))(*(a._raw(buffers) for a in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    cond = -1 if condition is None else _uint(condition, 8)
    if isinstance(code, str):
        raw = code.encode("utf-8")
        key = abi.Name(buffers.address(raw), len(raw))
    else:
        key = _uint(code, 32)
    rc = build(profile._raw(), _uint(ip), key, cond, operands, len(args), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, profile, Cursor(ip))


@dataclass(frozen=True, slots=True)
class ArmHint:
    """A seven-bit A64 HINT selector. Unassigned selectors have no name."""
    selector: int
    name: str | None
    keyword: str | None

    @classmethod
    def _copy(cls, out: abi.ArmHint) -> ArmHint:
        if not out.assigned:
            return cls(out.selector, None, None)
        keyword = C.string_at(out.keyword.data, out.keyword.len).decode() if out.keyword.len else None
        return cls(out.selector, C.string_at(out.name.data, out.name.len).decode(), keyword)


def arm_hint(selector: int) -> ArmHint:
    """Describe a HINT selector 0..127."""
    out = abi.ArmHint()
    rc = abi.lib().va_arm_hint_at(_uint(selector, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmHint._copy(out)


class ArmAmxOp(IntEnum):
    """Apple AMX operations. Values equal the selector except CLR."""
    LDX = 0
    LDY = 1
    STX = 2
    STY = 3
    LDZ = 4
    STZ = 5
    LDZI = 6
    STZI = 7
    EXTRX = 8
    EXTRY = 9
    FMA64 = 10
    FMS64 = 11
    FMA32 = 12
    FMS32 = 13
    MAC16 = 14
    FMA16 = 15
    FMS16 = 16
    SET = 17
    VECINT = 18
    VECFP = 19
    MATINT = 20
    MATFP = 21
    GENLUT = 22
    CLR = 23


def arm_amx_make(profile: Profile, op: ArmAmxOp, xt: int | None = None, *, ip: int = 0) -> Instruction:
    """Construct an Apple AMX operation with X register number xt (31 is XZR).

    SET and CLR take no register. The profile needs the Apple AMX option.
    """
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    reg = -1 if xt is None else _uint(xt, 8)
    rc = abi.lib().va_arm_amx_make(profile._raw(), _uint(ip), ArmAmxOp(op), reg, out)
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
        entries[out.code] = ArmIntegerForm(name, out.code, out.options, bool(out.conditional))
        at += 1


@dataclass(frozen=True, slots=True)
class ArmLoadAddress:
    """Nominal first byte and optional (register ID, new value) pair."""
    address: int
    writeback: tuple[int, int] | None = None


@dataclass(frozen=True, slots=True)
class ArmLoadInfo:
    """GPR families 0..30, SP in bit 31. Pairs count both elements.

    Sizes are nominal. An exclusive or conditional write may not occur.
    """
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


def arm_simd_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Build a checked A64 FP or Advanced SIMD form from a canonical code and typed operands."""
    fn = getattr(abi.lib(), "va_arm_simd_make", None)
    if fn is None:
        raise VarchaError(Status.UNSUPPORTED)
    return _arm64_make(fn, profile, code, args, ip)


def arm_crypto_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Build a checked A64 crypto or CRC32 operation from a canonical code and typed operands."""
    fn = getattr(abi.lib(), "va_arm_crypto_make", None)
    if fn is None:
        raise VarchaError(Status.UNSUPPORTED)
    return _arm64_make(fn, profile, code, args, ip)


def arm_saturation_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Build a checked A64 saturating SIMD operation from a form ID and typed operands."""
    fn = getattr(abi.lib(), "va_arm_saturation_make", None)
    if fn is None:
        raise VarchaError(Status.UNSUPPORTED)
    return _arm64_make(fn, profile, code, args, ip)


def arm_fp_conversion_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Build a checked A64 SIMD FP conversion, rounding or widening product from a form ID and typed operands."""
    fn = getattr(abi.lib(), "va_arm_fp_conversion_make", None)
    if fn is None:
        raise VarchaError(Status.UNSUPPORTED)
    return _arm64_make(fn, profile, code, args, ip)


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
    options: int
    code: int
    operation: ArmMteOperation
    address: ArmMteAddress

    @classmethod
    def _copy(cls, raw: abi.ArmMteForm) -> ArmMteForm:
        return cls(C.string_at(raw.name.data, raw.name.len).decode(), raw.options, raw.code,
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


@dataclass(frozen=True, slots=True)
class ArmMteResolvedAddress:
    """First covered byte, tag count, ordinary data bytes written and optional (reg, value)."""
    address: int
    granules: int
    written_bytes: int
    writeback: tuple[int, int] | None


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

    @property
    def fpsr_reset(self) -> ArmFpsr | None:
        """FPSR replacement caused by the SM change, or None without a reset."""
        return ArmFpsr(0x0800009F) if self.reset_sve else None

    @property
    def fpmr_reset(self) -> int | None:
        """FPMR replacement on a change of SM, where FPMR exists."""
        return 0 if self.reset_sve else None


@dataclass(frozen=True)
class ArmSmeInfo:
    """ZA masks use the sixteen Q tiles. Check options and extensions in separate
    profile words. Compare the runtime streaming length with minimum_svl in bits."""
    options: int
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


class ArmSmeTileShape(IntEnum):
    ADD = 0
    LOAD = 1
    STORE = 2
    TO_ZA = 3
    FROM_ZA = 4


@dataclass(frozen=True, slots=True)
class ArmSmeTileForm:
    """A ZA tile or whole-row transfer, movement or tile addition."""
    name: str
    code: int
    za_bits: int
    orientation: ArmSmeOrientation
    count: int
    shape: ArmSmeTileShape

    @classmethod
    def _copy(cls, f: abi.ArmSmeTileForm) -> ArmSmeTileForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        return cls(name, f.code, f.za_bits, ArmSmeOrientation(f.orientation),
                   f.count, ArmSmeTileShape(f.shape))

    def example(self) -> Instruction:
        """Get a byte-free operand template on a supporting profile."""
        if arm_sme_tile_from_code(self.code) != self:
            raise VarchaError(Status.OPERAND)
        return arm_sme_tile_example(self.code)

    def make(self, profile: Profile, *args: Operand, ip: int = 0) -> Instruction:
        """Construct from canonical operands in the order shown by example()."""
        if arm_sme_tile_from_code(self.code) != self:
            raise VarchaError(Status.OPERAND)
        return arm_sme_make(profile, self.code, *args, ip=ip)


def arm_sme_tile_forms() -> dict[int, ArmSmeTileForm]:
    """Tile additions, tile and row memory operations, MOVA and MOVAZ."""
    out = abi.ArmSmeTileForm()
    forms = {}
    while True:
        rc = abi.lib().va_arm_sme_tile_at(len(forms), out)
        if rc == Status.END:
            return forms
        if rc:
            raise VarchaError(Status(rc))
        if out.code in forms:
            raise RuntimeError("duplicate SME tile form ID")
        forms[out.code] = ArmSmeTileForm._copy(out)


def arm_sme_tile_from_code(code: int) -> ArmSmeTileForm:
    """Resolve a fixed tile operation ID with variable operand fields clear."""
    out = abi.ArmSmeTileForm()
    rc = abi.lib().va_arm_sme_tile_from_code(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmSmeTileForm._copy(out)


def arm_sme_tile_select(name: str, za_bits: int, orientation: ArmSmeOrientation,
                        count: int, shape: ArmSmeTileShape) -> ArmSmeTileForm:
    """Match name, ZA width (0 for a whole row), orientation, size and operation."""
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = abi.ArmSmeTileForm()
    rc = abi.lib().va_arm_sme_tile_select(key, _uint(za_bits, 16), _uint(orientation, 8),
                                          _uint(count, 8), _uint(shape, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmSmeTileForm._copy(out)


def arm_sme_tile_example(code: int) -> Instruction:
    """Construct a byte-free example with the feature bits required by this form."""
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_sme_tile_example(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return Instruction._copy(out, Profile._from_abi(out.profile), Cursor(0))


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
    options: int
    extensions: int
    layout: ArmSmeOuterLayout
    tile_bits: int
    source_bits: int
    left_count: int
    right_count: int

    @classmethod
    def _copy(cls, f: abi.ArmSmeOuterForm) -> ArmSmeOuterForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        return cls(name, f.code, f.options, f.extensions, ArmSmeOuterLayout(f.layout),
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


class ArmSmeArrayShape(IntEnum):
    UNARY = 0
    VECTOR = 1
    GROUP = 2
    INDEXED = 3


@dataclass(frozen=True, slots=True)
class ArmSmeArrayForm:
    """One ZA arithmetic shape. VGx can differ from the input register count."""
    name: str
    code: int
    za_bits: int
    source_bits: int
    vgx: int
    shape: ArmSmeArrayShape
    slices: int
    left_count: int
    right_count: int
    lanes: int
    left_aligned: bool

    @classmethod
    def _copy(cls, f: abi.ArmSmeArrayForm) -> ArmSmeArrayForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        return cls(name, f.code, f.za_bits, f.source_bits, f.vgx, ArmSmeArrayShape(f.shape),
                   f.slices, f.left_count, f.right_count, f.lanes, bool(f.left_aligned))

    def make(self, profile: Profile, *args: Operand, ip: int = 0) -> Instruction:
        """Supply W8–W11, first offset, the Z source starts and any lane."""
        if arm_sme_array_from_code(self.code) != self:
            raise VarchaError(Status.OPERAND)
        return arm_sme_make(profile, self.code, *args, ip=ip)


def arm_sme_array_forms() -> dict[int, ArmSmeArrayForm]:
    """All ZA array arithmetic forms keyed by normalized form ID."""
    out = abi.ArmSmeArrayForm()
    forms = {}
    while True:
        rc = abi.lib().va_arm_sme_array_at(len(forms), out)
        if rc == Status.END:
            return forms
        if rc:
            raise VarchaError(Status(rc))
        if out.code in forms:
            raise RuntimeError("duplicate SME array form ID")
        forms[out.code] = ArmSmeArrayForm._copy(out)


def arm_sme_array_from_code(code: int) -> ArmSmeArrayForm:
    """Look up a ZA arithmetic form with all operand bits clear."""
    out = abi.ArmSmeArrayForm()
    rc = abi.lib().va_arm_sme_array_from_code(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmSmeArrayForm._copy(out)


def arm_sme_array_select(name: str, za_bits: int, source_bits: int, vgx: int,
                         shape: ArmSmeArrayShape) -> ArmSmeArrayForm:
    """Select by ZA and source widths, VGx (zero when absent) and source shape."""
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = abi.ArmSmeArrayForm()
    rc = abi.lib().va_arm_sme_array_select(key, _uint(za_bits, 16), _uint(source_bits, 16),
                                           _uint(vgx, 8), _uint(shape, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmSmeArrayForm._copy(out)


class ArmSmeTransferAddress(IntEnum):
    INDEX = 1
    SCALED = 2


@dataclass(frozen=True, slots=True)
class ArmSmeTransferForm:
    """A fixed group-load/store form. Stride is measured in Z registers."""
    name: str
    code: int
    element_bits: int
    count: int
    stride: int
    address: ArmSmeTransferAddress
    store: bool
    non_temporal: bool

    @classmethod
    def _copy(cls, f: abi.ArmSmeTransferForm) -> ArmSmeTransferForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        return cls(name, f.code, f.element_bits, f.count, f.stride,
                   ArmSmeTransferAddress(f.address), bool(f.store), bool(f.non_temporal))

    def memory(self, base: int, index: int = 0, displacement: int = 0) -> Operand:
        """Check register IDs and the printed MUL VL multiplier."""
        if arm_sme_transfer_from_code(self.code) != self:
            raise VarchaError(Status.OPERAND)
        return arm_sme_transfer_memory(self.code, base, index, displacement)

    def build(self, profile: Profile, first: int, pn: int, address: Operand, *,
              ip: int = 0) -> Instruction:
        """Supply the first Z number (0..31) and PN number (8..15)."""
        if arm_sme_transfer_from_code(self.code) != self:
            raise VarchaError(Status.OPERAND)
        return arm_sme_transfer_build(profile, self.code, first, pn, address, ip=ip)


def arm_sme_transfer_forms() -> dict[int, ArmSmeTransferForm]:
    """Consecutive and strided group transfers keyed by fixed form ID."""
    out = abi.ArmSmeTransferForm()
    forms = {}
    while True:
        rc = abi.lib().va_arm_sme_transfer_at(len(forms), out)
        if rc == Status.END:
            return forms
        if rc:
            raise VarchaError(Status(rc))
        if out.code in forms:
            raise RuntimeError("duplicate SME transfer form ID")
        forms[out.code] = ArmSmeTransferForm._copy(out)


def arm_sme_transfer_from_code(code: int) -> ArmSmeTransferForm:
    """Resolve the normalized form ID, with variable operand fields clear."""
    out = abi.ArmSmeTransferForm()
    rc = abi.lib().va_arm_sme_transfer_from_code(_uint(code, 32), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmSmeTransferForm._copy(out)


def arm_sme_transfer_select(name: str, count: int, stride: int,
                            address: ArmSmeTransferAddress) -> ArmSmeTransferForm:
    """Match mnemonic, group size, register stride and addressing mode."""
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = abi.ArmSmeTransferForm()
    rc = abi.lib().va_arm_sme_transfer_select(key, _uint(count, 8), _uint(stride, 8),
                                              _uint(address, 8), out)
    if rc:
        raise VarchaError(Status(rc))
    return ArmSmeTransferForm._copy(out)


def arm_sme_transfer_memory(code: int, base: int, index: int = 0, displacement: int = 0) -> Operand:
    """Use X/SP base ID and X/XZR index ID or index 0 with a MUL VL offset."""
    out = abi.Operand()
    rc = abi.lib().va_arm_sme_transfer_memory(_uint(code, 32), _uint(base, 16),
                                              _uint(index, 16), _signed(displacement), out)
    if rc:
        raise VarchaError(Status(rc))
    return Operand._copy(out)


def arm_sme_transfer_build(profile: Profile, code: int, first: int, pn: int,
                           address: Operand, *, ip: int = 0) -> Instruction:
    """Construct a group transfer using Z and PN numbers and a memory operand."""
    buffers = abi.Buffers()
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    rc = abi.lib().va_arm_sme_transfer_build(profile._raw(), _uint(ip), _uint(code, 32),
                                             _uint(first, 8), _uint(pn, 8),
                                             address._raw(buffers), out)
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
    FEXPA = 15
    CPY_IMM_ZERO = 16
    CPY_IMM_MERGE = 17
    CPY_IMM_ZERO_LSL8 = 18
    CPY_IMM_MERGE_LSL8 = 19
    BRKA_ZERO = 20
    BRKA_MERGE = 21
    BRKB_ZERO = 22
    BRKB_MERGE = 23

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
    options: int
    extensions: int
    streaming_options: int
    streaming_extensions: int

    @classmethod
    def _copy(cls, f: abi.ArmSveFpForm) -> ArmSveFpForm:
        name = C.string_at(f.name.data, f.name.len).decode()
        fields = tuple(ArmSveFpField(kind) for kind in f.fields if kind)
        return cls(name, f.code, fields, tuple(f.element_bits[:len(fields)]),
                   ArmSvePolicy(f.policy), f.reads, f.writes, f.lanes, bool(f.reads_fpmr),
                   f.options, f.extensions, f.streaming_options, f.streaming_extensions)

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
class ArmArrangement:
    """Element arrangement of an SVE or SME request, as assembly writes it.

    element_bits holds the suffix width of each operand in bits, zero for
    none, so z0.s, p0/m, z0.s, z1.s is elements(32, 0, 32, 32). An int
    applies one width to every sized operand. Add constraints with the
    with_* methods. Instruction.arm_arrangement recovers one.
    """
    element_bits: tuple[int, int, int, int, int] | int = (0, 0, 0, 0, 0)
    predicate: ArmSvePolicy | None = None
    shift: int | None = None
    registers: tuple[tuple[int, ...], tuple[int, ...]] | None = None
    group: tuple[int, int] | None = None
    za_bits: int | None = None
    orientation: ArmSmeOrientation | None = None
    extend: tuple[ArmSveExtend, int] | None = None

    @classmethod
    def elements(cls, *bits: int) -> ArmArrangement:
        """The exact width of each operand position, zero for no suffix."""
        if len(bits) > 5:
            raise ValueError("an arrangement has at most five operands")
        return cls(tuple(bits) + (0,) * (5 - len(bits)))  # type: ignore[arg-type]

    @classmethod
    def uniform(cls, bits: int) -> ArmArrangement:
        """One width for every sized operand, as in add z0.s, z1.s, z2.s."""
        return cls(bits)

    @property
    def is_uniform(self) -> bool:
        return isinstance(self.element_bits, int)

    def with_predicate(self, policy: ArmSvePolicy) -> ArmArrangement:
        """Require /m (MERGE) or /z (ZERO) on the governing predicate."""
        return replace(self, predicate=ArmSvePolicy(policy))

    def with_shift(self, bits: int) -> ArmArrangement:
        """Require the LSL of an immediate, 0 or 8."""
        return replace(self, shift=bits)

    def with_registers(self, registers: Iterable[int], stride: Iterable[int]) -> ArmArrangement:
        """Require the register count and stride of each operand's list."""
        return replace(self, registers=(tuple(registers), tuple(stride)))

    def with_group(self, vgx: int, slices: int) -> ArmArrangement:
        """Require a ZA array group (0, 2 or 4) and slice count."""
        return replace(self, group=(vgx, slices))

    def with_za(self, bits: int) -> ArmArrangement:
        """Require the element width of the ZA tile or array view, 0 if untyped."""
        return replace(self, za_bits=bits)

    def with_orientation(self, orientation: ArmSmeOrientation) -> ArmArrangement:
        return replace(self, orientation=ArmSmeOrientation(orientation))

    def with_extend(self, extend: ArmSveExtend, address_bits: int) -> ArmArrangement:
        """Require the extend and lane width of a vector address."""
        return replace(self, extend=(ArmSveExtend(extend), address_bits))

    def _raw(self) -> abi.ArmArrangement:
        out = abi.ArmArrangement()
        if isinstance(self.element_bits, int):
            out.element_bits[0] = _uint(self.element_bits, 16)
            out.uniform = 1
        else:
            if len(self.element_bits) != 5:
                raise ValueError("element_bits needs five widths")
            for k, bits in enumerate(self.element_bits):
                out.element_bits[k] = _uint(bits, 16)
        if self.predicate is not None:
            out.require |= 1
            out.predicate = _uint(self.predicate, 8)
        if self.shift is not None:
            out.require |= 2
            out.shift = _uint(self.shift, 8)
        if self.registers is not None:
            registers, stride = self.registers
            if len(registers) > 5 or len(stride) > 5:
                raise ValueError("an arrangement has at most five operands")
            out.require |= 4
            for k, n in enumerate(registers):
                out.registers[k] = _uint(n, 8)
            for k, n in enumerate(stride):
                out.stride[k] = _uint(n, 8)
        if self.group is not None:
            out.require |= 8
            out.vgx, out.slices = (_uint(v, 8) for v in self.group)
        if self.za_bits is not None:
            out.require |= 16
            out.za_bits = _uint(self.za_bits, 16)
        if self.orientation is not None:
            out.require |= 32
            out.orientation = _uint(self.orientation, 8)
        if self.extend is not None:
            out.require |= 64
            out.extend = _uint(self.extend[0], 8)
            out.address_bits = _uint(self.extend[1], 8)
        return out

    @classmethod
    def _copy(cls, r: abi.ArmArrangement) -> ArmArrangement:
        bits: tuple[int, int, int, int, int] | int = (
            r.element_bits[0] if r.uniform else tuple(r.element_bits))  # type: ignore[assignment]
        return cls(bits,
                   ArmSvePolicy(r.predicate) if r.require & 1 else None,
                   r.shift if r.require & 2 else None,
                   (tuple(r.registers), tuple(r.stride)) if r.require & 4 else None,
                   (r.vgx, r.slices) if r.require & 8 else None,
                   r.za_bits if r.require & 16 else None,
                   ArmSmeOrientation(r.orientation) if r.require & 32 else None,
                   (ArmSveExtend(r.extend), r.address_bits) if r.require & 64 else None)


@dataclass(frozen=True, slots=True)
class ArmSveInfo:
    """Predicate policy and register masks for one A64 scalable operation.

    The transfer size counts all lanes before predication and faults. For
    gather and scatter the contiguous footprint is unknown. The index
    extension and the signedness of the loaded data are independent.
    The offset resolves a MUL VL displacement. Both use bytes and stay None
    when the vector length is unknown or the field does not apply.
    """
    options: int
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
    streaming_options: int = 0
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


class ArmSveArithmeticShape(IntEnum):
    """Operand arrangement of predicated SVE integer arithmetic and selection."""
    TIED = 0
    WIDE = 1
    IMMEDIATE = 2
    MULTIPLY = 3
    INDEPENDENT = 4


@dataclass(frozen=True, slots=True)
class ArmSveArithmetic:
    """A tied form requires its destination again as the third operand."""
    element_bits: int
    shape: ArmSveArithmeticShape
    policy: ArmSvePolicy
    tied: bool


def arm_sve_arithmetic_examples() -> dict[int, Instruction]:
    """Templates with all four operands and the primary profile enabled."""
    return _arm64_examples(abi.lib().va_arm_sve_arithmetic_at)


def arm_sve_arithmetic_info(code: int) -> ArmSveArithmetic | None:
    """Read policy and operand roles from a form ID, or None for other forms."""
    out = abi.ArmSveArithmetic()
    rc = abi.lib().va_arm_sve_arithmetic_info(_uint(code, 32), out)
    if rc == Status.UNSUPPORTED:
        return None
    if rc:
        raise VarchaError(Status(rc))
    return ArmSveArithmetic(out.element_bits, ArmSveArithmeticShape(out.shape),
                            ArmSvePolicy(out.policy), bool(out.tied))


def arm_sve_arithmetic_select(name: str, element_bits: int, shape: ArmSveArithmeticShape) -> int:
    """Select a form for arm_sve_make. Supply Zd, Pg, Zn, then Zm or a shift amount."""
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = abi.U32()
    rc = abi.lib().va_arm_sve_arithmetic_select(key, _uint(element_bits, 16), _uint(shape, 8), out)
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
ARM_UNPRIVILEGED = 1 << 40


@dataclass(frozen=True, slots=True)
class ArmScalar64Info:
    """A64 scalar operand masks, implicit link write and effective flow."""
    w_read: int
    x_read: int
    w_written: int
    x_written: int
    implicit_x_written: int
    gpr_read: int
    gpr_written: int
    link: int | None
    pc_relative: bool
    pc_read: bool
    condition_passed: bool | None
    flow: Flow
    effects: Effects


def arm_condition_holds(condition: int, nzcv: int) -> bool:
    """Evaluate an A64 condition with N, Z, C, V in bits 3 through 0."""
    fn = getattr(abi.lib(), "va_arm_condition_holds", None)
    if fn is None:
        raise VarchaError(Status.UNSUPPORTED)
    result = abi.U8()
    rc = fn(_uint(condition, 4), _uint(nzcv, 4), result)
    if rc:
        raise VarchaError(Status(rc))
    return bool(result.value)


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
    options: int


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


def arm_atomic_examples() -> dict[int, Instruction]:
    """Integer atomic, ordered and exclusive transfer examples by A64 code."""
    return _arm64_examples(abi.lib().va_arm_atomic_at)


def arm_atomic_select(operation: ArmAtomicOperation, order: ArmAtomicOrder,
                      element_bits: int, elements: int = 1) -> int:
    """Select by encoded ordering, memory width per element and element count."""
    code = abi.U32()
    rc = abi.lib().va_arm_atomic_select(_uint(operation, 8), _uint(order, 8),
                                       _uint(element_bits, 8), _uint(elements, 8), code)
    if rc:
        raise VarchaError(Status(rc))
    return code.value


def arm_atomic_make(profile: Profile, code: int, *args: Operand, ip: int = 0) -> Instruction:
    """Use canonical operand order, including both CASP pairs and explicit ZR results."""
    return _arm64_make(abi.lib().va_arm_atomic_make, profile, code, args, ip)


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

    def exact(self) -> Instruction:
        """Check the edited form, refresh effects and remove source bytes.

        A64 retains the validation IP. x86 defers placement from IP zero.
        Keep the original instruction for replay or source-aware relocation.
        """
        dll = abi.lib()
        if not hasattr(dll, "va_exact"):
            raise VarchaError(Status.UNSUPPORTED)
        buffers = abi.Buffers()
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = dll.va_exact(self._raw(buffers), out)
        if rc:
            raise VarchaError(Status(rc))
        return Instruction._copy(out, self.profile, Cursor(out.origin.ip, out.origin.a, out.origin.b, out.origin.position))

    def normalized(self, ip: int | None = None) -> Instruction:
        """Recompute all metadata from the edited encoding at its new location."""
        origin = self.origin if ip is None else replace(self.origin, ip=ip)
        wire = self.encode(origin.ip)
        i, _ = step(self.profile, wire, origin)
        if i is None or len(i.bytes) != len(wire):
            raise VarchaError(Status.INVALID, offset=origin.position)
        return i

    def _query_source(self) -> Instruction:
        # A nonempty span asks the native API to inspect the original bytes.
        # Edits keep it for relocation. Validate edited x86 fields directly
        # so unresolved targets need no placement. Re-encode edited A64
        # decodes to retain noncanonical DUP/INS metadata.
        if self._pristine or not self.bytes:
            return self
        if self.profile.target == Target.X86:
            return replace(self, bytes=b"")
        return self.normalized()

    def _format_source(self) -> Instruction:
        # Some listings need the physical bytes of an edited encoding.
        return self if self._pristine or not self.bytes else self.normalized()

    def x86_legacy38_implicit(self) -> X86Legacy38Implicit | None:
        """Return modeled implicit register accesses for a legacy 0F 38 form."""
        source = self._query_source()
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
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.X86D3NowInfo()
        status = abi.lib().va_x86_d3now_query(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X86D3NowInfo(out.extensions, out.selector)

    def x86_padlock_info(self, model: X86PadLockModel = X86PadLockModel.UNION) -> X86PadLockInfo | None:
        """Return implicit access masks when the operation has known semantics."""
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.X86PadLockInfo()
        status = abi.lib().va_x86_padlock_query_for(source._raw(buffers), X86PadLockModel(model), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        access = (X86PadLockAccess(out.gpr_read, out.gpr_written, out.memory_read,
                                   out.memory_written) if out.known_access else None)
        return X86PadLockInfo(X86PadLockOp(out.operation), out.extensions, X86Repeat(out.repeat),
                              out.address_bits, access)

    def x86_string_info(self, count: int, rflags: int = 0) -> X86StringInfo | None:
        """Describe one string operation for the incoming count and RFLAGS.

        The step is signed. Iteration bounds assume normal completion.
        F2 on a non-comparison has no portable bounds.
        """
        source = self._query_source()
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

    def x86_masked_memory_use(self, mask: int, *, stream_origin: int | None = None,
                              permute_indices: Iterable[int] | None = None,
                              remaining_mask: int | None = None) -> tuple[X86Use, int, int]:
        """Return nominal memory use, element width and active memory element bits.

        Pass the original EVEX/MVEX k value or packed vector sign bits. Output bit j
        denotes VSIB lane j or byte offset j * element_bits // 8 from a scalar
        origin. This reports data dependencies and cannot predict faults.

        MVEX may need the nominal linear stream origin, the 16 original
        VPERMD index dwords, or the remaining mask observed after one
        successful gather or scatter invocation. Supply at most one.
        """
        if sum(x is not None for x in (stream_origin, permute_indices, remaining_mask)) > 1:
            raise ValueError("conflicting MVEX contexts")
        context = ()
        if stream_origin is not None:
            context = (1, _uint(stream_origin))
        elif permute_indices is not None:
            packed = 0
            count = 0
            for index in permute_indices:
                if count == 16:
                    raise ValueError("expected 16 VPERMD indices")
                packed |= (_uint(index, 32) & 15) << (4 * count)
                count += 1
            if count != 16:
                raise ValueError("expected 16 VPERMD indices")
            context = (2, packed)
        elif remaining_mask is not None:
            context = (3, _uint(remaining_mask, 16))
        source = self._query_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        event, bits, active = abi.X86Use(), abi.U8(), abi.U64()
        symbol = "va_x86_mvex_masked_memory_use" if context else "va_x86_masked_memory_use"
        query = getattr(abi.lib(), symbol, None)
        if query is None:
            raise VarchaError(Status.UNSUPPORTED)
        status = query(view, _uint(mask), *context, event, bits, active)
        if status:
            raise VarchaError(Status(status))
        return X86Use._copy(event), bits.value, active.value

    def x86_bit_string_use(self, index: int) -> tuple[X86Use, int]:
        """Resolve the memory word and bit of register-indexed BT/BTS/BTR/BTC.

        Supply the raw register bits. The operand width determines the sign.
        The returned memory event can be evaluated with virtual_address().
        """
        source = self._query_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        event, bit = abi.X86Use(), abi.U8()
        status = abi.lib().va_x86_bit_string_use(view, _uint(index), event, bit)
        if status:
            raise VarchaError(Status(status))
        return X86Use._copy(event), bit.value

    def x86_usage(self, *, stack_bits: int | None = None,
                  repeat_count: int | None = None) -> X86Usage:
        """Return ordered uses and nominal stack change. Check unknown for limitations.

        By default the stack follows the code width. Set stack_bits to 16 or 32
        for a legacy stack with a known SS.B bit. In 64-bit mode only 64 is valid.
        A known initial repeat_count refines REP string dependencies. Memory
        entries describe a single element even when more iterations are possible.
        """
        if stack_bits is not None and (type(stack_bits) is not int or stack_bits not in (16, 32, 64)):
            raise ValueError("stack_bits must be 16, 32 or 64")
        source = self._query_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        summary, n = abi.X86UsageInfo(), abi.Size()
        if repeat_count is not None:
            query = getattr(abi.lib(), "va_x86_usage_with_repeat", None)
            if query is None:
                raise VarchaError(Status.UNSUPPORTED)
            bits = source.profile.mode if stack_bits is None else stack_bits
            args = (view, bits, _uint(repeat_count), summary)
        elif stack_bits is None:
            query, args = abi.lib().va_x86_usage, (view, summary)
        else:
            query, args = abi.lib().va_x86_usage_with_stack, (view, stack_bits, summary)
        status = query(*args, None, 0, n)
        if status not in (Status.OK, Status.CAPACITY):
            raise VarchaError(Status(status))
        entries = (abi.X86Use * n.value)()
        if n.value:
            status = query(*args, entries, len(entries), n)
            if status:
                raise VarchaError(Status(status))
        uses = tuple(X86Use._copy(e) for e in entries)
        return X86Usage(Effects._copy(summary.effects), uses,
                        summary.stack_delta if summary.has_stack_delta else None,
                        X86Unknown(summary.unknown))

    def x86_cpuid(self, vendor: str | None = None) -> tuple[tuple[X86CpuidTest, ...], ...] | None:
        """CPUID alternatives for classified x86 encodings. Every test in one group must pass.

        None denotes an unclassified form. The query has no host CPU or OS dependency.
        Pass "AMD" or "Intel" to select PREFETCH enumeration rules for this
        decoded instruction. Passing a group alone cannot establish execution.
        """
        if vendor is not None and not isinstance(vendor, str):
            raise TypeError("vendor must be a string or None")
        key = None if vendor is None else vendor.lower()
        if key not in (None, "amd", "intel"):
            raise ValueError("expected AMD or Intel")
        code = {None: 0, "intel": 1, "amd": 2}[key]
        source = self._query_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        return _cpuid_groups(lambda out, n, needed: abi.lib().va_x86_cpuid_for(view, code, out, n, needed))

    def x86_op_info(self) -> X86OpInfo | None:
        """Per-form metadata of this instruction's form, or None if the profile lacks it.

        The query honours the 67h modifier, a short branch's target width
        and whether an operand is memory. It is slow compared with decoding.
        """
        from ._x86_info import _op_info_for
        return _op_info_for(self._query_source())

    def x86_diagnostics(self, cpl: int | None = None, *, monitor_user: bool | None = None,
                        vmx: X86VmxState = X86VmxState.UNKNOWN, in_smm: bool | None = None,
                        rsm_cpl0_only: bool | None = None) -> X86Diagnostics:
        """Check the profile's LOCK, hint and selected privilege rules.

        None leaves the CPL unknown. A clear requires_ring0 flag leaves other
        privilege checks open, as does a missing fault.
        """
        source = self._query_source()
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
                    cl: int | None = None, *, ip: int | None = None) -> X86Detail:
        """Architectural flags, CPU observations and physical byte spans.

        Without ip a pristine decode reports the original fields. Other
        inputs need a concrete encoding. Pass ip to select its placement.
        """
        source = self if self._pristine and ip is None else self.normalized(ip)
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
            *_x86_spans(d),
            C.string_at(d.source, d.source_len).decode() if d.source_len else None)

    def x86_double_shift_overflow(self, cpu: X86CPU, destination: int, source: int, *,
                                  cl: int | None = None) -> bool | None:
        """Measured undefined OF for SHLD/SHRD immediates or SHRD by CL.

        Pass both original data values. Supply cl only for a CL form, using
        the entire low byte of ECX even when some count bits are ignored.
        """
        item = self._query_source()
        buffers = abi.Buffers()
        value = item._raw(buffers)
        out = abi.U8()
        dll = abi.lib()
        name = "va_x86_double_shift_overflow" if cl is None else "va_x86_double_shift_overflow_cl"
        fn = getattr(dll, name, None)
        if fn is None:
            raise VarchaError(Status.UNSUPPORTED)
        count = () if cl is None else (_uint(cl, 8),)
        status = fn(value, X86CPU(cpu), _uint(destination, 64), _uint(source, 64), *count, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return bool(out.value)

    def x86_observe(self, cpu: X86CPU, *, cl: int | None = None, prior: int | None = None,
                    product: int | None = None, result: int | None = None,
                    operand: int | None = None) -> X86Observation | None:
        """Resolve measured undefined flags. Omitted inputs retain their dependencies."""
        source = self._query_source()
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
                                bool(inputs.overflow_carry), bool(inputs.overflow_invert),
                                inputs.carry_operand_mask)

    def x87_condition(self) -> X87Condition | None:
        """Condition codes of an ESC operation or WAIT, if documented."""
        source = self._query_source()
        buffers = abi.Buffers()
        value = source._raw(buffers)
        out = abi.X87Condition()
        status = abi.lib().va_x87_condition(value, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X87Condition(out.read, out.written, out.cleared, out.undefined,
                            out.if_complete, X87C1Source(out.c1))

    def x87_stack(self) -> X87StackEffect | None:
        """Effect on the x87 stack pointer after successful execution."""
        source = self._query_source()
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
        source = self._query_source()
        buffers = abi.Buffers()
        value = source._raw(buffers)
        out = abi.Conditional()
        status = abi.lib().va_x86_conditional(C.byref(value), _uint(rflags, 32), C.byref(out))
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return X86Conditional(out.condition, out.default_flags, bool(out.taken), Effects._copy(out.effects))

    def _x86_adjust(self, call) -> Instruction | None:
        buffers = abi.Buffers()
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        status = call(self._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        # Keep the source span as layout provenance, like any other edit.
        return self.edit(code=out.code, modifiers=out.modifiers)

    def x86_shorten(self) -> Instruction | None:
        """The short form of a checked direct JMP, Jcc, JKcc or XBEGIN, or None."""
        return self._x86_adjust(abi.lib().va_x86_shorten)

    def x86_promote(self) -> Instruction | None:
        """The near form of a relative Jcc, JMP or XBEGIN, or None."""
        return self._x86_adjust(abi.lib().va_x86_promote)

    def x86_set_relative_ip_width(self, bits: int) -> Instruction | None:
        """Switch a PC-relative memory operand between RIP (64) and EIP (32), or None."""
        width = _uint(bits, 8)
        return self._x86_adjust(lambda view, out: abi.lib().va_x86_set_relative_ip_width(view, width, out))

    def x86_pack(self) -> X86Inst:
        """Pack the current fields into a 48-byte record. Effects are not kept."""
        return X86Inst.pack(self)

    def arm_pack(self) -> ArmInst:
        """Pack the current Arm fields into a 32-byte record. Effects are rebuilt on expand."""
        return ArmInst.pack(self)

    def cil_pack(self) -> CilInst:
        """Pack a non-switch CIL instruction into a 32-byte owned record."""
        return CilInst.pack(self)

    def mips_pack(self) -> MipsInst:
        """Pack a MIPS instruction into a 32-byte owned record."""
        from ._mips import MipsInst as _Cls
        return _Cls.pack(self)

    def power_pack(self) -> PowerInst:
        """Pack a Power instruction into a 32-byte owned record."""
        from ._power import PowerInst as _Cls
        return _Cls.pack(self)

    def evm_pack(self) -> EvmInst:
        """Pack an EVM instruction into a 32-byte owned record."""
        from ._evm import EvmInst as _Cls
        return _Cls.pack(self)

    def lua_pack(self) -> LuaInst:
        """Pack a Lua/LuaJIT instruction into a 32-byte owned record."""
        from ._lua import LuaInst as _Cls
        return _Cls.pack(self)

    def cpython_pack(self) -> CpythonInst:
        """Pack a CPython instruction into a 32-byte owned record."""
        from ._cpython import CpythonInst as _Cls
        return _Cls.pack(self)

    def wasm_pack(self) -> WasmInst:
        """Pack a WebAssembly instruction into a 32-byte owned record."""
        from ._wasm import WasmInst as _Cls
        return _Cls.pack(self)

    def riscv_pack(self) -> RiscvInst:
        """Pack a RISC-V instruction into a 32-byte owned record."""
        from ._riscv import RiscvInst as _Cls
        return _Cls.pack(self)

    def pack(self):
        """Pack this instruction into its target's owned compact record."""
        target = self.profile.target
        if target == Target.X86:
            return self.x86_pack()
        if target == Target.ARM:
            return self.arm_pack()
        if target == Target.MIPS:
            return self.mips_pack()
        if target == Target.POWER:
            return self.power_pack()
        if target == Target.EVM:
            return self.evm_pack()
        if target == Target.LUA:
            return self.lua_pack()
        if target == Target.CPYTHON:
            return self.cpython_pack()
        if target == Target.WASM:
            return self.wasm_pack()
        if target == Target.CIL:
            return self.cil_pack()
        if target == Target.RISCV:
            return self.riscv_pack()
        raise VarchaError(Status.UNSUPPORTED)

    def arm_hint(self) -> ArmHint | None:
        """The HINT selector and spelling of an A64 hint instruction, or None."""
        out = abi.ArmHint()
        if not self._arm_query("va_arm_hint_query", out):
            return None
        return ArmHint._copy(out)

    def arm_amx_operation(self) -> ArmAmxOp | None:
        """The Apple AMX operation of this instruction, or None."""
        out = abi.U32()
        if not self._arm_query("va_arm_amx_query", out):
            return None
        return ArmAmxOp(out.value)

    def arm_condition(self) -> int | None:
        """Condition field 0..15 of a conditional A64 instruction, or None."""
        out = abi.U32()
        if not self._arm_query("va_arm_condition", out):
            return None
        return out.value

    def arm_integer_form(self) -> ArmIntegerForm | None:
        """The integer catalog entry of this A64 instruction's form, or None."""
        return arm_integer_from_code(self.code) if self._is_a64() else None

    def arm_branch64_form(self) -> ArmBranch64Form | None:
        """The branch catalog entry of this A64 instruction's form, or None."""
        return arm_branch64_from_code(self.code) if self._is_a64() else None

    def arm_crypto_form(self) -> ArmCryptoForm | None:
        """The crypto or CRC32 operation of this A64 instruction, or None."""
        return arm_crypto_from_code(self.code) if self._is_a64() else None

    def _is_a64(self) -> bool:
        return self.profile.target == Target.ARM and self.profile.mode == 64

    def x86_conditional_move(self, rflags: int) -> Effects | None:
        """Refine APX CMOVcc or CFCMOVcc accesses under known input flags."""
        source = self._query_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.Effects()
        status = abi.lib().va_x86_conditional_move(view, _uint(rflags, 32), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return Effects._copy(out)

    def arm_vector_effects(self) -> ArmVectorEffects | None:
        """Return register masks for Arm vector and floating-point operations."""
        source = self._query_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        out = abi.ArmVector()
        status = abi.lib().va_arm_vector_effects(view, out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmVectorEffects(out.vector_read, out.vector_written, out.gpr_read, out.gpr_written)

    def _arm_fp_query(self, name: str, nzcv: int | None, out: C.Structure) -> bool:
        fn = getattr(abi.lib(), name, None)
        if fn is None:
            raise VarchaError(Status.UNSUPPORTED)
        flags = -1 if nzcv is None else _uint(nzcv, 4)
        source = self._query_source()
        buffers = abi.Buffers()
        rc = fn(source._raw(buffers), flags, out)
        if rc == Status.UNSUPPORTED:
            return False
        if rc:
            raise VarchaError(Status(rc))
        return True

    def _arm_simd_query(self, name: str, out: C.Structure) -> ArmVectorEffects | None:
        fn = getattr(abi.lib(), name, None)
        if fn is None:
            raise VarchaError(Status.UNSUPPORTED)
        source = self._query_source()
        buffers = abi.Buffers()
        rc = fn(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        r = out.registers
        return ArmVectorEffects(r.vector_read, r.vector_written, r.gpr_read, r.gpr_written)

    def arm_fp_bf16(self) -> ArmFpBf16 | None:
        """Return fixed-width BF16 product dependencies or None for unrelated forms."""
        out = abi.ArmFpBf16()
        registers = self._arm_simd_query("va_arm_fp_bf16_query", out)
        if registers is None:
            return None
        inputs = tuple(ArmFpLaneInputs(r.vd, r.vn, r.vm) for r in out.inputs[:out.result_lanes])
        return ArmFpBf16(ArmFpStatus._from_raw(out.status), registers,
                         ArmBf16Op(out.operation), out.result_lanes,
                         None if out.indexed_lane == 255 else out.indexed_lane, inputs)

    def arm_fp_complex(self) -> ArmFpComplex | None:
        """Return fixed-width FCADD and FCMLA dependencies or None for unrelated forms."""
        out = abi.ArmFpComplex()
        registers = self._arm_simd_query("va_arm_fp_complex_query", out)
        if registers is None:
            return None
        inputs = tuple(ArmFpLaneInputs(r.vd, r.vn, r.vm) for r in out.inputs[:out.result_lanes])
        return ArmFpComplex(ArmFpStatus._from_raw(out.status), registers, out.rotation,
                            out.element_bits, out.result_lanes,
                            None if out.indexed_lane == 255 else out.indexed_lane,
                            bool(out.accumulator), inputs)

    def arm_fp_arithmetic(self) -> ArmFpArithmetic | None:
        """Return Advanced SIMD FP arithmetic dependencies, or None for unrelated forms."""
        out = abi.ArmFpArithmetic()
        registers = self._arm_simd_query("va_arm_fp_arithmetic_query", out)
        if registers is None:
            return None
        return ArmFpArithmetic(ArmFpStatus._from_raw(out.status), registers,
                               ArmFpLayout(out.layout), out.element_bits, out.source_lanes,
                               out.result_lanes, None if out.indexed_lane == 255 else out.indexed_lane,
                               bool(out.accumulator), bool(out.compare_zero))

    def arm_fp_conversion(self) -> ArmFpConversion | None:
        """Return Advanced SIMD conversion dependencies, or None for unrelated forms."""
        out = abi.ArmFpConversion()
        registers = self._arm_simd_query("va_arm_fp_conversion_query", out)
        if registers is None:
            return None
        return ArmFpConversion(ArmFpStatus._from_raw(out.status), registers,
                               ArmFpRounding(out.rounding), out.source_bits, out.result_bits,
                               out.lanes, out.source_start, out.result_start,
                               None if out.indexed_lane == 255 else out.indexed_lane,
                               bool(out.accumulator), out.scale, out.integer_limit)

    def arm_saturation(self) -> ArmSaturation | None:
        """Return fixed-width A64 saturation dependencies or None for other operations."""
        out = abi.ArmSaturation()
        registers = self._arm_simd_query("va_arm_saturation_query", out)
        if registers is None:
            return None
        return ArmSaturation(out.options, bool(out.available), registers, ArmFpsr(out.fpsr_may_set),
                             out.source_bits, out.result_bits, out.lanes, out.source_start,
                             out.result_start, None if out.indexed_lane == 255 else out.indexed_lane,
                             bool(out.accumulator))

    def arm_fp_controls(self, nzcv: int | None = None) -> ArmFpControls | None:
        """Return scalar and fixed-width FP dependencies or None for unrelated forms."""
        out = abi.ArmFpControls()
        if not self._arm_fp_query("va_arm_fp_controls_query", nzcv, out):
            return None
        return ArmFpControls(out.options, out.extensions, bool(out.available),
                             ArmFpcrRead(out.fpcr_read), ArmFpmr(out.fpmr_read),
                             ArmFpsr(out.fpsr_may_set) if out.fpsr_known else None,
                             None if out.merge_operand == 255 else out.merge_operand)

    def _arm_query(self, name: str, out: C.Structure | C._SimpleCData) -> bool:
        source = self._query_source()
        buffers = abi.Buffers()
        rc = getattr(abi.lib(), name)(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return False
        if rc:
            raise VarchaError(Status(rc))
        return True

    def _arm_controls(self, name: str) -> ArmFpControls | None:
        out = abi.ArmFpControls()
        if not self._arm_query(name, out):
            return None
        return ArmFpControls(out.options, out.extensions, bool(out.available),
                             ArmFpcrRead(out.fpcr_read), ArmFpmr(out.fpmr_read),
                             ArmFpsr(out.fpsr_may_set) if out.fpsr_known else None,
                             None if out.merge_operand == 255 else out.merge_operand)

    def arm_sve_fp_controls(self) -> ArmFpControls | None:
        """FPCR, FPMR and FPSR use of an SVE floating-point form, or None."""
        return self._arm_controls("va_arm_sve_fp_controls_query")

    def arm_sme_fp_controls(self) -> ArmFpControls | None:
        """FPCR, FPMR and FPSR use of an SME floating-point form, or None."""
        return self._arm_controls("va_arm_sme_fp_controls_query")

    def arm_streaming(self) -> ArmStreaming | None:
        """Streaming SVE mode legality of a fixed-width SIMD&FP form, or None if unresolved."""
        out = abi.U32()
        if not self._arm_query("va_arm_streaming_query", out):
            return None
        return ArmStreaming(out.value)

    def cil_switch_targets(self) -> tuple[int, ...]:
        """Read every switch arm as an absolute destination at this IP."""
        from ._cil import _switch_targets
        return _switch_targets(self)

    def with_cil_switch_targets(self, targets: Iterable[int]) -> Instruction:
        """Replace switch arms, keeping the original source span for relocation."""
        from ._cil import _with_targets
        return _with_targets(self, targets)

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
        return ArmVfpInfo(f.options, bool(f.predicable),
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
        return ArmNeonInfo(suffix, f.options, f.a32_code, f.t32_code, bool(f.allows_it),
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

    def power_vle_context(self) -> PowerVleContext | None:
        """Return the implicit group of a VLE volatile transfer, or None for other forms."""
        from ._power import vle_context
        return vle_context(self)

    def power_system_info(self) -> PowerSystemInfo | None:
        """Return architectural access requirements for Power system forms."""
        from ._power import system_info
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

    def arm_audit(self) -> ArmEffectAudit | None:
        """Which query reports each effect category of the A64 form, or None for x86."""
        out = abi.ArmEffectAudit()
        if not self._arm_query("va_arm_audit", out):
            return None
        return ArmEffectAudit._copy(out)

    def arm_arrangement(self) -> ArmArrangement | None:
        """The element arrangement of an SVE or SME form, or None."""
        out = abi.ArmArrangement()
        if not self._arm_query("va_arm_arrangement_query", out):
            return None
        return ArmArrangement._copy(out)

    def arm_sme_accepts_length(self, bits: int) -> bool | None:
        """Whether an SME form accepts a streaming vector length in bits, or None."""
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.U8()
        rc = abi.lib().va_arm_sme_accepts_length(source._raw(buffers), _uint(bits, 16), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return bool(out.value)

    def x86_audit(self) -> X86EffectAudit | None:
        """Which query reports each effect category of the x86 form, or None for A64."""
        out = abi.X86EffectAudit()
        if not self._arm_query("va_x86_audit", out):
            return None
        return X86EffectAudit._copy(out)

    def x86_mxcsr(self) -> X86Mxcsr | None:
        """MXCSR uses of a SIMD floating-point form, or None."""
        out = abi.X86Mxcsr()
        if not self._arm_query("va_x86_mxcsr_query", out):
            return None
        return X86Mxcsr(bool(out.rounding), bool(out.daz), bool(out.ftz), X86MxcsrFlag(out.exceptions),
                        X86Access(out.image) if out.image else None)

    def x87_state(self) -> X87State | None:
        """x87 control, tag and status word uses, or None without x87 state."""
        out = abi.X87State()
        if not self._arm_query("va_x87_state_query", out):
            return None
        def access(value: int) -> X86Access | None:
            return X86Access(value) if value else None
        return X87State(access(out.control), access(out.tags), access(out.status),
                        bool(out.top_reset))

    def x86_traits(self) -> X86Traits | None:
        """Far pointers, loaded segments, AMX pairs, conditions and widths, or None for A64."""
        out = abi.X86Traits()
        if not self._arm_query("va_x86_traits_query", out):
            return None
        return X86Traits._copy(out)

    def x86_generation(self) -> X86Generation | None:
        """The processor generation of the form and its prefixes, or None for A64."""
        out = abi.U32()
        if not self._arm_query("va_x86_generation_query", out):
            return None
        return X86Generation(out.value)

    def x86_operation(self, family: X86OperationFamily) -> str | None:
        """The operation name in one classifier family, or None outside it."""
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.Name()
        rc = abi.lib().va_x86_operation(source._raw(buffers), _uint(X86OperationFamily(family), 32), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return C.string_at(out.data, out.len).decode()

    def x86_relative_target_bits(self, field_bytes: int) -> int:
        """The wrap width of a relative target with a 1-, 2- or 4-byte field."""
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.U8()
        rc = abi.lib().va_x86_relative_target_bits(source._raw(buffers), _uint(field_bytes, 8), out)
        if rc:
            raise VarchaError(Status(rc))
        return out.value

    def x86_encode_fields(self, ip: int | None = None) -> tuple[bytes, X86FieldSummary]:
        """Encode at ip and describe the new physical fields."""
        buffers = abi.Buffers()
        wire = (abi.U8 * 15)()
        needed = abi.Size()
        row = abi.X86FieldSummary()
        at = self.ip if ip is None else ip
        rc = abi.lib().va_x86_encode_fields(self._raw(buffers), _uint(at), wire, len(wire),
                                            needed, row)
        if rc:
            raise VarchaError(Status(rc), needed=needed.value)
        return bytes(wire[:needed.value]), X86FieldSummary._from_fields(row)

    def x86_address_operand(self, operand: int) -> X86Address | None:
        """The absolute address in an operand that a reference can bind, or None.

        A memory operand without base, index or target, an immediate that
        fills an immediate field and the offset of a direct far pointer
        qualify, as Rust x86::address_operand. Registers, based memory,
        direct and PC-relative targets, trailing control bytes and the
        implicit count of a shift by one do not. The current operands
        count, edits included. None for A64.
        """
        buffers = abi.Buffers()
        out = abi.X86Address()
        rc = abi.lib().va_x86_address_operand(self._raw(buffers), _uint(operand), out)
        if rc in (Status.OPERAND, Status.UNSUPPORTED):
            return None
        if rc:
            raise VarchaError(Status(rc))
        return X86Address(X86AddressField(out.field), out.address)

    def x86_set_address(self, operand: int, address: int) -> Instruction:
        """Store address in an operand that x86_address_operand accepts.

        As Rust x86::set_address. Raises Status.RANGE when the field cannot
        hold it and Status.OPERAND for any other operand. A sign-extended
        immediate takes the operand-size value. A far pointer keeps its
        selector. The result keeps the source span, like any other edit.
        """
        slot = _uint(operand)
        buffers = abi.Buffers()
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        rc = abi.lib().va_x86_set_address(self._raw(buffers), slot, _uint(address), out)
        if rc:
            raise VarchaError(Status(rc))
        return self.with_operand(slot, Operand._copy(out.operands[slot]))

    def x86_address_span(self, fields: X86FieldSummary, operand: int) -> tuple[int, int] | None:
        """The (offset, length) of an address operand's bytes, or None.

        fields describe the same encoding, from Decoder.scan_x86_fields or
        x86_encode_fields, as for Rust x86::address_span. A far pointer's
        span covers its offset alone.
        """
        if not isinstance(fields, X86FieldSummary):
            raise TypeError("expected an X86FieldSummary")
        buffers = abi.Buffers()
        offset, length = abi.U8(), abi.U8()
        rc = abi.lib().va_x86_address_span(self._raw(buffers), fields._raw(), _uint(operand),
                                           offset, length)
        if rc in (Status.OPERAND, Status.UNSUPPORTED):
            return None
        if rc:
            raise VarchaError(Status(rc))
        return offset.value, length.value

    def arm_fp_status(self, nzcv: int | None = None) -> ArmFpStatus | None:
        """Resolve A64 scalar FPCR use, potential FPSR updates and conditional upper merges."""
        out = abi.ArmFpStatus()
        if not self._arm_fp_query("va_arm_fp_status_query", nzcv, out):
            return None
        return ArmFpStatus._from_raw(out)

    def arm_fp_info(self, nzcv: int | None = None) -> ArmFpInfo | None:
        """Resolve A64 scalar FP dependencies using an optional incoming NZCV nibble."""
        out = abi.ArmFpInfo()
        if not self._arm_fp_query("va_arm_fp_query", nzcv, out):
            return None
        r = out.registers
        registers = ArmVectorEffects(r.vector_read, r.vector_written, r.gpr_read, r.gpr_written)
        return ArmFpInfo(registers, Effects._copy(out.effects),
                         None if out.condition == 255 else out.condition,
                         bool(out.condition_passed) if out.condition_known else None)

    def arm_mixed_form(self) -> ArmMixedForm | None:
        """Return the A64 mixed SIMD&FP form, including checked edits."""
        from ._arm_mixed import _query
        return _query(self._query_source())

    def arm_system_op(self) -> ArmSystemOp | None:
        """Look up a lossless A64 system operation alias after any edits."""
        buffers = abi.Buffers()
        source = self._query_source()
        out = abi.ArmSystemOp()
        rc = abi.lib().va_arm_system_op_query(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmSystemOp._copy(out)

    def arm_pauth_info(self) -> ArmPAuthInfo | None:
        """Describe dedicated forms and assigned HINTs, including inactive aliases."""
        source = self._query_source()
        buffers = abi.Buffers()
        f = abi.ArmPAuthInfo()
        rc = abi.lib().va_arm_pauth_query(source._raw(buffers), f)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmPAuthInfo(f.options, f.gpr_read, f.gpr_written, f.gpr_read_if_pacm,
                            f.read_bytes, bool(f.pc_read), bool(f.pc_read_if_pacm),
                            bool(f.pacm_written), bool(f.exception_return), bool(f.inactive_hint))

    def arm_ordered_info(self) -> ArmOrderedInfo | None:
        """Register use, ordering and constraints of an ordered transfer."""
        source = self._query_source()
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
        source = self._query_source()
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
        source = self._query_source()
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
        source = self._query_source()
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

    def arm_load_address(self, base: int | None = None, index: int | None = None) -> ArmLoadAddress | None:
        """Evaluate an A64 transfer with unsigned input registers.

        Includes ordered, exclusive, atomic and LSUI single-base transfers.

        Literals need no inputs. A zero register and an index aliasing the base
        need no index input. Missing or inconsistent values raise CONTEXT.
        A structure index supplies the post-increment in bytes. Returns None
        for authenticated loads, a disabled RPRFM hint or unrelated forms.
        The calculation does not check for memory faults.
        """
        source = self._query_source()
        buffers = abi.Buffers()
        f = abi.ArmResolvedAddress()
        b = None if base is None else abi.U64(_uint(base))
        x = None if index is None else abi.U64(_uint(index))
        status = abi.lib().va_arm_load_address(source._raw(buffers), b, x, f)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmLoadAddress(f.address, (f.writeback_reg, f.writeback) if f.writeback_reg else None)

    def arm_load_info(self) -> ArmLoadInfo | None:
        """A64 integer, FP/SIMD, ordered and atomic transfers, LSUI and authenticated loads.

        Constrained transfers report nominal accesses. Use arm_vector_effects()
        for the FP/SIMD register masks.
        """
        source = self._query_source()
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
        return _query(self._query_source())

    def arm_mte_address(self, base: int, bs: int | None = None) -> ArmMteResolvedAddress | None:
        """Resolve an A64 allocation-tag transfer using the original Xn or SP.

        Pass GMID_EL1.BS (2..6) for LDGM/STGM or DCZID_EL0.BS (2..9) for
        STZGM. Omit bs on fixed transfers. LDG rounds the address down to
        16 bytes. Fixed stores require alignment. Other forms return None.
        """
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.ArmMteResolvedAddress()
        field = None if bs is None else abi.U8(_uint(bs, 8))
        rc = abi.lib().va_arm_mte_resolve(source._raw(buffers), _uint(base), field, out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        wb = (out.writeback_reg, out.writeback) if out.writeback_reg else None
        return ArmMteResolvedAddress(out.address, out.granules, out.written_bytes, wb)

    def arm_mte_info(self) -> ArmMteInfo | None:
        """Inspect allocation tags and ordinary data separately, including disabled forms."""
        source = self._query_source()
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
        source = self._query_source()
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
            f.options, f.vector_read, f.vector_written, f.gpr_read, f.gpr_written,
            f.predicate_read, f.predicate_written, f.za_read, f.za_written,
            bool(f.zt0_read), bool(f.zt0_written), tuple(f.element_bits), tuple(f.registers),
            tuple(f.stride), ArmSmeState(f.state_required), ArmSmeState(f.state_written),
            ArmSmeState(f.state_value), ArmSmeOrientation(f.orientation), f.za_bits,
            f.za_slices, f.vgx, f.memory_bits, f.memory_vectors, bool(f.scaled),
            bool(f.non_temporal), f.transfer_bytes or None,
            f.byte_offset if f.scaled and svl_bits else None, detail.extensions, minimum.value)

    def arm_sme_tile_form(self) -> ArmSmeTileForm | None:
        """Query a tile descriptor, including unavailable decoded words."""
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.ArmSmeTileForm()
        rc = abi.lib().va_arm_sme_tile_query(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmSmeTileForm._copy(out)

    def arm_sme_outer_form(self) -> ArmSmeOuterForm | None:
        """Return the ZA outer-product descriptor, including for unavailable decoded words."""
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.ArmSmeOuterForm()
        status = abi.lib().va_arm_sme_outer_query(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmSmeOuterForm._copy(out)

    def arm_sme_array_form(self) -> ArmSmeArrayForm | None:
        """Return the ZA arithmetic descriptor, even for an unavailable decoded word."""
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.ArmSmeArrayForm()
        rc = abi.lib().va_arm_sme_array_query(source._raw(buffers), out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmSmeArrayForm._copy(out)

    def arm_sme_transfer_form(self) -> ArmSmeTransferForm | None:
        """Recover the grouped Z transfer descriptor, even for a disabled decoded word."""
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.ArmSmeTransferForm()
        status = abi.lib().va_arm_sme_transfer_query(source._raw(buffers), out)
        if status == Status.UNSUPPORTED:
            return None
        if status:
            raise VarchaError(Status(status))
        return ArmSmeTransferForm._copy(out)

    def arm_sme_transition(self, incoming: int) -> ArmSmeChange:
        """Check SVCR.SM and SVCR.ZA and report changes on successful execution."""
        source = self._query_source()
        buffers = abi.Buffers()
        t = abi.ArmSmeChange()
        status = abi.lib().va_arm_sme_transition(source._raw(buffers), _uint(incoming, 8), t)
        if status:
            raise VarchaError(Status(status))
        return ArmSmeChange(ArmSmeState(t.state), bool(t.reset_sve), bool(t.zero_za), bool(t.invalidate_za))

    def arm_sve_fp_form(self) -> ArmSveFpForm | None:
        """Return the FP layout, including for unavailable decoded words."""
        source = self._query_source()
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
        source = self._query_source()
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
            out.options, tuple(out.element_bits), out.immediate_shift, ArmSvePolicy(out.policy),
            out.vector_read, out.vector_written, out.predicate_read, out.predicate_written,
            out.gpr_read, out.gpr_written, bool(out.ffr_read), bool(out.ffr_written),
            bool(out.first_fault), address, out.registers, out.memory_bits, out.divisor,
            out.footprint or None,
            out.byte_offset if vl_bits and address == ArmSveAddress.SCALED else None,
            out.transfer_bytes if vl_bits and hint is not None else out.transfer_bytes or None,
            out.address_bits, ArmSveExtend(out.extend), bool(out.signed_load), bool(out.non_temporal),
            detail.extensions, detail.streaming_options, detail.streaming_extensions, hint,
            detail.replicate_bytes, detail.minimum_vl)

    def arm_scalar64_info(self, nzcv: int | None = None) -> ArmScalar64Info | None:
        """A64 GPR and flag effects, including CRC and system transfers."""
        fn = getattr(abi.lib(), "va_arm_scalar64_query", None)
        if fn is None:
            raise VarchaError(Status.UNSUPPORTED)
        flags = -1 if nzcv is None else _uint(nzcv, 4)
        source = self._query_source()
        buffers = abi.Buffers()
        out = abi.ArmScalar64Info()
        rc = fn(source._raw(buffers), flags, out)
        if rc == Status.UNSUPPORTED:
            return None
        if rc:
            raise VarchaError(Status(rc))
        return ArmScalar64Info(
            out.w_read, out.x_read, out.w_written, out.x_written, out.implicit_x_written,
            out.gpr_read, out.gpr_written, out.link if out.has_link else None,
            bool(out.pc_relative), bool(out.pc_read),
            bool(out.condition_passed) if out.condition_known else None,
            Flow(out.flow), Effects._copy(out.effects))

    def arm_atomic_info(self) -> ArmAtomicInfo | None:
        """Return Arm exclusive, ordered or atomic details even for disabled encodings."""
        source = self._query_source()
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
                             bool(out.conditional_write), bool(out.constrained), out.options)

    def arm_amx_effects(self) -> ArmAmxEffects | None:
        """Return Apple AMX bank and memory effects, even for a disabled form."""
        source = self._query_source()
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
        source = self._query_source()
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

    def format(self, syntax: Syntax = Syntax.DEFAULT) -> str:
        source = self._format_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        return _output(abi.lib().va_format, view, Syntax(syntax)).decode("utf-8")

    def format_with(self, options: X86FormatOptions) -> str:
        """Format an x86 instruction with explicit listing options."""
        source = self._format_source()
        buffers = abi.Buffers()
        view = source._raw(buffers)
        raw = options._raw(buffers)
        return _output(abi.lib().va_format_with, view, C.byref(raw)).decode("utf-8")

    def render(self, syntax: Syntax = Syntax.DEFAULT, *, radix: Radix = Radix.NATIVE,
               symbols: Mapping[int, str | Symbol] | None = None,
               uppercase_mnemonics: bool = False, uppercase_registers: bool = False,
               aliases: bool = True, tokens: bool = True,
               x86: X86FormatOptions | None = None) -> Formatted:
        """Return formatted text with optional tokens and inline address names.

        Name keys match only explicit destinations, PC-relative memory and switch
        targets. Token offsets count UTF-8 bytes. Symbols are emitted verbatim.
        Explicit x86 listing options replace the syntax, radix, case and alias
        arguments.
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
        if x86 is not None:
            listing = x86._raw(buffers)

            def render(view, options, out, cap, spans, room, counts):
                return abi.lib().va_render_with(view, options, C.byref(listing), out, cap,
                                                spans, room, counts)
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


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """One failed stream read. Evidence is never a suggested skip length."""
    cursor: Cursor
    status: Status
    evidence: bytes
    needed: int


def _diagnose(profile: Profile, payload: bytes, offset: int, cursor: Cursor,
              final_input: bool) -> Diagnostic | None:
    buffers = abi.Buffers()
    evidence, needed = abi.Size(), abi.Size()
    rc = abi.lib().va_diagnose(profile._raw(), buffers.address(payload, offset),
                               len(payload) - offset, bool(final_input), cursor._raw(),
                               evidence, needed)
    if rc in (Status.OK, Status.END):
        return None
    return Diagnostic(cursor, Status(rc), payload[offset:offset + evidence.value], needed.value)


def diagnose(profile: Target | Profile, data: Buffer, cursor: Cursor = Cursor(), *,
             final_input: bool = True) -> Diagnostic | None:
    """Probe the next read from the beginning of data. Return None on success or final EOF."""
    return _diagnose(_profile(profile), _freeze(data), 0, cursor, final_input)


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
        raise error(Status(status), offset=cursor.position, needed=needed.value, ip=cursor.ip)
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


@dataclass(frozen=True, slots=True)
class X86FieldSummary(Summary):
    """Stream entry with x86 physical byte offsets relative to the instruction."""

    modifiers: int
    prefix_len: int
    opcode: tuple[int, int]
    modrm: int | None
    sib: int | None
    displacement: tuple[int, int] | None
    immediate: tuple[int, int] | None
    immediate2: tuple[int, int] | None

    @classmethod
    def _from_fields(cls, row: abi.X86FieldSummary) -> X86FieldSummary:
        return cls(row.position, row.ip, row.len, row.advance, row.code, Flow(row.flow),
                   bool(row.available), row.modifiers, *_x86_spans(row))

    def _raw(self) -> abi.X86FieldSummary:
        def span(s: tuple[int, int] | None) -> tuple[int, int]:
            return (0, 0) if s is None else (_uint(s[0], 8), _uint(s[1], 8))
        def byte(value: int | None) -> int:
            return 255 if value is None else _uint(value, 8)
        return abi.X86FieldSummary(
            C.sizeof(abi.X86FieldSummary), _uint(self.code, 32), _uint(self.position),
            _uint(self.ip), _uint(self.modifiers), _uint(self.length, 8), _uint(self.advance, 8),
            int(self.flow), bool(self.available), _uint(self.prefix_len, 8), *span(self.opcode),
            byte(self.modrm), byte(self.sib), *span(self.displacement), *span(self.immediate),
            *span(self.immediate2))


class _PackedInstMixin:
    """Shared ctypes helpers for owned packed instruction records."""

    __slots__ = ()

    @classmethod
    def _fn(cls, suffix: str):
        return getattr(abi.lib(), f"{cls._c_prefix}_{suffix}")

    @classmethod
    def _read_header(cls, row):
        h = cls._c_header_type()
        status = cls._fn("header")(row, h)
        if status:
            raise VarchaError(Status(status))
        return h

    def _native(self):
        return self._c_inst_type.from_buffer_copy(self._raw)

    @property
    def operands(self) -> tuple[Operand, ...]:
        rows = (abi.Operand * 5)()
        count = abi.Size()
        status = self._fn("operands")(self._native(), rows, 5, count)
        if status:
            raise VarchaError(Status(status))
        return tuple(Operand._copy(rows[k]) for k in range(count.value))

    @property
    def mnemonic(self) -> str:
        name = abi.Name()
        status = self._fn("mnemonic")(self._native(), name)
        if status:
            raise VarchaError(Status(status))
        return C.string_at(name.data, name.len).decode("utf-8")

    def _expand_with_profile(self, p: Profile, data: Buffer | None = None) -> Instruction:
        owner = abi.Buffers()
        source = b"" if data is None else _freeze(data)
        address = owner.address(source, 0) if source else None
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        status = self._fn("expand")(p._raw(), self._native(), address, len(source), None, out)
        if status:
            raise VarchaError(Status(status))
        c = out.origin
        return Instruction._copy(out, p, Cursor(c.ip, c.a, c.b, c.position))

    def _format_plain(self) -> str:
        native = self._native()
        fn = self._fn("format")
        needed = abi.Size()
        out = C.create_string_buffer(96)
        status = fn(native, out, len(out), needed)
        if status == Status.CAPACITY:
            out = C.create_string_buffer(needed.value)
            status = fn(native, out, len(out), needed)
        if status:
            raise VarchaError(Status(status), needed=needed.value)
        return out.raw[:needed.value].decode("utf-8")

    def _encode_bytes(self, ip: int | None = None) -> bytes:
        at = self.ip if ip is None else _uint(ip)
        native = self._native()
        fn = self._fn("encode")
        written = abi.Size()
        out = C.create_string_buffer(32)
        status = fn(native, at, out, len(out), written)
        if status == Status.CAPACITY:
            out = C.create_string_buffer(written.value)
            status = fn(native, at, out, len(out), written)
        if status:
            raise VarchaError(Status(status))
        return out.raw[:written.value]

    @classmethod
    def pack(cls, view: Instruction):
        """Pack a general instruction record into this target's owned record."""
        buffers = abi.Buffers()
        out = cls._c_inst_type()
        status = cls._fn("pack")(view._raw(buffers), out)
        if status:
            raise VarchaError(Status(status))
        return cls._copy(out)


class _CompactInstMixin(_PackedInstMixin):
    """Shared methods for owned 32-byte records with bit-serialization and effects."""

    __slots__ = ()
    _c_effects_type = abi.Effects
    _effects_cls = Effects

    @classmethod
    def from_bits(cls, words: Iterable[int]):
        vals = tuple(_uint(w) for w in words)
        if len(vals) != 4:
            raise ValueError("expected 4 u64 words")
        arr = (abi.U64 * 4)(*vals)
        out = cls._c_inst_type()
        status = cls._fn("from_bits")(arr, out)
        if status:
            raise VarchaError(Status(status))
        return cls._copy(out)

    def to_bits(self) -> tuple[int, int, int, int]:
        out = (abi.U64 * 4)()
        status = self._fn("to_bits")(self._native(), out)
        if status:
            raise VarchaError(Status(status))
        return (out[0], out[1], out[2], out[3])

    @property
    def effects(self):
        out = self._c_effects_type()
        status = self._fn("effects")(self._native(), out)
        if status:
            raise VarchaError(Status(status))
        return self._effects_cls._copy(out)

    def expand(self, profile: Profile, data: Buffer | None = None) -> Instruction:
        return self._expand_with_profile(profile, data)

    def format(self) -> str:
        return self._format_plain()

    def encode(self, ip: int | None = None) -> bytes:
        return self._encode_bytes(ip)

    def __str__(self) -> str:
        return self.format()


@dataclass(frozen=True, slots=True)
class ArmInst(_PackedInstMixin):
    """Owned Arm record (A64, A32, T32 and Thumb-16) holding the instruction word.

    Header fields are read once. Operands, the mnemonic and the expanded
    instruction with effects are computed on request.
    """

    _c_inst_type = abi.ArmInst
    _c_header_type = abi.ArmHeader
    _c_prefix = "va_arm_inst"

    ip: int
    word: int
    code: int
    modifiers: int
    flow: Flow
    available: bool
    operand_count: int
    _raw: bytes = field(repr=False, compare=True)

    @property
    def len(self) -> int:
        return 2 if ((int.from_bytes(self._raw[24:32], "little") >> 17) & 3) == 2 else 4

    @classmethod
    def _copy(cls, row: abi.ArmInst) -> ArmInst:
        h = cls._read_header(row)
        return cls(h.ip, h.word, h.code, h.modifiers, Flow(h.flow), bool(h.available),
                   h.operand_count, bytes(row))

    def expand(self, profile: Target | Profile, data: Buffer | None = None) -> Instruction:
        """The general instruction with effects. Pass the original word when available."""
        return self._expand_with_profile(_profile(profile), data)

    def format(self, profile: Target | Profile) -> str:
        """List the record without expanding it. The text equals that of
        ``expand(profile)``, whose profile names system registers."""
        p = _profile(profile)
        native = self._native()
        fn = abi.lib().va_arm_inst_format
        needed = abi.Size()
        out = C.create_string_buffer(96)
        status = fn(p._raw(), native, out, len(out), needed)
        if status == Status.CAPACITY:
            out = C.create_string_buffer(needed.value)
            status = fn(p._raw(), native, out, len(out), needed)
        if status:
            raise VarchaError(Status(status), needed=needed.value)
        return out.raw[:needed.value].decode("utf-8")


@dataclass(frozen=True, slots=True)
class CilInst(_PackedInstMixin):
    """Owned 32-byte CIL record for any non-switch ECMA-335 or Mono instruction."""

    _c_inst_type = abi.CilInst
    _c_header_type = abi.CilHeader
    _c_prefix = "va_cil_inst"

    ip: int
    advance: int
    len: int
    opcode_offset: int
    code: int
    flow: Flow
    available: bool
    operand_count: int
    _raw: bytes = field(repr=False, compare=True)

    @classmethod
    def _copy(cls, row: abi.CilInst) -> CilInst:
        h = cls._read_header(row)
        return cls(h.ip, h.advance, h.len, h.opcode_offset, h.code, Flow(h.flow),
                   bool(h.available), h.operand_count, bytes(row))

    def expand(self, profile: Target | Profile, data: Buffer | None = None) -> Instruction:
        """Expand into the general instruction record. Pass original bytes when available."""
        return self._expand_with_profile(_profile(profile), data)

    def format(self) -> str:
        """Format directly from the packed fields without source bytes."""
        return self._format_plain()

    def encode(self, ip: int | None = None) -> bytes:
        """Encode the owned record at ``ip`` (defaulting to its stored IP)."""
        return self._encode_bytes(ip)

    def __str__(self) -> str:
        return self.format()


@dataclass(frozen=True, slots=True)
class X86Inst(_PackedInstMixin):
    """Packed x86 record with every explicit operand. It retains no input.

    Header fields are read once. Operands, the mnemonic and the expanded
    instruction with effects are computed on request.
    """

    _c_inst_type = abi.X86Inst
    _c_header_type = abi.X86Header
    _c_prefix = "va_x86_inst"

    ip: int
    len: int
    code: int
    modifiers: int
    flow: Flow
    available: bool
    mode: int
    opcode_offset: int
    operand_count: int
    _raw: bytes = field(repr=False, compare=True)

    @classmethod
    def _copy(cls, row: abi.X86Inst) -> X86Inst:
        h = cls._read_header(row)
        return cls(h.ip, h.len, h.code, h.modifiers, Flow(h.flow), bool(h.available), h.mode,
                   h.opcode_offset, h.operand_count, bytes(row))

    def format(self, options: X86FormatOptions | Syntax = Syntax.DEFAULT,
               data: Buffer | None = None) -> str:
        """List the record without expanding it. Pass the original bytes when
        available, as for ``expand``. The text equals that of the expanded
        record under the default profile of the record's mode."""
        if not isinstance(options, X86FormatOptions):
            options = X86FormatOptions(options)
        buffers = abi.Buffers()
        source = b"" if data is None else _freeze(data)
        address = buffers.address(source, 0) if source else None
        raw = options._raw(buffers)
        native = self._native()
        fn = abi.lib().va_x86_inst_format_with
        needed = abi.Size()
        out = C.create_string_buffer(96)
        status = fn(native, address, len(source), raw, out, len(out), needed)
        if status == Status.CAPACITY:
            out = C.create_string_buffer(needed.value)
            status = fn(native, address, len(source), raw, out, len(out), needed)
        if status:
            raise VarchaError(Status(status), needed=needed.value)
        return out.raw[:needed.value].decode("utf-8")

    def __str__(self) -> str:
        return self.format()

    def expand(self, profile: Target | Profile, data: Buffer | None = None) -> Instruction:
        """The general instruction with effects. Pass the original bytes when available."""
        return self._expand_with_profile(_profile(profile), data)

    def usage(self, profile: Target | Profile, *, stack_bits: int | None = None) -> X86Usage:
        """Uses of the record, as Instruction.x86_usage on its expansion, without
        expanding the common integer and SSE move forms."""
        p = _profile(profile)
        if stack_bits is not None and stack_bits not in (16, 32, 64):
            raise ValueError("stack_bits must be 16, 32 or 64")
        native = self._native()
        bits = 0 if stack_bits is None else stack_bits
        summary, n = abi.X86UsageInfo(), abi.Size()
        query = abi.lib().va_x86_inst_usage
        status = query(p._raw(), native, bits, summary, None, 0, n)
        if status not in (Status.OK, Status.CAPACITY):
            raise VarchaError(Status(status))
        entries = (abi.X86Use * n.value)()
        if n.value:
            status = query(p._raw(), native, bits, summary, entries, len(entries), n)
            if status:
                raise VarchaError(Status(status))
        return X86Usage(Effects._copy(summary.effects), tuple(X86Use._copy(e) for e in entries),
                        summary.stack_delta if summary.has_stack_delta else None,
                        X86Unknown(summary.unknown))


@dataclass(frozen=True, slots=True)
class ArmVfpInfo:
    """Optional feature, predicate support, numerical constant and signed list update."""
    options: int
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
    options: int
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


class Decoder(Iterator[Instruction]):
    """Single-consumer stream with immutable snapshots and checked restart boundaries."""

    def __init__(self, profile: Target | Profile, data: Buffer, ip: int = 0,
                 *, final_input: bool = True) -> None:
        self.profile = _profile(profile)
        self.profile.validate()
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

    def diagnose(self) -> Diagnostic | None:
        """Inspect the next read without advancing, even after iteration has stopped."""
        return _diagnose(self.profile, self._data, self.position, self._cursor, self._final)

    def decode(self) -> Instruction | None:
        i, self._cursor = _step(self.profile, self._data, self.position, self._cursor, self._final)
        return i

    def batch(self, limit: int = 64) -> tuple[Instruction, ...]:
        """Return at most limit snapshots. On errors, exc.partial holds the complete prefix."""
        return self._batch(limit, "batch")

    def scan(self, limit: int = 256) -> tuple[Summary, ...]:
        """Advance as in batch(), returning only immutable stream index entries."""
        return self._batch(limit, "scan")

    def scan_x86_fields(self, limit: int = 256) -> tuple[X86FieldSummary, ...]:
        """Advance as in scan(), also retaining physical spans. Requires x86."""
        return self._batch(limit, "fields")

    def scan_x86_lengths(self, limit: int = 1024) -> bytes:
        """Advance as in scan(), returning one length per instruction, as the
        length scan measures them ahead of the current one. Requires x86."""
        remaining = len(self._data) - self.position
        capacity = min(_uint(limit, C.sizeof(abi.Size) * 8), max(1, remaining))
        # Keep validation in the native API. An unsupported target never
        # needs a buffer proportional to the input length.
        if self.profile.target != Target.X86:
            capacity = 0
        out = (abi.U8 * capacity)()
        owner = abi.Buffers()
        address = owner.address(self._data, self.position)
        state = self.cursor._raw()
        count, needed = abi.Size(), abi.Size()
        status = abi.lib().va_x86_scan_lengths(self.profile._raw(), address, remaining,
                                               bool(self._final), state, out, capacity,
                                               count, needed)
        complete = bytes(out[:count.value])
        self._cursor = Cursor(state.ip, state.a, state.b, state.position)
        if status not in (Status.OK, Status.END):
            error = NeedMore if status == Status.MORE else VarchaError
            exc = error(Status(status), offset=self.position, needed=needed.value, ip=self.ip)
            exc.partial = complete
            raise exc
        return complete

    def decode_x86(self, limit: int = 256) -> tuple[X86Inst, ...]:
        """Advance as in scan(), returning packed x86 records. Requires x86."""
        return self._batch(limit, "x86")

    def decode_arm(self, limit: int = 256) -> tuple[ArmInst, ...]:
        """Advance as in scan(), returning owned Arm records. Requires Arm."""
        return self._batch(limit, "arm")

    def decode_cil(self, limit: int = 256) -> tuple[CilInst, ...]:
        """Advance as in scan(), returning owned 32-byte CIL records. Requires CIL."""
        return self._batch(limit, "cil")

    def decode_evm(self, limit: int = 256) -> tuple[EvmInst, ...]:
        """Advance as in scan(), returning owned 32-byte EVM records. Requires EVM."""
        return self._batch(limit, "evm")

    def decode_lua(self, limit: int = 256) -> tuple[LuaInst, ...]:
        """Advance as in scan(), returning owned 32-byte Lua/LuaJIT records. Requires Lua."""
        return self._batch(limit, "lua")

    def decode_cpython(self, limit: int = 256) -> tuple[CpythonInst, ...]:
        """Advance as in scan(), returning owned 32-byte CPython records. Requires CPython."""
        return self._batch(limit, "cpython")

    def decode_wasm(self, limit: int = 256) -> tuple[WasmInst, ...]:
        """Advance as in scan(), returning owned 32-byte Wasm records. Requires Wasm."""
        return self._batch(limit, "wasm")

    def decode_riscv(self, limit: int = 256) -> tuple[RiscvInst, ...]:
        """Advance as in scan(), returning owned 32-byte RISC-V records. Requires RISC-V."""
        return self._batch(limit, "riscv")

    def decode_mips(self, limit: int = 256) -> tuple[MipsInst, ...]:
        """Advance as in scan(), returning owned 32-byte MIPS records. Requires MIPS."""
        return self._batch(limit, "mips")

    def decode_mips_state(self) -> MipsInst:
        """Decode one MIPS record preserving incoming/outgoing delay-slot cursor state."""
        from ._mips import MipsInst as _Cls
        remaining = len(self._data) - self.position
        owner = abi.Buffers()
        addr = owner.address(self._data, self.position)
        state = self.cursor._raw()
        out = abi.MipsInst()
        needed = abi.Size()
        rc = abi.lib().va_mips_decode_state(
            self.profile._raw(), addr, remaining, bool(self._final), state, out, needed
        )
        if rc:
            error = NeedMore if rc == Status.MORE else VarchaError
            raise error(Status(rc), offset=self.position, needed=needed.value, ip=self.ip)
        self._cursor = Cursor(state.ip, state.a, state.b, state.position)
        return _Cls._copy(out)

    def decode_power(self, limit: int = 256) -> tuple[PowerInst, ...]:
        """Advance as in scan(), returning owned 32-byte Power records. Requires Power."""
        return self._batch(limit, "power")

    def decode_records(self, limit: int = 256) -> tuple[object, ...]:
        """Advance as in scan(), returning owned compact records for this decoder's target."""
        target = self.profile.target
        if target == Target.X86:
            return self.decode_x86(limit)
        if target == Target.ARM:
            return self.decode_arm(limit)
        if target == Target.MIPS:
            return self.decode_mips(limit)
        if target == Target.POWER:
            return self.decode_power(limit)
        if target == Target.EVM:
            return self.decode_evm(limit)
        if target == Target.LUA:
            return self.decode_lua(limit)
        if target == Target.CPYTHON:
            return self.decode_cpython(limit)
        if target == Target.WASM:
            return self.decode_wasm(limit)
        if target == Target.CIL:
            return self.decode_cil(limit)
        if target == Target.RISCV:
            return self.decode_riscv(limit)
        raise VarchaError(Status.UNSUPPORTED)

    @overload
    def _batch(self, limit: int, projection: Literal["batch"]) -> tuple[Instruction, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["scan"]) -> tuple[Summary, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["fields"]) -> tuple[X86FieldSummary, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["x86"]) -> tuple[X86Inst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["arm"]) -> tuple[ArmInst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["cil"]) -> tuple[CilInst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["evm"]) -> tuple[EvmInst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["lua"]) -> tuple[LuaInst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["cpython"]) -> tuple[CpythonInst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["wasm"]) -> tuple[WasmInst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["riscv"]) -> tuple[RiscvInst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["mips"]) -> tuple[MipsInst, ...]: ...

    @overload
    def _batch(self, limit: int, projection: Literal["power"]) -> tuple[PowerInst, ...]: ...

    def _batch(self, limit: int, projection: str) -> tuple[Instruction | Summary, ...]:
        remaining = len(self._data) - self.position
        capacity = min(_uint(limit, C.sizeof(abi.Size) * 8), max(1, remaining))
        if not capacity and projection not in ("fields", "x86", "arm", "cil", "evm", "lua", "cpython", "wasm", "riscv", "mips", "power"):
            return ()
        dll = abi.lib()
        if projection == "cil":
            if self.profile.target != Target.CIL:
                capacity = 0
            fn, slot = dll.va_cil_decode, abi.CilInst
        elif projection == "evm":
            if self.profile.target != Target.EVM:
                capacity = 0
            fn, slot = dll.va_evm_decode, abi.EvmInst
        elif projection == "lua":
            if self.profile.target != Target.LUA:
                capacity = 0
            fn, slot = dll.va_lua_decode, abi.LuaInst
        elif projection == "cpython":
            if self.profile.target != Target.CPYTHON:
                capacity = 0
            fn, slot = dll.va_cpython_decode, abi.CpythonInst
        elif projection == "wasm":
            if self.profile.target != Target.WASM:
                capacity = 0
            fn, slot = dll.va_wasm_decode, abi.WasmInst
        elif projection == "riscv":
            if self.profile.target != Target.RISCV:
                capacity = 0
            fn, slot = dll.va_riscv_decode, abi.RiscvInst
        elif projection == "mips":
            if self.profile.target != Target.MIPS:
                capacity = 0
            fn, slot = dll.va_mips_decode, abi.MipsInst
        elif projection == "power":
            if self.profile.target != Target.POWER:
                capacity = 0
            fn, slot = dll.va_power_decode, abi.PowerInst
        elif projection == "arm":
            if self.profile.target != Target.ARM:
                capacity = 0
            fn, slot = dll.va_arm_decode, abi.ArmInst
        elif projection in ("fields", "x86"):
            # Keep validation in the native API. An unsupported target
            # never needs a buffer proportional to the input length.
            if self.profile.target != Target.X86:
                capacity = 0
            if projection == "fields":
                fn, slot = dll.va_x86_scan_fields, abi.X86FieldSummary
            else:
                fn, slot = dll.va_x86_decode, abi.X86Inst
        elif projection == "scan":
            fn, slot = dll.va_scan, abi.Summary
        else:
            fn, slot = dll.va_batch, abi.Instruction
        views = (slot * capacity)()
        owner = abi.Buffers()
        address = owner.address(self._data, self.position)
        state = self.cursor._raw()
        count, needed = abi.Size(), abi.Size()
        status = fn(self.profile._raw(), address, remaining, bool(self._final), state,
                    views, C.sizeof(slot), capacity, count, needed)
        complete: tuple[Instruction | Summary, ...]
        if projection == "fields":
            complete = tuple(X86FieldSummary._from_fields(views[k]) for k in range(count.value))
        elif projection == "x86":
            complete = tuple(X86Inst._copy(views[k]) for k in range(count.value))
        elif projection == "arm":
            complete = tuple(ArmInst._copy(views[k]) for k in range(count.value))
        elif projection == "cil":
            complete = tuple(CilInst._copy(views[k]) for k in range(count.value))
        elif projection == "evm":
            from ._evm import EvmInst as _Cls
            complete = tuple(_Cls._copy(views[k]) for k in range(count.value))
        elif projection == "lua":
            from ._lua import LuaInst as _Cls
            complete = tuple(_Cls._copy(views[k]) for k in range(count.value))
        elif projection == "cpython":
            from ._cpython import CpythonInst as _Cls
            complete = tuple(_Cls._copy(views[k]) for k in range(count.value))
        elif projection == "wasm":
            from ._wasm import WasmInst as _Cls
            complete = tuple(_Cls._copy(views[k]) for k in range(count.value))
        elif projection == "riscv":
            from ._riscv import RiscvInst as _Cls
            complete = tuple(_Cls._copy(views[k]) for k in range(count.value))
        elif projection == "mips":
            from ._mips import MipsInst as _Cls
            complete = tuple(_Cls._copy(views[k]) for k in range(count.value))
        elif projection == "power":
            from ._power import PowerInst as _Cls
            complete = tuple(_Cls._copy(views[k]) for k in range(count.value))
        elif projection == "scan":
            complete = tuple(Summary._copy(views[k]) for k in range(count.value))
        else:
            def snapshot(row: abi.Instruction) -> Instruction:
                c = row.origin
                return Instruction._copy(row, self.profile, Cursor(c.ip, c.a, c.b, c.position))
            complete = tuple(snapshot(views[k]) for k in range(count.value))
        self._cursor = Cursor(state.ip, state.a, state.b, state.position)
        if status not in (Status.OK, Status.END):
            error = NeedMore if status == Status.MORE else VarchaError
            exc = error(Status(status), offset=self.position, needed=needed.value, ip=self.ip)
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
        position = index(position)
        if not 0 <= position <= len(self._data):
            # va_seek reports the initial checkpoint for out-of-buffer positions.
            raise VarchaError(Status.RANGE, offset=0)
        state = abi.Cursor()
        offset, needed = abi.Size(), abi.Size()
        owner = abi.Buffers()
        rc = abi.lib().va_seek(self.profile._raw(), owner.address(self._data, 0), len(self._data),
                               bool(self._final), self._base, position, state, offset, needed)
        if rc:
            error = NeedMore if rc == Status.MORE else VarchaError
            raise error(Status(rc), offset=offset.value, needed=needed.value)
        self._cursor = Cursor(state.ip, state.a, state.b, state.position)
        self._failed = False
