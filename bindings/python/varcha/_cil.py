"""CIL/Mono method bodies and grouped code-relative exception boundaries."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from typing import Iterable, Mapping

from . import _abi as abi
from . import _vmabi as vm
from ._engine import (Buffer, Cursor, Decoder, Flow, Instruction, Operand, Profile, Status, Target,
                      VarchaError, _freeze, _signed, _uint)
from ._layout import Assembler, Label


@dataclass(frozen=True, slots=True)
class CilMonoOperator:
    """Effective and declared F0 semantics. Width excludes both opcode bytes."""
    name: str
    width: int
    flow: Flow
    pop: int | None
    push: int | None
    declared_flow: Flow
    declared_pop: int | None
    declared_push: int | None


def cil_mono_operator(subopcode: int, profile: Profile) -> CilMonoOperator | None:
    """Look up the byte after F0 in a selected producer profile."""
    raw = vm.CilMonoInfo()
    status = abi.lib().va_cil_mono_operator(profile._raw(), _uint(subopcode, 8), raw)
    if status == Status.UNSUPPORTED:
        return None
    vm.check(status)
    name = C.string_at(raw.name.data, raw.name.len).decode("ascii")
    return CilMonoOperator(name, raw.width, Flow(raw.flow),
                           None if raw.pop < 0 else raw.pop, None if raw.push < 0 else raw.push,
                           Flow(raw.declared_flow), None if raw.declared_pop < 0 else raw.declared_pop,
                           None if raw.declared_push < 0 else raw.declared_push)


class CilConstant(IntEnum):
    I4 = 0
    I8 = 1
    R4 = 2
    R8 = 3


class CilVariable(IntEnum):
    LDARG = 0
    LDARGA = 1
    STARG = 2
    LDLOC = 3
    LDLOCA = 4
    STLOC = 5


class CilBranch(IntEnum):
    BR = 0x2b
    BRFALSE = 0x2c
    BRTRUE = 0x2d
    BEQ = 0x2e
    BGE = 0x2f
    BGT = 0x30
    BLE = 0x31
    BLT = 0x32
    BNE_UN = 0x33
    BGE_UN = 0x34
    BGT_UN = 0x35
    BLE_UN = 0x36
    BLT_UN = 0x37
    LEAVE = 0xde


class CilReference(IntEnum):
    JMP = 0x27
    CALL = 0x28
    CALLI = 0x29
    CALLVIRT = 0x6f
    CPOBJ = 0x70
    LDOBJ = 0x71
    LDSTR = 0x72
    NEWOBJ = 0x73
    CASTCLASS = 0x74
    ISINST = 0x75
    UNBOX = 0x79
    LDFLD = 0x7b
    LDFLDA = 0x7c
    STFLD = 0x7d
    LDSFLD = 0x7e
    LDSFLDA = 0x7f
    STSFLD = 0x80
    STOBJ = 0x81
    BOX = 0x8c
    NEWARR = 0x8d
    LDELEMA = 0x8f
    LDELEM = 0xa3
    STELEM = 0xa4
    UNBOX_ANY = 0xa5
    REFANYVAL = 0xc2
    MKREFANY = 0xc6
    LDTOKEN = 0xd0
    LDFTN = 0xfe06
    LDVIRTFTN = 0xfe07
    INITOBJ = 0xfe15
    SIZEOF = 0xfe1c


class CilPrefixKind(IntEnum):
    UNALIGNED = 0xfe12
    VOLATILE = 0xfe13
    TAIL = 0xfe14
    CONSTRAINED = 0xfe16
    NO = 0xfe19
    READONLY = 0xfe1e


@dataclass(frozen=True, slots=True)
class CilPrefix:
    """Alignment, constrained type token, no. mask, or zero for a plain prefix."""
    kind: CilPrefixKind
    value: int = 0

    def _raw(self) -> vm.CilPrefix:
        return vm.CilPrefix(CilPrefixKind(self.kind), _uint(self.value, 32))


def _dialect(profile: Profile | None) -> Profile:
    return Profile.default(Target.CIL) if profile is None else profile


def _make(profile: Profile | None, fn, *args) -> Instruction:
    p = _dialect(profile)
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(fn(p._raw(), *args, result))
    return Instruction._copy(result, p, Cursor())


def cil_simple(code: int, profile: Profile | None = None) -> Instruction:
    """Build a standard operand-free instruction by its wire ID."""
    return _make(profile, abi.lib().va_cil_simple, _uint(code, 32))


def cil_constant(kind: CilConstant, value: int, profile: Profile | None = None) -> Instruction:
    """Pass signed integers for I4 and I8, or exact unsigned IEEE bits for R4 and R8."""
    kind = CilConstant(kind)
    bits = _signed(value) & ((1 << 64) - 1) if kind in (CilConstant.I4, CilConstant.I8) else _uint(value)
    return _make(profile, abi.lib().va_cil_constant, kind, bits)


def cil_variable(kind: CilVariable, slot: int, profile: Profile | None = None) -> Instruction:
    """Choose the compact, short or full ECMA slot encoding."""
    return _make(profile, abi.lib().va_cil_variable, CilVariable(kind), _uint(slot, 32))


def cil_branch(kind: CilBranch, target: int, profile: Profile | None = None, *,
               long: bool = False) -> Instruction:
    """Use an absolute target. Layout can widen the default short encoding."""
    return _make(profile, abi.lib().va_cil_branch, CilBranch(kind), _uint(long, 1), _uint(target))


def cil_token(kind: CilReference, token: int, profile: Profile | None = None) -> Instruction:
    """Check token shape against the selected reference operation."""
    return _make(profile, abi.lib().va_cil_reference, CilReference(kind), _uint(token, 32))


def cil_raw_prefix(prefix: CilPrefix, profile: Profile) -> Instruction:
    """Build one raw prefix. The profile must enable raw-prefixes."""
    return _make(profile, abi.lib().va_cil_raw_prefix, prefix._raw())


def _payload(p: Profile, origin: Cursor, fn, *args) -> Instruction:
    result = abi.Instruction(size=C.sizeof(abi.Instruction))
    needed = abi.Size()
    rc = fn(*args, None, 0, needed, result)
    if rc == Status.CAPACITY:
        storage = (abi.U8 * needed.value)()
        vm.check(fn(*args, storage, len(storage), needed, result))
        if needed.value != len(storage):
            raise VarchaError(Status.CONTEXT)
    else:
        vm.check(rc)
    # Copy both original and edited spans while their independent owners live.
    i = Instruction._copy(result, p, origin)
    object.__setattr__(i, "_pristine", False)
    return i


def _targets(targets: Iterable[int]):
    values = tuple(_uint(t) for t in targets)
    return (abi.U64 * len(values))(*values)


def cil_switch(targets: Iterable[int], profile: Profile | None = None, *, ip: int = 0) -> Instruction:
    """Build a switch from absolute destinations at the supplied source IP."""
    p = _dialect(profile)
    values = _targets(targets)
    return _payload(p, Cursor(_uint(ip)), abi.lib().va_cil_switch, p._raw(), _uint(ip), values, len(values))


def _with_targets(i: Instruction, targets: Iterable[int]) -> Instruction:
    values = _targets(targets)
    buffers = abi.Buffers()
    return _payload(i.profile, i.origin, abi.lib().va_cil_with_switch_targets,
                    i._raw(buffers), values, len(values))


def _with_prefixes(i: Instruction, prefixes: Iterable[CilPrefix]) -> Instruction:
    rows = tuple(p._raw() for p in prefixes)
    values = (vm.CilPrefix * len(rows))(*rows)
    buffers = abi.Buffers()
    return _payload(i.profile, i.origin, abi.lib().va_cil_with_prefixes,
                    i._raw(buffers), values, len(values))


def _list(i: Instruction, fn, item):
    buffers = abi.Buffers()
    return _entries(fn, item, i._raw(buffers))


def _entries(fn, item, *args):
    count = abi.Size()
    rc = fn(*args, None, 0, count)
    if rc != Status.CAPACITY:
        vm.check(rc)
        return ()
    out = (item * count.value)()
    vm.check(fn(*args, out, len(out), count))
    return out


def _switch_targets(i: Instruction) -> tuple[int, ...]:
    return tuple(_list(i, abi.lib().va_cil_switch_targets, abi.U64))


def _prefixes(i: Instruction) -> tuple[CilPrefix, ...]:
    return tuple(CilPrefix(CilPrefixKind(p.code), p.value)
                 for p in _list(i, abi.lib().va_cil_prefixes, vm.CilPrefix))


class CilTokenKind(IntEnum):
    TYPE = 1
    METHOD = 2
    FIELD = 3
    STRING = 4
    SIGNATURE = 5
    HANDLE = 6
    LOCAL_SIGNATURE = 7


@dataclass(frozen=True, slots=True)
class CilToken:
    value: int
    kind: CilTokenKind


@dataclass(frozen=True, slots=True)
class CilTokenSite:
    """First byte of a token relative to its instruction or entire method."""
    offset: int
    token: CilToken

    @classmethod
    def _copy(cls, site: vm.CilTokenSite) -> CilTokenSite:
        return cls(site.offset, CilToken(site.token.value, CilTokenKind(site.token.kind)))


def _sites(i: Instruction) -> tuple[CilTokenSite, ...]:
    return tuple(map(CilTokenSite._copy, _list(i, abi.lib().va_cil_token_sites, vm.CilTokenSite)))


def _token_values(values: Iterable[int]):
    tokens = tuple(_uint(value, 32) for value in values)
    return (abi.U32 * len(tokens))(*tokens)


def _with_tokens(i: Instruction, values: Iterable[int]) -> Instruction:
    buffers = abi.Buffers()
    tokens = _token_values(values)
    return _payload(i.profile, i.origin, abi.lib().va_cil_with_tokens, i._raw(buffers),
                    tokens, len(tokens))


class CilArgument(IntEnum):
    NONE = 0
    SIGNED = 1
    FLOAT_BITS = 2
    VARIABLE = 3
    TARGET = 4
    SWITCH = 5
    TOKEN = 6
    ALIGNMENT = 7
    CHECKS = 8
    CONVERSION = 9
    RUNTIME_INDEX = 10


@dataclass(frozen=True, slots=True)
class CilOperator:
    """Exact mnemonic, fixed immediate width and role in one producer profile."""
    profile: Profile
    code: int
    mnemonic: str
    argument: CilArgument
    width: int
    token: CilTokenKind | None
    prefix: bool
    standalone: bool

    def select(self, *args: Operand, ip: int = 0) -> Instruction:
        return cil_select(self.profile, self.mnemonic, *args, ip=ip)


def cil_operators(profile: Profile | None = None) -> tuple[CilOperator, ...]:
    """List standard identities and only the selected profile's private slots."""
    p = _dialect(profile)
    ops = _entries(abi.lib().va_cil_operators, vm.CilOperator, p._raw())
    return tuple(CilOperator(p, op.code, C.string_at(op.name.data, op.name.len).decode(),
                             CilArgument(op.argument), op.width,
                             CilTokenKind(op.token) if op.token else None,
                             bool(op.prefix), bool(op.standalone)) for op in ops)


def cil_select(profile: Profile, mnemonic: str, *args: Operand, ip: int = 0) -> Instruction:
    """Exact spelling. Branches and switch arms take absolute Operand.target values."""
    if not isinstance(profile, Profile) or not isinstance(mnemonic, str):
        raise TypeError("expected Profile and mnemonic")
    if not all(isinstance(op, Operand) for op in args):
        raise TypeError("expected Operand values")
    text = mnemonic.encode()
    buffers = abi.Buffers()
    key = abi.Name(buffers.address(text), len(text))
    ops = (abi.Operand * len(args))(*(op._raw(buffers) for op in args))
    return _payload(profile, Cursor(_uint(ip)), abi.lib().va_cil_select,
                    profile._raw(), key, ip, ops, len(ops))


@dataclass(frozen=True, slots=True)
class CilSignature:
    """Stack-relevant projection of an ECMA-335 method signature."""
    parameters: int
    has_this: bool = False
    explicit_this: bool = False
    returns_value: bool = False

    def _raw(self) -> vm.CilSignature:
        return vm.CilSignature(_uint(self.parameters, 16), _uint(self.has_this, 1),
                               _uint(self.explicit_this, 1), _uint(self.returns_value, 1))

    @classmethod
    def parse(cls, blob: Buffer) -> CilSignature:
        """Parse the signature bytes after the blob heap's length prefix."""
        buffers = abi.Buffers()
        out = vm.CilSignature()
        vm.check(abi.lib().va_cil_parse_signature(vm.span(_freeze(blob), buffers), out))
        return cls(out.parameters, bool(out.has_this), bool(out.explicit_this), bool(out.returns_value))


@dataclass(frozen=True, slots=True)
class CilStack:
    """Reachable instruction entries in ascending code-relative byte order."""
    maximum: int
    entries: tuple[tuple[int, int], ...]

    def height(self, offset: int) -> int | None:
        from bisect import bisect_left
        k = bisect_left(self.entries, (offset,))
        if k < len(self.entries) and self.entries[k][0] == offset:
            return self.entries[k][1]
        return None


class CilHandler(IntEnum):
    CATCH = 0
    FILTER = 1
    FINALLY = 2
    FAULT = 4


@dataclass(frozen=True, slots=True)
class CilClause:
    try_start: int
    try_end: int
    handler_start: int
    handler_end: int
    kind: CilHandler
    data: int


@dataclass(frozen=True, slots=True)
class CilSection:
    offset: int
    length: int
    fat: bool
    clauses: tuple[CilClause, ...]


@dataclass(frozen=True, slots=True)
class CilMethod:
    """Snapshot of one complete method. Code offsets count bytes from the first instruction."""
    profile: Profile
    data: bytes
    code_offset: int
    code: bytes
    instruction_count: int
    max_stack: int
    fat: bool
    init_locals: bool
    local_signature: int
    sections: tuple[CilSection, ...]

    @classmethod
    def parse(cls, data: Buffer, profile: Profile | None = None) -> CilMethod:
        """Consume exactly one method from the beginning of data, excluding any trailing bytes."""
        p = profile if profile is not None else Profile.default(Target.CIL)
        source = _freeze(data)
        buffers = abi.Buffers()
        view = vm.CilMethod(size=C.sizeof(vm.CilMethod))
        read = abi.lib().va_cil_read
        args = (p._raw(), vm.span(source, buffers), view)
        rc = read(*args, None, 0, None, 0)
        if rc != vm.Status.CAPACITY:
            vm.check(rc)
        ss = (vm.CilSection * view.sections)()
        cs = (vm.CilClause * view.clauses)()
        if rc:
            vm.check(read(*args, ss, len(ss), cs, len(cs)))
        clauses = tuple(CilClause(c.try_start, c.try_end, c.handler_start, c.handler_end,
                                  CilHandler(c.kind), c.data) for c in cs)
        sections = tuple(CilSection(s.offset, s.len, bool(s.fat),
                                    clauses[s.first_clause:s.first_clause + s.clauses]) for s in ss)
        return cls(p, source[:view.len], view.code_offset,
                   source[view.code_offset:view.code_offset + view.code_len], view.instructions,
                   view.max_stack, bool(view.fat), bool(view.init_locals), view.local_signature, sections)

    def instructions(self) -> Decoder:
        return Decoder(self.profile, self.code)

    def tokens(self) -> tuple[CilToken, ...]:
        """Validate references in the header, catch clauses and code."""
        buffers = abi.Buffers()
        source = vm.span(self.data, buffers)
        p = self.profile._raw()
        count = abi.Size()
        fn = abi.lib().va_cil_method_tokens
        rc = fn(p, source, None, 0, count)
        if rc != Status.CAPACITY:
            vm.check(rc)
            return ()
        out = (vm.CilToken * count.value)()
        vm.check(fn(p, source, out, len(out), count))
        return tuple(CilToken(t.value, CilTokenKind(t.kind)) for t in out)

    def token_sites(self) -> tuple[CilTokenSite, ...]:
        """Method-header-relative offsets in tokens() order, including catch types."""
        buffers = abi.Buffers()
        entries = _entries(abi.lib().va_cil_method_token_sites, vm.CilTokenSite,
                           self.profile._raw(), vm.span(self.data, buffers))
        return tuple(map(CilTokenSite._copy, entries))

    def replace_tokens(self, values: Iterable[int]) -> CilMethod:
        """Replace one value per tokens() entry. Recheck changed signatures separately."""
        buffers = abi.Buffers()
        tokens = _token_values(values)
        data = vm.replacement(abi.lib().va_cil_method_replace_tokens, self.profile._raw(),
                              vm.span(self.data, buffers), tokens, len(tokens))
        return CilMethod.parse(data, self.profile)

    def analyze_stack(self, owner: CilSignature,
                      signatures: Mapping[int, CilSignature] | None = None, *,
                      locals: int | None = None) -> CilStack:
        """Check reachable stack heights using call-site signatures keyed by token."""
        local_count = -1 if locals is None else _uint(locals, 16)
        buffers = abi.Buffers()
        source = vm.span(self.data, buffers)
        pairs = sorted((_uint(k, 32), sig) for k, sig in
                       (signatures.items() if signatures is not None else ()))
        table = (vm.CilResolution * len(pairs))(
            *(vm.CilResolution(k, sig._raw()) for k, sig in pairs))
        args = (self.profile._raw(), source, owner._raw(), local_count, table, len(table))
        summary = vm.CilStack()
        fn = abi.lib().va_cil_analyze_stack_locals
        rc = fn(*args, None, 0, summary)
        if rc != Status.CAPACITY:
            vm.check(rc)
            return CilStack(summary.maximum, ())
        entries = (vm.CilEntry * summary.reachable)()
        vm.check(fn(*args, entries, len(entries), summary))
        return CilStack(summary.maximum, tuple((e.offset, e.height) for e in entries))

    def replace_code(self, code: Buffer, offsets: Mapping[int, int] | None = None, *,
                     remap_branches: bool = False) -> CilMethod:
        """Replace the code and remap exception boundaries. Preserve the original stack limit.

        If remap_branches is true, map every original jump, leave and switch site
        and target. Use false when removing a transfer. Supply final widths and
        any inserted branch displacements in code.
        """
        buffers = abi.Buffers()
        pairs = sorted((_uint(a, 32), _uint(b, 32)) for a, b in
                       (offsets.items() if offsets is not None else ()))
        table = (abi.Offset * len(pairs))(*(abi.Offset(a, b) for a, b in pairs))
        data = vm.replacement(abi.lib().va_cil_replace, self.profile._raw(),
                              vm.span(self.data, buffers), vm.span(_freeze(code), buffers),
                              table, len(table), int(bool(remap_branches)))
        return CilMethod.parse(data, self.profile)


def cil_parse_local_signature(blob: Buffer) -> int:
    """Return the declared local variable count from an ECMA-335 LOCAL_SIG blob."""
    buffers = abi.Buffers()
    count = abi.U16()
    vm.check(abi.lib().va_cil_parse_local_signature(vm.span(_freeze(blob), buffers), count))
    return int(count.value)


@dataclass(frozen=True, slots=True)
class CilMethodInfo:
    """One MethodDef row extracted from a PE32/PE32+ ECMA-335 image."""
    token: int
    rva: int
    impl_flags: int
    method_flags: int
    name: str
    signature: bytes


@dataclass(frozen=True, slots=True)
class CilPeImage:
    """Read-only ECMA-335 PE32/PE32+ image wrapper."""
    data: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", _freeze(self.data))
        self.methods()

    @classmethod
    def parse(cls, data: Buffer) -> CilPeImage:
        """Validate and snapshot a PE32/PE32+ ECMA-335 image."""
        return cls(_freeze(data))

    def methods(self) -> tuple[CilMethodInfo, ...]:
        buffers = abi.Buffers()
        raw = _entries(abi.lib().va_cil_pe_methods, abi.CilMethodDef, vm.span(self.data, buffers))
        return tuple(
            CilMethodInfo(
                r.token,
                r.rva,
                r.impl_flags,
                r.method_flags,
                C.string_at(r.name.data, r.name.len).decode("utf-8"),
                C.string_at(r.signature.data, r.signature.len),
            )
            for r in raw
        )

    def method_body(self, token_or_rid: int) -> bytes:
        buffers = abi.Buffers()
        out = abi.Span()
        vm.check(abi.lib().va_cil_pe_method_body(vm.span(self.data, buffers), _uint(token_or_rid, 32), out))
        return C.string_at(out.data, out.len)

    def method(self, token_or_rid: int, profile: Profile | None = None) -> CilMethod:
        return CilMethod.parse(self.method_body(token_or_rid), profile)

    def token_name(self, token: CilToken) -> str:
        buffers = abi.Buffers()
        out = abi.Name()
        raw_tok = vm.CilToken(_uint(token.value, 32), int(CilTokenKind(token.kind)))
        vm.check(abi.lib().va_cil_pe_token_name(vm.span(self.data, buffers), raw_tok, out))
        return C.string_at(out.data, out.len).decode("utf-8")

    def analyze_method(self, token_or_rid: int, profile: Profile | None = None) -> CilStack:
        p = _dialect(profile)
        buffers = abi.Buffers()
        summary = vm.CilStack()
        fn = abi.lib().va_cil_pe_analyze_method
        args = (p._raw(), vm.span(self.data, buffers), _uint(token_or_rid, 32))
        rc = fn(*args, None, 0, summary)
        if rc != Status.CAPACITY:
            vm.check(rc)
            return CilStack(summary.maximum, ())
        entries = (vm.CilEntry * summary.reachable)()
        vm.check(fn(*args, entries, len(entries), summary))
        return CilStack(summary.maximum, tuple((e.offset, e.height) for e in entries))

    def verify_method(self, token_or_rid: int, profile: Profile | None = None, *,
                      strict: bool = False) -> CilStack:
        p = _dialect(profile)
        buffers = abi.Buffers()
        summary = vm.CilStack()
        fn = abi.lib().va_cil_pe_verify_method
        args = (p._raw(), vm.span(self.data, buffers), _uint(token_or_rid, 32), int(bool(strict)))
        rc = fn(*args, None, 0, summary)
        if rc != Status.CAPACITY:
            vm.check(rc)
            return CilStack(summary.maximum, ())
        entries = (vm.CilEntry * summary.reachable)()
        vm.check(fn(*args, entries, len(entries), summary))
        return CilStack(summary.maximum, tuple((e.offset, e.height) for e in entries))


class CilAssembler(Assembler):
    """Build CIL blocks with label-bound branches and typed instruction helpers."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = _dialect(profile)
        cil_simple(0x00, self.profile)

    def _append_call(self, fn, *args, **kwargs) -> None:
        try:
            item = fn(*args, profile=self.profile, **kwargs)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc
        self.emit(item)

    def simple(self, code: int) -> None:
        self._append_call(cil_simple, code)

    def constant(self, kind: CilConstant, value: int) -> None:
        self._append_call(cil_constant, kind, value)

    def variable(self, kind: CilVariable, slot: int) -> None:
        self._append_call(cil_variable, kind, slot)

    def token(self, kind: CilReference, value: int) -> None:
        self._append_call(cil_token, kind, value)

    def raw_prefix(self, prefix: CilPrefix) -> None:
        self._append_call(cil_raw_prefix, prefix)

    def select(self, mnemonic: str, *args: Operand, ip: int = 0) -> None:
        try:
            item = cil_select(self.profile, mnemonic, *args, ip=ip)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc
        self.emit(item)

    def prefixed(self, instruction: Instruction, prefixes: Iterable[CilPrefix]) -> None:
        self._check_profile(instruction)
        try:
            item = instruction.with_cil_prefixes(prefixes)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc
        self.emit(item)

    def branch(self, kind: CilBranch, label: Label, *, long: bool = False) -> None:
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        try:
            item = cil_branch(kind, 0, self.profile, long=long)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc
        self.reference(item, 0, label)
