"""Labels, data and multi-block instruction movement through va_layout."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from operator import index
from typing import Iterable, Mapping as SymbolTable

from . import _abi as abi
from ._engine import (
    Buffer, Instruction, Kind, Memory, Operand, Profile, Status, Target, VarchaError,
    _freeze, _signed, _uint, arm_adr32, arm_branch32_make, arm_select, arm_select_arranged,
    arm_thumb16_make, arm_thumb_imm_make, ArmAddressing, ArmArrangement, ArmBranch32,
)


@dataclass(frozen=True, eq=False, slots=True)
class Label:
    """Identity is per instance. The optional display name does not bind a label."""
    name: str = ""


@dataclass(frozen=True, slots=True)
class PagePair:
    """Bind the ADRP at a flattened statement index and its LO12 consumer.

    A Label follows its definition or import. An integer denotes an absolute
    address by default. PagePair.source follows an original instruction start.
    The signed byte addend applies before splitting the resolved address.
    """
    statement: int
    target: Label | int
    addend: int = 0
    follow_source: bool = False

    @classmethod
    def source(cls, statement: int, ip: int, addend: int = 0) -> PagePair:
        return cls(statement, ip, addend, True)

    def _raw(self, labels: dict[Label, int]) -> abi.PagePair:
        statement = _uint(self.statement, 8 * C.sizeof(abi.Size))
        addend = _signed(self.addend)
        if isinstance(self.target, Label):
            if self.follow_source:
                raise TypeError("source pairs require an instruction address")
            label = _uint(labels.setdefault(self.target, len(labels)), 32)
            return abi.PagePair(statement, 0, label, 0, addend)
        kind = 2 if self.follow_source else 1
        return abi.PagePair(statement, kind, 0, _uint(self.target), addend)


@dataclass(frozen=True, slots=True)
class Bind:
    label: Label


class BranchPolicy(IntEnum):
    EXACT = 0
    WIDEN = 1
    DIRECT = 2
    INDIRECT = 3
    RELAX = 4
    RELAX_DIRECT = 5
    RELAX_INDIRECT = 6
    A64_VENEER_IP0 = 7
    A64_VENEER_IP1 = 8
    A64_BTI_IP0 = 9
    A64_BTI_IP1 = 10

    @property
    def a64_scratch(self) -> int | None:
        """Register authorized for an indirect A64 transfer."""
        if self in (self.A64_VENEER_IP0, self.A64_BTI_IP0):
            return 16
        if self in (self.A64_VENEER_IP1, self.A64_BTI_IP1):
            return 17
        return None


class Expansion(IntEnum):
    NONE = 0
    COUNTED_DIRECT = 1
    COUNTED_INDIRECT = 2
    JUMP_INDIRECT = 3
    CALL_INDIRECT = 4
    CONDITIONAL_INDIRECT = 5
    CONDITIONAL_DIRECT = 6
    A64_PAGE_IP0 = 7
    A64_PAGE_IP1 = 8
    A64_WIDE_IP0 = 9
    A64_WIDE_IP1 = 10
    A64_LITERAL_PAGE = 11
    A64_LITERAL_IP0 = 12
    A64_LITERAL_IP1 = 13

    @property
    def a64_scratch(self) -> int | None:
        """Register actually written on the taken path of an A64 veneer."""
        if self in (self.A64_PAGE_IP0, self.A64_WIDE_IP0):
            return 16
        if self in (self.A64_PAGE_IP1, self.A64_WIDE_IP1):
            return 17
        return None


@dataclass(frozen=True, slots=True)
class A64Veneer:
    """Instruction counts and resources on the taken path of one A64 veneer."""
    scratch: int
    guard_words: int
    address_words: int
    gpr_written: int
    btype: int
    return_ip: int | None

    @property
    def length(self) -> int:
        return 4 * (self.guard_words + self.address_words + 1)


def a64_veneer_info(branch: Instruction, ip: int, expansion: Expansion) -> A64Veneer:
    """Pass the original branch, its first output IP and a part's expansion kind."""
    dll = abi.lib()
    if not hasattr(dll, "va_a64_veneer_info"):
        raise VarchaError(Status.UNSUPPORTED)
    buffers = abi.Buffers()
    out = abi.A64Veneer()
    status = dll.va_a64_veneer_info(C.byref(branch._raw(buffers)), _uint(ip),
                                   _uint(expansion, 32), C.byref(out))
    if status:
        raise VarchaError(Status(status))
    return A64Veneer(out.scratch, out.guard_words, out.address_words, out.gpr_written,
                     out.btype, out.return_ip if out.btype == 2 else None)


class PartKind(IntEnum):
    INSTRUCTION = 1
    DATA = 2
    PADDING = 3
    LITERAL = 4


class FieldKind(IntEnum):
    RELATIVE = 1
    ABSOLUTE = 2
    INSTRUCTION = 3
    BIG_ENDIAN = 4


@dataclass(frozen=True, slots=True)
class Part:
    statement: int
    kind: PartKind
    ip: int
    offset: int
    length: int
    expansion: Expansion


@dataclass(frozen=True, slots=True)
class Fixup:
    statement: int
    kind: FieldKind
    offset: int
    length: int
    base: int
    target: int
    label: Label | None
    address_bits: int = 0


@dataclass(frozen=True, slots=True)
class Reference:
    instruction: Instruction
    operand: int
    label: Label


@dataclass(frozen=True, slots=True)
class Align:
    alignment: int
    fill: int = 0


Item = Instruction | Reference | Bind | Align | bytes


@dataclass(frozen=True, slots=True)
class Block:
    base: int
    items: tuple[Item, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "items", tuple(self.items))


@dataclass(frozen=True, slots=True)
class Mapping:
    block: int
    index: int
    ip: int
    offset: int
    length: int
    source_ip: int | None
    source_len: int
    label: Label | None
    widened: bool
    group_len: int = 0
    group_index: int = 0


@dataclass(frozen=True, slots=True)
class Assembly:
    data: bytes
    mappings: tuple[Mapping, ...]
    parts: tuple[Part, ...] = ()
    fixups: tuple[Fixup, ...] = ()

    def address(self, label: Label) -> int:
        for record in self.mappings:
            if record.label is label:
                return record.ip
        raise KeyError(label)

    def _raw_map(self) -> abi.Mapping:
        rows = (abi.Mapping * len(self.mappings))()
        for k, m in enumerate(self.mappings):
            rows[k] = abi.Mapping(m.ip, m.source_ip or 0, m.block, m.index, m.offset, m.length,
                                  m.source_len if m.source_ip is not None else 0, 0, 0,
                                  int(m.widened), m.group_len, m.group_index)
        return rows

    def map_offset(self, block: int, old_base: int, new_base: int, offset: int) -> int:
        """Translate a boundary of a linear source block to an offset from new_base.

        The exclusive end is valid. Interior offsets raise Status.CONTEXT.
        """
        rows = self._raw_map()
        out = abi.U64()
        rc = abi.lib().va_map_offset(rows, len(rows), _uint(block, 64), _uint(old_base),
                                     _uint(new_base), _uint(offset), out)
        if rc:
            raise VarchaError(Status(rc))
        return out.value

    def map_stream_offset(self, block: int, profile: Profile, source: Buffer, ip: int, base: int,
                          offset: int) -> int:
        """Translate a boundary of one relocated source stream decoded at ip.

        The block must hold exactly the stream's instructions at base. Source
        IPs follow the profile, including 16- and 32-bit x86 wrap.
        """
        data = _freeze(source)
        buffers = abi.Buffers()
        rows = self._raw_map()
        out = abi.U64()
        rc = abi.lib().va_stream_map_offset(profile._raw(), buffers.address(data), len(data),
                                            _uint(ip), _uint(base), rows, len(rows),
                                            _uint(block, 64), _uint(offset), out)
        if rc:
            raise VarchaError(Status(rc))
        return out.value

    def block_bytes(self, block: int) -> bytes:
        spans = [m for m in self.mappings if m.block == block]
        if not spans:
            return b""
        return self.data[spans[0].offset:spans[-1].offset + spans[-1].length]


def assemble(blocks: Iterable[Block], *, branches: BranchPolicy = BranchPolicy.WIDEN,
             symbols: SymbolTable[Label, int] | None = None,
             pairs: Iterable[PagePair] = ()) -> Assembly:
    """Resolve labels and source mappings across a sequence of blocks."""
    groups = tuple(blocks)
    buffers = abi.Buffers()
    labels: dict[Label, int] = {}
    raw_blocks = (abi.Block * len(groups))()
    count = 0
    for b, block in enumerate(groups):
        items = (abi.Item * len(block.items))()
        for k, item in enumerate(block.items):
            dest = items[k]
            if isinstance(item, (Reference, Bind)):
                dest.label = _uint(labels.setdefault(item.label, len(labels)), 32)
            if isinstance(item, Bind):
                dest.kind = 2
            elif isinstance(item, bytes):
                dest.kind = 3
                dest.data = buffers.address(item)
                dest.len = len(item)
            elif isinstance(item, Align):
                dest.kind = 4
                dest.alignment = _uint(item.alignment, 32)
                dest.fill = _uint(item.fill, 8)
            elif isinstance(item, (Instruction, Reference)):
                if isinstance(item, Reference):
                    dest.kind = 1
                    dest.operand = _uint(item.operand, 32)
                    item = item.instruction
                # ctypes keeps the pointed-to value alive in the owning structure.
                dest.instruction = C.pointer(item._raw(buffers))
            else:
                raise TypeError("expected an instruction, reference, binding, bytes or alignment")
        raw_blocks[b] = abi.Block(_uint(block.base), items, len(items))
        count += len(items)

    maps = (abi.Mapping * count)()
    result = abi.Result()
    dll = abi.lib()
    layout = dll.va_layout_ex
    extra = ()
    associations = tuple(pairs)
    if associations:
        if not hasattr(dll, "va_layout_pairs"):
            raise VarchaError(Status.UNSUPPORTED)
        layout = dll.va_layout_pairs
        raw_pairs = (abi.PagePair * len(associations))(*(p._raw(labels) for p in associations))
        extra = (raw_pairs, len(raw_pairs))
    symbols = {} if symbols is None else symbols
    imports = (abi.Symbol * len(symbols))()
    for k, (label, address) in enumerate(symbols.items()):
        imports[k] = abi.Symbol(_uint(labels.setdefault(label, len(labels)), 32), _uint(address))
    opts = abi.LayoutOptions(C.sizeof(abi.LayoutOptions), BranchPolicy(branches),
                             imports, len(imports))
    records = (abi.Record * (2 * count))()
    out = C.create_string_buffer(256)
    def run() -> int:
        opts.records = records
        opts.record_capacity = len(records)
        return layout(raw_blocks, len(groups), maps, count, out, len(out),
                      C.byref(result), C.byref(opts), *extra)
    status = run()
    if status == Status.CAPACITY:
        out = C.create_string_buffer(result.size)
        records = (abi.Record * opts.record_count)()
        status = run()
    if status:
        raise VarchaError(Status(status), statement=result.statement, needed=result.size)
    return _assembly(out, result, maps, records, opts, tuple(labels))


@dataclass(frozen=True, slots=True)
class CodeBlock:
    """A byte stream to relocate: decode data from ip and place it at base."""
    profile: Profile
    data: bytes
    ip: int = 0
    base: int = 0


def relocate(streams: Iterable[CodeBlock], *, branches: BranchPolicy = BranchPolicy.WIDEN,
             symbols: SymbolTable[Label, int] | None = None,
             pairs: Iterable[PagePair] = ()) -> Assembly:
    """Decode each stream and lay it out at its base in one call.

    Each decoded instruction keeps its source span. Page pairs count decoded
    instructions across all streams. Keep a complete A64 MOPS group in one
    stream.
    """
    groups = tuple(streams)
    buffers = abi.Buffers()
    raw_streams = (abi.CodeBlock * len(groups))()
    for k, s in enumerate(groups):
        if not isinstance(s, CodeBlock):
            raise TypeError("expected a CodeBlock")
        data = _freeze(s.data)
        raw_streams[k] = abi.CodeBlock(s.profile._raw(), buffers.address(data), len(data),
                                       _uint(s.ip), _uint(s.base))
    labels: dict[Label, int] = {}
    associations = tuple(pairs)
    raw_pairs = (abi.PagePair * len(associations))(*(p._raw(labels) for p in associations))
    symbols = {} if symbols is None else symbols
    imports = (abi.Symbol * len(symbols))()
    for k, (label, address) in enumerate(symbols.items()):
        imports[k] = abi.Symbol(_uint(labels.setdefault(label, len(labels)), 32), _uint(address))
    opts = abi.LayoutOptions(C.sizeof(abi.LayoutOptions), BranchPolicy(branches),
                             imports, len(imports))
    result = abi.Result()
    maps = (abi.Mapping * 0)()
    records = (abi.Record * 0)()
    out = C.create_string_buffer(0)
    status = Status.OK
    # The mapping count is the number of decoded instructions.
    for _ in range(3):
        opts.records = records
        opts.record_capacity = len(records)
        status = abi.lib().va_relocate(raw_streams, len(raw_streams), maps, len(maps), out,
                                       len(out), C.byref(result), C.byref(opts), raw_pairs,
                                       len(raw_pairs))
        if status == Status.SCRATCH and result.mappings > len(maps):
            maps = (abi.Mapping * result.mappings)()
        elif status == Status.CAPACITY:
            out = C.create_string_buffer(result.size)
            records = (abi.Record * opts.record_count)()
        else:
            break
    if status:
        raise VarchaError(Status(status), statement=result.statement, needed=result.size)
    return _assembly(out, result, maps, records, opts, tuple(labels))


def _assembly(out, result: abi.Result, maps, records, opts: abi.LayoutOptions,
              names: tuple[Label, ...]) -> Assembly:
    mappings = tuple(
        Mapping(m.block, m.index, m.ip, m.offset, m.len, m.source_ip if m.source_len else None,
                m.source_len, names[m.label] if m.has_label else None, bool(m.widened),
                m.group_len, m.group_index)
        for m in maps
    )
    parts = []
    fixups = []
    for r in records[:opts.record_count]:
        if r.kind < 16:
            parts.append(Part(r.statement, PartKind(r.kind), r.ip, r.offset,
                              r.len, Expansion(r.expansion)))
        else:
            fixups.append(Fixup(r.statement, FieldKind(r.kind - 16), r.offset,
                                r.len, r.ip, r.target, names[r.label] if r.has_label else None,
                                r.address_bits))
    return Assembly(out.raw[:result.size], mappings, tuple(parts), tuple(fixups))


class Assembler:
    """Mutable builder. block() snapshots the current statement list."""

    profile: Profile | None = None

    def __init__(self) -> None:
        self._items: list[Item] = []

    def label(self, name: str = "") -> Label:
        return Label(name)

    def bind(self, label: Label) -> None:
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        self._items.append(Bind(label))

    def _check_profile(self, instruction: Instruction) -> None:
        if not isinstance(instruction, Instruction):
            raise TypeError("expected an Instruction")
        if self.profile is not None and instruction.profile != self.profile:
            raise VarchaError(Status.PROFILE, statement=len(self._items))

    def emit(self, instruction: Instruction) -> None:
        """Append an instruction retaining its source mapping."""
        self._check_profile(instruction)
        self._items.append(instruction)

    def reference(self, instruction: Instruction, operand: int, label: Label) -> None:
        """Use a label at an operand and retain the original source mapping.

        The operand is a direct target, PC-relative memory or, on x86, an
        absolute address that Instruction.x86_address_operand accepts: the
        label's address replaces its value.
        """
        self._check_profile(instruction)
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        operand = index(operand)
        if not 0 <= operand < len(instruction.operands):
            raise VarchaError(Status.OPERAND, statement=len(self._items))
        op = instruction.operands[operand]
        if (op.kind != Kind.TARGET and not (op.kind == Kind.MEM and op.value.target is not None)
                and not (instruction.profile.target == Target.X86
                         and instruction.x86_address_operand(operand) is not None)):
            raise VarchaError(Status.OPERAND, statement=len(self._items))
        self._items.append(Reference(instruction, operand, label))

    def _detached(self, instruction: Instruction) -> Instruction:
        self._check_profile(instruction)
        try:
            return instruction.exact()
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc

    def exact(self, instruction: Instruction) -> None:
        """Validate and append a copy without an original source span."""
        self._items.append(self._detached(instruction))

    def reference_exact(self, instruction: Instruction, operand: int, label: Label) -> None:
        """Validate, detach, then bind a target, memory target or x86 address to a label."""
        self.reference(self._detached(instruction), operand, label)

    def data(self, data: Buffer) -> None:
        self._items.append(_freeze(data))

    def align(self, alignment: int, fill: int = 0) -> None:
        alignment = _uint(alignment, 32)
        if not alignment or alignment & (alignment - 1):
            raise VarchaError(Status.ALIGNMENT, statement=len(self._items))
        self._items.append(Align(alignment, _uint(fill, 8)))

    def block(self, base: int = 0) -> Block:
        return Block(base, tuple(self._items))

    def assemble(self, base: int = 0, *, branches: BranchPolicy = BranchPolicy.WIDEN,
                 symbols: SymbolTable[Label, int] | None = None,
                 pairs: Iterable[PagePair] = ()) -> Assembly:
        return assemble([self.block(base)], branches=branches, symbols=symbols, pairs=pairs)


class ArmAssembler(Assembler):
    """Build A64, A32, and T32/Thumb-16 blocks by mnemonic or typed helpers."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = profile if profile is not None else Profile.default(Target.ARM)
        if self.profile.target != Target.ARM:
            raise VarchaError(Status.PROFILE)
        self.profile.validate()

    def branch32(self, op: ArmBranch32 | int, label: Label, *, condition: int = 14) -> None:
        """Append an A32 or wide T32 relative branch targeting label."""
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        try:
            made = arm_branch32_make(self.profile, int(op), Operand.target(4), condition=condition)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc
        self.reference(made, 0, label)

    def thumb16(self, code: int, *args: Operand) -> None:
        """Append a two-byte Thumb instruction."""
        try:
            made = arm_thumb16_make(self.profile, code, *args)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc
        self.emit(made)

    def thumb16_branch(self, code: int, label: Label, *leading_args: Operand) -> None:
        """Append a two-byte Thumb PC-relative instruction targeting label.

        Covers B (0xe000), Cbz (0xb100), Cbnz (0xb900), Adr (0xa000), and
        LdrLiteral (0x4800). For conditional B.cc, use branch32(B_COND_W, ...)
        or emit a thumb16 BCond reference directly.
        """
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        if code == 0x4800:
            tail: Operand = Operand.mem(Memory(base=15, width=32, target=4))
        else:
            tail = Operand.target(4)
        try:
            made = arm_thumb16_make(self.profile, code, *leading_args, tail)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc
        self.reference(made, len(leading_args), label)

    def adr32(self, rd: int, label: Label, *, wide: bool = False, condition: int = 14) -> None:
        """Append A32 ADR (mode 32, wide=False) or Thumb ADR/ADR.W (mode 16) targeting label."""
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        try:
            if self.profile.mode == 32 and not wide:
                made = arm_adr32(self.profile, rd, 8, condition=condition)
            elif self.profile.mode == 16 and not wide:
                made = arm_thumb16_make(self.profile, 0xA000, Operand.reg(rd), Operand.target(4),
                                        condition=condition)
            elif self.profile.mode == 16 and wide:
                if condition != 14:
                    raise VarchaError(Status.OPERAND)
                made = arm_thumb_imm_make(self.profile, 0xF20F0000, Operand.reg(rd),
                                          Operand.target(4))
            else:
                raise VarchaError(Status.PROFILE)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc
        self.reference(made, 1, label)

    def _select(self, name: str, args: tuple[Operand | Memory | int, ...], condition: int | None,
                ip: int, addressing: ArmAddressing | None = None) -> Instruction:
        try:
            return arm_select(name, *args, profile=self.profile, condition=condition, ip=ip,
                              addressing=addressing)
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc

    def instruction(self, name: str, *args: Operand | Memory | int, condition: int | None = None,
                    ip: int = 0, addressing: ArmAddressing | None = None) -> None:
        """Append a selected instruction. Absolute targets are checked at ip.

        Pass addressing for a pre-indexed, post-indexed or extended-index transfer.
        """
        self.emit(self._select(name, args, condition, ip, addressing))

    def branch(self, name: str, label: Label, *args: Operand | int,
               condition: int | None = None) -> None:
        """Append a direct transfer. Supply operands preceding the target after label."""
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        selected = self._select(name, (*args, Operand.target(0)), condition, 0)
        self.reference(selected, len(selected.operands) - 1, label)

    def arranged(self, name: str, *args: Operand | Memory | int, arrangement: ArmArrangement,
                 ip: int = 0) -> None:
        """Append an SVE or SME form selected by name and element arrangement."""
        try:
            self.emit(arm_select_arranged(name, *args, arrangement=arrangement,
                                          profile=self.profile, ip=ip))
        except VarchaError as exc:
            raise VarchaError(exc.status, statement=len(self._items)) from exc

    def literal(self, name: str, rt: Operand | int, label: Label) -> None:
        """Load a PC-relative literal at a label: LDR, LDRSW or PRFM with a hint.

        The datum must be word aligned. Beyond 1 MiB, layout expands a load into
        a general register under the DIRECT, INDIRECT and A64 veneer policies,
        and a SIMD&FP load or PRFM under an A64 veneer policy (A64_LITERAL_*).
        """
        if not isinstance(label, Label):
            raise TypeError("expected a Label")
        selected = self._select(name, (rt, Operand.target(0)), None, 0)
        for k, op in enumerate(selected.operands):
            if op.kind == Kind.TARGET or (op.kind == Kind.MEM and op.value.target is not None):
                self.reference(selected, k, label)
                return
        raise VarchaError(Status.OPERAND, statement=len(self._items))
