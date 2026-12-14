"""Labels, data and multi-block instruction movement through va_layout."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from typing import Iterable, Mapping as SymbolTable

from . import _abi as abi
from ._engine import Buffer, Instruction, Status, VarchaError, _freeze, _signed, _uint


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
    names = tuple(labels)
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

    def __init__(self) -> None:
        self._items: list[Item] = []

    def label(self, name: str = "") -> Label:
        return Label(name)

    def bind(self, label: Label) -> None:
        self._items.append(Bind(label))

    def emit(self, instruction: Instruction) -> None:
        self._items.append(instruction)

    def reference(self, instruction: Instruction, operand: int, label: Label) -> None:
        self._items.append(Reference(instruction, operand, label))

    def data(self, data: Buffer) -> None:
        self._items.append(_freeze(data))

    def align(self, alignment: int, fill: int = 0) -> None:
        self._items.append(Align(alignment, fill))

    def block(self, base: int = 0) -> Block:
        return Block(base, tuple(self._items))

    def assemble(self, base: int = 0, *, branches: BranchPolicy = BranchPolicy.WIDEN,
                 symbols: SymbolTable[Label, int] | None = None,
                 pairs: Iterable[PagePair] = ()) -> Assembly:
        return assemble([self.block(base)], branches=branches, symbols=symbols, pairs=pairs)
