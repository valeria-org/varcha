"""RISC-V (RV32/RV64) selection, pseudo-pairs, names, effects, and 32-byte RiscvInst."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from typing import Iterable

from . import _abi as abi
from . import _vmabi as vm
from ._engine import (Buffer, Cursor, Flow, Instruction, Operand, Profile, Target, _freeze, _uint)
from ._layout import Assembler, Label


@dataclass(frozen=True, slots=True)
class RiscvEffect:
    gpr_read: int
    gpr_write: int
    fpr_read: int
    fpr_write: int
    mem_bits: int
    mem_read: bool
    mem_write: bool
    atomic: bool
    ordering: int
    csr_id: int | None
    csr_read: bool
    csr_write: bool
    reads_fcsr: bool
    writes_fcsr: bool
    fence: bool
    flow: Flow

    @classmethod
    def _copy(cls, e: abi.RiscvEffect) -> RiscvEffect:
        return cls(e.gpr_read, e.gpr_write, e.fpr_read, e.fpr_write, e.mem_bits,
                   bool(e.mem_read), bool(e.mem_write), bool(e.atomic), e.ordering,
                   e.csr_id if e.has_csr else None, bool(e.csr_read), bool(e.csr_write),
                   bool(e.reads_fcsr), bool(e.writes_fcsr), bool(e.fence), Flow(e.rv_flow))


@dataclass(frozen=True, slots=True)
class RiscvFields:
    word: int
    compressed: bool
    rd: int | None
    rs1: int | None
    rs2: int | None
    rs3: int | None
    csr: int | None
    imm: int | None

    @classmethod
    def _copy(cls, f: abi.RiscvFields) -> RiscvFields:
        return cls(f.rv_word, bool(f.is_compressed),
                   f.rv_rd if f.has_rd else None,
                   f.raw_rs1 if f.has_rs1 else None,
                   f.raw_rs2 if f.has_rs2 else None,
                   f.raw_rs3 if f.has_rs3 else None,
                   f.rv_csr if f.has_rv_csr else None,
                   f.rv_imm if f.has_imm else None)


def _rv_profile(profile: Profile | None) -> Profile:
    return Profile.default(Target.RISCV) if profile is None else profile


def riscv_select(profile: Profile, mnemonic: str, *args: Operand, ip: int = 0) -> Instruction:
    text = mnemonic.encode("ascii")
    buffers = abi.Buffers()
    key = abi.Name(buffers.address(text), len(text))
    ops = (abi.Operand * len(args))(*(op._raw(buffers) for op in args))
    out = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_riscv_select(profile._raw(), _uint(ip), key, ops, len(ops), out))
    return Instruction._copy(out, profile, Cursor(_uint(ip)))


def riscv_auipc_addi(profile: Profile, ip: int, rd: int, target: int) -> tuple[Instruction, Instruction]:
    out0 = abi.Instruction(size=C.sizeof(abi.Instruction))
    out1 = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_riscv_auipc_addi(profile._raw(), _uint(ip), _uint(rd, 16), _uint(target), out0, out1))
    return (
        Instruction._copy(out0, profile, Cursor(_uint(ip))),
        Instruction._copy(out1, profile, Cursor(_uint(ip) + out0.advance)),
    )


def riscv_auipc_jalr(profile: Profile, ip: int, rd: int, temp: int, target: int) -> tuple[Instruction, Instruction]:
    out0 = abi.Instruction(size=C.sizeof(abi.Instruction))
    out1 = abi.Instruction(size=C.sizeof(abi.Instruction))
    vm.check(abi.lib().va_riscv_auipc_jalr(profile._raw(), _uint(ip), _uint(rd, 16),
                                             _uint(temp, 16), _uint(target), out0, out1))
    return (
        Instruction._copy(out0, profile, Cursor(_uint(ip))),
        Instruction._copy(out1, profile, Cursor(_uint(ip) + out0.advance)),
    )


def riscv_reg_name(reg: int, *, abi_name: bool = True) -> str:
    name = abi.Name()
    vm.check(abi.lib().va_riscv_reg_name(_uint(reg, 16), 1 if abi_name else 0, name))
    return C.string_at(name.data, name.len).decode("ascii")


def riscv_csr_name(csr: int) -> str:
    name = abi.Name()
    vm.check(abi.lib().va_riscv_csr_name(_uint(csr, 32), name))
    return C.string_at(name.data, name.len).decode("ascii")


def riscv_effects(inst: Instruction) -> RiscvEffect:
    buffers = abi.Buffers()
    out = abi.RiscvEffect()
    vm.check(abi.lib().va_riscv_effects(inst._raw(buffers), out))
    return RiscvEffect._copy(out)


@dataclass(frozen=True, slots=True)
class RiscvInst:
    """Owned 32-byte RISC-V instruction record."""

    ip: int
    advance: int
    modifiers: int
    len: int
    code: int
    word: int
    flow: Flow
    available: bool
    compressed: bool
    operand_count: int
    _raw: bytes = field(repr=False, compare=True)

    @classmethod
    def _copy(cls, row: abi.RiscvInst) -> RiscvInst:
        h = abi.RiscvHeader()
        vm.check(abi.lib().va_riscv_inst_header(row, h))
        return cls(h.riscv_ip, h.riscv_advance, h.riscv_modifiers, h.riscv_len, h.riscv_code,
                   h.riscv_word, Flow(h.riscv_flow), bool(h.riscv_available),
                   bool(h.riscv_compressed), h.riscv_operand_count, bytes(row))

    def _native(self) -> abi.RiscvInst:
        return abi.RiscvInst.from_buffer_copy(self._raw)

    @classmethod
    def pack(cls, view: Instruction) -> RiscvInst:
        buffers = abi.Buffers()
        out = abi.RiscvInst()
        vm.check(abi.lib().va_riscv_inst_pack(view._raw(buffers), out))
        return cls._copy(out)

    @classmethod
    def from_bits(cls, words: Iterable[int]) -> RiscvInst:
        vals = tuple(_uint(w) for w in words)
        if len(vals) != 4:
            raise ValueError("expected 4 u64 words")
        arr = (abi.U64 * 4)(*vals)
        out = abi.RiscvInst()
        vm.check(abi.lib().va_riscv_inst_from_bits(arr, out))
        return cls._copy(out)

    def to_bits(self) -> tuple[int, int, int, int]:
        out = (abi.U64 * 4)()
        vm.check(abi.lib().va_riscv_inst_to_bits(self._native(), out))
        return (out[0], out[1], out[2], out[3])

    @property
    def fields(self) -> RiscvFields:
        out = abi.RiscvFields()
        vm.check(abi.lib().va_riscv_inst_fields(self._native(), out))
        return RiscvFields._copy(out)

    @property
    def operands(self) -> tuple[Operand, ...]:
        rows = (abi.Operand * 5)()
        count = abi.Size()
        vm.check(abi.lib().va_riscv_inst_operands(self._native(), rows, 5, count))
        return tuple(Operand._copy(rows[k]) for k in range(count.value))

    @property
    def mnemonic(self) -> str:
        name = abi.Name()
        vm.check(abi.lib().va_riscv_inst_mnemonic(self._native(), name))
        return C.string_at(name.data, name.len).decode("utf-8")

    @property
    def effects(self) -> RiscvEffect:
        out = abi.RiscvEffect()
        vm.check(abi.lib().va_riscv_inst_effects(self._native(), out))
        return RiscvEffect._copy(out)

    def expand(self, profile: Profile, data: Buffer | None = None) -> Instruction:
        owner = abi.Buffers()
        source = b"" if data is None else _freeze(data)
        addr = owner.address(source, 0) if source else None
        out = abi.Instruction(size=C.sizeof(abi.Instruction))
        vm.check(abi.lib().va_riscv_inst_expand(profile._raw(), self._native(), addr, len(source), None, out))
        c = out.origin
        return Instruction._copy(out, profile, Cursor(c.ip, c.a, c.b, c.position))

    def format(self) -> str:
        return vm.replacement(abi.lib().va_riscv_inst_format, self._native()).decode("utf-8")

    def encode(self, ip: int | None = None) -> bytes:
        at = self.ip if ip is None else _uint(ip)
        return vm.replacement(abi.lib().va_riscv_inst_encode, self._native(), at)


class RiscvAssembler(Assembler):
    """Label-aware block assembler for RV32 and RV64."""

    def __init__(self, profile: Profile | None = None) -> None:
        super().__init__()
        self.profile = _rv_profile(profile)
        self.profile.validate()

    def instruction(self, mnemonic: str, *args: Operand, ip: int = 0) -> None:
        self.emit(riscv_select(self.profile, mnemonic, *args, ip=ip))

    def branch(self, mnemonic: str, label: Label, *args: Operand, ip: int = 0) -> None:
        selected = riscv_select(self.profile, mnemonic, *args, Operand.target(0), ip=ip)
        self.reference(selected, len(selected.operands) - 1, label)
