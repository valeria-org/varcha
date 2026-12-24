"""RISC-V (RV32/RV64) selection, pseudo-pairs, names, effects, and 32-byte RiscvInst."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass, field
from typing import Iterable

from . import _abi as abi
from . import _vmabi as vm
from ._engine import (Buffer, Cursor, Flow, Instruction, Operand, Profile, Target,
                      _CompactInstMixin, _freeze, _uint)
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
class RiscvInst(_CompactInstMixin):
    """Owned 32-byte RISC-V instruction record."""

    _c_inst_type = abi.RiscvInst
    _c_header_type = abi.RiscvHeader
    _c_prefix = "va_riscv_inst"
    _c_effects_type = abi.RiscvEffect
    _effects_cls = RiscvEffect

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
        h = cls._read_header(row)
        return cls(h.riscv_ip, h.riscv_advance, h.riscv_modifiers, h.riscv_len, h.riscv_code,
                   h.riscv_word, Flow(h.riscv_flow), bool(h.riscv_available),
                   bool(h.riscv_compressed), h.riscv_operand_count, bytes(row))

    @property
    def fields(self) -> RiscvFields:
        out = abi.RiscvFields()
        vm.check(abi.lib().va_riscv_inst_fields(self._native(), out))
        return RiscvFields._copy(out)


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
