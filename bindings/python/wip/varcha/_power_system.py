"""Classic Power ISA control, storage and special-purpose register access."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from enum import IntEnum
from functools import lru_cache

from . import _abi as abi
from ._abi import P, U8, U16, U32, U64
from ._engine import Instruction, Operand, Profile, Status, VarchaError, _instruction_examples, _uint
from ._power import PowerSpecial, _bind, _build, _make_operands, _query, _select


class PowerPrivilege(IntEnum):
    """Nominal access level. Facilities can require further runtime checks."""
    PROBLEM = 1
    SUPERVISOR = 2
    HYPERVISOR = 3
    ULTRAVISOR = 4
    SUPERVISOR_OR_HYPERVISOR = 5
    HYPERVISOR_OR_ULTRAVISOR = 6


@dataclass(frozen=True, slots=True)
class PowerSpr:
    """One Table 5.1 path. None in a direction means no assigned operation."""
    name: str
    number: int
    bits: int
    read_privilege: PowerPrivilege | None
    write_privilege: PowerPrivilege | None
    read_alias: bool
    write_alias: bool


@dataclass(frozen=True, slots=True)
class PowerSystemInfo:
    privilege: PowerPrivilege
    special_read: PowerSpecial
    special_written: PowerSpecial
    spr: PowerSpr | None
    spr_read: bool
    spr_written: bool
    no_op: bool
    conditional_trap: bool
    address_only: bool
    conditional_store: bool
    undefined_hint: bool
    implementation_specific: bool
    requires_sf: bool


class _System(C.Structure):
    _fields_ = [("special_read", U32), ("special_written", U32), ("spr", U16),
                ("privilege", U8), ("spr_read", U8), ("spr_written", U8),
                ("no_op", U8), ("conditional_trap", U8), ("address_only", U8),
                ("conditional_store", U8), ("undefined_hint", U8),
                ("implementation_specific", U8), ("requires_sf", U8), ("reserved", U8 * 4)]


class _Spr(C.Structure):
    _fields_ = [("name", abi.Name), ("number", U16), ("bits", U8),
                ("read_privilege", U8), ("write_privilege", U8),
                ("read_alias", U8), ("write_alias", U8), ("reserved", U8)]

    def copy(self) -> PowerSpr:
        return PowerSpr(C.string_at(self.name.data, self.name.len).decode(), self.number, self.bits,
                        PowerPrivilege(self.read_privilege) if self.read_privilege else None,
                        PowerPrivilege(self.write_privilege) if self.write_privilege else None,
                        bool(self.read_alias), bool(self.write_alias))


@lru_cache(maxsize=1)
def _lib() -> C.CDLL:
    ins = P(abi.Instruction)
    return _bind(
        ("va_power_system_at", [abi.Size, ins]),
        ("va_power_system_select", [abi.Name, P(U32)]),
        ("va_power_system_make", [abi.Profile, U64, U32, P(abi.Operand), abi.Size, ins]),
        ("va_power_system_query", [ins, P(_System)]),
        ("va_power_spr_at", [abi.Size, P(_Spr)]),
        ("va_power_spr_query", [U16, P(_Spr)]),
        ("va_power_spr_select", [abi.Name, U8, P(_Spr)]),
        ("va_power_spr_make", [abi.Profile, U64, U16, U8, U8, ins]),
    )


def power_system_examples() -> dict[int, Instruction]:
    """Return one checked example for each exact system instruction ID."""
    return _instruction_examples(_lib().va_power_system_at)


def power_system_select(name: str) -> int:
    """Look up a case-insensitive base mnemonic including mandatory record dots."""
    return _select(_lib().va_power_system_select, name)


def power_system_make(code: int, *args: Operand, profile: Profile | None = None,
                      ip: int = 0) -> Instruction:
    """Build a checked system operation using the catalog's operand order."""
    return _make_operands(_lib().va_power_system_make, "power10", profile, ip, code, args)


def power_sprs() -> dict[int, PowerSpr]:
    """Return all assigned special-register paths keyed by numeric selector."""
    result = {}
    out = _Spr()
    fn = _lib().va_power_spr_at
    index = 0
    while True:
        rc = fn(index, out)
        if rc == Status.END:
            return result
        if rc:
            raise VarchaError(Status(rc))
        result[out.number] = out.copy()
        index += 1


def power_spr_query(number: int) -> PowerSpr:
    out = _Spr()
    rc = _lib().va_power_spr_query(_uint(number, 16), out)
    if rc:
        raise VarchaError(Status(rc))
    return out.copy()


def power_spr_select(name: str, *, write: bool = False) -> PowerSpr:
    """Resolve the name in the requested direction, e.g. CTRL or TBU."""
    if not isinstance(write, bool):
        raise TypeError("expected bool for write")
    data = name.encode()
    key = abi.Name(C.cast(C.c_char_p(data), abi.Ptr), len(data))
    out = _Spr()
    rc = _lib().va_power_spr_select(key, write, out)
    if rc:
        raise VarchaError(Status(rc))
    return out.copy()


def power_spr_make(spr: str | int | PowerSpr, gpr: int, *, write: bool = False,
                   profile: Profile | None = None, ip: int = 0) -> Instruction:
    """Select MFSPR or MTSPR using a name, numeric selector or catalog record."""
    if not isinstance(write, bool):
        raise TypeError("expected bool for write")
    if isinstance(spr, str):
        spr = power_spr_select(spr, write=write)
    number = spr.number if isinstance(spr, PowerSpr) else spr
    return _build(_lib().va_power_spr_make, "power10", profile, ip,
                  _uint(number, 16), write, _uint(gpr, 8))


def system_info(i: Instruction) -> PowerSystemInfo | None:
    m = _System()
    if not _query(i, _lib().va_power_system_query, m):
        return None
    spr = power_spr_query(m.spr) if m.spr != 65535 else None
    return PowerSystemInfo(PowerPrivilege(m.privilege), PowerSpecial(m.special_read),
                           PowerSpecial(m.special_written), spr, bool(m.spr_read), bool(m.spr_written),
                           bool(m.no_op), bool(m.conditional_trap), bool(m.address_only),
                           bool(m.conditional_store), bool(m.undefined_hint),
                           bool(m.implementation_specific), bool(m.requires_sf))
