"""Observe fixed x86 stack instruction samples in the Unicorn 2.1.4 software emulator."""
import struct

import unicorn as u
from unicorn.x86_const import (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_EBP,
                               UC_X86_REG_ESP, UC_X86_REG_GDTR, UC_X86_REG_SS)

# Distinct high halves expose unexpected 16-bit truncation.
TOP, FRAME, PC = 0x18000, 0x29400, 0x4000


def descriptor(code, bits):
    # Flat protected-mode segment, base zero, 4 GiB limit. Select CS.D or SS.B.
    return struct.pack("<HHBBBB", 65535, 0, 0, 0x9b if code else 0x93,
                       0xcf if bits == 32 else 0x8f, 0)


def probe(code, stack, raw):
    cpu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_32)
    cpu.mem_map(0, 0x40000)
    gdt = bytes(8) + descriptor(True, code) + descriptor(False, stack)
    cpu.mem_write(0x1000, gdt)
    cpu.reg_write(UC_X86_REG_GDTR, (0, 0x1000, len(gdt) - 1, 0))
    cpu.reg_write(UC_X86_REG_CS, 8)
    cpu.reg_write(UC_X86_REG_SS, 16)
    cpu.reg_write(UC_X86_REG_DS, 16)
    cpu.reg_write(UC_X86_REG_ESP, TOP)
    cpu.reg_write(UC_X86_REG_EBP, FRAME)
    cpu.mem_write(PC, raw)
    accesses = []

    def data(_, access, address, width, value, context):
        accesses.append((address, width * 8, access == u.UC_MEM_WRITE))

    cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, data)
    cpu.emu_start(PC, PC + len(raw), count=1)
    delta = (cpu.reg_read(UC_X86_REG_ESP) - TOP) & ((1 << stack) - 1)
    if delta >= 1 << (stack - 1):
        delta -= 1 << stack
    return delta, accesses


def main():
    if u.__version__ != "2.1.4":
        raise RuntimeError("expected Unicorn 2.1.4")
    for code in (16, 32):
        for stack in (16, 32):
            for operand in (16, 32):
                prefix = b"" if operand == code else b"\x66"
                for address in (16, 32):
                    p = prefix + (b"" if address == code else b"\x67")
                    for op in ("50", "58", "9c", "9d", "60", "61", "c8100000", "c8100003",
                               "c9", "83c408", "83ec04", "44", "4c",
                               "8f4620" if address == 16 else "8f442420",
                               "ff7620" if address == 16 else "ff742420"):
                        raw = p + bytes.fromhex(op)
                        delta, events = probe(code, stack, raw)
                        mem = " ".join(f"{a},{b},{int(w)}" for a, b, w in sorted(events))
                        print(code, stack, raw.hex(), delta, mem)


if __name__ == "__main__":
    main()
