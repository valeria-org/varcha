"""Independent A64 scalar observations on fixed examples only.

LLVM MC supplies each four-byte word. Unicorn runs exactly one instruction
of arithmetic or control flow per trial in an isolated software CPU.
"""
import re
import subprocess
import sys
import unicorn as u
from unicorn import arm64_const as arm

BASE = 0x10000
REGS = [arm.UC_ARM64_REG_X0, arm.UC_ARM64_REG_X1, arm.UC_ARM64_REG_X2,
        arm.UC_ARM64_REG_X3, arm.UC_ARM64_REG_X4, arm.UC_ARM64_REG_X30, arm.UC_ARM64_REG_SP]
BITS = (0, 1, 2, 3, 4, 30, 31)
CASES = """
add w0, w1, w2
add x0, x1, x2
add x0, sp, #24
add sp, x1, #32
sub wsp, wsp, #16
add x0, sp, w2, sxtw
adds w0, w1, #1
adds x0, x1, x2
adds xzr, sp, #1
subs x0, x1, x2
cmp w1, w2
adc w0, w1, w2
adcs x0, x1, x2
sbc x0, x1, x2
sbcs w0, w1, w2
ands x0, x1, x2
bics w0, w1, w2
tst x1, #0xff00ff00ff00ff00
and w0, w1, #0xff00ff00
eor x0, x1, x2, ror #9
orr x0, xzr, x1
movk w0, #46, lsl #16
movk x0, #41, lsl #32
movz w0, #9
movn x0, #86
bfm x0, x1, #45, #9
ubfm w0, w1, #3, #19
sbfm x0, x1, #16, #49
extr x0, x1, x2, #13
madd x0, x1, x2, x3
msub w0, w1, w2, w3
mul x0, x1, x2
smaddl x0, w1, w2, x3
udiv x0, x1, x2
sdiv w0, w1, w2
ror x0, x1, x2
clz w0, w1
adr x0, #16
b #16
bl #16
br x4
blr x4
blr x30
ret
ret x4
cbz w1, #16
cbnz x1, #16
tbz w1, #3, #16
tbnz x1, #61, #16
""".strip().splitlines()
for cc in ("eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
           "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"):
    CASES.extend([
        f"b.{cc} #16", f"csel x0, x1, x2, {cc}", f"csinc w0, w1, w2, {cc}",
        f"csinv x0, x1, x2, {cc}", f"csneg w0, w1, w2, {cc}",
        f"ccmp x1, x2, #5, {cc}", f"ccmn w1, #1, #10, {cc}",
    ])


def assemble():
    mc = ["llvm-mc", "-triple=aarch64", "-show-encoding"]
    result = subprocess.run(mc, text=True, input="\n".join(CASES) + "\n", check=True, stdout=subprocess.PIPE)
    bodies = re.findall(r"// encoding: \[([^\]]+)\]", result.stdout)
    if len(bodies) != len(CASES):
        raise ValueError("LLVM MC did not emit exactly one encoding per example")
    words = [bytes(int(b, 16) for b in body.split(",")) for body in bodies]
    if len(set(words)) != len(CASES) or not all(len(w) == 4 for w in words):
        raise ValueError("unexpected duplicate or width")
    return words


def contexts():
    # Three contexts and single-register perturbations determine
    # dependence. Further operand pairs cover signed and unsigned boundaries.
    def state(a, b):
        return [0x7890_1234_5678_9abc, a, b, 0xcccc_aaaa_7777_5555,
                BASE + 4096, BASE + 8192, a]
    rows = []
    changes = []
    for a, b in [(0, 0), (0xffff_ffff_ffff_ffff, 1), (0x1234_5678_9abc_def0, 3)]:
        start = len(rows)
        rows.append(state(a, b))
        for index, bit in enumerate(BITS):
            varied = rows[start].copy()
            varied[index] ^= 0x100 if bit in (4, 30) else 0xa5a5_a5a5_a5a5_a5ad
            changes.append((start, len(rows), bit, False))
            rows.append(varied)
            if bit not in (4, 30):
                high = rows[start].copy()
                high[index] ^= 0xa5a5_a5a5_0000_0000
                changes.append((start, len(rows), bit, True))
                rows.append(high)
    for width in (32, 64):
        top = 1 << (width - 1)
        for a, b in [(top, 1), (top - 1, 1), (top - 1, top * 2 - 1), (top, top),
                    (top * 2 - 1, top * 2 - 1), (0, 1), (1, 0)]:
            rows.append(state(a, b))
    return rows, changes


def observe(cpu, ip, inputs, changes):
    outputs = []
    writes = changed_flags = set_flags = clear_flags = 0
    for flags in range(16):
        row = []
        outputs.append(row)
        for source in inputs:
            cpu.reg_write_batch(tuple(zip(REGS, source)))
            cpu.reg_write(arm.UC_ARM64_REG_NZCV, flags << 28)
            cpu.emu_start(ip, ip + 4, count=1)
            final = cpu.reg_read_batch(REGS)
            next_flags = cpu.reg_read(arm.UC_ARM64_REG_NZCV) >> 28
            pc = cpu.reg_read(arm.UC_ARM64_REG_PC)
            for bit, old, new in zip(BITS, source, final):
                if old != new:
                    writes |= 1 << bit
            changed_flags |= flags ^ next_flags
            set_flags |= next_flags
            clear_flags |= next_flags ^ 15
            row.append((final, next_flags, pc))
    # Compare only changed outputs, excluding the pass-through of an input.
    def signature(values):
        final, flags, pc = values
        return ([x for x, bit in zip(final, BITS) if writes & (1 << bit)], flags & changed_flags, pc)
    flag_reads = read_union = high_nonzero = high_reads = 0
    rows = []
    for flags, row in enumerate(outputs):
        read = 0
        for before, after, bit, high in changes:
            if signature(row[before]) != signature(row[after]):
                read |= 1 << bit
                if high:
                    high_reads |= 1 << bit
        for bit in (1, 2, 4, 8):
            if any(signature(a) != signature(b) for a, b in zip(row, outputs[flags ^ bit])):
                flag_reads |= bit
        flow = 0
        values = set()
        for regs, nzcv, pc in row:
            if writes & (1 << 30) and regs[BITS.index(30)] != ip + 4:
                raise ValueError(f"invalid link at {ip:#x}")
            flow |= 1 if pc == ip + 4 else 2
            values.add(nzcv)
            for value, bit in zip(regs, BITS):
                if value >> 32:
                    high_nonzero |= 1 << bit
        read_union |= read
        rows.append(f"{read:x},{flow},{values.pop() if len(values) == 1 else 16:x}")
    return [read_union, writes, changed_flags, flag_reads, changed_flags & ~set_flags,
            changed_flags & ~clear_flags, writes & ~high_nonzero, high_reads], rows


def main():
    words = assemble()
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.mem_map(BASE, 16384)
    cpu.mem_write(BASE, b"".join(words))
    inputs, changes = contexts()
    if len(inputs) != 53 or len(words) != 161:
        raise ValueError('scalar effects corpus size changed')
    print(f"Unicorn {u.__version__}, {len(inputs)} contexts per NZCV value", file=sys.stderr)
    for index, (word, name) in enumerate(zip(words, CASES)):
        ip = BASE + 4 * index
        fields, rows = observe(cpu, ip, inputs, changes)
        print(f"{int.from_bytes(word, 'little'):08x}", f"{ip:x}", *(f"{v:x}" for v in fields),
              *rows, name, sep="|")


if __name__ == "__main__":
    main()
