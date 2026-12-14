"""Independent finite, NaN and range probes of scalar FPSR accumulation.

LLVM MC supplies each instruction. Unicorn is a software observation of the
tested inputs and controls only. Runtime FP traps and FEAT_AFP are excluded.
"""
import re
import subprocess
import sys

import unicorn as u
from unicorn import arm64_const as arm


CC = "eq ne hs lo mi pl vs vc hi ls ge lt gt le al nv".split()


def triggered(name, flags, value, control):
    """Expected cumulative bit for conditional comparison probes."""
    n, z, c, v = (bool(flags & bit) for bit in (8, 4, 2, 1))
    cc = CC.index(name.rsplit(" ", 1)[1])
    passed = (z, not z, c, not c, n, not n, v, not v, c and not z,
              not c or z, n == v, n != v, not z and n == v, z or n != v, True, True)
    if not passed[cc]:
        return 0
    if control:
        return 128 if control == 1 << 24 else 0
    # The signaling NaN payload ends in one. FCCMPE also signals on quiet NaNs.
    return int(bool(value & 1) or name.startswith("fccmpe "))


def vectors():
    for view, exponent, fraction in (("h", 5, 10), ("s", 8, 23), ("d", 11, 52)):
        inf = ((1 << exponent) - 1) << fraction
        snan = inf | 1
        qnan = inf | (1 << (fraction - 1))
        one = ((1 << (exponent - 1)) - 1) << fraction
        two = one + (1 << fraction)
        three = two + (1 << (fraction - 1))
        neg = 1 << (exponent + fraction)
        tiny = 1 << fraction
        fz = (1 << 19) if view == "h" else (1 << 24)
        dst, left, right = (view + str(i) for i in range(3))
        for op in ("fmov", "fabs", "fneg", "fsqrt"):
            for x in (snan, neg | one, two):
                yield f"{op} {dst}, {left}", 0, 0, x, 0
        for op in ("frintx", "frinti", "frintz", "frinta"):
            yield f"{op} {dst}, {left}", 0, 0, one + (1 << (fraction - 1)), 0
        for op in ("fadd", "fmul", "fdiv", "fmax", "fminnm"):
            text = f"{op} {dst}, {left}, {right}"
            for a, b in ((snan, one), (one, 0), (0, 0), (one, three),
                         (inf - 1, two), (tiny, three), (tiny, tiny), (inf - 1, inf - 1)):
                yield text, 0, 0, a, b
            yield text, 0, fz, 1, one
            yield text, 0, fz, tiny, 1 << (fraction - 1)
        for alt in "hsd":
            if alt != view:
                for x in (snan, inf - 1, tiny, one):
                    yield f"fcvt {alt}0, {left}", 0, 0, x, 0
        for g, width in (("w", 32), ("x", 64)):
            for scale in (0, 14, 15, 16, 17, 24, width):
                suffix = f", #{scale}" if scale else ""
                for signed in (True, False):
                    op = "scvtf" if signed else "ucvtf"
                    for x in (1, (1 << width) - 1, 1 << (width - 1)):
                        yield f"{op} {dst}, {g}1{suffix}", 0, fz, x, 0
                    op = "fcvtzs" if signed else "fcvtzu"
                    for x in (snan, 1, inf - 1, tiny):
                        yield f"{op} {g}0, {left}{suffix}", 0, 0, x, 0
        for op in ("fcmp", "fcmpe"):
            for x, control in ((snan, 0), (qnan, 0), (1, fz)):
                yield f"{op} {left}, {right}", 0, control, x, one
        for cc in CC:
            for nzcv in range(16):
                yield f"fcsel {dst}, {left}, {right}, {cc}", nzcv, 0, snan, one
                for op in ("fccmp", "fccmpe"):
                    text = f"{op} {left}, {right}, #5, {cc}"
                    for x, control in ((snan, 0), (qnan, 0), (1, fz)):
                        yield text, nzcv, control, x, one


def main():
    rows = list(vectors())
    names = list(dict.fromkeys(row[0] for row in rows))
    asm = subprocess.run(["llvm-mc", "-triple=aarch64", "-mattr=+fullfp16", "-show-encoding"],
                         input="\n".join(names) + "\n", stdout=subprocess.PIPE, text=True, check=True)
    words = [bytes(int(b, 16) for b in raw.split(","))
             for raw in re.findall(r"// encoding: \[([^\]]+)\]", asm.stdout)]
    if len(set(words)) != len(names) or any(len(w) != 4 for w in words):
        raise ValueError("unexpected scalar FP encoding count")
    ids = {name: n for n, name in enumerate(names)}
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    base = 0x10000
    cpu.mem_map(base, 4096)
    cpu.mem_write(base, b"".join(words))
    print("Unicorn", u.__version__, len(words), "words", len(rows), "cases", file=sys.stderr)
    for name, nzcv, control, a, b in rows:
        k = ids[name]
        ip = base + 4 * k
        results = []
        for before in (0, 0x0800000A):
            cpu.reg_write(arm.UC_ARM64_REG_X1, a)
            cpu.reg_write(arm.UC_ARM64_REG_Q1, a)
            cpu.reg_write(arm.UC_ARM64_REG_Q2, b)
            cpu.reg_write(arm.UC_ARM64_REG_NZCV, nzcv << 28)
            cpu.reg_write(arm.UC_ARM64_REG_FPCR, control)
            cpu.reg_write(arm.UC_ARM64_REG_FPSR, before)
            cpu.emu_start(ip, ip + 4, count=1)
            if cpu.reg_read(arm.UC_ARM64_REG_FPCR) != control:
                raise ValueError((name, "FPCR changed"))
            results.append(cpu.reg_read(arm.UC_ARM64_REG_FPSR))
        if results[1] != results[0] | 0x0800000A:
            raise ValueError((name, "FPSR accumulation", results))
        if name.startswith("fccmp") and results[0] != triggered(name, nzcv, a, control):
            raise ValueError((name, nzcv, control, a, results))
        print(words[k].hex(), nzcv, results[0])


if __name__ == "__main__":
    main()
