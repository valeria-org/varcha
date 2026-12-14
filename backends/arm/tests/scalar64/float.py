"""Software-only data dependencies of fixed A64 floating point examples."""
import re
import struct
import subprocess
import sys

import unicorn as u
from unicorn import arm64_const as arm


def main():
    cc = "eq ne hs lo mi pl vs vc hi ls ge lt gt le al nv".split()
    examples = []
    for view, fmt in (("h", "e"), ("s", "f"), ("d", "d")):
        for condition in cc:
            examples.append((f"fcsel {view}0, {view}1, {view}2, {condition}", fmt, True))
            for op in ("fccmp", "fccmpe"):
                examples.append((f"{op} {view}1, {view}2, #5, {condition}", fmt, False))
    listing = "\n".join(row[0] for row in examples) + "\n"
    asm = subprocess.run(["llvm-mc", "-triple=aarch64", "-mattr=+fullfp16", "-show-encoding"],
                         input=listing, stdout=subprocess.PIPE, text=True, check=True)
    words = [bytes(int(b, 16) for b in raw.split(","))
             for raw in re.findall(r"// encoding: \[([^\]]+)\]", asm.stdout)]
    if len(set(words)) != 144 or len(words) != len(examples) or any(len(w) != 4 for w in words):
        raise ValueError("unexpected scalar FP encoding count")
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    base = 0x10000
    cpu.mem_map(base, 4096)
    cpu.mem_write(base, b"".join(words))
    print("Unicorn", u.__version__, "scalar FP probes", file=sys.stderr)
    for k, (name, fmt, select) in enumerate(examples):
        ip = base + 4 * k
        values = [int.from_bytes(struct.pack("<" + fmt, x), "little") for x in range(4)]
        for nzcv in range(16):
            results = []
            # Change V1 and V2 individually. For a live compare, each
            # change reverses the order. The immediate NZCV is always 5.
            for left, right in ((1, 2), (3, 2), (1, 0)):
                cpu.reg_write(arm.UC_ARM64_REG_Q0, 0x1234)
                cpu.reg_write(arm.UC_ARM64_REG_Q1, values[left])
                cpu.reg_write(arm.UC_ARM64_REG_Q2, values[right])
                cpu.reg_write(arm.UC_ARM64_REG_NZCV, nzcv << 28)
                cpu.emu_start(ip, ip + 4, count=1)
                result = cpu.reg_read(arm.UC_ARM64_REG_Q0)
                flags = cpu.reg_read(arm.UC_ARM64_REG_NZCV) >> 28
                if select:
                    if result not in (values[left], values[right]) or flags != nzcv:
                        raise ValueError((name, result, flags))
                elif result != 0x1234 or flags not in (5, 8 if left < right else 2):
                    raise ValueError((name, result, flags))
                results.append((result, flags))
            mask = sum(1 << r for r in (1, 2) if results[r] != results[0])
            print(words[k].hex(), nzcv, mask, results[0][1])


if __name__ == "__main__":
    main()
