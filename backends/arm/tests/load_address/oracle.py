"""Independent A64 integer and fixed-width FP/SIMD observations with LLVM MC and Unicorn."""
import re
import subprocess

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1


def requests():
    for name, dst, size in (
        ("strb", "w2", 0), ("ldrb", "w2", 0), ("ldrsb", "x2", 0), ("ldrsb", "w2", 0),
        ("strh", "w2", 1), ("ldrh", "w2", 1), ("ldrsh", "x2", 1), ("ldrsh", "w2", 1),
        ("str", "w2", 2), ("ldr", "w2", 2), ("ldrsw", "x2", 2),
        ("str", "x2", 3), ("ldr", "x2", 3),
    ):
        for base in ("sp", "x1"):
            for disp in (1, 4095):
                yield f"{name} {dst}, [{base}, #{disp << size}]", base, 0
            for disp in (-256, -1, 255):
                for char in ("u", "t"):
                    form = name[:2] + char + name[2:]
                    yield f"{form} {dst}, [{base}, #{disp}]", base, 0
                yield f"{name} {dst}, [{base}, #{disp}]!", base, 0
                yield f"{name} {dst}, [{base}], #{disp}", base, 0
            for reg, ext, raw in (("w0", "uxtw", 0xDEADBEEF0000000B),
                                  ("w0", "sxtw", 0x11223344FFFFFFF5),
                                  ("x0", "lsl", 11), ("x0", "sxtx", -11),
                                  ("wzr", "sxtw", 0), ("xzr", "lsl", 0)):
                for suffix in ("" if ext == "lsl" else f", {ext}", f", {ext} #{size}"):
                    yield f"{name} {dst}, [{base}, {reg}{suffix}]", base, raw & ((1 << 64) - 1)
    for name, reg in (("stp", "w"), ("ldp", "w"), ("ldpsw", "x"), ("stp", "x"), ("ldp", "x")):
        size = 2 if name == "ldpsw" or reg == "w" else 3
        for base in ("sp", "x1"):
            for n in (-64, -1, 63):
                disp = n << size
                data = f"{reg}2, {reg}3"
                yield f"{name} {data}, [{base}, #{disp}]", base, 0
                yield f"{name} {data}, [{base}, #{disp}]!", base, 0
                yield f"{name} {data}, [{base}], #{disp}", base, 0
                if name != "ldpsw":
                    yield f"{name[:2]}np {data}, [{base}, #{disp}]", base, 0
    for op in ("ldr w2", "ldr x2", "ldrsw x2"):
        for disp in (-128, 128):
            yield f"{op}, #{disp}", "x1", 0


def fp_requests():
    for base in ("sp", "x1"):
        for stem in ("ld", "st"):
            for size, reg in enumerate("bhsdq"):
                single = f"{stem}r {reg}2"
                for disp in (1, 4095):
                    yield f"{single}, [{base}, #{disp << size}]", base, 0
                for disp in (-256, -1, 255):
                    yield f"{stem}ur {reg}2, [{base}, #{disp}]", base, 0
                    yield f"{single}, [{base}, #{disp}]!", base, 0
                    yield f"{single}, [{base}], #{disp}", base, 0
                for index, ext, raw in (("w0", "uxtw", 0xDEADBEEF0000000B),
                                        ("w0", "sxtw", 0x11223344FFFFFFF5),
                                        ("x0", "lsl", 11), ("x0", "sxtx", -11),
                                        ("wzr", "sxtw", 0), ("xzr", "lsl", 0)):
                    for suffix in ("" if ext == "lsl" else f", {ext}", f", {ext} #{size}"):
                        yield f"{single}, [{base}, {index}{suffix}]", base, raw & ((1 << 64) - 1)
                if size >= 2:
                    pair = f"{reg}2, {reg}3"
                    for n in (-64, -1, 63):
                        disp = n << size
                        yield f"{stem}np {pair}, [{base}, #{disp}]", base, 0
                        yield f"{stem}p {pair}, [{base}, #{disp}]", base, 0
                        yield f"{stem}p {pair}, [{base}, #{disp}]!", base, 0
                        yield f"{stem}p {pair}, [{base}], #{disp}", base, 0
    for reg in "sdq":
        for disp in (-128, 128):
            yield f"ldr {reg}2, #{disp}", "x1", 0


def structures():
    # Wrapping lists exercise the distinction between structure count and
    # list length. A single-lane transfer touches one element per register.
    def args(count, view):
        return "{ " + ", ".join(f"v{(31+k)%32}.{view}" for k in range(count)) + " }"

    def forms(op, step):
        for base in ("sp", "x1"):
            for suffix, offset in (("", 0), (f", #{step}", 0), (", x0", 37), (", x0", -13)):
                yield f"{op}, [{base}]{suffix}", base, offset & ((1 << 64) - 1)

    for count in range(1, 5):
        for size, scalar in enumerate("bhsd"):
            for width in (8, 16):
                view = f"{width >> size}{scalar}"
                data = args(count, view)
                for stem in ("ld", "st"):
                    yield from forms(f"{stem}1 {data}", count * width)
                    if count > 1 and view != "1d":
                        yield from forms(f"{stem}{count} {data}", count * width)
                yield from forms(f"ld{count}r {data}", count << size)
            for lane in (0, (16 >> size) - 1):
                for stem in ("ld", "st"):
                    yield from forms(f"{stem}{count} {args(count, scalar)}[{lane}]", count << size)


def main():
    rows = [*requests(), *fp_requests(), *structures()]
    assembly = "".join(asm + "\n" for asm, _, _ in rows)
    out = subprocess.run(["llvm-mc", "-triple=aarch64", "-show-encoding"],
                         text=True, input=assembly, capture_output=True)
    if out.returncode:
        raise RuntimeError(out.stderr[:2000])
    words = [bytes(int(b, 16) for b in line.split(",")) for line in
             re.findall(r"encoding: \[([^\]]+)\]", out.stdout)]
    vm = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    pc, start = 0x101000, 0x200000
    vm.mem_map(pc - 4096, 0x8000)
    vm.mem_write(pc, b"".join(words))
    vm.mem_map(start - 4096, 0x12000)
    events = []

    def data(_, access, address, width, value, context):
        events.append((address, width, access))

    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, data)
    for word, (asm, base, index) in zip(words, rows, strict=True):
        base_reg = UC_ARM64_REG_SP if base == "sp" else UC_ARM64_REG_X1
        vm.reg_write(base_reg, start)
        vm.reg_write(UC_ARM64_REG_X0, index)
        events.clear()
        try:
            vm.emu_start(pc, pc + 4, count=1)
        except Exception as exc:
            raise RuntimeError((asm, word.hex())) from exc
        after = vm.reg_read(base_reg)
        address, _, kind = min(events)
        length = 0
        for at, size, access in sorted(events):
            if at != address + length or access != kind:
                raise RuntimeError((asm, events))
            length += size
        print(word.hex(), pc, start, index, address, 64 if base == "sp" else 33,
              after, length if kind == UC_MEM_READ else -length, asm)
        pc += 4


if __name__ == "__main__":
    main()
