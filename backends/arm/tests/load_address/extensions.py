"""Assembly-first A64 transfer fixtures. The product supplies no input."""
import re
import subprocess
import sys


def requests():
    # W/X2 and W/X4 are the first source and data registers. CASP also
    # names their successors. STXR writes W2. Return an explicit GPR mask
    # and a nominal span per direction, even for conditional stores.
    def add(family, mnemonic, data, reads, writes, size, direction, disp=0, mode=""):
        for base, mask in (("x1", 2), ("sp", 1 << 31)):
            delta = f", #{disp}" if disp else ""
            address = f"[{base}]{delta}" if mode == "post" else f"[{base}{delta}]"
            if mode == "pre":
                address += "!"
            yield (family, reads | mask, writes | (mask if mode else 0),
                   size if "r" in direction else 0, size if "w" in direction else 0,
                   0 if mode == "post" else disp, disp if mode else 0,
                   f"{mnemonic} {data}, {address}")

    def cas(family, op, reg, size, pair=False):
        if pair:
            yield from add(family, op, f"{reg}2, {reg}3, {reg}4, {reg}5", 60, 12, size*2, "rw")
        else:
            yield from add(family, op, f"{reg}2, {reg}4", 20, 4, size, "rw")

    orders = ("", "a", "l", "al")
    for size, reg, suffix in ((1, "w", "b"), (2, "w", "h"), (4, "w", ""), (8, "x", "")):
        for name in ("ldxr", "ldaxr", "ldar", "ldlar", "ldapr"):
            yield from add("atomic", name+suffix, reg+"4", 0, 16, size, "r")
        for name in ("stlr", "stllr"):
            yield from add("atomic", name+suffix, reg+"4", 16, 0, size, "w")
        for name in ("stxr", "stlxr"):
            yield from add("atomic", name+suffix, "w2, "+reg+"4", 16, 4, size, "w")
        for disp in (-256, 255):
            yield from add("atomic", "ldapur"+suffix, reg+"4", 0, 16, size, "r", disp)
            yield from add("atomic", "stlur"+suffix, reg+"4", 16, 0, size, "w", disp)
            if size < 8:
                for dest in ("wx" if size < 4 else "x"):
                    yield from add("atomic", "ldapurs"+(suffix or "w"), dest+"4", 0, 16, size, "r", disp)
        for order in orders:
            yield from cas("atomic", "cas"+order+suffix, reg, size)
            for op in ("ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin", "swp"):
                yield from add("atomic", op+order+suffix, f"{reg}2, {reg}4", 4, 16, size, "rw")
        if size < 4:
            continue
        data = f"{reg}4, {reg}5"
        for order in orders:
            yield from cas("atomic", "casp"+order, reg, size, True)
            for name in ("ldtadd", "ldtclr", "ldtset", "swpt"):
                yield from add("lsui", name+order, f"{reg}2, {reg}4", 4, 16, size, "rw")
        for a in ("", "a"):
            yield from add("atomic", "ld"+a+"xp", data, 0, 48, size*2, "r")
            yield from add("lsui", "ld"+a+"txr", reg+"4", 0, 16, size, "r")
        for l in ("", "l"):
            yield from add("atomic", "st"+l+"xp", "w2, "+data, 48, 4, size*2, "w")
            yield from add("lsui", "st"+l+"txr", "w2, "+reg+"4", 16, 4, size, "w")
        yield from add("ordered", "stlr", reg+"4", 16, 0, size, "w", -size, "pre")
        yield from add("ordered", "ldapr", reg+"4", 0, 16, size, "r", size, "post")
        for mode in ("", "pre"):
            yield from add("ordered", "stilp", data, 48, 0, size*2, "w", -size*2 if mode else 0, mode)
        for mode in ("", "post"):
            yield from add("ordered", "ldiapp", data, 0, 48, size*2, "r", size*2 if mode else 0, mode)

    for size, reg in ((1,"b"),(2,"h"),(4,"s"),(8,"d"),(16,"q")):
        for disp in (-256, 255):
            yield from add("ordered", "stlur", reg+"4", 0, 0, size, "w", disp)
            yield from add("ordered", "ldapur", reg+"4", 0, 0, size, "r", disp)
    for lane in (0,1):
        for name, direction in (("stl1","w"), ("ldap1","r")):
            yield from add("ordered", name, f"{{ v4.d }}[{lane}]", 0, 0, 8, direction)

    for size, reg, regs in ((8, "x", 48), (16, "q", 0)):
        for step in (-64, 63):
            for op, direction in (("ld","r"), ("st","w")):
                for tail, mode in (("tnp",""), ("tp",""), ("tp","pre"), ("tp","post")):
                    yield from add("lsui", op+tail, f"{reg}4, {reg}5",
                                   regs if op == "st" else 0, regs if op == "ld" else 0,
                                   size*2, direction, step*size, mode)
    for order in orders:
        yield from cas("lsui", "cas"+order+"t", "x", 8)
        yield from cas("lsui", "casp"+order+"t", "x", 8, True)
        for op in ("ldclrp","ldsetp","swpp"):
            yield from add("atomic", op+order, "x2, x4", 20, 20, 16, "rw")
        for stem in ("rcw", "rcws"):
            yield from cas("rcw", stem+"cas"+order, "x", 8)
            yield from cas("rcw", stem+"casp"+order, "x", 8, True)
            for op in ("clr","swp","set"):
                yield from add("rcw", stem+op+order, "x2, x4", 4, 16, 8, "rw")
                yield from add("rcw", stem+op+"p"+order, "x2, x4", 20, 20, 16, "rw")

    for stem, reg, size in (("bf","h",2), ("f","h",2), ("f","s",4), ("f","d",8)):
        for op in ("add","max","min","maxnm","minnm"):
            for order in orders:
                yield from add("lsfe", "ld"+stem+op+order, f"{reg}2, {reg}4", 0, 0, size, "rw")
            for order in ("","l"):
                yield from add("lsfe", "st"+stem+op+order, reg+"2", 0, 0, size, "rw")


def assemble():
    rows = list(requests())
    assembly = "".join(row[-1] + "\n" for row in rows)
    out = subprocess.run(["llvm-mc", "-triple=aarch64", "-show-encoding",
                          "-mattr=+lor,+lse128,+rcpc3,+lsui,+the,+d128,+lsfe"],
                         text=True, input=assembly, capture_output=True)
    if out.returncode or out.stderr:
        raise RuntimeError(out.stderr[:2000])
    words = [bytes(int(b, 16) for b in line.split(",")) for line in
             re.findall(r"encoding: \[([^\]]+)\]", out.stdout)]
    return zip(words, rows, strict=True)


def observed(rows):
    # The MAX model supports the older atomic forms, excluding LSE128
    # pair updates. Keep the remaining catalogs as LLVM-only witnesses.
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from unicorn import UC_MEM_READ, UC_MEM_WRITE
    from unicorn.arm64_const import (UC_CPU_ARM64_MAX, UC_ARM64_REG_SP, UC_ARM64_REG_PC,
                                     UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                     UC_ARM64_REG_X4, UC_ARM64_REG_X5)
    words = {sample[-1]: raw for raw, sample in rows}
    jobs = []
    code = bytearray()
    for raw, sample in rows:
        asm = sample[-1]
        if sample[0] != "atomic" or asm.startswith(("ldclrp","ldsetp","swpp")):
            continue
        op, args = asm.split(" ",1)
        exclusive = op.startswith(("stxr","stlxr","stxp","stlxp"))
        if exclusive:
            # Establish the reservation with the corresponding load.
            load = "ld" + op[op.index("x"):] + " " + args.split(", ",1)[1]
            code.extend(words[load])
        jobs.append((len(code), raw, sample, exclusive))
        code.extend(raw)
    assert len(jobs) == 476

    vm = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    vm.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    pc, base = 0x10000, 0x20800
    vm.mem_map(pc, 0x1000)
    vm.mem_map(base-0x800, 0x1000)
    vm.mem_write(pc, bytes(code))
    events = []

    def data(cpu, kind, address, width, value, context):
        events.append((cpu.reg_read(UC_ARM64_REG_PC), kind, address, width))

    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, data)
    for offset, raw, sample, exclusive in jobs:
        _, _, _, read, written, delta, update, asm = sample
        vm.reg_write(UC_ARM64_REG_SP, base)
        vm.reg_write(UC_ARM64_REG_X1, base)
        # Match the zeroed memory in all compare-and-swap cases.
        for reg in (UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5):
            vm.reg_write(reg, 0)
        events.clear()
        here = pc + offset
        vm.emu_start(here - 4*exclusive, here + 4, count=1+exclusive)
        if exclusive:
            assert vm.reg_read(UC_ARM64_REG_X2) == 0, asm
            # Unicorn implements store-exclusive success with an internal
            # compare. Check its read separately from the architectural store.
            read = written
        for kind, expected in ((UC_MEM_READ,read),(UC_MEM_WRITE,written)):
            touched = sorted((addr,size) for place,k,addr,size in events if place == here and k == kind)
            end = base + delta
            for addr,size in touched:
                assert addr == end, (asm,events)
                end += size
            assert end == base + delta + expected, (asm,events)
        reg = UC_ARM64_REG_SP if "[sp" in asm else UC_ARM64_REG_X1
        assert vm.reg_read(reg) == base + update, asm
        yield raw, sample


if __name__ == "__main__":
    rows = list(assemble())
    for raw, sample in observed(rows) if "--observe" in sys.argv else rows:
        print(raw.hex(), *sample)
