"""Independent A64 SIMD arithmetic probes. See ../fp_conversion.rs."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from movprfx.oracle import DIGEST, leaves, listing23, run, words
from a64_inventory.saturation import selectors, view


from a64_inventory.fp_conversion import floats, fill


def facts(text):
    op, dest, first, *tail = text.replace(",", "").split()
    rd, result, bits, _ = view(dest)
    rn, source, src_bits, _ = view(first)
    assert src_bits == bits
    rm = lane = -1
    zero = bool(tail and tail[0] == "#0.0")
    if tail and not zero:
        rm, _, _, lane = view(tail[0])
    accumulator = op in ("fmla", "fmls")
    reads = 1 << rn
    if rm != -1:
        reads |= 1 << rm
    if accumulator:
        reads |= 1 << rd
    layout = ("across" if op in ("fmaxv", "fminv", "fmaxnmv", "fminnmv")
              else "pairwise" if op.endswith("p") else "element")
    merge = -1
    if source == 1 and not zero:
        if accumulator or op in ("frecpe", "frsqrte", "frecpx"):
            merge = 0
        elif op.startswith(("fcm", "fac")):
            merge = 2
        else:
            assert op in ("fmul", "fmulx", "fabd", "frecps", "frsqrts")
            merge = 1
    flags = 1 | (128 if bits != 16 else 0)
    if op in ("fabs", "fneg"):
        flags = 0
    elif op.startswith(("fmaxnm", "fminnm")):
        if bits != 16:
            flags |= 8 | 16
    elif op.startswith(("fmax", "fmin", "fac", "fcm")) or op == "frecpx":
        pass
    elif op == "fsqrt":
        flags |= 16
    elif op == "frsqrte":
        flags |= 2
    else:
        flags |= 4 | 16
        if bits == 16 or op not in ("frecps", "frsqrts"):
            flags |= 8
        if op in ("fdiv", "frecpe"):
            flags |= 2
    return (layout, bits, source, result, lane, int(accumulator), int(zero),
            reads, 1 << rd, merge, flags)


def trials(text):
    layout, bits, *rest = facts(text)
    inf, snan, one, half = floats(bits)
    tiny = one - half
    sign = 1 << (bits - 1)
    high = inf - 1
    two = one + tiny
    fz = (1 << 19) if bits == 16 else (1 << 24)
    pairs = [(0, one), (one, 0), (snan, one), (one, snan), (1, 1),
             (inf, 0), (high, half), (high, high), (high, high | sign), (one, one + 1),
             (tiny + 1, tiny), (tiny + 1, tiny | sign), (tiny, half),
             (tiny, two), (two, one + 1), (one | sign, one | sign)]
    if bits == 16:
        # Products just below 2 and 3. FRECPS and FRSQRTS can produce
        # tiny results on H, unlike S and D.
        pairs += [(one + 1, two - 2), (one + 2, 0x4200 - 3)]
    for x, y in pairs:
        for control in (0, fz):
            first = (fill((y << bits) | x, 2 * bits) if layout != "element"
                     else fill(x, bits))
            yield control, 0, first, fill(y, bits)


def dependencies(cpu, arm, ip, text):
    # The selector sweep fixes Vd=0, Vn=1. The M bit of some indexed
    # encodings can select V18 instead of V2.
    layout, bits, source, result, lane, acc, _, reads, written, *_ = facts(text)
    assert written == 1 and reads & 2 and reads & ~0x40007 == 0
    _, _, one, half = floats(bits)
    full = fill(one, bits)
    mask = (1 << bits) - 1
    regs = (0, 1, 2, 18)
    cpu.reg_write(arm.UC_ARM64_REG_FPCR, 0)
    cpu.reg_write(arm.UC_ARM64_REG_FPSR, 0)

    def evaluate(changed, value):
        for reg in regs:
            cpu.reg_write(arm.UC_ARM64_REG_Q0 + reg, value if reg == changed else full)
        cpu.emu_start(ip, ip + 4, count=1)
        for reg in regs[1:]:
            assert cpu.reg_read(arm.UC_ARM64_REG_Q0 + reg) == (value if reg == changed else full)
        return cpu.reg_read(arm.UC_ARM64_REG_Q0)

    baseline = evaluate(-1, 0)
    total = 1
    actual = 0
    for reg in regs:
        for index in range(128 // bits):
            difference = 0
            shift = bits * index
            for x in (0, one + (one - half), one | (1 << (bits - 1))):
                value = full ^ ((one ^ x) << shift)
                difference |= baseline ^ evaluate(reg, value)
                total += 1
            changed = 0
            if (reads >> reg) & 1:
                if reg == 0:
                    assert acc
                    if index < result:
                        changed = mask << shift
                elif reg != 1 and lane >= 0:
                    if lane == index:
                        changed = (1 << (bits * result)) - 1
                elif index < source:
                    if layout == "pairwise":
                        offset = index // 2 + (0 if reg == 1 else result // 2)
                    elif layout == "across":
                        offset = 0
                    else:
                        offset = index
                    changed = mask << (offset * bits)
            # Every expected result lane must respond to at least one
            # perturbation. No other result lane may change.
            for pos in range(0, 128, bits):
                probe = mask << pos
                assert bool(difference & probe) == bool(changed & probe), (text, reg, index, pos)
            if difference:
                actual |= 1 << reg
    assert actual == reads, (text, actual, reads)
    return total, actual


def execute(samples):
    import unicorn as u
    from unicorn import arm64_const as arm
    assert u.__version__ == "2.1.4"
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    base = 0x10000
    cpu.mem_map(base, 8192)
    cpu.mem_write(base, b"".join(w.to_bytes(4, "little") for w in samples))
    total = observed = perturbed = 0
    for k, (w, text) in enumerate(samples.items()):
        ip = base + 4 * k
        flags = 0
        for control, z, x, y in trials(text):
            for prior in (0, (1 << 27) | 2, 0x9d):  # clear, QC and DZC, or complementary flags
                cpu.reg_write(arm.UC_ARM64_REG_FPCR, control)
                cpu.reg_write(arm.UC_ARM64_REG_Q0, z)
                cpu.reg_write(arm.UC_ARM64_REG_Q1, x)
                cpu.reg_write(arm.UC_ARM64_REG_Q2, y)
                cpu.reg_write(arm.UC_ARM64_REG_Q18, y)
                cpu.reg_write(arm.UC_ARM64_REG_FPSR, prior)
                cpu.emu_start(ip, ip + 4, count=1)
                after = cpu.reg_read(arm.UC_ARM64_REG_FPSR)
                assert cpu.reg_read(arm.UC_ARM64_REG_FPCR) == control
                if prior:
                    assert after == (new | prior), (text, control, z, x, y, after)
                else:
                    new = after
                    flags |= after
                total += 1
        expected = facts(text)[-1]
        if text.startswith(("fmaxnm", "fminnm")):
            # FEAT_AFP with AH+FZ is checked separately by the TCG probe.
            expected &= ~(8 | 16)
        assert flags == expected, (hex(w), text, flags, expected)
        count, reads = dependencies(cpu, arm, ip, text)
        perturbed += count
        print(f"{w:08x}", flags, reads)
        observed += 1
    assert (observed, total) == (472, 47640)
    assert perturbed == 30328


def selected(record):
    name = record["name"]
    return ("_asisd" in name or "_asimd" in name) and name.split("_")[0] in {
        "FCMEQ", "FCMGE", "FCMGT", "FCMLE", "FCMLT", "FACGE", "FACGT",
        "FADD", "FADDP", "FSUB", "FABD", "FMUL", "FMULX", "FMLA", "FMLS",
        "FDIV", "FABS", "FNEG", "FSQRT", "FRECPE", "FRECPX", "FRECPS",
        "FRSQRTE", "FRSQRTS", "FMIN", "FMAX", "FMINP", "FMAXP", "FMINV",
        "FMAXV", "FMINNM", "FMAXNM", "FMINNMP", "FMAXNMP", "FMINNMV", "FMAXNMV",
    }


def check(source, llc, mode):
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    assert "LLVM version 23.1.5" in subprocess.check_output([llc, "--version"], text=True)
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == DIGEST
    a64, = [x for x in json.loads(raw)["instructions"] if x["name"] == "A64"]
    simd, = [x for x in a64["children"] if x["name"] == "simd_dp"]
    records = list(leaves(simd))
    group = [x for x in records if selected(x)]
    assert (len(records), len(group)) == (843, 136)
    probes = {w: record["name"] for record in group for w in selectors(record)}
    llvm, unknown = listing23(Path(llc).parent, probes)
    accepted = {w: " ".join(text.split()) for w, text in llvm
                if text.split()[0].upper() == probes[w].split("_")[0]}
    assert (len(probes), len(unknown), len(accepted)) == (570, 98, 472)
    assert {probes[w] for w in accepted} == {x["name"] for x in group}
    assert len(llvm) == len(accepted)
    if mode == "execute":
        return execute(accepted)
    assert mode == "inventory"
    rest = dict.fromkeys(w for record in records for w in words(record) if w not in probes)
    extra, rejected = listing23(Path(llc).parent, rest)
    assert (len(rest), len(rejected)) == (9941, 982)
    seeds = {w for record in group for w in words(record)}
    names = {text.split()[0] for text in accepted.values()}
    accepted.update((w, " ".join(text.split())) for w, text in extra
                    if w in seeds and text.split()[0] in names)
    assert (len(accepted), len(names)) == (1876, 36)
    mc, errors = run(list(accepted.values()), None)
    assert not errors and [w for w, _ in mc] == list(accepted)
    for w, text in accepted.items():
        print(f"{w:08x}", *facts(text), text)
    # No classification as SIMD FP arithmetic for these words. LLVM's failure
    # to disassemble a word is not proof of an invalid encoding.
    for w in probes:
        if w not in accepted:
            print(f"{w:08x} -")
    for w, _ in extra:
        if w not in accepted:
            print(f"{w:08x} -")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    check(*sys.argv[1:])
