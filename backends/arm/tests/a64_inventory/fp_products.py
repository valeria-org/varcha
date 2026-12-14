"""Independent A64 BF16 and complex arithmetic probes. See ../fp_products.rs."""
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
    op, dest, first, second, *angle = text.replace(",", "").split()
    rd, result, dst, _ = view(dest)
    rn, _, src, _ = view(first)
    rm, _, _, lane = view(second)
    rotation = int(angle[0][1:]) if angle else -1
    reads = (1 << rn) | (1 << rm)
    if op != "fcadd":
        reads |= 1 << rd
    flags = 0 if op in ("bfdot", "bfmmla") else (29 if dst == 16 else 157)
    return (op, src, dst, result, lane, rotation, reads, 1 << rd, flags)


def probes(text):
    """Baseline, then move exactly one lane from +1 to +2."""
    op, src, dst, *_ = facts(text)
    one = floats(dst)[2]
    two = one * 2 - floats(dst)[3]
    x, y = (0x3f80, 0x4000) if op.startswith("bf") else (one, two)
    regs = (fill(one, dst), fill(x, src), fill(x, src))
    yield regs
    for reg, width in enumerate((dst, src, src)):
        for idx in range(128 // width):
            values = list(regs)
            diff = (one ^ two) if reg == 0 else (x ^ y)
            values[reg] ^= diff << (width * idx)
            yield tuple(values)


def lane_masks(text, values):
    """Infer lane masks from changed result bits alone."""
    _, src, dst, count, *_ = facts(text)
    result = next(values)
    observed = [0] * count
    for reg, width in enumerate((dst, src, src)):
        for idx in range(128 // width):
            delta = result ^ next(values)
            assert delta >> (count * dst) == 0
            for lane in range(count):
                if (delta >> (lane * dst)) & ((1 << dst) - 1):
                    observed[lane] |= 1 << (reg * 8 + idx)
    assert next(values, None) is None
    return observed


def execute(samples):
    import unicorn as u
    from unicorn import arm64_const as arm
    assert u.__version__ == "2.1.4"
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    base = 0x10000
    cpu.mem_map(base, 4096)
    cpu.mem_write(base, b"".join(w.to_bytes(4, "little") for w in samples))
    total = observed = perturbed = 0
    for k, (w, text) in enumerate(samples.items()):
        op, _, bits, *rest = facts(text)
        if op.startswith("bf"):
            # Unsupported by Unicorn. See the separate TCG guest.
            continue
        ip = base + 4 * k
        regs = [arm.UC_ARM64_REG_Q0, arm.UC_ARM64_REG_Q1,
                arm.UC_ARM64_REG_Q18 if "v18." in text else arm.UC_ARM64_REG_Q2]

        def run_one(control, prior, d, n, m):
            cpu.reg_write(arm.UC_ARM64_REG_FPCR, control)
            cpu.reg_write(arm.UC_ARM64_REG_FPSR, prior)
            for reg, value in zip(regs, (d, n, m), strict=True):
                cpu.reg_write(reg, value)
            cpu.emu_start(ip, ip + 4, count=1)
            assert cpu.reg_read(arm.UC_ARM64_REG_FPCR) == control
            assert cpu.reg_read(regs[1]) == n and cpu.reg_read(regs[2]) == m
            return cpu.reg_read(regs[0]), cpu.reg_read(arm.UC_ARM64_REG_FPSR)

        values = [run_one(0, 0, *r)[0] for r in probes(text)]
        inputs = lane_masks(text, iter(values))
        perturbed += len(values)
        inf, snan, one, half = floats(bits)
        tiny = one - half
        high = inf - 1
        fz = (1 << 19) if bits == 16 else (1 << 24)
        flags = 0
        for n, m in ((snan, one), (one, snan), (1, 1), (high, high), (one + 1, one),
                     (tiny + 1, tiny), (tiny, half), (0, inf)):
            for control in (0, fz):
                for prior in (0, (1 << 27) | 2, 0x9d):
                    _, after = run_one(control, prior, 0, fill(n, bits), fill(m, bits))
                    if prior:
                        assert after == (new | prior), (text, control, after)
                    else:
                        new = after
                        flags |= after
                    total += 1
        assert flags == rest[-1], (text, flags, rest[-1])
        print(f"{w:08x}", flags, *inputs)
        observed += 1
    assert (observed, total, perturbed) == (94, 4512, 1906)


def bf16_words():
    for q in (2, 4):
        for rhs in [f"v2.{2*q}h"] + [f"v2.2h[{j}]" for j in range(4)]:
            yield f"bfdot v0.{q}s, v1.{2*q}h, {rhs}"
    yield "bfmmla v0.4s, v1.8h, v2.8h"
    for name in ("bfmlalb", "bfmlalt"):
        for rhs in ["v2.8h"] + [f"v2.h[{j}]" for j in range(8)]:
            yield f"{name} v0.4s, v1.8h, {rhs}"


def qemu():
    from a64_inventory.qemu_conversion import run as guest
    sticky = (1 << 27) | 2
    ebf, ah, fz = 1 << 13, 2, 1 << 24
    cases = []
    sizes = {}
    seen = 0
    for text in bf16_words():
        base = len(cases)
        cases.extend((text, 0, *regs) for regs in probes(text))
        limit = len(cases)
        for n, m in ((0x7f81, 0x3f80), (0x7f7f, 0x7f7f), (0x80, 0x3f00), (1, 0x3f80)):
            for control in (0, fz, ah, ebf, ebf | fz, ebf | ah):
                cases.append((text, control, 0, fill(n, 16), fill(m, 16)))
        # A tiny positive increment to +1 distinguishes round-to-odd
        # and nearest-even in the dot products.
        for control in (0, ebf):
            cases.append((text, control, fill(0x3f800000, 32),
                          fill(0x3900, 16), fill(0x3900, 16)))
        sizes[text] = base, limit, len(cases)
    outs = guest(cases)
    for text, (start, limit, end) in sizes.items():
        w = outs[start][0]
        flags = 0
        extended = 0
        for i in range(start, end):
            word, control, status, _, _ = outs[i]
            assert word == w and control == cases[i][1] and status & sticky == sticky
            new = status & ~sticky
            flags |= new
            if control & ah:
                assert new == 0
            elif control & ebf:
                extended |= new
        if text.startswith(("bfdot", "bfmmla")):
            count = facts(text)[3]
            for k, expected in ((2, 0x3f800001), (1, 0x3f800000)):
                lo, hi = outs[end - k][-2:]
                assert lo | (hi << 64) == expected * ((1 << (32 * count)) - 1) // 0xffffffff
        inputs = lane_masks(text, (lo | (hi << 64) for _, _, _, lo, hi in outs[start:limit]))
        assert flags == extended == facts(text)[-1], (text, flags, extended)
        print(f"{w:08x}", flags, *inputs)
        seen += limit - start
    assert (len(cases), len(sizes), seen) == (1363, 29, 609)


def check(source, llc, mode):
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    assert "LLVM version 23.1.5" in subprocess.check_output([llc, "--version"], text=True)
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == DIGEST
    a64, = [x for x in json.loads(raw)["instructions"] if x["name"] == "A64"]
    simd, = [x for x in a64["children"] if x["name"] == "simd_dp"]
    records = list(leaves(simd))
    group = [x for x in records if x["name"].split("_")[0] in
             {"FCADD", "FCMLA", "BFDOT", "BFMMLA", "BFMLAL"}]
    assert (len(records), len(group)) == (843, 8)
    inputs = {w: record["name"] for record in group for w in selectors(record)}
    llvm, unknown = listing23(Path(llc).parent, inputs)
    accepted = {w: " ".join(text.split()) for w, text in llvm}
    assert (len(inputs), len(unknown), len(accepted)) == (341, 210, 131)
    assert {inputs[w] for w in accepted} == {x["name"] for x in group}
    assert Counter(t.split()[0] for t in accepted.values()) == {
        "bfdot": 18, "bfmlalb": 9, "bfmlalt": 9, "bfmmla": 1, "fcadd": 10, "fcmla": 84}
    if mode == "execute":
        return execute(accepted)
    assert mode == "inventory"
    rest = dict.fromkeys(w for record in records for w in words(record) if w not in inputs)
    extra, rejected = listing23(Path(llc).parent, rest)
    assert (len(rest), len(rejected)) == (10069, 979)
    seeds = {w for record in group for w in words(record)}
    names = {text.split()[0] for text in accepted.values()}
    accepted.update((w, " ".join(text.split())) for w, text in extra
                    if w in seeds and text.split()[0] in names)
    assert (len(accepted), len(names)) == (204, 6)
    mc, errors = run(list(accepted.values()), None)
    assert not errors and [w for w, _ in mc] == list(accepted)
    for w, text in accepted.items():
        print(f"{w:08x}", *facts(text), text)
    # Controls include LLVM unknowns, which alone cannot establish invalidity.
    for w in inputs:
        if w not in accepted:
            print(f"{w:08x} -")
    for w, _ in extra:
        if w not in accepted:
            print(f"{w:08x} -")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    if sys.argv[1:] == ["qemu"]:
        qemu()
    else:
        check(*sys.argv[1:])
