"""Independent A64 SIMD conversion probes. See ../fp_conversion.rs."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from movprfx.oracle import DIGEST, leaves, listing23, run, words
from a64_inventory.saturation import selectors, view


def facts(text):
    head, dest, first, *last = text.replace(",", "").split()
    op = head.removesuffix("2")
    rd, dest_count, dst, _ = view(dest)
    rn, src_count, src, _ = view(first)
    lanes = min(dest_count, src_count)
    rm = lane = -1
    scale = 0
    if last:
        if last[0].startswith("#"):
            scale = int(last[0][1:])
        else:
            rm, _, _, lane = view(last[0])
    source_start = src_count - lanes
    if rm != -1 and head.endswith("2"):
        source_start = lanes
    reads = 1 << rn
    if rm != -1 or dest_count > lanes:
        reads |= 1 << rd
    if rm != -1:
        reads |= 1 << rm
    limit = 0
    feature = "base"
    mode = "control"
    inputs = 1 | (128 if src != 16 else 0)
    if op in ("fmlal", "fmlsl"):
        flags = 157
        feature = "fhm"
    elif op == "fcvtl":
        flags = inputs
    elif op in ("fcvtn", "fcvtxn", "bfcvtn"):
        flags = 157
        if op == "fcvtxn":
            mode = "odd"
        elif op == "bfcvtn":
            feature = "bf16"
            mode = "bfloat"
    elif op.startswith("frint"):
        if src == 16:
            feature = "fp16"
        if len(op) > 6:
            feature = "frintts"
            limit = int(op[5:7])
        mode = {"x": "control", "i": "control", "z": "zero", "a": "away",
                "m": "negative", "p": "positive", "n": "even"}[op[-1]]
        flags = inputs | (16 if limit or op == "frintx" else 0)
    elif op.startswith("fcvt"):
        if src == 16:
            feature = "fp16"
        flags = inputs | 16
        mode = {"z": "zero", "a": "away", "m": "negative", "p": "positive", "n": "even"}[op[4]]
    else:
        assert op in ("scvtf", "ucvtf")
        flags = 16
        if dst == 16:
            feature = "fp16"
            if scale == 0 and op == "ucvtf":
                flags |= 4
            if scale > 14:
                flags |= 8
    return (feature, mode, flags, src, dst, lanes, source_start, dest_count - lanes,
            lane, int(rm != -1), reads, 1 << rd, scale, limit, int(lanes == 1))


def fill(value, width):
    mask = (1 << width) - 1
    return (value & mask) * ((1 << 128) - 1) // mask


def floats(bits):
    exponent = {16: 5, 32: 8, 64: 11}[bits]
    mantissa = bits - exponent - 1
    inf = ((1 << exponent) - 1) << mantissa
    snan = inf | 1
    one = ((1 << (exponent - 1)) - 1) << mantissa
    half = one - (1 << mantissa)
    return inf, snan, one, half


def trials(text):
    op = text.split()[0].removesuffix("2")
    src = facts(text)[3]
    fz = (1 << 19) if src == 16 else (1 << 24)
    pos = 1 << 22
    inf, snan, one, half = floats(src)
    if op in ("fmlal", "fmlsl"):
        # FHM uses H sources and an S accumulator.
        big = 0x7f7fffff
        plus = one ^ (0x8000 if op == "fmlsl" else 0)
        pairs = [(0, 0, one), (0, snan, one), (0, one, snan), (2, one, one),
                 (3, 1, 1), (0, inf, 0), (0x7f800001, one, one), (big, plus, one)]
        for z, x, y in pairs:
            for control in (0, (1 << 24) | (1 << 19), pos):
                yield control, fill(z, 32), fill(x, src), fill(y, src)
    elif op in ("scvtf", "ucvtf"):
        for x in (0, 1, (1 << (src - 1)) - 1, -1):
            for control in (0, fz, pos):
                yield control, 0, fill(x, src), 0
    else:
        for x in (0, 1, snan, inf - 1, half, one + 1, 1 << (src - 3)):
            for control in (0, fz, pos):
                yield control, 0, fill(x, src), 0


def execute(samples):
    import unicorn as u
    from unicorn import arm64_const as arm
    assert u.__version__ == "2.1.4"
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    base = 0x10000
    cpu.mem_map(base, 8192)
    cpu.mem_write(base, b"".join(w.to_bytes(4, "little") for w in samples))
    total = observed = products = 0
    for k, (w, text) in enumerate(samples.items()):
        if text.startswith("bfcvtn"):
            # Not implemented in this engine. See qemu_conversion.py.
            continue
        ip = base + 4 * k
        flags = 0
        for control, z, x, y in trials(text):
            for prior in (0, (1 << 27) | 2, 0x9d):  # clear, QC and DZC, or all possible bits
                cpu.reg_write(arm.UC_ARM64_REG_FPCR, control)
                cpu.reg_write(arm.UC_ARM64_REG_Q0, z)
                cpu.reg_write(arm.UC_ARM64_REG_Q1, x)
                cpu.reg_write(arm.UC_ARM64_REG_Q2, y)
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
        expected = facts(text)[2]
        if text.startswith(("fmlal", "fmlsl")):
            # UFC requires additional controls beyond this engine. See QEMU.
            expected &= ~8
            products += 1
        assert flags == expected, (hex(w), text, flags, expected)
        print(f"{w:08x}", flags)
        observed += 1
    assert (observed, products, total) == (1314, 72, 68310), (observed, products, total)


def selected(record):
    name = record["name"]
    # FCVTN for FP8 has a different operation and two source vectors.
    if not ("_asisd" in name or "_asimd" in name) or "asimdsame2_" in name:
        return False
    return (name.startswith(("FCVT", "SCVT", "UCVT", "FRINT", "BFCVT"))
            or name.split("_")[0] in ("FMLAL", "FMLAL2", "FMLSL", "FMLSL2"))


def check(source, llc, mode):
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    assert "LLVM version 23.1.5" in subprocess.check_output([llc, "--version"], text=True)
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == DIGEST
    a64, = [x for x in json.loads(raw)["instructions"] if x["name"] == "A64"]
    simd, = [x for x in a64["children"] if x["name"] == "simd_dp"]
    records = list(leaves(simd))
    group = [x for x in records if selected(x)]
    assert (len(records), len(group)) == (843, 87)
    probes = {w: record["name"] for record in group for w in selectors(record)}
    llvm, unknown = listing23(Path(llc).parent, probes)
    accepted = {w: " ".join(text.split()) for w, text in llvm
                if text.split()[0].upper() in (probes[w].split("_")[0],
                                               probes[w].split("_")[0] + "2")}
    assert (len(probes), len(unknown), len(accepted)) == (1787, 423, 1316)
    assert {probes[w] for w in accepted} == {x["name"] for x in group}
    assert Counter(t.split()[0] for w, t in llvm if w not in accepted) == {
        "movi": 32, "fmov": 16}
    if mode == "execute":
        return execute(accepted)
    assert mode == "inventory"
    rest = dict.fromkeys(w for record in records for w in words(record) if w not in probes)
    extra, rejected = listing23(Path(llc).parent, rest)
    assert (len(rest), len(rejected)) == (9989, 977)
    seeds = {w for record in group for w in words(record)}
    names = {text.split()[0] for text in accepted.values()}
    accepted.update((w, " ".join(text.split())) for w, text in extra
                    if w in seeds and text.split()[0] in names)
    assert (len(accepted), len(names)) == (2203, 35)
    mc, errors = run(list(accepted.values()), None)
    assert not errors and [w for w, _ in mc] == list(accepted)
    for w, text in accepted.items():
        print(f"{w:08x}", *facts(text), text)
    # No classification as a conversion for these words. LLVM's failure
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
