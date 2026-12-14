"""A64 SIMD mixed FP and immediate controls. See ../fp_controls.rs."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from movprfx.oracle import DIGEST, leaves, listing23, run, words
from a64_inventory.saturation import selectors, view
from a64_inventory.fp_conversion import floats, fill


def facts(text):
    """Derive status expectations and fields from operand text alone."""
    op, dst, src, *rest = text.replace(",", "").split()
    bits = view(dst)[2]
    if op.startswith("luti"):
        return "lut", 0, 0, 0
    if op == "fmov":
        return ("fp16" if bits == 16 else "base"), 0, 0, 0
    if op in ("famax", "famin"):
        return "faminmax", 1, 0, 1
    if op == "fscale":
        return "fp8", 1, 0, 29 if bits == 16 else 157
    source = view(src)[2]
    if op.startswith("fcvtn"):
        return "fp8", 1, (0x1f if source == 16 else 0xff) << 24 | 0x81c0, 29
    if "cvtl" in op:
        bf = op.startswith("bf")
        scale = 0x3f if bf else 0xf
        second = op.removeprefix("b")[1] == "2"
        mask = scale << 32 | 0x38 if second else scale << 16 | 7
        return "fp8", 1, mask, 1 if bf else 25
    if source == 16:
        if op == "fdot":
            assert bits == 32
            return "f16f32dot", 1, 0, 157
        assert op == "fmmla"
        if bits == 16:
            return "f16mm", 1, 0, 29
        return "f16f32mm", 1, 0, 157
    assert source == 8
    if op == "fdot":
        feature = "fp8dot2" if bits == 16 else "fp8dot4"
    elif op == "fmmla":
        feature = "f8f16mm" if bits == 16 else "f8f32mm"
    else:
        assert op.startswith("fmlal")
        feature = "fp8fma"
    return feature, 1, (0xf if bits == 16 else 0x7f) << 16 | 0x403f, 0


def half_product(text):
    return facts(text)[0] in ("f16f32dot", "f16mm", "f16f32mm")


def trials(text):
    op, dst, src, *rest = text.replace(",", "").split()
    bits = view(dst)[2]
    if op == "fmov" or op.startswith("luti"):
        yield 0, 0, 0, 0
        yield 0x1880002, (1 << 128)-1, (1 << 128)-1, 0x90108
    elif op in ("famax", "famin", "fscale"):
        inf, snan, one, half = floats(bits)
        for ctrl in (0, 1 << (19 if bits == 16 else 24), 2):
            for x, y in ((snan, 0), (1, 0), (inf - 1, 1), (one - half + 1, -2)):
                yield ctrl, fill(x, bits), fill(y, bits), 0
    elif "cvtl" in op:
        for x in (0x7d, 1, 0x38):
            for fpmr in (0, 1, 8, 15 << 16, 15 << 32, 16 << 16, 16 << 32, 32 << 16, 32 << 32):
                yield 0, fill(x, 8), 0, fpmr
    elif op.startswith("fcvtn"):
        precision = view(src)[2]
        inf, snan, one, half = floats(precision)
        for x in (snan, 1, one, inf - 1):
            for fpmr in (0, 1 << 6, 1 << 15, *(1 << n for n in range(24, 32))):
                yield 0, fill(x, precision), fill(x, precision), fpmr
    else:
        for x in (0x7d, 0x38, 0x7b):
            for fpmr in (0, 1, 8, 1 << 14, *(1 << n for n in range(16, 23))):
                yield 0, fill(x, 8), fill(x, 8), fpmr


def components(guest, sticky):
    # QEMU does not implement these four Advanced SIMD encodings. Exercise
    # their Arm ASL arithmetic primitives in isolation. For FPAdd.S the
    # second operand can be a half dot result (one product, others zero).
    hmul = "fmul v0.8h, v1.8h, v2.8h"
    hadd = "fadd v0.8h, v1.8h, v2.8h"
    sadd = "fadd v0.4s, v1.4s, v2.4s"
    ah, fiz, fz, fz16, pos = 2, 1, 1 << 24, 1 << 19, 1 << 22
    # FPCR, low lane x, y, new cumulative flags, expected non-NaN result.
    rows = [
        (hmul, 0, 0x3c00, 0x3c00, 0, 0x3c00),
        (hmul, 0, 0x7c00, 0, 1, None),
        (hmul, 0, 0x7bff, 0x4000, 20, 0x7c00),
        (hmul, 0, 1, 0x3800, 24, 0),
        (hmul, fz16, 1, 0x3c00, 0, 0),
        (hadd, 0, 0x7c00, 0xfc00, 1, None),
        (hadd, 0, 0x3c00, 1, 16, 0x3c00),
        (hadd, 0, 0x7bff, 0x7bff, 20, 0x7c00),
        (hadd, fz16, 1, 0, 0, 0),
        (sadd, 0, 0x7f800000, 0xff800000, 1, None),
        (sadd, 0, 0x7f7fffff, 0x3f800000, 16, 0x7f7fffff),
        (sadd, pos, 0x7f7fffff, 0x3f800000, 20, 0x7f800000),
        (sadd, 0, 1, 0, 0, 1),
        (sadd, ah, 1, 0, 128, 1),
        (sadd, fz, 1, 0, 128, 0),
        (sadd, ah | fz, 1, 0, 152, 0),
        (sadd, ah | fz | fiz, 1, 0, 0, 0),
    ]
    outputs = guest([(op, ctrl, 0, x, y) for op, ctrl, x, y, _, _ in rows])
    masks = {hmul: 0, hadd: 0, sadd: 0}
    for row, (_, actual, status, lo, hi) in zip(rows, outputs, strict=True):
        op, ctrl, _, _, flags, result = row
        assert actual == ctrl and status == sticky | flags, (row, actual, status)
        if result is not None:
            assert (lo, hi) == (result, 0), (row, lo, hi)
        masks[op] |= status & ~sticky
    return {16: masks[hmul] | masks[hadd], 32: masks[sadd]}


def qemu(samples):
    from a64_inventory.qemu_conversion import run as guest
    sticky = (1 << 27) | 2
    component_masks = components(guest, sticky)
    cases = []
    spans = {}
    for w, text in samples.items():
        if half_product(text):
            dest = text.split()[1].rstrip(",")
            assert component_masks[view(dest)[2]] == facts(text)[-1]
            continue
        start = len(cases)
        for control, n, m, fpmr in trials(text):
            cases.append((f".inst 0x{w:08x}", control, 0, n, m, fpmr))
        spans[w] = start, len(cases)
    outs = guest(cases, fpmr=True)
    for w, (start, end) in spans.items():
        text = samples[w]
        op, dst, src, *rest = text.replace(",", "").split()
        bits = view(dst)[2]
        expected = facts(text)
        flags = changed = 0
        baseline = None
        for k in range(start, end):
            _, control, _, n, m, mode = cases[k]
            word, actual, status, lo, hi = outs[k]
            assert word == w and actual == control
            assert status & sticky == sticky
            flags |= status & ~sticky
            result = lo | (hi << 64)
            if op == "fmov":
                code = {16: "e", 32: "f", 64: "d"}[bits]
                pattern = struct.pack("<" + code, float(src[1:]))
                assert result == int.from_bytes(pattern * view(dst)[1], "little")
            elif expected[2]:
                if not mode:
                    baseline = result
                elif result != baseline:
                    changed |= mode
        assert flags == expected[-1], (text, flags, expected)
        # Only the two defined formats are tested. OSM is consulted
        # on S products, but those test values cannot overflow S.
        visible = expected[2] & ~0x1b6
        if bits == 32 and op.startswith(("fdot", "fmmla", "fmla")):
            visible &= ~(1 << 14)
        assert changed == visible, (text, hex(changed), hex(visible))
        print(f"{w:08x}", flags, changed)
    assert (len(cases), len(spans)) == (6204, 1417)


def selected(rec):
    name = rec["name"]
    return (("_asimd" in name and name.split("_")[0] in {
        "FAMAX", "FAMIN", "FSCALE", "FDOT", "FMMLA", "LUTI2", "LUTI4", "FMLALLBB",
        "FMLALLBT", "FMLALLTB", "FMLALLTT", "FMLALB", "FMLALT", "F1CVTL", "F2CVTL",
        "BF1CVTL", "BF2CVTL"}) or name.startswith(("FCVTN_asimdsame2_", "FMOV_asimdimm_")))


def check(source, llc, mode):
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    assert "LLVM version 23.1.5" in subprocess.check_output([llc, "--version"], text=True)
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == DIGEST
    a64, = [x for x in json.loads(raw)["instructions"] if x["name"] == "A64"]
    simd, = [x for x in a64["children"] if x["name"] == "simd_dp"]
    records = list(leaves(simd))
    group = [x for x in records if selected(x)]
    assert (len(records), len(group)) == (843, 41)
    inputs = {w: record["name"] for record in group for w in selectors(record)}
    llvm, unknown = listing23(Path(llc).parent, inputs)
    accepted = {w: " ".join(text.split()) for w, text in llvm}
    assert (len(inputs), len(unknown), len(accepted)) == (1440, 3, 1437)
    assert {inputs[w] for w in accepted} == {x["name"] for x in group}
    assert all(t.split()[0].upper() in (inputs[w].split("_")[0], inputs[w].split("_")[0] + "2")
               for w, t in accepted.items())
    if mode == "qemu":
        return qemu(accepted)
    assert mode == "inventory"
    rest = dict.fromkeys(w for record in records for w in words(record) if w not in inputs)
    extra, rejected = listing23(Path(llc).parent, rest)
    assert (len(rest), len(rejected)) == (10033, 982)
    seeds = {w: record["name"].split("_")[0] for record in group for w in words(record)}
    accepted.update((w, " ".join(text.split())) for w, text in extra
                    if w in seeds and text.split()[0].upper() in (seeds[w], seeds[w] + "2"))
    assert len(accepted) == 1879
    mc, errors = run(list(accepted.values()), Path(llc).parent)
    assert not errors and [w for w, _ in mc] == list(accepted)
    old, errors = run(list(accepted.values()), None)
    absent = [j for j, t in enumerate(accepted.values()) if half_product(t)]
    assert len(absent) == 64 and set(errors) == set(absent)
    assert [w for w, _ in old] == [w for j, w in enumerate(accepted) if j not in errors]
    for w, text in accepted.items():
        print(f"{w:08x}", *facts(text), text)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    check(*sys.argv[1:])
