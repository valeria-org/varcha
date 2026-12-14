"""A64 saturation probes, independent of Varcha. See tests/saturation.rs."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from movprfx.oracle import DIGEST, leaves, listing23, run, words


QC = 1 << 27
ACCUMULATE = {"suqadd", "usqadd", "sqdmlal", "sqdmlsl", "sqrdmlah", "sqrdmlsh"}


def selectors(record):
    # All selector, size, immediate, high/low and element fields vary. Keep
    # distinct registers to allow independent execution with controlled data.
    group = [0]
    for part in record["encoding"]["values"]:
        field = part["value"]["value"].strip("'")
        if "x" not in field:
            values = [int(field, 2)]
        elif part.get("name") in ("Rd", "Rn", "Rm"):
            values = [{"Rd": 0, "Rn": 1, "Rm": 2}[part["name"]]]
        else:
            # Some mixed-precision records have partially fixed fields.
            assert set(field) <= {"x", "0", "1"}
            mask = int("".join("0" if c == "x" else "1" for c in field), 2)
            fixed = int(field.replace("x", "0"), 2)
            values = [x for x in range(1 << len(field)) if x & mask == fixed]
        group = [w | value << part["range"]["start"] for w in group for value in values]
    return group


def view(token):
    m = re.fullmatch(r"(?:v(\d+)\.(\d*)|)([bhsd])(\d*)(?:\[(\d+)\])?", token)
    assert m, token
    return (int(m[1] or m[4]), int(m[2] or 1), 8 << "bhsd".index(m[3]),
            int(m[5]) if m[5] is not None else -1)


def facts(text):
    """Derive vector masks, ranges and status from LLVM operands."""
    head, dest, first, *last = text.replace(",", "").split()
    op = head.removesuffix("2")
    rd, dest_count, dst, _ = view(dest)
    rn, src_count, src, _ = view(first)
    lanes = min(dest_count, src_count)
    rm = amount = lane = -1
    if last:
        if last[0].startswith("#"):
            amount = int(last[0][1:])
        else:
            rm, _, _, lane = view(last[0])
    accum = op in ACCUMULATE
    reads = 1 << rn
    if accum or dest_count > lanes:
        reads |= 1 << rd
    if rm != -1:
        reads |= 1 << rm
    never = (op in ("sqshl", "uqshl") and amount == 0
             or op in ("sqshrn", "uqshrn") and amount == dst
             or op in ("sqsub", "uqsub") and rn == rm
             or op == "usqadd" and rd == rn)
    rdm = op in ("sqrdmlah", "sqrdmlsh")
    return (src, dst, lanes, src_count - lanes, dest_count - lanes, lane, int(accum),
            reads, 1 << rd, int(rdm), 0 if never else QC)


def hot(text):
    """Boundary values chosen to reach saturation when possible."""
    head, dest, first, *last = text.replace(",", "").split()
    op = head.removesuffix("2")
    rd, _, dst, _ = view(dest)
    rn, _, src, _ = view(first)
    assert rd == 0 and rn == 1
    rm = view(last[0])[0] if last and not last[0].startswith("#") else 2
    assert rm in (2, 18)
    hi = (1 << (src - 1)) - 1
    lo = -(1 << (src - 1))
    z = x = y = 0
    if op in ("sqadd", "sqshl", "sqrshl"):
        x, y = hi, 1
    elif op in ("uqadd", "uqshl", "uqrshl"):
        x, y = -1, 1
    elif op == "sqsub":
        x, y = lo, 1
    elif op == "uqsub":
        x, y = 0, 1
    elif op == "suqadd":
        z, x = hi, 1
    elif op == "usqadd":
        z, x = -1, 1
    elif op in ("sqxtn", "sqshrn", "sqrshrn"):
        x = hi
    elif op in ("uqxtn", "uqshrn", "uqrshrn"):
        x = -1
    elif op in ("sqabs", "sqneg", "sqxtun", "sqshrun", "sqrshrun", "sqshlu"):
        x = lo
    else:
        assert op in ("sqdmulh", "sqrdmulh", "sqdmlal", "sqdmlsl", "sqdmull",
                      "sqrdmlah", "sqrdmlsh")
        x = y = lo
        if op == "sqrdmlsh":
            z = -1

    def fill(value, width):
        mask = (1 << width) - 1
        return (value & mask) * ((1 << 128) - 1) // mask

    return rm, (fill(z, dst), fill(x, src), fill(y, src))


def execute(samples):
    import unicorn as u
    from unicorn import arm64_const as arm
    assert u.__version__ == "2.1.4"
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    base = 0x10000
    cpu.mem_map(base, 16384)
    cpu.mem_write(base, b"".join(w.to_bytes(4, "little") for w in samples))

    def observe(ip, rm, data, expected):
        for before in (0x95, 0x95 | QC):
            for reg, value in zip([0, 1, rm], data, strict=True):
                cpu.reg_write(arm.UC_ARM64_REG_Q0 + reg, value)
            cpu.reg_write(arm.UC_ARM64_REG_FPSR, before)
            cpu.emu_start(ip, ip + 4, count=1)
            actual = cpu.reg_read(arm.UC_ARM64_REG_FPSR)
            assert actual == before | expected, (hex(ip), data, before, actual, expected)

    counts = Counter()
    for k, (w, text) in enumerate(samples.items()):
        ip = base + 4 * k
        rm, values = hot(text)
        expect = facts(text)[-1]
        observe(ip, rm, values, expect)
        observe(ip, rm, (0, 0, 0), 0)
        counts[expect] += 1
        print(f"{w:08x}", expect)
    assert counts == {QC: 2393, 0: 40}

    # Shared operands can rule out saturation. Enumerate all byte inputs
    # with QC clear and set, including SUQADD as a positive control.
    names = ["sqsub b0, b1, b1", "uqsub b0, b1, b1", "usqadd b0, b0", "suqadd b0, b0"]
    shared, errors = run(names, None)
    assert not errors and len(shared) == len(names)
    for k, (w, text) in enumerate(shared, len(samples)):
        ip = base + 4 * k
        cpu.mem_write(ip, w.to_bytes(4, "little"))
        union = 0
        for x in range(256):
            result = x + (x if x < 128 else x - 256)
            expected = QC if text.startswith("suqadd") and result > 127 else 0
            observe(ip, 2, (x, x, 0), expected)
            union |= expected
        print(f"{w:08x}", union)


def check(source, llc, mode):
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    assert "LLVM version 23.1.5" in subprocess.check_output([llc, "--version"], text=True)
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == DIGEST
    a64, = [x for x in json.loads(raw)["instructions"] if x["name"] == "A64"]
    simd, = [x for x in a64["children"] if x["name"] == "simd_dp"]
    records = list(leaves(simd))
    sat = [x for x in records if x["name"].startswith(("SQ", "UQ", "SUQ", "USQ"))]
    roots = {x["name"].split("_")[0].lower() for x in sat}
    assert (len(records), len(sat), len(roots)) == (843, 76, 29)
    probes = {w: record["name"] for record in sat for w in selectors(record)}
    llvm, unknown = listing23(Path(llc).parent, probes)
    accepted = {w: " ".join(text.split()) for w, text in llvm
                if text.split()[0].removesuffix("2") in roots}
    assert (len(probes), len(unknown), len(accepted)) == (4392, 1863, 2433)
    assert {probes[w] for w in accepted} == {x["name"] for x in sat}
    assert all(probes[w].split("_")[0].lower() == text.split()[0].removesuffix("2")
               for w, text in accepted.items())
    assert Counter(t.split()[0] for w, t in llvm if w not in accepted) == {
        "orr": 32, "bic": 32, "mvni": 32}
    if mode == "execute":
        return execute(accepted)
    assert mode == "inventory"
    rest = dict.fromkeys(w for record in records for w in words(record) if w not in probes)
    extra, rejected = listing23(Path(llc).parent, rest)
    assert (len(rest), len(rejected)) == (10001, 942)
    accepted.update((w, " ".join(text.split())) for w, text in extra
                    if text.split()[0].removesuffix("2") in roots)
    assert len(accepted) == 2997
    mc, errors = run(list(accepted.values()), None)
    assert not errors and [w for w, _ in mc] == list(accepted)
    for w, text in accepted.items():
        print(f"{w:08x}", *facts(text), text)
    # Negative controls include 96 instructions assigned to other operations.
    # Unknown LLVM words alone are insufficient to establish invalidity.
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
