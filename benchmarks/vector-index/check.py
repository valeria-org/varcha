"""Audit canonical vector candidate ordering, aliases and misses via C.

Use with an installed release wheel as described in README.md. Bypass the
Python lookup cache so every query calls the native SDK.
"""
from collections import defaultdict
import ctypes as C

import varcha as v
from varcha import _abi as abi


def aliases():
    fp = ("eq lt le unord neq nlt nle ord eq_uq nge ngt false neq_oq ge gt true "
          "eq_os lt_oq le_oq unord_s neq_us nlt_uq nle_uq ord_s eq_us nge_uq "
          "ngt_uq false_os neq_os ge_oq gt_oq true_us").split()
    for head, tails, controls in [
            ("cmp", "pd ps sd ss", fp[:8]),
            ("vcmp", "pd ps sd ss ph sh", fp),
            ("vpcmp", "b w d q ub uw ud uq", "eq lt le false neq nlt nle true".split()),
            ("vpcom", "b w d q ub uw ud uq", "lt le gt ge eq neq false true".split())]:
        for tail in tails.split():
            for n, word in enumerate(controls):
                yield head + word + tail, head + tail, n, 0
    for head in ("pclmul", "vpclmul"):
        for n, word in [(0, "lqlq"), (1, "hqlq"), (16, "lqhq"), (17, "hqhq")]:
            yield head + word + "dq", head + "qdq", n, 0
    for operation in ("vcvtdq2ph vcvtneps2bf16 vcvtpd2dq vcvtpd2ph vcvtpd2ps vcvtpd2udq "
                      "vcvtps2phx vcvtqq2ph vcvtqq2ps vcvttpd2dq vcvttpd2udq vcvtudq2ph "
                      "vcvtuqq2ph vcvtuqq2ps vfpclasspd vfpclassph vfpclassps").split():
        for suffix, width in zip("xyz", (128, 256, 512)):
            yield operation + suffix, operation, 256, width


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check():
    dll = abi.lib()
    by_name = defaultdict(list)
    for entry in v.x86_vector_candidates():
        by_name[entry.name].append((entry.code, entry.name, entry.bits, entry.prefix))
    expected = {key: (sorted(entries), 256) for key, entries in by_name.items()}
    for key, base, immediate, width in aliases():
        # A canonical name takes precedence over a compare predicate.
        if key in by_name:
            continue
        choices = sorted(x for x in by_name[base] if not width or width == x[2])
        require(choices and key not in expected, key)
        expected[key] = choices, immediate

    profile = v.Profile.default(v.Target.X86)._raw()
    for key, (choices, immediate) in expected.items():
        raw = key.upper().encode()
        owner = abi.Buffers()
        name = abi.Name(owner.address(raw), len(raw))
        control, count = abi.U16(), abi.Size()
        result = (abi.VectorCandidate * len(choices))()
        rc = dll.va_x86_vector_lookup(name, result, len(result), count, control)
        require(rc == v.Status.OK and count.value == len(choices) and control.value == immediate,
                (key, rc, count.value, control.value, immediate))
        obtained = [(x.code, C.string_at(x.name.data, x.name.len).decode(), x.bits, x.prefix)
                    for x in result]
        require(obtained == choices, (key, choices, obtained))
        count.value = control.value = 0xffff
        result[0].code = 0xffffffff
        rc = dll.va_x86_vector_lookup(name, result, len(result) - 1, count, control)
        require(rc == v.Status.CAPACITY and result[0].code == 0xffffffff
                and count.value == len(choices) and control.value == immediate, ("capacity", key))

    misses = [key.encode() + b" " for key in expected]
    misses.extend([b"", b"add", b"vaddpsx", b"vcmpeq_ps", b"vcmp\x00ps", b"\xff"])
    for raw in misses:
        owner = abi.Buffers()
        name = abi.Name(owner.address(raw or b"\0"), len(raw))
        status = v.Status.OPERAND if raw == b"\xff" else v.Status.UNSUPPORTED
        control, count = abi.U16(0xffff), abi.Size(0xffff)
        rc = dll.va_x86_vector_lookup(name, None, 0, count, control)
        require(rc == status and count.value == control.value == 0xffff, (raw, rc))
        out = abi.Instruction(size=C.sizeof(abi.Instruction), code=0xffffffff)
        rc = dll.va_x86_select_vector(profile, name, None, 0, abi.VectorOptions(), out)
        require(rc == status and out.code == 0xffffffff, ("selection", raw, rc))

    sizes = len(by_name), len(expected), len(misses), sum(map(len, by_name.values()))
    require(sizes == (1344, 1751, 1757, 3614), ("inventory", sizes))
    print(f"{len(by_name)} canonical names, {len(expected) - len(by_name)} aliases, "
          f"{len(misses)} misses, {sum(map(len, by_name.values()))} canonical candidates")


if __name__ == "__main__":
    check()
