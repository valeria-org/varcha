"""Stand-alone FEAT_AFP observations in isolated A64 TCG."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from qemu_conversion import run


def operations():
    for ty, bits in (("h", 16), ("s", 32), ("d", 64)):
        for name in ("frecpe", "frsqrte", "frecpx"):
            yield f"{name} {ty}0, {ty}1", bits, 0
        for name in ("fmla", "fmls", "fmul", "fmulx"):
            yield f"{name} {ty}0, {ty}1, v2.{ty}[0]", bits, int(name.startswith("fmu"))
        for name in ("fmulx", "fabd", "frecps", "frsqrts"):
            yield f"{name} {ty}0, {ty}1, {ty}2", bits, 1
        for name in ("fcmeq", "fcmgt", "fcmge", "facgt", "facge"):
            yield f"{name} {ty}0, {ty}1, {ty}2", bits, 2
        for name in ("fcmeq", "fcmgt", "fcmge", "fcmle", "fcmlt"):
            yield f"{name} {ty}0, {ty}1, #0.0", bits, -1
        for name in ("faddp", "fmaxp", "fminp", "fmaxnmp", "fminnmp"):
            yield f"{name} {ty}0, v1.2{ty}", bits, -1
        if bits < 64:
            for name in ("fmaxv", "fminv", "fmaxnmv", "fminnmv"):
                yield f"{name} {ty}0, v1.4{ty}", bits, -1


def minimums():
    for ty, widths in (("s", [2, 4]), ("d", [2])):
        for kind in ("fminnm", "fmaxnm"):
            for n in widths:
                for name in (kind, kind+"p"):
                    yield f"{name} v0.{n}{ty}, v1.{n}{ty}, v2.{n}{ty}"
            yield f"{kind}p {ty}0, v1.2{ty}"
            if ty == "s":
                yield f"{kind}v s0, v1.4s"


def check():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    sticky = (1 << 27) | 2
    mask = (1 << 128) - 1
    ah, nep, fz = 2, 4, 1 << 24
    cases = []
    tag = {}
    for text, bits, source in operations():
        # Distinguish all three upper V ranges, keeping scalar inputs zero.
        tag[text] = bits, source
        regs = [value * (mask // 255) & ~((1 << bits) - 1) for value in (0x11, 0x22, 0x33)]
        for control in (0, ah, nep, nep | ah):
            cases.append((text, control, *regs))
    denorm = {0: 0, ah: 128, fz: 128, ah | fz: 152, ah | fz | 1: 0}
    for text in minimums():
        bits = 64 if "2d" in text else 32
        value = mask // ((1 << bits) - 1)
        for control in denorm:
            cases.append((text, control, 0, value, value))
    for (text, control, *regs), (w, fpcr, fpsr, lo, hi) in zip(cases, run(cases), strict=True):
        assert fpcr == control and fpsr & sticky == sticky
        new = fpsr & ~sticky
        source = -1
        if text in tag:
            bits, source = tag[text]
            upper = (lo | (hi << 64)) & ~((1 << bits)-1)
            expected = regs[source] if source >= 0 and control & nep else 0
            assert upper == expected, (text, control, hex(upper), hex(expected))
        else:
            assert new == denorm[control], (text, control, new)
        print(f"{w:08x}", new, control, source)


if __name__ == "__main__":
    check()
