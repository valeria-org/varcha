"""Standalone A64 Advanced SIMD control probes on an isolated TCG machine."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


PROGRAM = """
    .text
    .global _start
_start:
    mov x20, #0x09000000  // PL011
    mov x0, #0x300000
    msr cpacr_el1, x0
    isb
    adr x21, inputs
    adr x22, end_inputs
next:
    ldp x23, x24, [x21], #16
    ldp q0, q1, [x21], #32
    ldr q2, [x21], #16
    msr fpcr, x24
    mov x0, #0x08000000
    orr x0, x0, #2
    msr fpsr, x0
    blr x23
    ldr w0, [x23]
    bl send
    mrs x0, fpcr
    bl send
    mrs x0, fpsr
    bl send
    umov x0, v0.d[0]
    bl send
    umov x0, v0.d[1]
    bl send
    cmp x21, x22
    b.lo next
    movz w0, #0x8400, lsl #16
    add w0, w0, #8
    hvc #0
    b .
send:
    mov x9, #8
1:  strb w0, [x20]
    lsr x0, x0, #8
    subs x9, x9, #1
    b.ne 1b
    ret
"""


def run(cases, *, fpmr=False):
    guest = PROGRAM
    if fpmr:
        # Keep V18 in sync with V2 for by-element forms using the M field.
        guest = guest.replace("    msr fpcr, x24", """
    mov v18.16b, v2.16b
    ldr x25, [x21], #16
    msr S3_3_C4_C4_2, x25
    msr fpcr, x24""").replace("    ldr w0, [x23]", """
    mrs x0, S3_3_C4_C4_2
    cmp x0, x25
    ldr w0, [x23]
    csel w0, w0, wzr, eq""")
    names = list(dict.fromkeys(t for t, *_ in cases))
    for k, text in enumerate(names):
        guest += f"op{k}: {text}\n    ret\n"
    guest += ".balign 16\ninputs:\n"
    for text, control, d, n, m, *extra in cases:
        assert len(extra) == int(fpmr)
        guest += f"    .quad op{names.index(text)}, {control}\n"
        for value in (d, n, m):
            guest += f"    .quad {value & ((1 << 64)-1)}, {value >> 64}\n"
        if fpmr:
            guest += f"    .quad {extra[0]}, 0\n"
    guest += "end_inputs:\n"
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        elf = Path(tmp) / "probe.elf"
        subprocess.run(["llvm-mc", "-triple=aarch64", "-mattr=+all", "-filetype=obj",
                        "-o", obj], input=guest, text=True, check=True)
        subprocess.run([shutil.which("ld.lld") or "ld.lld", "-Ttext=0x40080000",
                        "-e", "_start", "-o", elf, obj], check=True)
        data = subprocess.check_output([
            "qemu-system-aarch64", "-machine", "virt", "-cpu", "max", "-accel", "tcg",
            "-m", "32M", "-nodefaults", "-display", "none", "-monitor", "none", "-serial",
            "stdio", "-nic", "none", "-kernel", elf], timeout=15)
    assert len(data) == len(cases) * 40
    return list(struct.iter_unpack("<5Q", data))


def products():
    for head in ("fmlal", "fmlsl", "fmlal2", "fmlsl2"):
        for n in (2, 4):
            for operand in (f"v2.{n}h", "v2.h[7]"):
                yield f"{head} v0.{n}s, v1.{n}h, {operand}"


def check():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    sticky = (1 << 27) | 2
    mask = (1 << 128) - 1
    ah, nep, pos, fz = 2, 4, 1 << 22, 1 << 24
    cases = []
    for op in ("bfcvtn v0.4h, v1.4s", "bfcvtn2 v0.8h, v1.4s"):
        for x in (0x7f800001, 0x3f800001, 0x7f7fffff, 1, 0x3f808001):
            for control in (0, ah, pos, pos | ah, fz):
                cases.append((op, control, mask, x, 0))
    merges = {"fcvtxn s0, d1": 32, "scvtf s0, s1": 32, "fcvtzs h0, h1": 16,
              "scvtf d0, d1, #3": 64, "fcvtzs d0, d1, #3": 64,
              "frintx v0.2s, v1.2s": 0, "fcvtl v0.4s, v1.4h": 0}
    for op in merges:
        for control in (0, ah, nep, nep | ah):
            cases.append((op, control, mask, 0, 0))
    # Tiny S accumulator plus zero product. Alternative denormal handling
    # with FZ can flush the result, raising UFC and IXC as well as IDC.
    denorm = {0: 0, ah: 128, fz: 128, ah | fz: 152, ah | fz | 1: 0}
    for op in products():
        for control in denorm:
            cases.append((op, control, 1, 0, 0x3c00))
        # Tag every lane with a distinct positive binary16 value. The
        # corresponding finite binary32 values are exact even after negation.
        x = sum((0x3c00 + (k << 8)) << (16 * k) for k in range(8))
        y = 0x3c00 << 112 if "[" in op else sum(0x3c00 << (16 * k) for k in range(8))
        cases.append((op, 0, 0, x, y))
    for (op, control, d, x, _), (w, fpcr, fpsr, lo, hi) in zip(cases, run(cases), strict=True):
        assert fpcr == control and fpsr & sticky == sticky
        new = fpsr & ~sticky
        result = lo | (hi << 64)
        merged = False
        start = -1
        if op.startswith("bfcvtn"):
            if op.startswith("bfcvtn2"):
                assert lo == (1 << 64) - 1
                value = hi
            else:
                assert hi == 0
                value = lo
            if control & ah:
                assert new == 0
            if x == 0x3f800001:
                assert value == (0x3f81 if control == pos else 0x3f80)
        elif op in merges:
            merged = bool(merges[op] and control & nep)
            assert result == (mask ^ ((1 << merges[op]) - 1) if merged else 0)
            assert new == 0
        elif d == 1:
            assert new == denorm[control], (op, control, new)
        else:
            lanes = 2 if "v0.2s" in op else 4
            start = lanes if op.split()[0].endswith("2") else 0
            first = 0xbf800000 if op.startswith("fmlsl") else 0x3f800000
            expected = sum((first + ((start + k) << 21)) << (32 * k) for k in range(lanes))
            assert result == expected and new == 0, (op, hex(result))
        print(f"{w:08x}", new, control, int(merged), start)


if __name__ == "__main__":
    check()
