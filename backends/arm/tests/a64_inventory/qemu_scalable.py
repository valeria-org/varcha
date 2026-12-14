"""SVE floating-point cumulative exceptions on an isolated QEMU TCG machine.

Reads hexadecimal A64 words from stdin. Each runs at VL 128 with every
predicate true, under several FPCR settings and eight sets of Z register
values chosen to reach NaN, infinity, zero, subnormal, overflow and inexact
cases. Prints `word fpcr flags`, where flags are the FPSR exception bits the
word set, or `word fpcr undefined` if QEMU raised an exception. No Varcha
code runs. Requires llvm-mc, ld.lld and qemu-system-aarch64 11.1.0 on PATH.
"""
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

PROGRAM = """
    .text
    .global _start
_start:
    mov x20, #0x09000000  // PL011
    adrp x0, vectors
    add x0, x0, :lo12:vectors
    msr vbar_el1, x0
    mov x0, #0x330000      // FPEN and ZEN
    msr cpacr_el1, x0
    isb
    msr S3_0_C1_C2_0, xzr  // ZCR_EL1: VL 128
    isb
    adrp x21, cases
    add x21, x21, :lo12:cases
    adrp x22, end_cases
    add x22, x22, :lo12:end_cases
next:
    ldp x23, x24, [x21], #16   // word address, FPCR
    ldr x25, [x21], #8         // register set
    ldr x26, [x21], #8
    adrp x27, sets
    add x27, x27, :lo12:sets
    add x27, x27, x25, lsl #9
    ldp q0, q1, [x27], #32
    ldp q2, q3, [x27], #32
    ldp q4, q5, [x27], #32
    ldp q6, q7, [x27], #32
    ldp q8, q9, [x27], #32
    ldp q10, q11, [x27], #32
    ldp q12, q13, [x27], #32
    ldp q14, q15, [x27], #32
    ldp q16, q17, [x27], #32
    ldp q18, q19, [x27], #32
    ldp q20, q21, [x27], #32
    ldp q22, q23, [x27], #32
    ldp q24, q25, [x27], #32
    ldp q26, q27, [x27], #32
    ldp q28, q29, [x27], #32
    ldp q30, q31, [x27], #32
    ptrue p0.b
    ptrue p1.b
    ptrue p2.b
    ptrue p3.b
    ptrue p4.b
    ptrue p5.b
    ptrue p6.b
    ptrue p7.b
    ptrue p8.b
    ptrue p9.b
    ptrue p10.b
    ptrue p11.b
    ptrue p12.b
    ptrue p13.b
    ptrue p14.b
    ptrue p15.b
    msr fpcr, x24
    msr fpsr, xzr
    mov x28, #0
    blr x23
    ldr w0, [x23]
    bl send
    mrs x0, fpcr
    bl send
    mrs x0, fpsr
    bl send
    mov x0, x28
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
    .balign 2048
vectors:
    .rept 16
    mov x28, #1           // record the exception, skip the word
    mrs x0, elr_el1
    add x0, x0, #4
    msr elr_el1, x0
    eret
    .balign 128
    .endr
"""

FZ, FZ16, DN, AH = 1 << 24, 1 << 19, 1 << 25, 2
CONTROLS = (0, FZ | FZ16, DN, 3 << 22, AH, AH | FZ | FZ16)

# Element patterns per width: quiet and signaling NaN, infinities, zeros,
# largest finite, smallest normal, a subnormal, values that round.
PATTERNS = {
    16: [0x7e00, 0x7d00, 0x7c00, 0xfc00, 0x0000, 0x8000, 0x7bff, 0x0400, 0x0001, 0x3c01,
         0x3555, 0xc200, 0x5640, 0x0200, 0x3c00, 0xbc00],
    32: [0x7fc00000, 0x7fa00000, 0x7f800000, 0xff800000, 0, 0x80000000, 0x7f7fffff,
         0x00800000, 0x00000001, 0x3f800001, 0x3eaaaaab, 0xc0400000, 0x4f000000,
         0x00400000, 0x3f800000, 0xbf800000],
    64: [0x7ff8000000000000, 0x7ff4000000000000, 0x7ff0000000000000, 0xfff0000000000000,
         0, 1 << 63, 0x7fefffffffffffff, 0x0010000000000000, 1, 0x3ff0000000000001,
         0x3fd5555555555555, 0xc008000000000000, 0x43e0000000000000, 0x0008000000000000,
         0x3ff0000000000000, 0xbff0000000000000],
}


def register_sets():
    """Eight sets of 32 Q values. Lanes mix all three widths' patterns."""
    sets = []
    for s in range(8):
        regs = []
        for r in range(32):
            width = (16, 32, 64)[(r + s) % 3]
            values = PATTERNS[width]
            lanes = 128 // width
            value = 0
            for lane in range(lanes):
                value |= values[(r * 5 + s * 3 + lane * 7) % len(values)] << (lane * width)
            regs.append(value)
        sets.append(regs)
    return sets


def run(words):
    version = subprocess.check_output(["qemu-system-aarch64", "--version"], text=True)
    assert "version 11.1.0" in version, version
    guest = PROGRAM
    for k, w in enumerate(words):
        guest += f"op{k}: .inst 0x{w:08x}\n    ret\n"
    guest += ".balign 16\nsets:\n"
    for regs in register_sets():
        for value in regs:
            guest += f"    .quad {value & ((1 << 64) - 1)}, {value >> 64}\n"
    guest += "cases:\n"
    cases = [(k, control, s) for k in range(len(words))
             for control in CONTROLS for s in range(8)]
    for k, control, s in cases:
        guest += f"    .quad op{k}, {control}, {s}, 0\n"
    guest += "end_cases:\n"
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        elf = Path(tmp) / "probe.elf"
        subprocess.run(["llvm-mc", "-triple=aarch64", "-mattr=+all", "-filetype=obj",
                        "-o", obj], input=guest, text=True, check=True)
        subprocess.run([shutil.which("ld.lld") or "ld.lld", "-Ttext=0x40080000",
                        "-e", "_start", "-o", elf, obj], check=True)
        data = subprocess.check_output([
            "qemu-system-aarch64", "-machine", "virt", "-cpu", "max", "-accel", "tcg",
            "-m", "256M", "-nodefaults", "-display", "none", "-monitor", "none", "-serial",
            "stdio", "-nic", "none", "-kernel", elf], timeout=600)
    assert len(data) == len(cases) * 32, (len(data), len(cases))
    for (k, control, _), (w, fpcr, fpsr, fault) in zip(
            cases, struct.iter_unpack("<4Q", data), strict=True):
        assert w == words[k]
        if fault:
            print(f"{w:08x} {control} undefined")
        else:
            assert fpcr == control, (hex(w), fpcr, control)
            print(f"{w:08x} {control} {fpsr & 0x9f}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    run([int(x, 16) for x in sys.stdin.read().split()])
