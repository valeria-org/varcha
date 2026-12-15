"""FPSR cumulative exception flags of SVE and SME floating-point words on
qemu-aarch64 user mode.

Reads lines `word mode` from stdin, where mode is `sve` to run the word
outside Streaming SVE mode or `sme` to run it after SMSTART, with PSTATE.SM
and PSTATE.ZA set and every ZA row filled. Each word runs with every P
register all true and W8-W15 zero, under six FPCR settings and eight sets of
Z register values built from NaN, infinity, zero, subnormal, overflow and
inexact patterns of IEEE half, BFloat16, single and double elements.
Prints `word fpcr set flags` with the FPSR exception bits (mask 0x9f) the
word set, or `word fpcr set sigill` if QEMU raised an exception. No Varcha
code runs. Requires qemu-aarch64 10.2 and aarch64-linux-gnu-gcc on PATH.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

FZ, FZ16, DN, AH = 1 << 24, 1 << 19, 1 << 25, 2
CONTROLS = (0, FZ | FZ16, DN, 3 << 22, AH, AH | FZ | FZ16)
PATTERNS = {
    16: [0x7e00, 0x7d00, 0x7c00, 0xfc00, 0x0000, 0x8000, 0x7bff, 0x0400, 0x0001, 0x3c01,
         0x3555, 0xc200, 0x5640, 0x0200, 0x3c00, 0xbc00],
    # BFloat16: the upper half of the FP32 patterns.
    17: [0x7fc0, 0x7fa0, 0x7f80, 0xff80, 0x0000, 0x8000, 0x7f7f, 0x0080, 0x0001, 0x3f81,
         0x3eab, 0xc040, 0x4f00, 0x0040, 0x3f80, 0xbf80],
    32: [0x7fc00000, 0x7fa00000, 0x7f800000, 0xff800000, 0, 0x80000000, 0x7f7fffff,
         0x00800000, 0x00000001, 0x3f800001, 0x3eaaaaab, 0xc0400000, 0x4f000000,
         0x00400000, 0x3f800000, 0xbf800000],
    64: [0x7ff8000000000000, 0x7ff4000000000000, 0x7ff0000000000000, 0xfff0000000000000,
         0, 1 << 63, 0x7fefffffffffffff, 0x0010000000000000, 1, 0x3ff0000000000001,
         0x3fd5555555555555, 0xc008000000000000, 0x43e0000000000000, 0x0008000000000000,
         0x3ff0000000000000, 0xbff0000000000000],
}
REG = 256  # bytes per Z register or ZA row image, enough for 2048-bit vectors


def image(s, r):
    """256 bytes for register r of set s, cycling element widths per 16 bytes."""
    out = bytearray()
    for chunk in range(REG // 16):
        width = (16, 17, 32, 64)[(r + s + chunk) % 4]
        bits = 16 if width == 17 else width
        values = PATTERNS[width]
        lanes = 128 // bits
        value = 0
        for lane in range(lanes):
            value |= values[(r * 5 + s * 3 + lane * 7 + chunk) % 16] << (lane * bits)
        out += value.to_bytes(16, "little")
    return bytes(out)


HARNESS_C = r"""
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern long run_op(long k, long mode, long fpcr, const void *zimg, void *stack);
extern unsigned op_count;
extern const unsigned char sets[];
extern const unsigned op_mode[];
static sigjmp_buf env;
static volatile int sig;
static void handler(int s, siginfo_t *si, void *uc) { (void)si; (void)uc; sig = s; siglongjmp(env, 1); }
static unsigned char stack[1 << 16] __attribute__((aligned(4096)));
static const long controls[] = {CONTROLS};
int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGILL, &sa, 0); sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0);
    for (unsigned k = 0; k < op_count; k++)
        for (unsigned c = 0; c < sizeof controls / sizeof *controls; c++)
            for (unsigned s = 0; s < 8; s++) {
                volatile long fpsr = -1;
                sig = 0;
                if (!sigsetjmp(env, 1))
                    fpsr = run_op(k, op_mode[k], controls[c], sets + (size_t)s * 32 * REG, stack + sizeof stack - 4096);
                if (sig) printf("%u %ld %u sig%d\n", k, controls[c], s, sig);
                else printf("%u %ld %u %ld\n", k, controls[c], s, fpsr & 0x9f);
            }
    return 0;
}
"""

HARNESS_S = r"""
    .arch armv9-a+sme
    .text
    .global run_op
run_op:
    stp x29, x30, [sp, #-160]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    stp d8, d9, [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]
    adrp x9, saved_sp
    mov x10, sp
    str x10, [x9, :lo12:saved_sp]
    mov sp, x4
    mov x19, x0
    mov x20, x2
    mov x27, x3
    cbz x1, 1f
    smstart
    // Fill every ZA row from the register images, cycling through them.
    rdsvl x9, #1
    mov w12, #0
    mov x10, x27
    mov x11, #0
2:  ldr za[w12, 0], [x10]
    add w12, w12, #1
    add x10, x10, #REG
    add x11, x11, #1
    cmp x11, #32
    csel x10, x27, x10, eq
    csel x11, xzr, x11, eq
    cmp x12, x9
    b.lo 2b
1:  ptrue p0.b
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
ZLOADS
    adrp x30, ops
    add x30, x30, :lo12:ops
    add x30, x30, x19, lsl #3
    mov w8, #0
    mov w9, #0
    mov w10, #0
    mov w11, #0
    mov w12, #0
    mov w13, #0
    mov w14, #0
    mov w15, #0
    msr fpcr, x20
    msr fpsr, xzr
    br x30
op_return:
    mrs x0, fpsr
    smstop
    adrp x9, saved_sp
    ldr x10, [x9, :lo12:saved_sp]
    mov sp, x10
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp d8, d9, [sp, #96]
    ldp d10, d11, [sp, #112]
    ldp d12, d13, [sp, #128]
    ldp d14, d15, [sp, #144]
    ldp x29, x30, [sp], #160
    msr fpcr, xzr
    ret
    .data
    .balign 8
saved_sp: .quad 0
"""


def run(items):
    assert "version 10.2" in subprocess.check_output(["qemu-aarch64", "--version"], text=True)
    loads = "".join(f"    ldr z{n}, [x27]\n    add x27, x27, #{REG}\n" for n in range(32))
    asm = HARNESS_S.replace("ZLOADS", loads).replace("#REG", f"#{REG}")
    asm += "    .global op_count\nop_count: .word %d\n" % len(items)
    asm += "    .global op_mode\n    .balign 4\nop_mode:\n" + "".join(
        f"    .word {1 if m == 'sme' else 0}\n" for _, m in items)
    asm += "    .global sets\n    .balign 16\nsets:\n"
    for s in range(8):
        for r in range(32):
            asm += "    .byte " + ",".join(str(b) for b in image(s, r)) + "\n"
    asm += "    .text\n    .balign 8\nops:\n" + "".join(
        f"    .inst 0x{w:08x}\n    b op_return\n" for w, _ in items)
    c = HARNESS_C.replace("CONTROLS", ",".join(map(str, CONTROLS))).replace("REG", str(REG))
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "h.c").write_text(c)
        (t / "ops.s").write_text(asm)
        subprocess.run(["aarch64-linux-gnu-gcc", "-O1", "-static", "-o", t / "probe",
                        t / "h.c", t / "ops.s"], check=True)
        out = subprocess.run(["qemu-aarch64", "-cpu", "max", t / "probe"],
                             capture_output=True, text=True, timeout=3600)
    assert out.returncode == 0, out.stderr[-2000:]
    for line in out.stdout.splitlines():
        k, control, s, flags = line.split()
        flags = "sigill" if flags.startswith("sig") else flags
        print(f"{items[int(k)][0]:08x} {control} {s} {flags}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    run([(int(w, 16), m) for w, m in (l.split() for l in sys.stdin.read().splitlines() if l.strip())])
