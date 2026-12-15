"""Streaming SVE mode legality of A64 words on qemu-aarch64 user mode.

Reads hexadecimal A64 words from stdin. A static Linux program built with
aarch64-linux-gnu-gcc runs each word once outside Streaming SVE mode and
once after SMSTART SM, on `-cpu max,sme_fa64=off`, and once more in
streaming mode on `-cpu max`, where FEAT_SME_FA64 is enabled. Every general
register except X30 points into a zeroed 64 KiB buffer mapped high in the
address space, so that sums and scaled indexes of these values fall outside
any mapping, and SP into a separate stack. Prints `word plain streaming fa64`, each `ok`, `sigill`, `sigsegv`
or `sigbus`. QEMU checks streaming legality before any memory access, so
`sigsegv` and `sigbus` mean that the word passed the check. No Varcha code
runs. Requires qemu-aarch64 10.2 and aarch64-linux-gnu-gcc on PATH.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

PROGRAM_C = r"""
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
extern void run_op(long k, long streaming, void *buf, void *stack);
extern unsigned op_count;
static sigjmp_buf env;
static volatile int sig;
static void handler(int s, siginfo_t *si, void *uc) { (void)si; (void)uc; sig = s; siglongjmp(env, 1); }
#define SIZE (1 << 16)
int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGILL, &sa, 0); sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0);
    unsigned char *buf = mmap((void *)0x600000000000, SIZE, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    unsigned char *stack = mmap((void *)0x610000000000, SIZE, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (buf != (void *)0x600000000000 || stack != (void *)0x610000000000) return 2;
    for (unsigned k = 0; k < op_count; k++)
        for (int mode = 0; mode < 2; mode++) {
            char line[64];
            memset(buf, 0, SIZE);
            sig = 0;
            if (!sigsetjmp(env, 1)) run_op(k, mode, buf + SIZE / 2, stack + SIZE - 4096);
            int n = snprintf(line, sizeof line, "%u %d %d\n", k, mode, sig);
            if (write(1, line, n) != n) return 3;
        }
    return 0;
}
"""

# The signal handler runs with PSTATE.SM clear, and siglongjmp leaves it so.
PROGRAM_S = r"""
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
    adrp x30, ops
    add x30, x30, :lo12:ops
    add x30, x30, x0, lsl #3
    mov sp, x3
    cbz x1, 1f
    .inst 0xd503437f            // smstart sm
1:
SETREGS
    br x30
op_return:
    .inst 0xd503427f            // smstop sm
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
    ret
    .data
    .balign 8
saved_sp: .quad 0
    .global op_count
op_count: .word COUNT
    .text
    .balign 8
ops:
"""

SIGNALS = {0: "ok", 4: "sigill", 7: "sigbus", 11: "sigsegv"}


def run(words):
    version = subprocess.check_output(["qemu-aarch64", "--version"], text=True)
    assert "version 10.2" in version, version
    setregs = "".join(f"    mov x{n}, x2\n" for n in range(30) if n != 2)
    program = PROGRAM_S.replace("SETREGS", setregs).replace("COUNT", str(len(words)))
    program += "".join(f"    .inst 0x{w:08x}\n    b op_return\n" for w in words)
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "probe.c").write_text(PROGRAM_C)
        (t / "ops.s").write_text(program)
        subprocess.run(["aarch64-linux-gnu-gcc", "-O1", "-static", "-o", t / "probe",
                        t / "probe.c", t / "ops.s"], check=True)
        for cpu in ("max,sme_fa64=off", "max"):
            out = subprocess.run(["qemu-aarch64", "-cpu", cpu, t / "probe"],
                                 capture_output=True, text=True, timeout=3600)
            assert out.returncode == 0, out.stderr[-2000:]
            for line in out.stdout.splitlines():
                k, mode, sig = map(int, line.split())
                results[cpu, k, mode] = SIGNALS[sig]
    assert len(results) == 4 * len(words)
    for k, w in enumerate(words):
        print(f"{w:08x} {results['max,sme_fa64=off', k, 0]} "
              f"{results['max,sme_fa64=off', k, 1]} {results['max', k, 1]}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    run([int(x, 16) for x in sys.stdin.read().split()])
