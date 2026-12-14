"""Optional isolated A64 MTE writeback and data footprint check.

The guest uses RAM, a virtual UART and the machine's power-off call.
It has no attached disks, networking or semihosting. The assembly and
measurements do not consult any Varcha instruction data.
"""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


GUEST = """
    .text
    .global _start
_start:
    mov x20, #0x09000000     // PL011
    mov x21, #0x40100000     // 2 KiB data window in guest RAM
    mrs x0, GMID_EL1
    and x0, x0, #15
    bl send
    mrs x0, DCZID_EL0
    and x0, x0, #15
    bl send

    bl setup
    add x2, x2, #3
    mov x24, x2
    ldg x0, [x2, #-16]
    bl report
    bl setup
    stg x0, [x2], #32
    bl report
    bl setup
    stg x0, [x2, #-16]
    bl report
    bl setup
    stg x0, [x2, #-16]!
    bl report
    bl setup
    stzg x0, [x2], #-32
    bl report
    bl setup
    stzg x0, [x2, #16]
    bl report
    bl setup
    stzg x0, [x2, #16]!
    bl report
    bl setup
    st2g x0, [x2], #48
    bl report
    bl setup
    st2g x0, [x2, #-32]
    bl report
    bl setup
    st2g x0, [x2, #-32]!
    bl report
    bl setup
    stz2g x0, [x2], #-48
    bl report
    bl setup
    stz2g x0, [x2, #32]
    bl report
    bl setup
    stz2g x0, [x2, #32]!
    bl report
    bl setup
    stgp x0, x1, [sp], #-32
    bl report
    bl setup
    stgp x0, x1, [sp, #16]
    bl report
    bl setup
    stgp x2, x1, [x2, #-16]!
    bl report
    bl setup
    ldgm x0, [x2]
    bl report
    bl setup
    stgm x0, [x2]
    bl report
    bl setup
    stzgm x0, [x2]
    bl report

    // PSCI SYSTEM_OFF terminates the virtual machine.
    movz w0, #0x8400, lsl #16
    add w0, w0, #8
    hvc #0
    b .

setup:
    mov x3, x21
    mov x4, #-1
    add x5, x21, #2048
1:  stp x4, x4, [x3], #16
    cmp x3, x5
    b.lo 1b
    add x24, x21, #0x470
    mov sp, x24
    mov x2, x24
    mov x0, #0x11
    mov x1, #0x22
    ret

report:
    mov x25, x30
    ldr w0, [x25, #-8]       // word immediately before BL report
    bl send
    mov x0, x24
    bl send
    mov x0, x2
    bl send
    mov x0, sp
    bl send
    // Record the beginning, end and length of the bytes changed
    // from 0xff. All pair operands are free of 0xff bytes.
    mov x3, x21
    mov x4, #0
    mov x6, #0
    mov x7, #0
2:  ldrb w8, [x3], #1
    cmp w8, #255
    b.eq 3f
    cmp x4, #0
    csel x6, x3, x6, eq
    mov x7, x3
    add x4, x4, #1
3:  cmp x3, x5
    b.lo 2b
    mov x0, x4
    bl send
    mov x0, x6
    bl send
    mov x0, x7
    bl send
    ret x25

send:
    mov x9, #8
4:  strb w0, [x20]
    lsr x0, x0, #8
    subs x9, x9, #1
    b.ne 4b
    ret
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        elf = Path(tmp) / "probe.elf"
        subprocess.run(["llvm-mc", "-triple=aarch64", "-mattr=+mte", "-filetype=obj",
                        "-o", obj], input=GUEST, text=True, check=True)
        subprocess.run([shutil.which("ld.lld") or "ld.lld", "-Ttext=0x40080000",
                        "-e", "_start", "-o", elf, obj], check=True)
        data = subprocess.check_output([
            "qemu-system-aarch64", "-machine", "virt,mte=on", "-cpu", "max", "-accel", "tcg",
            "-m", "32M", "-nodefaults", "-display", "none", "-monitor", "none", "-serial",
            "stdio", "-nic", "none", "-kernel", elf], timeout=15)
    gmid, dczid = struct.unpack_from("<QQ", data)
    assert 2 <= gmid <= 6 and 2 <= dczid <= 9
    print(gmid, dczid)
    assert len(data) == 16 + 19 * 56
    for word, base, x2, sp, count, first, end in struct.iter_unpack("<7Q", data[16:]):
        if count:
            assert end - first + 1 == count
        else:
            assert first == end == 0
        print(word, base, x2, sp, count, first - 1 if count else 0)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run reference checks with assertions enabled")
    main()
