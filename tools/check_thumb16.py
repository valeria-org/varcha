"""Static Thumb halfword comparison against LLVM MC 21.1.0 and DDI0553B.v.

Run with an installed varcha wheel and a matching LLVM-C library. No
instruction is executed. The optional report is for inspection only.
"""
import argparse
from collections import Counter
import csv
import ctypes as C
from dataclasses import replace
from pathlib import Path
import re
import shutil
import subprocess

import varcha as v

IP = 0x1000
TARGETS = {
    # available short instructions, available form keys, extra LLVM listings
    "thumbv8m.base": (58008, 81, 117),
    "thumbv8.1m.main": (58226, 82, 124),
    "thumbv8.1a": (58277, 84, 110),
}


def require(ok, *message):
    if not ok:
        raise ValueError(message)


def configure(path):
    lib = C.CDLL(str(path.resolve(strict=True)))
    lib.LLVMGetVersion.argtypes = [C.POINTER(C.c_uint)] * 3
    lib.LLVMGetVersion.restype = None
    version = [C.c_uint() for _ in range(3)]
    lib.LLVMGetVersion(*version)
    require((version[0].value, version[1].value) == (21, 1), "need LLVM-C 21.1.x")
    for step in ("TargetInfo", "Target", "TargetMC", "Disassembler", "AsmPrinter"):
        f = getattr(lib, "LLVMInitializeARM" + step)
        f.argtypes = []
        f.restype = None
        f()
    lib.LLVMCreateDisasmCPUFeatures.argtypes = [
        C.c_char_p, C.c_char_p, C.c_char_p, C.c_void_p, C.c_int, C.c_void_p, C.c_void_p,
    ]
    lib.LLVMCreateDisasmCPUFeatures.restype = C.c_void_p
    lib.LLVMDisasmInstruction.argtypes = [
        C.c_void_p, C.c_char_p, C.c_uint64, C.c_uint64, C.c_char_p, C.c_size_t,
    ]
    lib.LLVMDisasmInstruction.restype = C.c_size_t
    lib.LLVMDisasmDispose.argtypes = [C.c_void_p]
    lib.LLVMDisasmDispose.restype = None
    return lib


def constraint(word, arch):
    """Assignments LLVM displays despite architectural operand constraints."""
    m = arch != "thumbv8.1a"
    if word == 0x44ff:
        return "add-pc-pc"
    if word >> 8 == 0x45:
        if not word & 0xc0:
            return "cmp-both-low"
        if word & 0x87 == 0x87 or word & 0x78 == 0x78:
            return "cmp-pc"
    if word >> 8 == 0x47:
        reg = (word >> 3) & 15
        if reg == 15 and (m or word & 128) or m and reg == 13:
            return "exchange-register"
    if word & 0xffe0 == 0xb660:
        mask = word & 15
        if not mask or m and mask >= 4 or arch == "thumbv8m.base" and mask != 2:
            return "cps-mask"
    if 0xbfe0 < word < 0xbff0 and (word & 15).bit_count() != 1:
        return "it-al-else"
    return None


def normalize(i):
    """MC uses byte offsets from PC. Literal address operands also show PC."""
    text = i.format()
    if i.code == 0x4800:
        return re.sub(r"0x[0-9a-f]+", lambda m: f"[pc, #{int(m[0], 16) - IP - 4}]", text)
    if any(arg.kind == v.Kind.TARGET for arg in i.operands):
        return re.sub(r"0x[0-9a-f]+", lambda m: f"#{int(m[0], 16) - IP - 4}", text)
    return text


def assemble(executable, arch, features, records):
    source = "".join(text + "\n" for _, text in records)
    for big in (False, True):
        triple = arch.replace("thumb", "thumbeb") if big else arch
        cmd = [executable, "-triple=" + triple, "-show-encoding"]
        if features:
            cmd.append("-mattr=" + features)
        result = subprocess.run(cmd, input=source, text=True, capture_output=True)
        require(not result.returncode, arch, result.stderr[:1000])
        # LLVM warns about the two deprecated A-profile SETEND spellings.
        warnings = [s for s in result.stderr.splitlines() if "warning:" in s]
        require(not result.stderr or arch == "thumbv8.1a" and len(warnings) == 2
                and all("deprecated" in s for s in warnings)
                and "setend le" in result.stderr and "setend be" in result.stderr,
                arch, result.stderr[:1000])
        encoded = re.findall(r"encoding: \[([^\]]+)\]", result.stdout)
        require(len(encoded) == len(records), triple, len(encoded), len(records))
        for (word, text), parsed in zip(records, encoded):
            actual = bytes(int(b, 16) for b in parsed.split(","))
            require(actual == word.to_bytes(2, "big" if big else "little"),
                    triple, hex(word), text, actual.hex())


def compare(lib, mc, arch, report):
    features = "" if arch == "thumbv8.1a" else "+8msecext"
    p = v.Profile.named(v.Target.ARM, "t32" if not features else "t32-m")
    if features:
        ext = v.profile_extensions_1(v.Target.ARM)
        selector = "m-baseline" if arch == "thumbv8m.base" else "v8.1m"
        p = replace(p, extensions_1=ext[selector] | ext["m-security"])
    context = lib.LLVMCreateDisasmCPUFeatures(
        (arch + "-none-eabi").encode(), b"", features.encode(), None, 0, None, None)
    require(context, "LLVM lacks target", arch)
    buf = C.create_string_buffer(256)

    def decode(raw):
        n = lib.LLVMDisasmInstruction(context, raw, len(raw), IP, buf, len(buf))
        require(n in (0, 2), arch, raw.hex(), n)
        return " ".join(buf.value.decode().split()) if n else None

    available = 0
    extras = Counter()
    codes = set()
    records = []
    try:
        for word in range(65536):
            raw = word.to_bytes(2, "little")
            llvm = decode(raw)
            reason = constraint(word, arch) if llvm else None
            expected = llvm if not reason else None
            if reason:
                extras[reason] += 1
            if word in (0xdef9, 0xdefe):
                # LLVM's __brkdiv0 and trap are UDF immediates.
                require(llvm == ("trap" if word == 0xdefe else "__brkdiv0"), arch, llvm)
                expected = f"udf #{word & 255}"
            try:
                i = v.decode(p, raw, ip=IP)
                got = normalize(i) if i.available else None
                status = "available" if i.available else "unavailable"
            except v.VarchaError as e:
                require(e.status in (v.Status.INVALID, v.Status.PROFILE, v.Status.UNSUPPORTED,
                                     v.Status.TRUNCATED), arch, hex(word), e)
                status, got = e.status.name.lower(), None
            require((status == "truncated") == (word >= 0xe800), arch, hex(word), status)
            require(got == expected, arch, hex(word), got, expected, llvm)
            if got:
                built = v.arm_thumb16_make(
                    p, i.code, *i.operands, origin=v.Cursor(IP),
                    condition=word >> 8 & 15 if i.code == 0xd000 else 14)
                require(i.encode() == raw and built.encode() == raw
                        and built.effects == i.effects and built.flow == i.flow
                        and built.format() == i.format(), arch, hex(word), got)
                available += 1
                codes.add(i.code)
                records.append((word, got))
            if word >> 8 == 0xbf and word & 15:
                # The MC context retains an IT mask. Drain it before the
                # next independent word. Padding is excluded from all counts.
                for _ in range(4):
                    pad = decode(b"\0\xbf")
                    if got:
                        require(pad, arch, hex(word), "IT padding")
                        records.append((0xbf00, pad))
            if report:
                report.writerow([arch, f"{word:04x}", status, llvm, got, reason])
    finally:
        lib.LLVMDisasmDispose(context)
    counts = (available, len(codes), sum(extras.values()))
    require(counts == TARGETS[arch], arch, counts, extras)
    require(codes == set(v.arm_thumb16_examples(p)), arch, "typed inventory")
    assemble(mc, arch, features, records)
    print(arch, "65536 prefixes, 6144 wide,", available, "short,", len(codes),
          "codes, both orders assembled. Extra LLVM listings", dict(extras))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-mc", type=Path, default=shutil.which("llvm-mc"))
    parser.add_argument("--llvm-lib", type=Path, help="defaults to LLVM-C.dll next to llvm-mc")
    parser.add_argument("--report", type=Path, help="optional tab-separated atlas")
    args = parser.parse_args()
    if not args.llvm_mc:
        parser.error("supply LLVM MC 21.1.0")
    mc = args.llvm_mc.resolve(strict=True)
    require("LLVM version 21.1.0" in subprocess.check_output([mc, "--version"], text=True),
            "need LLVM MC 21.1.0")
    lib = configure(args.llvm_lib or mc.with_name("LLVM-C.dll"))
    output = args.report.open("w", newline="", encoding="utf-8") if args.report else None
    try:
        writer = csv.writer(output, delimiter="\t") if output else None
        if writer:
            writer.writerow(["triple", "halfword", "status", "llvm", "normalized", "constraint"])
        for arch in TARGETS:
            compare(lib, mc, arch, writer)
    finally:
        if output:
            output.close()


if __name__ == "__main__":
    main()
