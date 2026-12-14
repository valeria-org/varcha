"""Build a Varcha stages corpus from development source (Windows x64).

Only reads compiler output as data. Both inputs use LLVM-C disassembly for
instruction lengths, with each code section bounded independently. No object
is linked, loaded or executed. The baseline and candidate must use the same
saved corpus directory.
"""
import argparse
import csv
import ctypes as C
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile


def require(ok, why):
    if not ok:
        raise ValueError(why)


def coff(obj):
    """Section numbers, names and external symbol names in ordinary AMD64 COFF."""
    m, n, _, symbols, count, optional, _ = struct.unpack_from("<HHIIIHH", obj)
    require((m, optional) == (0x8664, 0), "need an AMD64 COFF object")
    strings = symbols + 18 * count
    require(20 + 40*n <= len(obj) and strings <= len(obj), "invalid COFF counts")

    def cstring(offset):
        start = strings + offset
        return obj[start:obj.index(b"\0", start)].decode("ascii")

    functions = {}
    i = 0
    while i < count:
        name, pos, number, kind, _, aux = struct.unpack_from("<8sIhHBB", obj, symbols + i*18)
        if kind == 32 and number > 0 and not pos:
            if name[:4] == b"\0"*4:
                name = cstring(int.from_bytes(name[4:], "little"))
            else:
                name = name.rstrip(b"\0").decode("ascii")
            functions[number] = name
        i += 1 + aux
    for i in range(n):
        name, size, at, flags = struct.unpack_from("<8s8xII12xI", obj, 20 + i*40)
        if not size or not flags & 0x20000020:
            continue
        name = name.rstrip(b"\0").decode("ascii")
        if name.startswith("/"):
            name = cstring(int(name[1:]))
        require((name == ".text" or name.startswith(".text$")) and at and at + size <= len(obj),
                f"unexpected code section {i+1}: {name}")
        yield functions.get(i+1, ""), obj[at:at+size]


def read_sections(obj: bytes) -> list[bytes]:
    return [data for _, data in coff(obj)]


def llvm_widths(dll: Path, sections: list[bytes]) -> bytes:
    """LLVM-C provides the independent length sequence for each slice."""
    llvm = C.CDLL(str(dll.resolve(strict=True)))
    for suffix in ("TargetInfo", "Target", "TargetMC", "AsmPrinter", "Disassembler"):
        getattr(llvm, "LLVMInitializeX86" + suffix)()
    ptr = C.c_void_p
    llvm.LLVMCreateDisasm.argtypes = [C.c_char_p, ptr, C.c_int, ptr, ptr]
    llvm.LLVMCreateDisasm.restype = ptr
    llvm.LLVMDisasmInstruction.argtypes = [ptr, ptr, C.c_uint64, C.c_uint64, ptr, C.c_size_t]
    llvm.LLVMDisasmInstruction.restype = C.c_size_t
    llvm.LLVMDisasmDispose.argtypes = [ptr]
    llvm.LLVMDisasmDispose.restype = None
    dc = llvm.LLVMCreateDisasm(b"x86_64-pc-windows-msvc", None, 0, None, None)
    require(dc, "LLVMCreateDisasm failed")
    out = C.create_string_buffer(768)
    widths = bytearray()
    try:
        for i, data in enumerate(sections):
            source = C.create_string_buffer(data)
            at = 0
            while at < len(data):
                width = llvm.LLVMDisasmInstruction(dc, C.byref(source, at), len(data)-at,
                                                    at, out, len(out))
                require(1 <= width <= min(15, len(data)-at), f"LLVM length at {i}+{at}")
                # LLVM 21 emits a standalone LOCK token. Rejoin it to the
                # instruction it modifies, never across a section boundary.
                if width == 1 and data[at] == 0xf0:
                    at += 1
                    require(at < len(data) and data[at] != 0xf0, f"unpaired LOCK at {i}+{at-1}")
                    width = llvm.LLVMDisasmInstruction(dc, C.byref(source, at), len(data)-at,
                                                        at, out, len(out))
                    require(1 <= width <= min(14, len(data)-at), f"LOCK length at {i}+{at}")
                    widths.append(1 + width)
                else:
                    widths.append(width)
                at += width
    finally:
        llvm.LLVMDisasmDispose(dc)
    require(widths, "no instructions")
    return bytes(widths)


def report(obj, out, stem):
    asm = obj.with_suffix(".s").read_text(encoding="utf-8")
    data = obj.read_bytes()
    parts = list(coff(data))
    write_resources(asm, parts, out / f"{stem}.csv")
    rdata = 0
    for i in range(struct.unpack_from("<H", data, 2)[0]):
        name, size = struct.unpack_from("<8s8xI", data, 20 + i*40)
        if name.startswith(b".rdata"):
            rdata += size
    print(stem, "code", sum(len(data) for _, data in parts), "read-only data", rdata)
    return [data for _, data in parts]


def probe(work, out, compact):
    """Compile probes against a fresh run.py before/after build."""
    libs = list((work / "target/release").rglob("*.rlib"))
    lib, = [p for p in libs if p.name.startswith("libvarcha-")]
    includes = [f"-L{p}" for p in sorted({p.parent for p in libs})]
    cfg = ["--cfg", 'feature="compact"'] if compact else []
    subprocess.run(["rustc", "--crate-type=lib", "-Copt-level=3", "-Ccodegen-units=1",
                    "--emit=asm,obj", "--edition=2024", *includes, *cfg, "--extern", f"varcha={lib}",
                    Path(__file__).with_name("probe.rs").resolve()], cwd=out, check=True)
    report(out / "probe.o", out, "probe-resources")


def build(root, out):
    """Return all code sections and static resource use from the same build."""
    with tempfile.TemporaryDirectory(dir=out) as backend:
        subprocess.run(["cargo", "rustc", "--release", "--frozen", "--target-dir", backend,
                        "-p", "varcha-x86", "--all-features", "--",
                        "--emit=asm,obj,llvm-ir", "-Ccodegen-units=1"], cwd=root, check=True)
        obj, = Path(backend).rglob("varcha_x86-*.o")
        return report(obj, out, "resources")


def write_resources(asm, parts, path):
    """Static size and local ABI frame from compiler assembly and COFF."""
    names = {name: len(data) for name, data in parts}
    require(len(names) == len(parts) and "" not in names, "expected one function per section")
    frames = {}
    for match in re.finditer(r"^\.seh_proc\s+(\S+)(.*?)(?:^\s*\.seh_endproc)", asm, re.M | re.S):
        name, body = match.groups()
        if name in names:
            frames[name] = (
                sum(map(int, re.findall(r"\.seh_stackalloc (\d+)", body))),
                8 * body.count(".seh_pushreg "),
                len(re.findall(r"^\s*call\w*\s", body, re.M)),
                len(re.findall(r"^\s*j\w+\s", body, re.M)),
            )
    require(frames, "expected x64 MSVC unwind directives")
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["symbol", "code_bytes", "stackalloc", "push_bytes", "call_sites", "jump_sites"])
        for name, n in names.items():
            writer.writerow([name, n, *frames.get(name, ("",)*4)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--llvm", type=Path, help="LLVM-C.dll from LLVM 21.1.0")
    parser.add_argument("--resources-only", action="store_true")
    parser.add_argument("--probe", type=Path, help="directory built by run.py, before or after")
    parser.add_argument("--compact", action="store_true", help="probe the compact interface too")
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    if args.probe:
        probe(args.probe.resolve(strict=True), out, args.compact)
    parts = build(root, out)
    print(f"Backend {len(parts)} code sections, {sum(map(len,parts))} bytes")
    if args.resources_only:
        return
    require(args.llvm is not None, "pass --llvm or --resources-only")
    subprocess.run([sys.executable, root/"benchmarks/mixed/build.py"], cwd=root, check=True)
    mixed = (root/"target/benchmarks/x86-mixed.bin").read_bytes()
    with (out/"corpus.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["stream", "parts", "bytes", "instructions", "sha256", "widths_sha256",
                         "rustc", "llvm_sha256"])
        version = subprocess.check_output(["rustc", "-V"], text=True).strip()
        library = sha256(args.llvm.read_bytes()).hexdigest()
        for name, sections in (("mixed", [mixed]), ("backend", parts)):
            data = b"".join(sections)
            widths = llvm_widths(args.llvm, sections)
            require(sum(widths) == len(data), "unconsumed bytes")
            if name == "mixed":
                require(len(widths) == 282, "unexpected mixed instruction count")
            (out/f"{name}.bin").write_bytes(data)
            (out/f"{name}.widths").write_bytes(widths)
            writer.writerow([name, len(sections), len(data), len(widths),
                             sha256(data).hexdigest(), sha256(widths).hexdigest(), version, library])
            print(name, len(widths), "instructions", sha256(data).hexdigest())


if __name__ == "__main__":
    main()
