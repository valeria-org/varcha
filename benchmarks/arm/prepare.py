"""Create frozen A64 compiler streams without running any compiled input."""
from argparse import ArgumentParser
import ctypes as C
from hashlib import sha256
from pathlib import Path
import struct
from subprocess import run
from tempfile import TemporaryDirectory


def sections(obj):
    if obj[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", obj, 18)[0] != 183:
        raise ValueError("expected little-endian ELF64 AArch64")
    start, = struct.unpack_from("<Q", obj, 40)
    stride, n = struct.unpack_from("<HH", obj, 58)
    if not n or stride != 64 or start + n * stride > len(obj):
        raise ValueError("invalid section table")
    for row in range(n):
        kind, flags, offset, length = struct.unpack_from("<I Q 8x Q Q", obj, start + row * stride + 4)
        if not (flags & 4 and length):
            continue
        if kind != 1 or length % 4 or offset + length > len(obj):
            raise ValueError(f"unexpected executable section {row}")
        yield obj[offset:offset+length]


def disassemble(dll, code):
    """Check all words using LLVM's AArch64 MC reader. Never load an object."""
    lib = C.CDLL(str(dll.resolve(strict=True)))
    for suffix in ("TargetInfo", "Target", "TargetMC", "AsmPrinter", "Disassembler"):
        getattr(lib, "LLVMInitializeAArch64" + suffix)()
    ptr = C.c_void_p
    lib.LLVMCreateDisasm.argtypes = [C.c_char_p, ptr, C.c_int, ptr, ptr]
    lib.LLVMCreateDisasm.restype = ptr
    lib.LLVMDisasmInstruction.argtypes = [ptr, ptr, C.c_uint64, C.c_uint64, ptr, C.c_size_t]
    lib.LLVMDisasmInstruction.restype = C.c_size_t
    lib.LLVMDisasmDispose.argtypes = [ptr]
    lib.LLVMDisasmDispose.restype = None
    dc = lib.LLVMCreateDisasm(b"aarch64-unknown-none", None, 0, None, None)
    if not dc:
        raise ValueError("LLVMCreateDisasm failed")
    source = C.create_string_buffer(code)
    text = C.create_string_buffer(768)
    names = []
    try:
        for at in range(0, len(code), 4):
            n = lib.LLVMDisasmInstruction(dc, C.byref(source, at), 4, at, text, len(text))
            if n != 4:
                raise ValueError(f"LLVM MC rejected word at {at:#x} {code[at:at+4].hex()}")
            names.append(text.value.split()[0].decode("ascii"))
    finally:
        lib.LLVMDisasmDispose(dc)
    return names


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--llvm", type=Path, required=True, help="LLVM C API shared library")
    parser.add_argument("--clang", type=Path, help="optionally include the Advanced SIMD C workload")
    args = parser.parse_args()
    base = args.baseline.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=True)
    run(["rustc", "-V"], check=True)
    with TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rustc = ["rustc", "--edition=2024", "-O", "-C", "codegen-units=1", "-C", "panic=abort",
                 "--crate-type=rlib", "--target", "aarch64-unknown-none"]
        core = tmp / "libvarcha_core.rlib"
        run([*rustc, "--crate-name", "varcha_core", base/"crates/core/src/lib.rs",
             "--cfg", 'feature="format"', "-o", core], check=True)
        extra = ["--extern", f"varcha_core={core}"]
        for feature in ["format", "encode", "asm", "relocate", "info"]:
            extra.extend(["--cfg", f'feature="{feature}"'])

        def record(name, obj):
            parts = list(sections(obj.read_bytes()))
            code = b"".join(parts)
            if not code:
                raise ValueError(f"{name} has no executable words")
            words = disassemble(args.llvm, code)
            (args.output/f"{name}.bin").write_bytes(code)
            (args.output/f"{name}.names").write_bytes(("\n".join(words) + "\n").encode())
            print(f"{name} {len(parts)} sections, {len(code)} bytes, {len(words)} LLVM words, "
                  f"{len(set(words))} spellings, SHA-256 {sha256(code).hexdigest()}")

        for name, source, flags in [
            ("backend", base/"backends/arm/src/lib.rs", extra),
            ("mixed", base/"benchmarks/mixed/workload.rs", []),
        ]:
            obj = tmp / f"{name}.o"
            run([*rustc, "--crate-name", name, source, *flags, "--emit=obj", "-o", obj], check=True)
            record(name, obj)
        if args.clang:
            source = Path(__file__).resolve().parents[1] / "comparison/vector.c"
            obj = tmp / "simd.o"
            run([args.clang, "--version"], check=True)
            run([args.clang, "--target=aarch64-none-elf", "-march=armv8-a+simd", "-O3",
                 "-ffreestanding", "-ffp-contract=fast", "-c", source, "-o", obj], check=True)
            record("simd", obj)


if __name__ == "__main__":
    main()
