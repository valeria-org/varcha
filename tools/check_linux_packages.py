"""Exercise package target and integrity checks against local Linux artifacts."""
import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_package_docs as docs
import package_linux as linux


def reject(reason, call):
    try:
        call()
    except ValueError as exc:
        if reason in str(exc):
            return
        raise
    raise AssertionError(f"expected rejection for {reason}")


def check_cmake(base, prefix, other):
    # No compiler or execution of the foreign library is required.
    (base / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.20)
project(check_host NONE)
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR {other.arch})
find_package(Varcha CONFIG QUIET NO_DEFAULT_PATH)
if(Varcha_FOUND OR TARGET Varcha::varcha OR TARGET Varcha::static
   OR NOT Varcha_NOT_FOUND_MESSAGE MATCHES "requires Linux")
  message(FATAL_ERROR "Varcha failed to reject the wrong host")
endif()
""", encoding="ascii")
    subprocess.run(["cmake", "-S", base, "-B", base / "build", "-G", "Ninja",
                    f"-DVarcha_DIR={prefix / 'lib/cmake/Varcha'}"], check=True)


def check(cfg, source, base):
    other, = (cpu for cpu in linux.TARGETS.values() if cpu != cfg)
    prefix = linux.inspect(cfg, source, base)
    check_cmake(base, prefix, other)
    lib = (prefix / "lib/libvarcha.a").read_bytes()
    # Append a foreign relocatable object. A linker might never select it.
    obj = bytearray((prefix / "lib/libvarcha.so").read_bytes()[:64])
    struct.pack_into("<HH", obj, 16, 1, other.machine)
    header = b"foreign.o/".ljust(48) + b"64".ljust(10) + b"\x60\n"
    reject("wrong ELF target", lambda: linux.static_archive(cfg, lib + header + obj))
    reject("empty static archive", lambda: linux.static_archive(cfg, lib[:8]))
    reject("truncated", lambda: linux.static_archive(cfg, lib[:-1]))

    for file in (cfg.archive, cfg.wheel):
        shutil.copyfile(source / file, base / file)
    (base / "SHA256SUMS").write_bytes(b"bad")
    reject("does not match", lambda: linux.inspect(cfg, base, base))

    meta = f"varcha-{linux.VERSION}.dist-info"
    cases = (
        (cfg.archive, "examples/parity.psv", lambda _: None, "unexpected SDK contents"),
        (cfg.archive, "examples/profile-bits.csv", lambda _: None, "unexpected SDK contents"),
        (cfg.archive, "lib/libvarcha.so",
         lambda b: b[:18] + struct.pack("<H", other.machine) + b[20:], "wrong ELF target"),
        (cfg.archive, "lib/libvarcha.so",
         lambda b: b.replace(b"\0libc.so.6\0", b"\0libq.so.6\0"), "unexpected dynamic dependency"),
        (cfg.archive, "lib/libvarcha.a", lambda b: b[3:], "invalid static archive"),
        (cfg.archive, linux.EVIDENCE[0], lambda b: b + b"x", "stale flag evidence"),
        (cfg.wheel, "varcha/libvarcha.so", lambda b: b + b"x", "different libraries"),
        (cfg.wheel, "varcha/_abi.py", lambda b: b + b"x", "invalid RECORD"),
        (cfg.wheel, f"{meta}/WHEEL", lambda b: b.replace(cfg.tag.encode(), other.tag.encode()),
         "wrong wheel tag"),
        (cfg.wheel, f"{meta}/METADATA", lambda b: b + b"Requires-Dist: x", "unexpected Python dependency"),
    )
    for file, path, change, reason in cases:
        key = f"{cfg.sdk}/{path}" if file == cfg.archive else path
        with zipfile.ZipFile(source / file) as original, zipfile.ZipFile(base / file, "w") as copy:
            for name in original.namelist():
                data = original.read(name)
                if name == key:
                    data = change(data)
                if data is not None:
                    copy.writestr(name, data)
        # Recompute the outer hash so each test exercises the intended check.
        (base / "SHA256SUMS").write_bytes(linux.checksums(cfg, base).encode())
        reject(reason, lambda: linux.inspect(cfg, base, base))
        shutil.copyfile(source / file, base / file)
    # The build-host comparison must detect coherent but stale SDK sources.
    docs.check_bindings(source / cfg.archive, source / cfg.wheel)
    bindings = ((cfg.archive, f"{cfg.sdk}/include/varcha.h"),
                (cfg.archive, f"{cfg.sdk}/include/varcha.hpp"),
                (cfg.archive, f"{cfg.sdk}/examples/profile-bits.csv"),
                (cfg.wheel, "varcha/_abi.py"))
    for file, key in bindings:
        with zipfile.ZipFile(source / file) as original, zipfile.ZipFile(base / file, "w") as copy:
            for name in original.namelist():
                if "/include/" in name or name.endswith((".py", "/py.typed", "/profile-bits.csv")):
                    copy.writestr(name, original.read(name) + (b"x" if name == key else b""))
        reject(f"stale binding {key}", lambda: docs.check_bindings(base / cfg.archive, base / cfg.wheel))
        shutil.copyfile(source / file, base / file)
    # Resolve relative links inside each archive. The full source checkout
    # contains the test file below, but an installed guide cannot link to it.
    for file in (cfg.archive, cfg.wheel):
        docs.check(source / file)
        with zipfile.ZipFile(source / file) as original, zipfile.ZipFile(base / file, "w") as copy:
            for name in original.namelist():
                if name.endswith(".md"):
                    data = original.read(name)
                    if name.endswith("/backends/x86/FLAGS.md"):
                        data += b"\n[Missing test](tests/liblisa.py)\n"
                    copy.writestr(name, data)
                else:
                    copy.writestr(name, b"")
        reject("FLAGS.md -> tests/liblisa.py", lambda: docs.check(base / file))
    print(f"{cfg.arch} package passed, including {7 + len(cases) + len(bindings)} negative controls")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=linux.TARGETS, help="check one SDK (default both)")
    parser.add_argument("--dist", type=Path, default=linux.ROOT / "dist")
    args = parser.parse_args()
    for arch, cfg in linux.TARGETS.items():
        if args.arch is None or arch == args.arch:
            with tempfile.TemporaryDirectory(prefix="varcha-sdk-check-") as directory:
                check(cfg, args.dist / cfg.folder, Path(directory))


if __name__ == "__main__":
    main()
