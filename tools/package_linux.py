"""Build the GNU/Linux x86_64 or AArch64 SDK and wheel. Use --check on Linux after a cross build."""
import argparse
from base64 import urlsafe_b64encode
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8-sig"))["workspace"]["package"]["version"]
EVIDENCE = ("coverage/x86-9600kf.md", "coverage/x86-9600kf.csv", "coverage/x86-ultra7-265.md",
            "coverage/x86-ultra7-265.csv", "backends/x86/FLAGS.md",
            "tools/check_flags.rs", "backends/x86/tests/observations.rs")
SDK_FILES = (*EVIDENCE, "README.md", "lib/libvarcha.so", "lib/libvarcha.a",
             "lib/cmake/Varcha/VarchaConfig.cmake", "include/varcha.h", "include/varcha.hpp",
             "examples/client.c", "examples/client.cpp", "examples/CMakeLists.txt",
             "examples/parity.h", "examples/parity.psv", "examples/profile-bits.csv")


@dataclass(frozen=True)
class LinuxTarget:
    arch: str
    label: str
    machine: int
    folder: str

    @property
    def triple(self):
        return f"{self.arch}-unknown-linux-gnu"

    @property
    def sdk(self):
        return f"varcha-{self.label}-linux-gnu"

    @property
    def archive(self):
        return f"varcha-{VERSION}-{self.label}-linux-gnu.zip"

    @property
    def wheel(self):
        return f"varcha-{VERSION}-py3-none-{self.tag}.whl"

    @property
    def tag(self):
        return f"linux_{self.arch}"


TARGETS = {
    "x86_64": LinuxTarget("x86_64", "x64", 62, "linux"),
    "aarch64": LinuxTarget("aarch64", "arm64", 183, "linux-arm64"),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def checksums(cfg, directory):
    return "".join(hashlib.sha256((directory / f).read_bytes()).hexdigest() + "  " + f + "\n"
                   for f in (cfg.archive, cfg.wheel))


def elf(cfg, data, kind, name):
    require(data[:6] == b"\x7fELF\x02\x01" and len(data) >= 64, f"{name} must be 64-bit little-endian ELF")
    obj, machine = struct.unpack_from("<HH", data, 16)
    require(machine == cfg.machine and obj in kind, f"wrong ELF target in {name}")


def static_archive(cfg, data):
    # Rust emits GNU ar. Inspect even members a small link test never pulls in.
    require(data.startswith(b"!<arch>\n"), "invalid static archive")
    offset = 8
    objects = 0
    while offset < len(data):
        header = data[offset:offset + 60]
        size = header[48:58].strip()
        require(len(header) == 60 and header[58:] == b"\x60\n" and size.isdigit(),
                "invalid static archive header")
        start = offset + 60
        end = start + int(size)
        require(end <= len(data) and (end % 2 == 0 or data[end:end + 1] == b"\n"),
                "truncated static archive member")
        if header[:16].strip() not in (b"/", b"//", b"/SYM64/"):
            elf(cfg, data[start:min(end, start + 64)], (1,), f"libvarcha.a member at {start}")
            objects += 1
        offset = end + end % 2
    require(objects > 0, "empty static archive")


def inspect(cfg, directory, base):
    require((directory / "SHA256SUMS").read_text(encoding="ascii") == checksums(cfg, directory),
            "SDK or wheel does not match SHA256SUMS")
    with zipfile.ZipFile(directory / cfg.archive) as sdk:
        require(sorted(sdk.namelist()) == sorted(f"{cfg.sdk}/{name}" for name in SDK_FILES),
                "unexpected SDK contents")
        sdk.extractall(base / "consumer")
    prefix = base / "consumer" / cfg.sdk
    lib = (prefix / "lib/libvarcha.so").read_bytes()
    elf(cfg, lib, (3,), "libvarcha.so")
    static_archive(cfg, (prefix / "lib/libvarcha.a").read_bytes())
    with zipfile.ZipFile(directory / cfg.wheel) as wheel:
        require(len(wheel.namelist()) == len(set(wheel.namelist())), "duplicate wheel file")
        require(wheel.read("varcha/libvarcha.so") == lib, "SDK and wheel contain different libraries")
        meta = f"varcha-{VERSION}.dist-info"
        require(b"Requires-Dist:" not in wheel.read(f"{meta}/METADATA"), "unexpected Python dependency")
        require(f"Tag: py3-none-{cfg.tag}" in wheel.read(f"{meta}/WHEEL").decode().splitlines(), "wrong wheel tag")
        entries = []
        record = f"{meta}/RECORD"
        for name in wheel.namelist():
            if name != record:
                data = wheel.read(name)
                digest = urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
                entries.append(f"{name},sha256={digest},{len(data)}")
        require(wheel.read(record).decode().splitlines() == [*entries, f"{record},,"], "invalid RECORD")
        for path in EVIDENCE:
            evidence = (prefix / path).read_bytes()
            # Source checkouts on the build and test hosts may use different line endings.
            require(evidence == wheel.read("varcha/" + path) and
                    evidence.replace(b"\r\n", b"\n") == (ROOT / path).read_bytes().replace(b"\r\n", b"\n"),
                    "stale flag evidence " + path)
    return prefix


def cross_tools(cfg, zig, base, env):
    # Keep the host wrapper path stable across repeated builds so Cargo
    # can reuse dependencies. Zig and its caches stay out of both packages.
    target = f"{cfg.arch}-linux-gnu.2.28"
    env.update(VARCHA_ZIG=str(zig), ZIG_GLOBAL_CACHE_DIR=str(ROOT / "target/zig-global"),
               ZIG_LOCAL_CACHE_DIR=str(base / "zig-local"))
    host = hashlib.sha256(f"{zig} {zig.stat().st_mtime_ns} {target}".encode()).hexdigest()[:16]
    wrappers = ROOT / "target/varcha-zig" / host
    wrappers.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        linker = wrappers / "linker.cmd"
        linker.write_text(f'@echo off\n"%VARCHA_ZIG%" cc -target {target} %*\n', encoding="ascii")
    else:
        linker = wrappers / "linker"
        linker.write_text(f'#!/bin/sh\nexec "$VARCHA_ZIG" cc -target {target} "$@"\n', encoding="ascii")
        linker.chmod(0o755)
    cargo_target = cfg.triple.upper().replace("-", "_")
    # Zig 0.14 cannot forward rustc's AArch64 Cortex-A53 linker fix.
    # Honor a target-specific GNU driver without changing CMake consumers.
    key = f"CARGO_TARGET_{cargo_target}_LINKER"
    if cfg.arch == "aarch64":
        require(env.get(key), f"set {key} to an AArch64 GNU-compatible linker driver (see cmake/LINUX.md)")
    env.setdefault(key, str(linker))
    toolchain = base / "linux.cmake"
    toolchain.write_text(f"""
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR {cfg.arch})
# Zig 0.14 does not accept CMake 3.27+ link dependency files. Avoid
# embedding the host installation path in cross-linked executables.
set(CMAKE_LINK_DEPENDS_USE_LINKER OFF)
set(CMAKE_SKIP_RPATH ON)
set(CMAKE_C_COMPILER "{zig.as_posix()}" cc -target {target})
set(CMAKE_CXX_COMPILER "{zig.as_posix()}" c++ -target {target})
""", encoding="utf-8")
    return [f"-DCMAKE_TOOLCHAIN_FILE={toolchain}"]


def build(cfg, base, run):
    run("cargo", "build", "--frozen", "--release", "-p", "varcha-c", "--target", cfg.triple,
        "--target-dir", ROOT / "target")
    artifacts = ROOT / "target" / cfg.triple / "release"
    prefix = base / cfg.sdk
    run("cmake", "-S", ROOT, "-B", base / "package", "-G", "Ninja", f"-DVARCHA_TARGET={cfg.triple}",
        f"-DVARCHA_ARTIFACTS={artifacts}", f"-DCMAKE_INSTALL_PREFIX={prefix}")
    run("cmake", "--install", base / "package")
    with zipfile.ZipFile(base / cfg.archive, "w", compression=zipfile.ZIP_DEFLATED) as sdk:
        for path in sorted(prefix.rglob("*")):
            if path.is_file():
                entry = zipfile.ZipInfo(path.relative_to(base).as_posix())
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                sdk.writestr(entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    lib = prefix / "lib/libvarcha.so"
    elf(cfg, lib.read_bytes(), (3,), lib.name)
    sys.path.insert(0, str(ROOT / "bindings/python"))
    try:
        from build_wheel import write_wheel
    finally:
        sys.path.pop(0)
    write_wheel(base, lib, lib.name, cfg.tag)
    (base / "SHA256SUMS").write_bytes(checksums(cfg, base).encode())
    # Detect accidental references to the original installation.
    prefix.rename(base / "original")


def clients(cfg, prefix, base, run, toolchain):
    build = base / "clients"
    run("cmake", "-S", prefix / "examples", "-B", build, "-G", "Ninja",
        f"-DVarcha_DIR={prefix / 'lib/cmake/Varcha'}", *toolchain, cwd=base)
    run("cmake", "--build", build, cwd=base)
    for client in ("c_client", "cpp_client"):
        elf(cfg, (build / client).read_bytes(), (2, 3), client)
    if not toolchain:
        run("ctest", "--test-dir", build, "--output-on-failure", cwd=base)


def python_consumer(cfg, directory, base, prefix, run):
    run(sys.executable, "-I", "-m", "venv", base / "venv", cwd=base)
    py = base / "venv/bin/python"
    run(py, "-I", "-m", "pip", "install", "--no-index", "--no-deps", directory / cfg.wheel, cwd=base)
    run(py, "-I", "-c", """import sys
from pathlib import Path
from varcha import _abi
expected = Path(_abi.__file__).resolve().parent / 'libvarcha.so'
if not expected.is_relative_to(Path(sys.prefix)) or _abi.library_path() != expected:
    raise RuntimeError('the wheel did not supply the installed library')
print('Installed ABI', _abi.lib().va_version())""", cwd=base)
    run(py, "-I", "-m", "unittest", "discover", "-s", ROOT / "bindings/python/tests", cwd=base)
    run(py, "-I", ROOT / "tools/check_native_abi.py", prefix / "include/varcha.h", cwd=base)
    run(py, "-I", ROOT / "tools/check_batches.py", cwd=base)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=TARGETS,
                        help="Linux host CPU for the SDK and wheel. Defaults to native or x86_64 with --zig.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--zig", type=Path, help="cross-link with this Zig executable, then check on Linux separately")
    mode.add_argument("--check", type=Path, help="test an existing SDK and wheel directory on Linux without Cargo")
    args = parser.parse_args()
    arch = args.arch or ("x86_64" if args.zig else platform.machine())
    if arch not in TARGETS:
        parser.error("run on GNU/Linux x86_64 or aarch64, or cross-link with --zig")
    cfg = TARGETS[arch]
    if not args.zig:
        require(sys.platform == "linux" and platform.machine() == cfg.arch and
                sysconfig.get_platform() == f"linux-{cfg.arch}" and os.confstr("CS_GNU_LIBC_VERSION"),
                f"run on GNU/Linux {cfg.arch} or supply --zig for cross-link checks")
    env = os.environ.copy()
    for key in ("VARCHA_LIBRARY", "PYTHONPATH", "PYTHONHOME", "CARGO_TARGET_DIR",
                "LD_LIBRARY_PATH", "CMAKE_PREFIX_PATH", "Varcha_DIR"):
        env.pop(key, None)

    def run(*cmd, cwd=ROOT):
        print("+", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=cwd)

    parent = None if args.check else ROOT / "target"
    if parent:
        parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="varcha-linux-", dir=parent) as tmp:
        base = Path(tmp)
        toolchain = cross_tools(cfg, args.zig.resolve(strict=True), base, env) if args.zig else []
        if not args.check:
            build(cfg, base, run)
            run(sys.executable, "-I", "-B", ROOT / "tools/check_package_docs.py",
                "--bindings", base / cfg.archive, base / cfg.wheel, cwd=base)
        source = args.check.resolve(strict=True) if args.check else base
        prefix = inspect(cfg, source, base)
        clients(cfg, prefix, base, run, toolchain)
        if not toolchain:
            python_consumer(cfg, source, base, prefix, run)
        if not args.check:
            dist = ROOT / "dist" / cfg.folder
            dist.mkdir(parents=True, exist_ok=True)
            for name in (cfg.archive, cfg.wheel, "SHA256SUMS"):
                shutil.copyfile(source / name, dist / name)
        print(checksums(cfg, source), end="")
        if toolchain:
            print("Cross-link checks passed. Run python3 tools/package_linux.py"
                  f" --check dist/{cfg.folder} on GNU/Linux {cfg.arch}.")
        else:
            print("Linux SDK and installed wheel tests passed.")


if __name__ == "__main__":
    main()
