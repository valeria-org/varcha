from pathlib import Path
import sys

p = Path(sys.argv[1])
raw = p.read_bytes()
assert raw.count(b"\r\n") == raw.count(b"\n")
text = raw.decode("utf-8").replace("\r\n", "\n")

def sub(old, new):
    global text
    assert text.count(old) == 1, old
    text = text.replace(old, new)

sub('''"""Build the GNU/Linux x86_64 or AArch64 SDK and wheel. Use --check on Linux after a cross build."""''',
    '''"""Build the GNU/Linux x86_64 or AArch64 SDK and wheel. Use --check on Linux after a cross build."""''')

sub('''@dataclass(frozen=True)
class LinuxTarget:
    arch: str
    label: str
    machine: int
    folder: str
''', '''@dataclass(frozen=True)
class LinuxTarget:
    arch: str
    label: str
    machine: int
    folder: str
    loader: str
''')

sub('''TARGETS = {
    "x86_64": LinuxTarget("x86_64", "x64", 62, "linux"),
    "aarch64": LinuxTarget("aarch64", "arm64", 183, "linux-arm64"),
}
''', '''TARGETS = {
    "x86_64": LinuxTarget("x86_64", "x64", 62, "linux", "ld-linux-x86-64.so.2"),
    "aarch64": LinuxTarget("aarch64", "arm64", 183, "linux-arm64", "ld-linux-aarch64.so.1"),
}
# glibc and the GCC unwinder. CMake lists the same libraries for the static archive.
RUNTIME = {"libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1", "libutil.so.1",
           "libgcc_s.so.1"}
''')

sub('''def static_archive(cfg, data):''', '''def dynamic(cfg, data):
    """Return the libraries and the newest glibc version that the loader requires."""
    shoff, = struct.unpack_from("<Q", data, 40)
    size, count = struct.unpack_from("<HH", data, 58)
    sections = [struct.unpack_from("<IIQQQQII", data, shoff + i * size) for i in range(count)]

    def string(link, offset):
        start = sections[link][4] + offset
        return data[start:data.index(b"\\0", start)].decode("ascii")

    needed, glibc = [], ()
    for _, kind, _, _, offset, length, link, _ in sections:
        if kind == 6:  # SHT_DYNAMIC
            needed += [string(link, value) for tag, value in
                       struct.iter_unpack("<qQ", data[offset:offset + length]) if tag == 1]
        elif kind == 0x6FFFFFFE:  # SHT_GNU_verneed
            entry = offset
            while True:
                _, versions, _, aux, following = struct.unpack_from("<HHIII", data, entry)
                for _ in range(versions):
                    _, flags, _, name, step = struct.unpack_from("<IHHII", data, entry + aux)
                    version = string(link, name)
                    # A version used only by weak references does not prevent loading.
                    if version.startswith("GLIBC_2.") and not flags & 2:
                        glibc = max(glibc, tuple(int(part) for part in version[6:].split(".")))
                    aux += step
                if not following:
                    break
                entry += following
    unexpected = sorted(set(needed) - RUNTIME - {cfg.loader})
    require(not unexpected and "libc.so.6" in needed,
            f"unexpected dynamic dependency {', '.join(unexpected) or 'set without libc.so.6'}")
    return needed, ".".join(map(str, glibc))


def static_archive(cfg, data):''')

sub('''    lib = (prefix / "lib/libvarcha.so").read_bytes()
    elf(cfg, lib, (3,), "libvarcha.so")
    static_archive(cfg, (prefix / "lib/libvarcha.a").read_bytes())
''', '''    lib = (prefix / "lib/libvarcha.so").read_bytes()
    elf(cfg, lib, (3,), "libvarcha.so")
    dynamic(cfg, lib)
    static_archive(cfg, (prefix / "lib/libvarcha.a").read_bytes())
''')

sub('''def build(cfg, base, run):''', '''def gnu_tools(cfg, base, env):
    """Use ARCH-linux-gnu-gcc and g++. Run the clients under qemu-ARCH when installed."""
    gcc, gxx = (shutil.which(f"{cfg.arch}-linux-gnu-{name}") for name in ("gcc", "g++"))
    require(gcc and gxx, f"--cross-gnu requires {cfg.arch}-linux-gnu-gcc and {cfg.arch}-linux-gnu-g++")
    env.setdefault(f"CARGO_TARGET_{cfg.triple.upper().replace('-', '_')}_LINKER", gcc)
    emulator = []
    if cfg.arch != platform.machine():
        qemu = shutil.which(f"qemu-{cfg.arch}")
        # Debian and Ubuntu install the target loader and libraries here.
        root = Path(env.get("QEMU_LD_PREFIX") or f"/usr/{cfg.arch}-linux-gnu")
        if qemu and (root / "lib" / cfg.loader).is_file():
            emulator = [qemu, "-L", root]
    toolchain = base / "linux.cmake"
    run = " ".join(f'"{Path(part).as_posix()}"' for part in emulator)
    toolchain.write_text(f"""
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR {cfg.arch})
set(CMAKE_C_COMPILER "{gcc}")
set(CMAKE_CXX_COMPILER "{gxx}")
{f"set(CMAKE_CROSSCOMPILING_EMULATOR {run})" if emulator else ""}
""", encoding="utf-8")
    return [f"-DCMAKE_TOOLCHAIN_FILE={toolchain}"], emulator or cfg.arch == platform.machine()


def build(cfg, base, run):''')

sub('''def clients(cfg, prefix, base, run, toolchain):
    build = base / "clients"
    run("cmake", "-S", prefix / "examples", "-B", build, "-G", "Ninja",
        f"-DVarcha_DIR={prefix / 'lib/cmake/Varcha'}", *toolchain, cwd=base)
    run("cmake", "--build", build, cwd=base)
    for client in ("c_client", "cpp_client"):
        elf(cfg, (build / client).read_bytes(), (2, 3), client)
    if not toolchain:
        run("ctest", "--test-dir", build, "--output-on-failure", cwd=base)
''', '''def clients(cfg, prefix, base, run, toolchain, execute):
    build = base / "clients"
    run("cmake", "-S", prefix / "examples", "-B", build, "-G", "Ninja",
        f"-DVarcha_DIR={prefix / 'lib/cmake/Varcha'}", *toolchain, cwd=base)
    run("cmake", "--build", build, cwd=base)
    for client in ("c_client", "cpp_client"):
        elf(cfg, (build / client).read_bytes(), (2, 3), client)
    if execute:
        # A cross toolchain file supplies CMAKE_CROSSCOMPILING_EMULATOR.
        run("ctest", "--test-dir", build, "--output-on-failure", cwd=base)
''')

sub('''    mode = parser.add_mutually_exclusive_group()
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
''', '''    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--zig", type=Path, help="cross-link with this Zig executable, then check on Linux separately")
    mode.add_argument("--cross-gnu", action="store_true",
                      help="cross-build on GNU/Linux with ARCH-linux-gnu-gcc and g++ and run the C and C++17"
                           " clients under qemu-ARCH. ARCH defaults to the other supported CPU.")
    mode.add_argument("--check", type=Path, help="test an existing SDK and wheel directory on Linux without Cargo")
    args = parser.parse_args()
    host = platform.machine()
    if args.arch or args.zig:
        arch = args.arch or "x86_64"
    else:
        arch = {"x86_64": "aarch64", "aarch64": "x86_64"}.get(host) if args.cross_gnu else host
    if arch not in TARGETS:
        parser.error("run on GNU/Linux x86_64 or aarch64, or select --arch with --cross-gnu or --zig")
    cfg = TARGETS[arch]
    if args.cross_gnu:
        require(sys.platform == "linux" and os.confstr("CS_GNU_LIBC_VERSION"), "--cross-gnu runs on GNU/Linux")
    elif not args.zig:
        require(sys.platform == "linux" and host == cfg.arch and
                sysconfig.get_platform() == f"linux-{cfg.arch}" and os.confstr("CS_GNU_LIBC_VERSION"),
                f"run on GNU/Linux {cfg.arch} or supply --cross-gnu or --zig for cross builds")
    env = os.environ.copy()
    for key in ("VARCHA_LIBRARY", "PYTHONPATH", "PYTHONHOME", "CARGO_TARGET_DIR",
                "LD_LIBRARY_PATH", "CMAKE_PREFIX_PATH", "Varcha_DIR"):
        env.pop(key, None)
    # Keep rustflags from Cargo configuration files, such as a local linker or
    # target CPU, out of release libraries. RUSTFLAGS still applies when set.
    env.setdefault("RUSTFLAGS", "")
''')

sub('''        base = Path(tmp)
        toolchain = cross_tools(cfg, args.zig.resolve(strict=True), base, env) if args.zig else []
''', '''        base = Path(tmp)
        toolchain, execute = [], True
        if args.zig:
            toolchain, execute = cross_tools(cfg, args.zig.resolve(strict=True), base, env), False
        elif args.cross_gnu:
            toolchain, execute = gnu_tools(cfg, base, env)
''')

sub('''        prefix = inspect(cfg, source, base)
        clients(cfg, prefix, base, run, toolchain)
        if not toolchain:
            python_consumer(cfg, source, base, prefix, run)
''', '''        prefix = inspect(cfg, source, base)
        needed, glibc = dynamic(cfg, (prefix / "lib/libvarcha.so").read_bytes())
        print(f"libvarcha.so for {cfg.arch} needs {', '.join(needed)}, glibc {glibc} or newer", flush=True)
        clients(cfg, prefix, base, run, toolchain, execute)
        if not toolchain:
            python_consumer(cfg, source, base, prefix, run)
''')

sub('''        if toolchain:
            print("Cross-link checks passed. Run python3 tools/package_linux.py"
                  f" --check dist/{cfg.folder} on GNU/Linux {cfg.arch}.")
        else:
            print("Linux SDK and installed wheel tests passed.")
''', '''        if toolchain:
            print("Cross-built C and C++17 clients passed." if execute else "Cross-link checks passed.",
                  f"Test the wheel with python3 tools/package_linux.py --check dist/{cfg.folder}"
                  f" on GNU/Linux {cfg.arch}.")
        else:
            print("Linux SDK and installed wheel tests passed.")
''')

p.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
