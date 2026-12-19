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

sub('''def gnu_tools(cfg, base, env):
    """Use ARCH-linux-gnu-gcc and g++. Run the clients under qemu-ARCH when installed."""
    gcc, gxx = (shutil.which(f"{cfg.arch}-linux-gnu-{name}") for name in ("gcc", "g++"))
    require(gcc and gxx, f"--cross-gnu requires {cfg.arch}-linux-gnu-gcc and {cfg.arch}-linux-gnu-g++")
''', '''def gnu_tools(cfg, base, env):
    """Use ARCH-linux-gnu-gcc and g++. Run the clients under qemu-ARCH when installed."""
    gcc, gxx = (shutil.which(f"{cfg.arch}-linux-gnu-{name}") for name in ("gcc", "g++"))
    require(gcc, f"--cross-gnu requires {cfg.arch}-linux-gnu-gcc")
''')

sub('''set(CMAKE_C_COMPILER "{gcc}")
set(CMAKE_CXX_COMPILER "{gxx}")
{f"set(CMAKE_CROSSCOMPILING_EMULATOR {command})" if emulator else ""}
""", encoding="utf-8")
    return [f"-DCMAKE_TOOLCHAIN_FILE={toolchain}"], bool(emulator) or cfg.arch == platform.machine()
''', '''set(CMAKE_C_COMPILER "{gcc}")
{f'set(CMAKE_CXX_COMPILER "{gxx}")' if gxx else ""}
{f"set(CMAKE_CROSSCOMPILING_EMULATOR {command})" if emulator else ""}
""", encoding="utf-8")
    execute = bool(emulator) or cfg.arch == platform.machine()
    return [f"-DCMAKE_TOOLCHAIN_FILE={toolchain}"], execute, bool(gxx)
''')

sub('''def clients(cfg, prefix, base, run, toolchain, execute):
    build = base / "clients"
    run("cmake", "-S", prefix / "examples", "-B", build, "-G", "Ninja",
        f"-DVarcha_DIR={prefix / 'lib/cmake/Varcha'}", *toolchain, cwd=base)
    run("cmake", "--build", build, cwd=base)
    for client in ("c_client", "cpp_client"):
        elf(cfg, (build / client).read_bytes(), (2, 3), client)
''', '''def clients(cfg, prefix, base, run, toolchain, execute, cxx=True):
    build = base / "clients"
    source = prefix / "examples"
    names = ("c_client", "cpp_client")
    if not cxx:
        # Without a C++ cross compiler, link the C example to both libraries.
        source = base / "c-clients"
        source.mkdir()
        examples = (prefix / "examples").as_posix()
        (source / "CMakeLists.txt").write_text(f"""cmake_minimum_required(VERSION 3.20)
project(VarchaCConsumer LANGUAGES C)
find_package(Varcha CONFIG REQUIRED)
enable_testing()
foreach(library IN ITEMS varcha static)
  add_executable(c_${{library}} "{examples}/client.c")
  target_link_libraries(c_${{library}} PRIVATE Varcha::${{library}})
  add_test(NAME ${{library}}_c COMMAND c_${{library}} "{examples}/parity.psv" "{examples}/profile-bits.csv")
endforeach()
""", encoding="utf-8")
        names = ("c_varcha", "c_static")
    run("cmake", "-S", source, "-B", build, "-G", "Ninja",
        f"-DVarcha_DIR={prefix / 'lib/cmake/Varcha'}", *toolchain, cwd=base)
    run("cmake", "--build", build, cwd=base)
    for client in names:
        elf(cfg, (build / client).read_bytes(), (2, 3), client)
''')

sub('''        toolchain, execute = [], True
        if args.zig:
            toolchain, execute = cross_tools(cfg, args.zig.resolve(strict=True), base, env), False
        elif args.cross_gnu:
            toolchain, execute = gnu_tools(cfg, base, env)
''', '''        toolchain, execute, cxx = [], True, True
        if args.zig:
            toolchain, execute = cross_tools(cfg, args.zig.resolve(strict=True), base, env), False
        elif args.cross_gnu:
            toolchain, execute, cxx = gnu_tools(cfg, base, env)
''')

sub('''        clients(cfg, prefix, base, run, toolchain, execute)
''', '''        clients(cfg, prefix, base, run, toolchain, execute, cxx)
''')

sub('''        if toolchain:
            print("Cross-built C and C++17 clients passed." if execute else "Cross-link checks passed.",
                  f"Test the wheel with python3 tools/package_linux.py --check dist/{cfg.folder}"
                  f" on GNU/Linux {cfg.arch}.")
''', '''        if toolchain:
            if not cxx:
                print(f"The C++17 client was not built. {cfg.arch}-linux-gnu-g++ is missing.")
            print("Cross-built clients passed." if execute else "Cross-link checks passed.",
                  f"Test the wheel with python3 tools/package_linux.py --check dist/{cfg.folder}"
                  f" on GNU/Linux {cfg.arch}.")
''')

p.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
