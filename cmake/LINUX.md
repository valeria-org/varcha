# GNU/Linux SDKs and wheels

Use Python 3.11 or newer for these tools. A build also needs Cargo with the corresponding Rust target installed, CMake 3.20 or newer, Ninja, and a C and C++17 toolchain. The Cargo build runs with `--frozen`. Packaging uses only the Python standard library. The installed Python package supports Python 3.10 and later.

## Build and test on GNU/Linux

From the repository root on x86-64 or AArch64 with glibc, run the following command. Python must support `venv` and `ensurepip`.

```sh
python3 -B tools/package_linux.py
```

The native build selects the host architecture. Both builds handle instructions from both supported families. After successful checks, each directory contains the SDK ZIP, wheel and `SHA256SUMS`.

| Host | Rust target | Wheel tag | Output directory |
|---|---|---|---|
| x86-64 | `x86_64-unknown-linux-gnu` | `py3-none-linux_x86_64` | `dist/linux/` |
| ARM64 | `aarch64-unknown-linux-gnu` | `py3-none-linux_aarch64` | `dist/linux-arm64/` |

The [wheel platform tag](https://packaging.python.org/en/latest/specifications/platform-compatibility-tags/#basic-platform-tags) makes no `manylinux` compatibility promise. Use the same or a compatible glibc runtime. Other C libraries and architectures are outside the scope of this build.

## Cross-build with Zig

Provide a local [Zig 0.14.1](https://ziglang.org/download/index.json) executable to use its C and C++ drivers as the cross toolchain. For example, from PowerShell on x64 Windows, run

```powershell
python -B tools/package_linux.py --arch x86_64 --zig C:\tools\zig\zig.exe
$env:CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER = 'C:\tools\aarch64-link.cmd'
python -B tools/package_linux.py --arch aarch64 --zig C:\tools\zig\zig.exe
```

With `--zig`, `--arch` defaults to `x86_64`. Zig targets glibc 2.28 for the cross-built examples and serves as the default Rust linker driver on x86-64. An explicit Cargo target linker takes precedence.

For ARM64 cross-builds, set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER` to a GNU-compatible compiler driver such as `aarch64-linux-gnu-gcc`. Zig 0.14.1 cannot forward Rust's `--fix-cortex-a53-843419` option. The following example `aarch64-link.cmd` uses Clang and LLD with a Debian 12 AArch64 sysroot containing `libc6`, `libc6-dev`, `libgcc-s1` and `libgcc-12-dev`. Adjust the paths to your installation. This library targets the sysroot's glibc.

```bat
@echo off
clang --target=aarch64-unknown-linux-gnu -fuse-ld=lld --sysroot="C:/tools/sysroot" -L"C:/tools/sysroot/usr/lib/gcc/aarch64-linux-gnu/12" %*
```

The host checks the shared library and every ELF object in the static archive against the selected architecture. It compares the library and processor evidence in both packages, verifies the wheel's `RECORD`, then compiles and links the packaged examples from a freshly extracted directory. Cross-linking alone leaves execution unverified.

## Check the package validators

After building both sets of packages, run `python -I -B tools/check_linux_packages.py` on the build host. Pass `--arch x86_64` or `--arch aarch64` to check just one. The script makes temporary copies and verifies 13 failure cases for each SDK, including a foreign object at the end of the static archive, an opposite-CPU CMake consumer, mismatched shared libraries and stale wheel metadata. This uses CMake and Ninja without running foreign binaries.

## Test existing packages without Rust

Transfer both artifacts and `SHA256SUMS` to a GNU/Linux machine of the corresponding architecture with the matching Varcha checkout, Python with `venv`, a C and C++17 toolchain, CMake and Ninja. From that checkout run

```sh
python3 -I tools/package_linux.py --check /path/to/artifacts
```

Use local build outputs or packages from a trusted source. Checksums detect accidental changes. The test executes the packaged code.

This command checks the archives again, builds and runs the C shared and C++17 static clients with their parity matrix, installs the wheel into an empty virtual environment with `pip --no-index --no-deps` and verifies the library is loaded from that environment. It runs the Python unit tests, including the parity matrix, followed by `tools/check_batches.py`. Optional tests requiring external fixtures can be skipped when those fixtures are absent. No Rust toolchain, checkout build products or network access are needed.

For standalone CMake consumer commands, see the [SDK guide](SDK.md).
