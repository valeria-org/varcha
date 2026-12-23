"""Build the x64 MSVC SDK and wheel, then run isolated consumer tests."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xed-inventory", type=Path, nargs=3, metavar=("ADAPTER", "XED_TREE", "ICED_INTEL"),
                        help="Also compare every effective XED slot with the external adapter")
    parser.add_argument("--xed", type=Path, help="Intel XED source archive for APX comparisons")
    parser.add_argument("--aarchmrs", type=Path, help="Arm AARCHMRS 2026-03_rel Instructions.json")
    parser.add_argument("--arm-system", action="store_true",
                        help="also check Registers.json beside Instructions.json with LLVM 23")
    parser.add_argument("--llvm23-bin", type=Path, help="LLVM 23.1.5 bin directory for --aarchmrs")
    parser.add_argument("--llvm-arm", type=Path, help="Pinned LLVM MC/AArch64 fixtures for SME including SME2p1/2/3 and FP8_SME2")
    parser.add_argument("--iced-fields", type=Path, help="Pinned iced Decoder directory with field offsets")
    parser.add_argument("--x86-addresses", type=Path, help="Pinned iced Instruction/VirtualAddressTests.txt")
    parser.add_argument("--x86-blocks", type=Path, help="Pinned iced src/rust/iced-x86/src/block_enc/tests")
    parser.add_argument("--x86-format", type=Path, help="Pinned iced Formatter/InstructionInfos64.txt")
    parser.add_argument("--gnu-as", type=Path, help="GNU assembler for --x86-format Intel prefetch checks")
    parser.add_argument("--ml64", type=Path, help="Optional Microsoft assembler for --x86-format")
    parser.add_argument("--llvm-dis", type=Path, help="Pinned LLVM MC/Disassembler/X86 examples")
    parser.add_argument("--binutils-i386", type=Path, help="Pinned GNU gas i386 tests")
    parser.add_argument("--llvm-x86", type=Path, help="Pinned LLVM MC/X86 examples for --xed")
    parser.add_argument("--haruspex", type=Path,
                        help="Also check the three pinned Haruspex JSON archives offline")
    args = parser.parse_args()
    if args.arm_system and not args.llvm23_bin:
        parser.error("--arm-system requires --aarchmrs and --llvm23-bin")
    if args.llvm23_bin and not args.aarchmrs:
        parser.error("--llvm23-bin requires --aarchmrs")
    if (args.llvm_dis or args.binutils_i386) and not (args.llvm_dis and args.binutils_i386 and args.llvm_x86):
        parser.error("AVX10 census requires --llvm-x86, --llvm-dis and --binutils-i386")
    if args.gnu_as and not args.x86_format:
        parser.error("--gnu-as requires --x86-format")
    if args.ml64 and not args.x86_format:
        parser.error("--ml64 requires --x86-format")
    if args.xed_inventory and not (args.xed and args.llvm_dis and args.binutils_i386 and args.llvm_x86):
        parser.error("--xed-inventory requires --xed, --llvm-x86, --llvm-dis and --binutils-i386")
    if args.llvm_x86 and not args.xed:
        parser.error("--llvm-x86 requires --xed")
    if sysconfig.get_platform() != "win-amd64":
        raise SystemExit("This package recipe targets x64 Windows")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    sdk = dist / f"varcha-{version}-x64-windows-msvc.zip"
    env = os.environ.copy()
    for key in ["VARCHA_LIBRARY", "PYTHONPATH", "CARGO_TARGET_DIR"]:
        env.pop(key, None)
    env.setdefault("RUSTFLAGS", "")
    env["CARGO_INCREMENTAL"] = "0"

    def run(*cmd, cwd=ROOT):
        print("+", *cmd, flush=True)
        subprocess.run(cmd, cwd=cwd, env=env, check=True)

    run("cargo", "build", "--frozen", "--release", "-p", "varcha-c")
    with tempfile.TemporaryDirectory(prefix="varcha-sdk-", dir=ROOT / "target") as tmp:
        base = Path(tmp)
        prefix = base / "varcha-x64-windows-msvc"
        run("cmake", "-S", ROOT, "-B", base / "package", "-G", "Ninja",
            f"-DCMAKE_INSTALL_PREFIX={prefix}")
        run("cmake", "--install", base / "package")
        # Exercise only the files in the SDK, including its relocatable config.
        # A previous installation or a stray file in dist must never leak in.
        archive = base / sdk.name
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for path in sorted(prefix.rglob("*")):
                if path.is_file():
                    z.write(path, path.relative_to(base))
        with zipfile.ZipFile(archive) as z:
            z.extractall(base / "consumer")
        prefix = base / "consumer" / prefix.name
        if {path.name for path in (prefix / "include").iterdir()} != {"varcha.h", "varcha.hpp"}:
            raise ValueError("Unexpected SDK headers")
        evidence = ("coverage/x86-9600kf.md", "coverage/x86-ultra7-265.md", "backends/x86/FLAGS.md")
        for path in evidence:
            if (prefix / path).read_bytes() != (ROOT / path).read_bytes():
                raise ValueError(f"Stale SDK flag evidence in {path}")
        build = base / "clients"
        run("cmake", "-S", prefix / "examples", "-B", build,
            f"-DCMAKE_PREFIX_PATH={prefix}", "-A", "x64", cwd=base)
        run("cmake", "--build", build, "--config", "Release", cwd=base)
        # Exercise an incremental build with a stale example-local runtime.
        # Touch only the copy in the temporary client build. Check the DLL
        # before running any client, both initially and after the second build.
        installed = prefix / "bin/varcha.dll"
        local = build / "Release/varcha.dll"
        if local.samefile(installed) or local.read_bytes() != installed.read_bytes():
            raise ValueError("Expected an independent copy of the installed SDK runtime")
        local.write_bytes(b"stale example runtime\n")
        run("cmake", "--build", build, "--config", "Release", "--target", "c_client", cwd=base)
        if local.read_bytes() != installed.read_bytes():
            raise ValueError("Incremental C client build did not refresh the SDK runtime")
        run("ctest", "--test-dir", build, "-C", "Release", "--output-on-failure", cwd=base)
        run(sys.executable, "bindings/python/build_wheel.py",
            "--library", prefix / "bin/varcha.dll", "--out", base)
        wheel = base / f"varcha-{version}-py3-none-win_amd64.whl"
        run(sys.executable, "-I", "-B", ROOT / "tools/check_package_docs.py",
            "--bindings", archive, wheel, cwd=base)
        with zipfile.ZipFile(wheel) as f:
            if f.read("varcha/varcha.dll") != (prefix / "bin/varcha.dll").read_bytes():
                raise ValueError("The wheel and installed SDK contain different native libraries")
            for path in evidence:
                if f.read("varcha/" + path) != (ROOT / path).read_bytes():
                    raise ValueError(f"Stale wheel flag evidence in {path}")
            if b"Requires-Dist:" in f.read(f"varcha-{version}.dist-info/METADATA"):
                raise SystemExit("Unexpected Python dependency")
        run(sys.executable, "-I", "-m", "venv", base / "venv")
        py = base / "venv/Scripts/python.exe"
        run(py, "-I", "-m", "pip", "install", "--no-index", "--no-deps", wheel, cwd=base)
        run(py, "-I", "-m", "unittest", "discover", "-s", ROOT / "bindings/python/tests",
            "-v", cwd=base)
        run(py, "-I", ROOT / "tools/check_native_abi.py", prefix / "include/varcha.h", cwd=base)
        field_inputs = ["--iced-fields", args.iced_fields.resolve(strict=True)] if args.iced_fields else []
        run(py, "-I", ROOT / "tools/check_batches.py", *field_inputs, cwd=base)
        run(py, "-I", "-B", ROOT / "benchmarks/vector-index/check.py", cwd=base)
        if args.aarchmrs:
            extra = ["--all-words", "--typed", "--llvm23-bin", args.llvm23_bin.resolve(strict=True)] if args.llvm23_bin else []
            instructions = args.aarchmrs.resolve(strict=True)
            run(py, "-I", ROOT / "tools/check_aarchmrs.py", instructions, *extra, cwd=base)
            run(py, "-I", ROOT / "tools/check_a64_aliases.py", instructions, cwd=base)
            run(py, "-I", ROOT / "tools/check_arm_fp.py", instructions, cwd=base)
            run(py, "-I", ROOT / "tools/check_movprfx.py", instructions, cwd=base)
            if args.llvm23_bin:
                run(py, "-I", ROOT / "tools/check_movprfx.py", instructions,
                    "--llvm23-bin", args.llvm23_bin.resolve(strict=True), cwd=base)
        if args.arm_system:
            run(py, "-I", ROOT / "tools/check_arm_system.py", args.aarchmrs.resolve(strict=True).parent,
                (args.llvm23_bin / "llc.exe").resolve(strict=True), cwd=base)
        if args.llvm_arm:
            run(py, "-I", ROOT / "tools/check_sme.py", args.llvm_arm.resolve(strict=True), "--outer", "--groups", cwd=base)
        if args.x86_addresses:
            run(py, "-I", "-B", ROOT / "tools/check_x86_addresses.py", args.x86_addresses.resolve(strict=True), cwd=base)
        if args.x86_blocks:
            run(py, "-I", "-B", ROOT / "tools/check_x86_blocks.py", args.x86_blocks.resolve(strict=True), cwd=base)
        if args.x86_format:
            extra = ["--ml64", args.ml64.resolve(strict=True)] if args.ml64 else []
            if args.gnu_as:
                extra.extend(["--gnu-as", args.gnu_as.resolve(strict=True)])
            run(py, "-I", ROOT / "tools/check_x86_assembly.py",
                args.x86_format.resolve(strict=True), *extra, cwd=base)
        if args.xed:
            run(py, "-I", ROOT / "tools/check_xed.py", args.xed.resolve(strict=True), cwd=base)
            run(py, "-I", ROOT / "tools/check_apx_census.py", args.xed.resolve(strict=True), cwd=base)
            extra = ["--llvm", args.llvm_x86.resolve(strict=True)] if args.llvm_x86 else []
            run(py, "-I", ROOT / "tools/check_xed_more.py", args.xed.resolve(strict=True), *extra, cwd=base)
            if args.llvm_dis:
                run(py, "-I", ROOT / "tools/check_avx_census.py", args.xed.resolve(strict=True), *extra,
                    "--llvm-dis", args.llvm_dis.resolve(strict=True),
                    "--binutils", args.binutils_i386.resolve(strict=True), cwd=base)
        if args.xed_inventory:
            adapter, tree, intel = (p.resolve(strict=True) for p in args.xed_inventory)
            run(py, "-I", "-B", ROOT / "backends/x86/tests/check_far_usage.py",
                intel / "Decoder", cwd=base)
            run(py, "-I", "-B", ROOT / "backends/x86/tests/check_x87_condition.py",
                tree / "datafiles/xed-isa.txt", cwd=base)
            run(py, "-I", "-B", ROOT / "tools/check_redundant_selectors.py", adapter, cwd=base)
            run(py, "-I", "-B", ROOT / "tools/check_xed_inventory.py",
                "--oracle", adapter, "--xed-tree", tree, "--iced", intel, "--xed", args.xed.resolve(),
                "--llvm", args.llvm_x86.resolve(), "--llvm-dis", args.llvm_dis.resolve(),
                "--binutils", args.binutils_i386.resolve(), "--report", base / "xed-inventory", cwd=base)
            run(py, "-I", "-B", ROOT / "backends/x86/tests/check_masked_memory.py",
                intel / "InstructionInfo", base / "xed-inventory/witnesses.tsv",
                intel / "Decoder", cwd=base)
            run(py, "-I", "-B", ROOT / "tools/check_vector_witnesses.py",
                base / "xed-inventory/witnesses.tsv", cwd=base)
            run(py, "-I", "-B", ROOT / "tools/check_preset_identity.py", "--processors",
                "--xed-witnesses", base / "xed-inventory/witnesses.tsv", cwd=base)
            run(py, "-I", "-B", ROOT / "backends/x86/tests/check_xstate_rex2.py",
                "--oracle", adapter, cwd=base)
            run(py, "-I", "-B", ROOT / "tools/check_rex2_cpuid.py",
                args.xed.resolve(), base / "xed-inventory", adapter, cwd=base)
            for check in ("check_scalar_cpuid.py", "check_vector_cpuid.py"):
                run(py, "-I", "-B", ROOT / "tools" / check,
                    args.xed.resolve(), base / "xed-inventory", cwd=base)
        if args.llvm23_bin or args.xed_inventory:
            ledger = []
            if args.llvm23_bin:
                ledger.extend(["--aarchmrs", instructions, "--llvm23-bin", args.llvm23_bin.resolve()])
            if args.xed_inventory:
                ledger.extend(["--xed-witnesses", base / "xed-inventory" / "witnesses.tsv"])
            details = base / "preset-inputs.csv"
            run(py, "-I", "-B", ROOT / "tools/check_preset_identity.py",
                *ledger, "--details", details, cwd=base)
            env["VARCHA_PRESET_INPUTS"] = str(details)
            for features in ("targets", "all"):
                run("cargo", "test", "--frozen", "--release", "-p", "varcha",
                    "--no-default-features", "--features", features, "--test", "preset_streams",
                    "--", "--include-ignored", "--nocapture")
            del env["VARCHA_PRESET_INPUTS"]
        if args.haruspex:
            run(py, "-I", ROOT / "tools/check_haruspex.py", args.haruspex.resolve(),
                "--all-records", cwd=base)
        sdk.write_bytes(archive.read_bytes())
        wheel_path = dist / wheel.name
        wheel_path.write_bytes(wheel.read_bytes())
        # Refresh the local convenience installation only after validation.
        with zipfile.ZipFile(archive) as z:
            z.extractall(dist)
        # A previous preview may have left these SDK headers behind.
        for old in ("varcha_wasm.h", "varcha_lua.h", "varcha_jit.h"):
            path = dist / prefix.name / "include" / old
            if path.is_file() and path.resolve().is_relative_to(dist.resolve()):
                path.unlink()
    hashes = [hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name
              for path in (sdk, wheel_path)]
    (dist / "SHA256SUMS").write_text("\n".join(hashes) + "\n", encoding="ascii")
    print(*hashes, sep="\n")


if __name__ == "__main__":
    main()
