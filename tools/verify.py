"""Offline release checks. Requires rustfmt, clippy and the selected rustup target."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ARCHES = ("x86", "arm", "mips", "power", "evm", "lua", "cpython", "wasm", "cil", "riscv")
RUST = ("varcha-core", "varcha-layout", "varcha-x86", "varcha-arm", "varcha-mips", "varcha-power", "varcha-evm", "varcha-lua", "varcha-cpython", "varcha-wasm", "varcha-cil", "varcha-riscv", "varcha")
ACTIVE = (*RUST, "varcha-c")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", action="append", metavar="TRIPLE",
                        help="freestanding Rust target, repeatable (default aarch64-unknown-none)")
    args = parser.parse_args()
    for lang, header in (("c", "varcha.h"), ("cpp", "varcha.hpp")):
        folder = ROOT / "bindings" / lang / "include"
        if {path.name for path in folder.iterdir()} != {header}:
            raise SystemExit(f"Unexpected public headers in {folder}")
    subprocess.run([sys.executable, ROOT / "tools/coverage.py"], check=True, cwd=ROOT)
    subprocess.run([sys.executable, "-I", "-B", ROOT / "tools/check_rust_abi.py"], check=True, cwd=ROOT)
    with tempfile.TemporaryDirectory(prefix="varcha-check-") as home:
        # Cargo still reads configuration files in the checkout's parent
        # directories. Incremental compilation from such a file changes the
        # generated code and the reported image sizes, so turn it off.
        env = dict(os.environ, CARGO_HOME=home, CARGO_NET_OFFLINE="true", RUSTDOCFLAGS="-D warnings",
                   CARGO_TARGET_DIR=str(Path(home) / "build"), CARGO_INCREMENTAL="0")

        def cargo(*options, capture=False):
            cmd = ["cargo", *options]
            print("+", *cmd, flush=True)
            return subprocess.run(cmd, check=True, cwd=ROOT, env=env, text=True,
                                  stdout=subprocess.PIPE if capture else None).stdout

        graph = json.loads(cargo("metadata", "--format-version=1", "--frozen", "--all-features",
                                 capture=True))
        packages = graph["packages"]
        if {p["name"] for p in packages} != set(ACTIVE):
            raise SystemExit("unexpected workspace members or optional dependencies")
        for package in packages:
            if any(name.startswith("wip-") for name in package["features"]):
                raise SystemExit("dormant feature exposed by " + package["name"])
            if (package["source"] is not None
                    or package["id"] not in graph["workspace_members"]
                    or not Path(package["manifest_path"]).resolve().is_relative_to(ROOT)):
                raise SystemExit("external dependency " + package["name"])
            for target in package["targets"]:
                if {"proc-macro", "custom-build"}.intersection(target["kind"]):
                    raise SystemExit("generator " + target["name"])
        print(f"{len(packages)} workspace packages, zero registry or Git packages")
        defaults = {p["name"] for p in packages if p["id"] in graph["workspace_default_members"]}
        if defaults != set(ACTIVE):
            raise SystemExit(f"unexpected default workspace members {defaults}")
        for package, expected, features in (
            ("varcha-c", ACTIVE, []), ("varcha", RUST, ["--features", "all"]),
            ("varcha", RUST, ["--all-features"]),
        ):
            tree = cargo("tree", "--frozen", "-p", package, "--prefix", "none",
                         "--format", "{p} {f}", *features, capture=True)
            if set(line.split()[0] for line in tree.splitlines()) != set(expected) or any(
                "wip-" in line.rsplit(")", 1)[-1] for line in tree.splitlines()
            ):
                raise SystemExit("unexpected release feature or dependency " + tree)
        print("Release graph includes all 10 targets: x86, Arm, MIPS, Power, EVM, Lua, CPython, Wasm, CIL and RISC-V")
        rust = [arg for name in RUST for arg in ("-p", name)]
        cargo("fmt", "--all", "--check")
        cargo("doc", "--frozen", "--workspace", "--all-features", "--no-deps")
        cargo("clippy", "--frozen", "--workspace", "--all-targets", "--all-features",
              "--", "-D", "warnings")
        cargo("test", "--frozen", "--workspace", "--all-features")
        cargo("test", "--frozen", *rust, "--no-default-features")
        for arch in ARCHES:
            arch_tests = ["--test", "scope", "--test", "seek", "--test", "diagnostic"]
            if arch in ("x86", "arm"):
                arch_tests.extend(["--test", "snapshot", "--test", "native"])
            cargo("test", "--frozen", "-p", "varcha", "--no-default-features",
                  "--features", arch, *arch_tests)
            if arch == "x86":
                assembly_tests = ["--test", "selector", "--test", "processor_identity"]
            elif arch == "arm":
                assembly_tests = ["--test", "arm_asm", "--test", "mops_layout"]
            elif arch == "mips":
                assembly_tests = ["--test", "mips_standard", "--test", "mips_micro", "--test", "mips_compact", "--test", "mips16", "--test", "mips16e2"]
            elif arch == "power":
                assembly_tests = ["--test", "power_layout"]
            elif arch == "evm":
                assembly_tests = ["--test", "evm", "--test", "evm_control"]
            elif arch == "riscv":
                assembly_tests = ["--test", "riscv_layout"]
            elif arch == "cil":
                assembly_tests = ["--test", "cil_layout"]
            else:
                assembly_tests = []
            cargo("test", "--frozen", "-p", "varcha", "--no-default-features",
                  "--features", arch + ",asm", *assembly_tests)
            check_isolation(cargo, arch)
        for target in dict.fromkeys(args.target or ["aarch64-unknown-none"]):
            freestanding(cargo, Path(env["CARGO_TARGET_DIR"]), target)


def check_isolation(cargo, arch):
    """Check transitive feature selection for a consumer using just one family."""
    for option in ("", "info", "format", "encode", "layout", "asm", "relocate"):
        requested = {arch}
        if option:
            requested.add(option)
        flags = set(requested)
        if "asm" in flags or "relocate" in flags:
            flags.add("layout")
        if "layout" in flags:
            flags.add("encode")
        expected = {"varcha": flags,
                    "varcha-core": flags & {"format"},
                    "varcha-" + arch: flags - {"layout", arch}}
        if "layout" in flags:
            expected["varcha-layout"] = set()
        tree = cargo("tree", "--frozen", "-p", "varcha", "--prefix", "none",
                     "--no-default-features", "--features", ",".join(sorted(requested)),
                     "--no-dedupe", "--format", "{p}|{f}", capture=True)
        actual = {}
        for line in tree.splitlines():
            package, selected = line.rsplit("|", 1)
            actual.setdefault(package.split()[0], set()).update(set(selected.split(",")) - {"", "default"})
        if actual != expected:
            raise SystemExit(f"feature leak for {sorted(requested)}\n{tree}expected {expected}")
        # A correct dependency graph does not guarantee that each gated
        # operation compiles when used without the rest of the toolkit.
        cargo("check", "--frozen", "-p", "varcha", "--no-default-features",
              "--features", ",".join(sorted(requested)))


def freestanding(cargo, output, target):
    manifest = "consumers/freestanding/Cargo.toml"
    for features in ("x86", "x86,asm", "arm", "arm,asm", "mips", "mips,asm", "power", "power,asm", "evm", "evm,asm", "lua", "lua,asm", "cpython", "cpython,asm", "wasm", "wasm,asm", "cil", "cil,asm", "riscv", "riscv,asm", "all,alloc"):
        cargo("check", "--frozen", "--target", target, "-p", "varcha",
              "--no-default-features", "--features", features)
    tree = cargo("tree", "--frozen", "--manifest-path", manifest, "--target", target,
                 "--prefix", "none", "--format", "{p}|{f}", capture=True)
    names = set()
    for line in tree.splitlines():
        package, features = line.rsplit("|", 1)
        names.add(package.split()[0])
        if {"std", "alloc"}.intersection(features.split(",")):
            raise SystemExit(f"unexpected hosted feature in {line}")
    if names != {"freestanding", *RUST}:
        raise SystemExit(f"unexpected freestanding dependencies {names}")
    cargo("build", "--frozen", "--release", "--target", target, "--manifest-path", manifest)
    image = output / target / "release" / "freestanding"
    print(f"Linked freestanding consumer for {target}, {image.stat().st_size} bytes", flush=True)


if __name__ == "__main__":
    main()
