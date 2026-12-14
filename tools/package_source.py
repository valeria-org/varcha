"""Build the Varcha source ZIP locally, then verify its offline Rust consumers."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


# Active sources only. Disabled backend code stays in the checkout for later
# work. No input file is rewritten while making a release.
ARM_INACTIVE = frozenset("""
    arm32 branch32 cde control32 coprocessor loops mcp media mstate mve
    neon predication r_profile status structure thumb16 transfer vfp
""".split())
ARM_ARCHIVE_DOCS = frozenset("""
    WIP32 ALIASES32 CDE LOOPS MAINLINE MCP MSTATE MVE_REDUCE MVE_UNARY MVE
    PREDICATION R_PROFILE STATUS32 THUMB_MEM THUMB_WIDE THUMB16
""".split())
LEGACY_TOOLS = frozenset("""
    a32_aliases cil_operators cil containers evm jit_debug lua_debug
    mainline micromips mips mono_jit mono mve python thumb16 wasm_operators wasm_scalar
""".split())


def active_source(name):
    parts = name.split("/")
    if "wip" in parts:
        return False
    if parts[0] == "backends":
        if parts[1] not in {"x86", "arm"}:
            return False
        if parts[1] == "arm":
            if parts[2] == "src" and parts[3].removesuffix(".rs") in ARM_INACTIVE:
                return False
            if parts[2].removesuffix(".md") in ARM_ARCHIVE_DOCS:
                return False
            if name in {"backends/arm/src/print/alias32.rs",
                        "backends/arm/src/atomic/aarch32.rs",
                        "backends/arm/tests/common/arm_mc.rs"}:
                return False
            if parts[2] == "tests" and parts[3] in {"mve_inventory", "fixtures"}:
                return False
    if parts[0] == "coverage":
        return parts[1] in {"arm.psv", "x86.psv", "x86-9600kf.csv",
                            "x86-9600kf.md", "x86-ultra7-265.csv", "x86-ultra7-265.md",
                            "x86-profiles.md", "x86-processors.csv",
                            "native-presets.csv", "PRESETS.md", "README.md", "EVIDENCE.md"}
    if name.startswith("benchmarks/evm/") or name.startswith("tools/cil_reference/"):
        return False
    if name.startswith("tools/check_") and Path(name).stem[6:] in LEGACY_TOOLS:
        return False
    if name.startswith("bindings/c/include/"):
        return name == "bindings/c/include/varcha.h"
    if name.startswith("bindings/c/src/"):
        return parts[3].removesuffix(".rs") not in {"arm_media", "mips16", "power",
                                                    "evm", "python", "vm"}
    if name.startswith("crates/disasm/src/layout/"):
        return parts[4] not in {"arm_predication.rs", "evm_control.rs", "power_branch.rs",
                                "vm_bounds.rs"}
    return True


def sources():
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT)
    for name in sorted(set(files.decode("utf-8").split("\0")) - {""}):
        path = ROOT / name
        if not path.exists():
            continue  # Tracked deletions have no working-tree file.
        if not active_source(name):
            continue
        if (not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(ROOT)
                or set(Path(name).parts) & {".git", "target", "dist", "__pycache__", ".venv"}
                or path.suffix.lower() not in {
                    ".rs", ".toml", ".lock", ".md", ".cpp", ".h", ".hpp", ".c", ".cmake",
                    ".csv", ".psv", ".py", ".typed"}
                and name != "benchmarks/arm/native/capstone.def"
                and path.name not in {".gitignore", "CMakeLists.txt", "LICENSE", "NOTICE"}):
            raise ValueError(f"Review unexpected source archive member {name}")
        yield name, path


def verify(archive, tmp):
    with zipfile.ZipFile(archive) as source:
        source.extractall(tmp)
    root = tmp / "varcha"
    env = dict(os.environ, CARGO_HOME=str(tmp / "empty-cargo-home"),
               CARGO_TARGET_DIR=str(tmp / "build"), CARGO_NET_OFFLINE="true")
    subprocess.run([sys.executable, "-I", "-B", "tools/coverage.py"], cwd=root, env=env,
                   stdout=subprocess.DEVNULL, check=True)
    subprocess.run([sys.executable, "-I", "-B", "tools/check_rust_abi.py"], cwd=root, env=env, check=True)
    subprocess.run(["cargo", "fmt", "--all", "--check"], cwd=root, env=env, check=True)
    for args in [("check", "--workspace", "--all-targets", "--all-features"),
                 ("test", "-p", "varcha", "--all-features", "--test", "scope", "--test", "snapshot",
                  "--test", "preset_identity", "--test", "processor_identity", "--test", "preset_streams",
                  "--test", "seek", "--test", "native", "--test", "arm_asm", "--test", "selector"),
                 ("run", "-p", "varcha", "--features", "all", "--example", "tour"),
                 ("test", "-p", "varcha", "--features", "all,std", "--test", "parity")]:
        subprocess.run(["cargo", *args, "--quiet", "--frozen"], cwd=root, env=env, check=True)
    # Cargo can place libraries in individual build directories, depending on
    # the toolchain. Pass the directories reported by this exact feature build.
    output = subprocess.check_output(["cargo", "build", "--frozen", "--quiet",
                                      "--message-format=json", "-p", "varcha",
                                      "--features", "all,alloc"], cwd=root, env=env)
    libraries = {record["target"]["name"]: Path(name)
                 for record in map(json.loads, output.splitlines())
                 if record["reason"] == "compiler-artifact"
                 for name in record["filenames"] if name.endswith(".rlib")}
    paths = sorted({path.parent for path in libraries.values()})
    subprocess.run(["rustdoc", "--edition=2024", "--test", "README.md",
                    "--extern", f"varcha={libraries['varcha']}",
                    *(f"-Ldependency={path}" for path in paths)], cwd=root, env=env, check=True)
    subprocess.run(["cargo", "build", "--frozen", "--quiet", "--release", "-p", "varcha-c"],
                   cwd=root, env=env, check=True)


def main():
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    DIST.mkdir(exist_ok=True)
    name = f"varcha-{version}-source.zip"
    with tempfile.TemporaryDirectory(prefix="varcha-source-") as directory:
        tmp = Path(directory)
        archive = tmp / name
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for relative, path in sources():
                z.writestr(zipfile.ZipInfo("varcha/" + relative), path.read_bytes(),
                           compress_type=zipfile.ZIP_DEFLATED)
            print(f"Checking {len(z.namelist())} files with an empty Cargo home", flush=True)
        subprocess.run([sys.executable, "-I", "-B", ROOT / "tools/check_package_docs.py",
                        archive], check=True, cwd=tmp)
        verify(archive, tmp)
        (DIST / name).write_bytes(archive.read_bytes())
    # Check packages for this version only. The Windows builder publishes
    # fresh native hashes each time, so run this script last.
    paths = [DIST / name, DIST / f"varcha-{version}-x64-windows-msvc.zip",
             DIST / f"varcha-{version}-py3-none-win_amd64.whl"]
    hashes = [hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name
              for path in paths if path.is_file()]
    (DIST / "SHA256SUMS").write_text("\n".join(hashes) + "\n", encoding="ascii")
    print(*hashes, sep="\n")


if __name__ == "__main__":
    main()
