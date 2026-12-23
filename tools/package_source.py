"""Build the Varcha source ZIP locally, then verify its offline Rust consumers."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


# Active sources only. No input file is rewritten while making a release.
def active_source(name):
    parts = name.split("/")
    if "wip" in parts:
        return False
    if name.startswith("bindings/c/include/"):
        return name == "bindings/c/include/varcha.h"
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
                    ".csv", ".psv", ".py", ".typed", ".txt", ".sh", ".cs", ".csproj",
                    ".repro", ".patch"}
                and name != "benchmarks/arm/native/capstone.def"
                and path.name not in {".gitignore", "CMakeLists.txt", "LICENSE", "NOTICE", "Makefile"}):
            raise ValueError(f"Review unexpected source archive member {name}")
        yield name, path


def verify(archive, tmp):
    with zipfile.ZipFile(archive) as source:
        source.extractall(tmp)
    root = tmp / "varcha"
    env = dict(os.environ, CARGO_HOME=str(tmp / "empty-cargo-home"),
               CARGO_TARGET_DIR=str(tmp / "build"), CARGO_NET_OFFLINE="true",
               CARGO_INCREMENTAL="0")
    if "RUSTUP_TOOLCHAIN" not in env and shutil.which("rustup"):
        active = subprocess.run(["rustup", "show", "active-toolchain"], cwd=ROOT,
                                capture_output=True, text=True)
        if active.returncode == 0 and active.stdout.split():
            env["RUSTUP_TOOLCHAIN"] = active.stdout.split()[0]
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
