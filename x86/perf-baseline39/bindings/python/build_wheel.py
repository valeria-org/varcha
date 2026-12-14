"""Assemble a local platform wheel from the Python sources and an existing ABI 4 library."""
from __future__ import annotations

import argparse
from base64 import urlsafe_b64encode
from hashlib import sha256
import os
from pathlib import Path
import sysconfig
import tomllib
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from varcha import _abi


def main() -> None:
    here = Path(__file__).resolve().parent
    workspace = here.parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=workspace / "dist")
    parser.add_argument("--library", type=Path, help="override the local release library")
    args = parser.parse_args()
    if args.library:
        os.environ["VARCHA_LIBRARY"] = str(args.library)
    library = _abi.library_path()
    _abi.lib()  # Check that the input loads on this host and implements the expected ABI.
    version = tomllib.loads((workspace / "Cargo.toml").read_text(encoding="utf-8-sig"))["workspace"]["package"]["version"]
    platform = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    tag = f"py3-none-{platform}"
    project = f"varcha-{version}"
    metadata = f"{project}.dist-info"
    files = {
        f"varcha/{name}": (here / "varcha" / name).read_bytes()
        for name in ("__init__.py", "_abi.py", "_engine.py", "_layout.py", "_python.py", "_x86.py",
                     "_cil.py", "_vmabi.py", "_wasm.py", "_lua.py", "_jit.py", "_evm.py", "_power.py",
                     "_power_system.py", "_mips.py", "_arm_mixed.py", "_arm_mops.py", "py.typed")
    }
    missing = sorted(f"varcha/{p.name}" for p in (here / "varcha").glob("*.py")
                     if f"varcha/{p.name}" not in files)
    if missing:
        raise SystemExit(f"Python modules missing from wheel manifest: {', '.join(missing)}")
    files[f"varcha/{_abi.LIBRARY}"] = library.read_bytes()
    for relative in ("coverage/x86-9600kf.md", "coverage/x86-9600kf.csv",
                     "backends/x86/FLAGS.md",
                     "tools/check_flags.rs", "backends/x86/tests/observations.rs"):
        files[f"varcha/{relative}"] = (workspace / relative).read_bytes()
    files[f"{metadata}/METADATA"] = (
        "Metadata-Version: 2.1\nName: varcha\n"
        f"Version: {version}\n"
        "Summary: Varcha multi-architecture instruction toolkit\n"
        "Requires-Python: >=3.10\n\n"
    ).encode()
    files[f"{metadata}/WHEEL"] = (
        "Wheel-Version: 1.0\nGenerator: varcha-stdlib\n"
        f"Root-Is-Purelib: false\nTag: {tag}\n"
    ).encode()
    files[f"{metadata}/RECORD"] = ("".join(
        f"{name},sha256={urlsafe_b64encode(sha256(data).digest()).decode().rstrip('=')},{len(data)}\n"
        for name, data in files.items()
    ) + f"{metadata}/RECORD,,\n").encode()
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"{project}-{tag}.whl"
    with ZipFile(path, "w") as archive:
        for name, data in files.items():
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=ZIP_DEFLATED)
    print(path.resolve())


if __name__ == "__main__":
    main()
