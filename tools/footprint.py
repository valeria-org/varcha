"""Code size per use case for gate C7.

Builds benchmarks/footprint's probe once per feature set in release mode and
reports the size of its code (.text) and read-only data (.rdata) minus that
of the probe built with no features, which holds only the standard library
and the harness. Each probe calls the entry points of its use case on input
read at run time, so the optimizer keeps them. Run from the repository root:

    python tools/footprint.py [--llvm C:/LLVM21/bin]
"""
import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "benchmarks" / "footprint"
TARGET = ROOT / "target" / "footprint-probes"

SETS = [
    ("baseline", []),
    ("x86 decode", ["x86"]),
    ("x86 decode, format", ["x86", "format"]),
    ("x86 decode, format, encode, info, relocate", ["x86", "format", "encode", "info", "relocate"]),
    ("A64 decode", ["a64"]),
    ("A64 decode, format", ["a64", "format"]),
    ("A64 decode, format, encode, info, relocate", ["a64", "format", "encode", "info", "relocate"]),
    ("Both families, everything", ["x86", "a64", "format", "encode", "info", "relocate"]),
]


def sections(llvm: Path, exe: Path) -> dict:
    out = subprocess.run([str(llvm / "llvm-size.exe"), "-A", str(exe)],
                         check=True, capture_output=True, text=True).stdout
    sizes = {}
    for line in out.splitlines():
        m = re.match(r"^(\.\w+)\s+(\d+)\s", line)
        if m:
            sizes[m.group(1)] = int(m.group(2))
    return sizes


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--llvm", default="C:/LLVM21/bin", type=Path)
    args = parser.parse_args()
    rows = []
    for name, features in SETS:
        target = TARGET / ("-".join(features) or "baseline")
        cmd = ["cargo", "build", "--release", "--offline", "--bin", "probe", "--no-default-features"]
        if features:
            cmd += ["--features", ",".join(features)]
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        subprocess.run(cmd, check=True, cwd=CRATE, env=env, stdout=subprocess.DEVNULL)
        exe = target / "release" / "probe.exe"
        rows.append((name, sections(args.llvm, exe)))
    base = rows[0][1]
    print("| Use case | Code (.text) | Read-only data (.rdata) | Total |")
    print("|---|---:|---:|---:|")
    for name, s in rows[1:]:
        text = s.get(".text", 0) - base.get(".text", 0)
        rdata = s.get(".rdata", 0) - base.get(".rdata", 0)
        print(f"| {name} | {text:,} | {rdata:,} | {text + rdata:,} |")
    print(f"\nBaseline probe: .text {base.get('.text', 0):,}, .rdata {base.get('.rdata', 0):,} bytes.")


if __name__ == "__main__":
    sys.exit(main())
