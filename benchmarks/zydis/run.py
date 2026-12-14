"""Build the optional native Zydis comparison and gate all requested streams before timing."""

from argparse import ArgumentParser
import csv
from hashlib import sha256, sha512
import importlib.util
import os
from pathlib import Path
import subprocess as sp
import sys
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# This script can be run with python -I -B. Resolve only the local summarizer.
sys.path.insert(0, str(HERE))
from summarize import rows, summarize
sys.path.pop(0)

ZYDIS = ("zydis-4.1.1",
         "177e84fedb3449e29ffb6c0b02a92066ba1aa8fb624facad5593902b8e08cb8a"
         "e0b20ff38c16987989c8e414d7484d09dab7917c00a8fe54aa9bab4bc90e275d")
ZYCORE = ("zycore-c-1.5.2",
          "dd410010b99e11f40ad5234d21c9857bd57e47591ed9caec45c6199bfd690f71"
          "58499659c874680f2087bfd2b6eee41f08e95c367f83af3585690ce7d20ccb87")


def extract(archive, pin, scratch):
    name, expected = pin
    if sha512(archive.read_bytes()).hexdigest() != expected:
        raise ValueError(f"{name} archive hash mismatch")
    with tarfile.open(archive, "r:gz") as src:
        src.extractall(scratch, filter="data")
    return scratch / name


def build(zydis, zycore, out):
    # Compile translation units separately. Neither side uses LTO.
    c = ["clang", "-O3", "-DNDEBUG", "-std=c17", "-DZYDIS_STATIC_BUILD", "-DZYCORE_STATIC_BUILD",
         "-DZYDIS_DISABLE_ENCODER", "-DZYDIS_DISABLE_FORMATTER", "-DZYDIS_DISABLE_SEGMENT",
         "-I", zydis / "include", "-I", zydis / "src", "-I", zycore / "include", "-c"]
    names = ("Decoder", "DecoderData", "SharedData", "Utils", "Mnemonic", "Register", "Zydis")
    objects = []
    for name in (*names, "bridge"):
        obj = out / (name + ".o")
        if name == "bridge":
            source = HERE / "bridge.c"
            c = [*c, "-Wall", "-Wextra", "-Werror"]
        else:
            source = zydis / "src" / (name + ".c")
        sp.run([*c, source, "-o", obj], cwd=out, check=True)
        objects.extend(["-C", f"link-arg={obj}"])

    compiler = ["rustc", "--edition=2024", "-O", "-Ccodegen-units=1"]
    library = [*compiler, "--crate-type=rlib", "--out-dir", out]
    core = ["--extern", f"varcha_core={out / 'libvarcha_core.rlib'}"]
    x86 = ["--extern", f"varcha_x86={out / 'libvarcha_x86.rlib'}"]
    sp.run([*library, ROOT / "crates/core/src/lib.rs", "--crate-name", "varcha_core",
            "--cfg", 'feature="format"'], cwd=out, check=True)
    features = [arg for feat in ("format", "info", "encode", "asm", "relocate")
                for arg in ("--cfg", f'feature="{feat}"')]
    sp.run([*library, ROOT / "backends/x86/src/lib.rs", "--crate-name", "varcha_x86",
            *core, *features], cwd=out, check=True)
    exe = out / ("compare.exe" if os.name == "nt" else "compare")
    sp.run([*compiler, "-L", out, *core, *x86, *objects, HERE / "main.rs", "-o", exe],
           cwd=out, check=True)
    return exe


def log_build(out, exe):
    # Paths and LF-normalized source bytes identify both Rust crates. The
    # executable digest is for local provenance only and can vary by build.
    digest = sha256()
    for folder in ("crates/core/src", "backends/x86/src"):
        files = (ROOT / folder).rglob("*.rs")
        for path in sorted(files, key=lambda p: p.relative_to(ROOT).as_posix()):
            digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
            digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
    with (out / "build.csv").open("w", newline="", encoding="utf-8") as file:
        w = csv.writer(file, lineterminator="\n")
        w.writerow(("name", "value"))
        for tool, option in (("rustc", "-vV"), ("clang", "--version")):
            lines = sp.check_output([tool, option], text=True).splitlines()
            w.writerow((tool, lines[0]))
            w.writerow((tool + "_target", next(x.split(": ", 1)[1] for x in lines
                                              if x.startswith(("host:", "Target:")))))
        w.writerow(("source_sha256", digest.hexdigest()))
        for name in ("bridge.c", "main.rs"):
            w.writerow((name + "_sha256", sha256((HERE / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()))
        w.writerow(("exe_sha256", sha256(exe.read_bytes()).hexdigest()))
        for name, checksum in (ZYDIS, ZYCORE):
            w.writerow((name + "_archive_sha512", checksum))


def legacy_inputs(tests, out):
    spec = importlib.util.spec_from_file_location("legacy", HERE.parent / "x86-legacy/run.py")
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    generator.OUT = out / "legacy"
    generator.OUT.mkdir()
    generator.workloads(tests, paired=True)
    return generator.OUT


def inputs(amd64, legacy, only):
    sources = {}
    if amd64:
        sources[64] = amd64.resolve()
    if legacy:
        sources.update({16: legacy.resolve(), 32: legacy.resolve()})
    selected = set()
    args = []
    for row in rows(HERE / "streams.csv"):
        bits, name = int(row["bits"]), row["stream"]
        if bits not in sources or (only and name not in only):
            continue
        selected.add(name)
        folder = sources[bits]
        binary = folder / f"{name}.bin"
        data = binary.read_bytes()
        if sha256(data).hexdigest() != row["sha256"] or len(data) != int(row["bytes"]):
            raise ValueError(f"unrecognized stream {binary}")
        widths = "-"
        if row["widths_sha256"]:
            widths = folder / f"{name}.widths"
            bounds = widths.read_bytes()
            if (sha256(bounds).hexdigest() != row["widths_sha256"] or sum(bounds) != len(data)
                    or len(bounds) != int(row["instructions"]) or not all(1 <= b <= 15 for b in bounds)):
                raise ValueError(f"invalid boundary oracle {widths}")
        args.extend([name, str(bits), row["instructions"], binary, widths])
    if not selected or (only and selected != set(only)):
        raise ValueError("requested stream has no matching pin or input directory")
    return args


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--zydis", required=True, type=Path, help="Zydis v4.1.1 .tar.gz")
    parser.add_argument("--zycore", required=True, type=Path, help="Zycore-C v1.5.2 .tar.gz")
    parser.add_argument("--out", required=True, type=Path, help="new directory for build and results")
    parser.add_argument("--amd64", type=Path, help="prepared .bin and .widths directory")
    origin = parser.add_mutually_exclusive_group()
    origin.add_argument("--legacy", type=Path, help="prepared 16/32-bit streams directory")
    origin.add_argument("--legacy-tests", type=Path, help="iced Intel tests directory for fixture generation")
    parser.add_argument("--only", action="append", metavar="STREAM", help="explicit subset, repeatable")
    parser.add_argument("--rounds", default=0, type=int, help="0 checks only, 16 reproduces the full run")
    parser.add_argument("--minimum", default=65536, type=int, help="instruction floor per timed sample")
    args = parser.parse_args()
    if args.rounds < 0 or args.rounds % 8 or args.minimum <= 0:
        parser.error("use a non-negative multiple of 8 rounds and a positive instruction floor")
    if not (args.amd64 or args.legacy or args.legacy_tests):
        parser.error("supply at least one family of input streams")
    out = args.out.resolve()
    out.mkdir(parents=True)
    legacy = legacy_inputs(args.legacy_tests, out) if args.legacy_tests else args.legacy
    cases = inputs(args.amd64, legacy, args.only)
    with tempfile.TemporaryDirectory(dir=out) as folder:
        zydis = extract(args.zydis, ZYDIS, Path(folder))
        zycore = extract(args.zycore, ZYCORE, Path(folder))
        exe = build(zydis, zycore, out)
    log_build(out, exe)
    sp.run([exe, str(args.rounds), str(args.minimum), *cases], cwd=out, check=True)
    if args.rounds:
        summarize(out, args.rounds, args.minimum)


if __name__ == "__main__":
    main()
