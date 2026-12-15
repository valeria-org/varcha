"""Build the optional native Zydis comparison and gate all requested streams before timing.

The default compares decoder stages. With --c4 it builds the Zydis formatting
and encoding rows of gate C4 instead. --rerun times a build that passed its gate."""

from argparse import ArgumentParser
import csv
from hashlib import sha256, sha512
import importlib.util
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# This script can be run with python -I -B. Resolve only the local summarizer.
sys.path.insert(0, str(HERE))
from summarize import rows, summarize, summarize_c4
sys.path.pop(0)

# Zydis translation units. Formatting and encoding add the second group.
DECODER = ("Decoder", "DecoderData", "SharedData", "Utils", "Mnemonic", "Register", "Zydis")
FORMAT_ENCODE = ("Encoder", "EncoderData", "Formatter", "FormatterBase", "FormatterBuffer",
                 "FormatterATT", "FormatterIntel", "String")
# The four pre-decoded compiler streams of benchmarks/c4.
C4_STREAMS = ("mixed", "backend", "cpp", "holdout")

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


def git(tree, *args):
    # Read-only queries. Optional locks would let status refresh the index.
    return sp.check_output(["git", "--no-optional-locks", "-C", tree, *args], text=True).strip()


def version(header, name):
    text = header.read_text(encoding="utf-8")
    value = int(re.search(rf"#define {name} 0x([0-9A-Fa-f]+)ULL", text).group(1), 16)
    return ".".join(str((value >> shift) & 0xFFFF) for shift in (48, 32, 16, 0))


def source_tree(zydis, zycore):
    # A local checkout is compiled in place and never written to. Record its
    # commit, version, a source digest and whether tracked files differ, but
    # not its local path.
    provenance = []
    for name, tree, header, macro in (
            ("zydis", zydis, "include/Zydis/Zydis.h", "ZYDIS_VERSION"),
            ("zycore", zycore, "include/Zycore/Zycore.h", "ZYCORE_VERSION")):
        tree = tree.resolve(strict=True)
        digest = sha256()
        for folder in ("include", "src"):
            files = (p for p in (tree / folder).rglob("*") if p.is_file())
            for path in sorted(files, key=lambda p: p.relative_to(tree).as_posix()):
                digest.update(path.relative_to(tree).as_posix().encode() + b"\0")
                digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
        provenance += [(name + "_commit", git(tree, "rev-parse", "HEAD")),
                       (name + "_version", version(tree / header, macro)),
                       (name + "_source_sha256", digest.hexdigest()),
                       (name + "_modified_files",
                        len(git(tree, "status", "--porcelain", "--untracked-files=no").splitlines()))]
    return provenance


def compile_c(zydis, zycore, out, disabled, names, bridge):
    # Compile translation units separately. Neither side uses LTO.
    c = ["clang", "-O3", "-DNDEBUG", "-std=c17", "-DZYDIS_STATIC_BUILD", "-DZYCORE_STATIC_BUILD",
         *(f"-DZYDIS_DISABLE_{feature}" for feature in disabled),
         "-I", zydis / "include", "-I", zydis / "src", "-I", zycore / "include", "-c"]
    objects = []
    for name in (*names, bridge):
        obj = out / (name + ".o")
        if name == bridge:
            source = HERE / (bridge + ".c")
            c = [*c, "-Wall", "-Wextra", "-Werror"]
        else:
            source = zydis / "src" / (name + ".c")
        sp.run([*c, source, "-o", obj], cwd=out, check=True)
        objects.extend(["-C", f"link-arg={obj}"])
    return objects


def executable(out, name):
    return out / (name + ".exe" if os.name == "nt" else name)


def build_c4(zydis, zycore, out):
    # The C4 rows time Zydis alone and link no Varcha crate.
    objects = compile_c(zydis, zycore, out, ("SEGMENT",), (*DECODER, *FORMAT_ENCODE), "c4")
    exe = executable(out, "c4")
    sp.run(["rustc", "--edition=2024", "-O", "-Ccodegen-units=1", *objects, HERE / "c4.rs",
            "-o", exe], cwd=out, check=True)
    return exe


def build(zydis, zycore, out):
    objects = compile_c(zydis, zycore, out, ("ENCODER", "FORMATTER", "SEGMENT"), DECODER, "bridge")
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
    exe = executable(out, "compare")
    sp.run([*compiler, "-L", out, *core, *x86, *objects, HERE / "main.rs", "-o", exe],
           cwd=out, check=True)
    return exe


def log_build(out, exe, provenance, c4):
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
        if not c4:
            w.writerow(("source_sha256", digest.hexdigest()))
        for name in (("c4.c", "c4.rs") if c4 else ("bridge.c", "main.rs")):
            w.writerow((name + "_sha256", sha256((HERE / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()))
        w.writerow(("exe_sha256", sha256(exe.read_bytes()).hexdigest()))
        w.writerows(provenance)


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
        sources[64] = [folder.resolve() for folder in amd64]
    if legacy:
        sources.update({16: [legacy.resolve()], 32: [legacy.resolve()]})
        # The generator also writes the long-mode x87 stream.
        sources.setdefault(64, []).append(legacy.resolve())
    selected = set()
    args = []
    for row in rows(HERE / "streams.csv"):
        bits, name = int(row["bits"]), row["stream"]
        if bits not in sources or (only and name not in only):
            continue
        selected.add(name)
        # The first listed directory holding the stream supplies it.
        folder = next((f for f in sources[bits] if (f / f"{name}.bin").exists()), sources[bits][0])
        binary = folder / f"{name}.bin"
        if not amd64 and not binary.exists():
            # Without --amd64, the 64-bit streams are the generated ones.
            continue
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
    parser.add_argument("--zydis", type=Path, help="Zydis v4.1.1 .tar.gz")
    parser.add_argument("--zycore", type=Path, help="Zycore-C v1.5.2 .tar.gz")
    parser.add_argument("--zydis-tree", type=Path, help="Zydis source checkout, instead of --zydis")
    parser.add_argument("--zycore-tree", type=Path, help="Zycore-C source checkout, instead of --zycore")
    parser.add_argument("--out", required=True, type=Path, help="new directory for build and results")
    parser.add_argument("--amd64", action="append", type=Path,
                        help="prepared .bin and .widths directory, repeatable")
    origin = parser.add_mutually_exclusive_group()
    origin.add_argument("--legacy", type=Path, help="prepared 16/32-bit streams directory")
    origin.add_argument("--legacy-tests", type=Path, help="iced Intel tests directory for fixture generation")
    parser.add_argument("--only", action="append", metavar="STREAM", help="explicit subset, repeatable")
    parser.add_argument("--c4", action="store_true",
                        help="gate C4 formatting and encoding rows on the four C4 streams")
    parser.add_argument("--rerun", action="store_true",
                        help="run the build that --out already holds, after its gate passed")
    parser.add_argument("--rounds", default=0, type=int, help="0 checks only, 16 reproduces the full run")
    parser.add_argument("--minimum", type=int,
                        help="instruction floor per timed sample, 65536 or with --c4 200000")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.rerun:
        if any((args.zydis, args.zycore, args.zydis_tree, args.zycore_tree, args.amd64,
                args.legacy, args.legacy_tests, args.only, args.c4)):
            parser.error("--rerun takes only --out, --rounds and --minimum")
        exe, *cases = (out / "arguments.txt").read_text(encoding="utf-8").splitlines()
        c4 = Path(exe).stem == "c4"
    else:
        c4 = args.c4
    # Every operation or stage takes every slot equally often.
    rotation = 4 if c4 else 8
    minimum = args.minimum or (200000 if c4 else 65536)
    if args.rounds < 0 or args.rounds % rotation or minimum <= 0:
        parser.error(f"use a non-negative multiple of {rotation} rounds and a positive instruction floor")
    if not args.rerun:
        if not (args.amd64 or args.legacy or args.legacy_tests):
            parser.error("supply at least one family of input streams")
        if c4 and (args.legacy or args.legacy_tests or not args.amd64
                   or not set(args.only or ()) <= set(C4_STREAMS)):
            parser.error("--c4 takes the x86-64 streams " + ", ".join(C4_STREAMS))
        archives, trees = (args.zydis, args.zycore), (args.zydis_tree, args.zycore_tree)
        if not (all(archives) and not any(trees) or all(trees) and not any(archives)):
            parser.error("supply either --zydis and --zycore archives or --zydis-tree and --zycore-tree")
        out.mkdir(parents=True)
        legacy = legacy_inputs(args.legacy_tests, out) if args.legacy_tests else args.legacy
        cases = inputs(args.amd64, legacy, args.only or (C4_STREAMS if c4 else None))
        builder = build_c4 if c4 else build
        if args.zydis_tree:
            provenance = source_tree(args.zydis_tree, args.zycore_tree)
            exe = builder(args.zydis_tree.resolve(), args.zycore_tree.resolve(), out)
        else:
            provenance = [(name + "_archive_sha512", checksum) for name, checksum in (ZYDIS, ZYCORE)]
            with tempfile.TemporaryDirectory(dir=out) as folder:
                zydis = extract(args.zydis, ZYDIS, Path(folder))
                zycore = extract(args.zycore, ZYCORE, Path(folder))
                exe = builder(zydis, zycore, out)
        log_build(out, exe, provenance, c4)
        # --rerun reads the executable and its stream arguments from here.
        (out / "arguments.txt").write_text("".join(f"{a}\n" for a in (exe, *cases)), encoding="utf-8")
    sp.run([exe, str(args.rounds), str(minimum), *cases], cwd=out, check=True)
    if args.rounds:
        (summarize_c4 if c4 else summarize)(out, args.rounds, minimum)


if __name__ == "__main__":
    main()
