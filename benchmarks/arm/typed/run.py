"""Compile an offline pair, check conformance, then time only on explicit request."""
from argparse import ArgumentParser
import csv
from hashlib import sha256
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WIN = sys.platform == "win32"
SUFFIX = ".exe" if WIN else ""
FLAGS = ["--edition=2024", "-O", "-Ccodegen-units=1", "-Cstrip=symbols"]
FEATURES = ["arm", "asm", "layout", "encode"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def sources(root):
    result = {}
    for project in ("crates/core", "crates/layout", "backends/arm", "crates/disasm"):
        source = root / project / "src"
        require((source / "lib.rs").is_file(), f"missing {source}")
        h = sha256()
        for path in sorted(source.rglob("*.rs"), key=lambda p: p.relative_to(source).as_posix()):
            h.update(path.relative_to(source).as_posix().encode() + b"\0")
            h.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
        result[project] = h.hexdigest()
    return result


def compile_rust(out, source, name, links, flags=()):
    args = ["rustc", *FLAGS, "--crate-name", name, "-L", str(out), *flags]
    for alias, lib in links.items():
        args.extend(["--extern", f"{alias}={lib}"])
    sp.run([*args, source], cwd=out, check=True)
    return out / (name + SUFFIX)


def libs(out, trees):
    def library(tree, path, name, links, features=()):
        flags = ["--crate-type=rlib", *(f'--cfg=feature="{f}"' for f in features)]
        compile_rust(out, tree / path / "src/lib.rs", name, links, flags)
        return out / f"lib{name}.rlib"

    core = library(trees[0], "crates/core", "varcha_core", {})
    layout = library(trees[0], "crates/layout", "varcha_layout", {"varcha_core": core})
    result = {}
    for name, tree in zip(("archived", "current"), trees):
        arm = library(tree, "backends/arm", name + "_arm", {"varcha_core": core}, ["asm", "encode"])
        links = {"varcha_core": core, "varcha_layout": layout, "arm": arm}
        result[name] = library(tree, "crates/disasm", name, links, FEATURES)
    return result


def reference(out, tools):
    rows = [line.split("|") for line in (HERE / "fixtures.psv").read_text().splitlines()]
    wire = bytes.fromhex("".join(h for h, _ in rows if h != "-"))
    require(len(wire) == 256, "need four independent 16-instruction blocks")
    if tools:
        mc = tools / ("llvm-mc" + SUFFIX)
        version = sp.check_output([mc, "--version"], text=True).splitlines()[1].strip()
        asm = ".text\n" + "\n".join(s for _, s in rows) + "\n"
        sp.run([mc, "-triple=aarch64", "-filetype=obj", "-o", "fixtures.o", "-"],
               cwd=out, text=True, input=asm, check=True)
        sp.run([tools / ("llvm-objcopy" + SUFFIX), "-j", ".text", "-O", "binary",
                "fixtures.o", "fixtures.bin"], cwd=out, check=True)
        require((out / "fixtures.bin").read_bytes() == wire, "LLVM disagrees with fixtures.psv")
    else:
        version = "pinned LLVM MC bytes only"
    return {"reference": version, "wire_sha256": sha256(wire).hexdigest()}


def windows_sizes(out, name, exe):
    # This project-local helper reads COFF sections and MSVC unwind directives.
    sys.path.insert(0, str(HERE.parents[1] / "stages"))
    from prepare import report
    sys.path.pop(0)
    pe = exe.read_bytes()
    start = struct.unpack_from("<I", pe, 60)[0]
    require(pe[start:start + 4] == b"PE\0\0", "bad image")
    machine, n, optional = struct.unpack_from("<HH12xH", pe, start + 4)
    require(machine == 0x8664, "expected x64 host")
    row = {}
    for i in range(n):
        section, size = struct.unpack_from("<8sI", pe, start + 24 + optional + 40 * i)
        if section.rstrip(b"\0") in (b".text", b".rdata"):
            row[section.rstrip(b"\0").decode()] = size
    require(len(row) == 2, "missing linked sections")
    report(out / f"{name}.o", out, name)
    with (out / f"{name}.csv").open() as f:
        frame, = [r for r in csv.DictReader(f) if r["symbol"] == "typed_probe"]
    row["probe_bytes"] = int(frame["code_bytes"])
    row["local_frame"] = int(frame["stackalloc"]) + int(frame["push_bytes"])
    return row


def resources(out, links):
    # Link the same small consumer separately per revision. Never run these images.
    rows = []
    for role in ("mixed", "registers", "generic"):
        for side, lib in links.items():
            name = "probe_" + role + "_" + side
            flags = ["--cfg", "probe_" + role]
            if WIN:
                flags.append("--emit=asm,obj,link")
            exe = compile_rust(out, HERE / "probe.rs", name, {"varcha": lib}, flags)
            row = {"task": role, "version": side, "file": exe.stat().st_size}
            if WIN:
                row.update(windows_sizes(out, name, exe))
            print(row)
            rows.append(row)
    return rows

# Four blocks per cycle. The checksums cover typed form IDs and bindings
# before layout, or all output bytes for the final two workloads.
TASKS = (
    ("registers", 6, 6, 0x58eb0d63ad160aa0),
    ("immediates", 6, 6, 0x88f10e23c5220c24),
    ("test_bits", 4, 6, 0xbab646e000408df0),
    ("mixed", 16, 18, 0x17c2a855c5a802ac),
    ("generic", 6, 6, 0x58eb0d63ad160aa0),
    ("mixed_layout", 16, 18, 0xce25479d4367436e),
    ("layout", 16, 18, 0xce25479d4367436e),
)
WIRE = "1d2b76ff7d82a53f9e75f4544ab8c1ef9d84cb598491053807e59615bb122425"
HEADER = "round,task,version,cycles,blocks,instructions,statements,bytes,ns,checksum".split(",")


def preflight(text):
    sizes, errors, *rows = text.splitlines()
    require(len(rows) == len(TASKS), "missing preflight result")
    for row, (name, words, slots, token) in zip(rows, TASKS):
        require(row == f"check,{name},{words},{slots},{token:016x}", row)
    reasons = ["Operand", "Operand", "Range", "Range", "Operand", "Range", "Range",
               "Operand", "Operand", "Unbound", "Scratch(4)"]
    expected = ", ".join(f"Failure {{ statement: {1 if i < 10 else 3}, reason: {reason} }}"
                         for i, reason in enumerate(reasons))
    require(errors == f"errors,[{expected}]", errors)
    fields = sizes.split(",")
    require(fields[0] == "sizes" and len(fields) == 7, sizes)
    names = ("instruction", "statement", "mapping", "before_builder", "after_builder", "work")
    return dict(zip(names, map(int, fields[1:])))


def host():
    return dict(system=platform.platform(), cpu=platform.processor(), arch=platform.machine())


def build(args):
    trees = [args.baseline.resolve(), args.current.resolve()]
    before, after = map(sources, trees)
    for project in ("crates/core", "crates/layout"):
        require(before[project] == after[project], f"shared {project} sources differ")
    info = sp.check_output(["rustc", "-vV"], text=True)
    require("host: x86_64-" in info, "requires a native x86-64 host rustc")
    if WIN:
        require("host: x86_64-pc-windows-msvc" in info, "resource checks require MSVC ABI")
    out = args.out.resolve()
    require(not out.exists(), "use a new output directory")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        reference_info = reference(tmp, args.llvm_bin.resolve() if args.llvm_bin else None)
        require(reference_info["wire_sha256"] == WIRE, "fixture checksum changed")
        print(reference_info, flush=True)
        links = libs(tmp, trees)
        exe = compile_rust(tmp, HERE / "paired.rs", "paired", links)
        check = sp.check_output([exe, "check"], text=True)
        sizes = preflight(check)
        print(check, sizes, flush=True)
        manifest = {
            "host": host(), "compiler": info, "flags": FLAGS, "features": FEATURES,
            "before": before, "after": after, "inputs": reference_info, "checks": check,
            "sizes": sizes, "probes": resources(tmp, links), "exe_sha256": digest(exe),
        }
        out.mkdir(parents=True)
        shutil.copy2(exe, out / exe.name)
        (out / "build.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Preflight passed. No timings collected.")


def validate(text, rounds=16, cycles=None):
    """Check all paired rows, including their order, before computing a statistic."""
    rows = csv.reader(text.splitlines())
    require(next(rows, []) == HEADER, "unexpected CSV header")
    require(rounds >= 2 and rounds % 2 == 0, "rounds must be positive and even")
    samples = {name: [] for name, *_ in TASKS}
    for r in range(rounds):
        for j in range(len(TASKS)):
            k = (r + j) % len(TASKS)
            name, words, slots, checksum = TASKS[k]
            versions = ("before", "after")
            pair = {}
            for version in versions[::-1] if (r + k) % 2 else versions:
                row = next(rows, [])
                require(len(row) == len(HEADER), f"missing or malformed row {r + 1} {name}")
                if cycles is None:
                    cycles = int(row[3])
                require(cycles > 0, "cycles must be positive")
                blocks = 4 * cycles
                count = words * blocks
                emitted = 4 * count if name in ("layout", "mixed_layout") else 0
                expected = [r + 1, name, version, cycles, blocks, count, slots * blocks, emitted]
                require(row[:8] == list(map(str, expected)), f"order or count mismatch: {row}")
                require(row[9] == f"{checksum * cycles % (1 << 64):016x}", f"checksum mismatch: {row}")
                ns = int(row[8])
                require(ns > 0, f"invalid duration: {row}")
                pair[version] = ns / count
            samples[name].append((pair["before"], pair["after"]))
    require(next(rows, None) is None, "extra measurements")
    return samples


def summarize(samples):
    from statistics import median
    print("task,before_ns_per_instruction,after_ns_per_instruction,paired_delta_ns,paired_delta_percent,faster_pairs,pairs")
    for task, pairs in samples.items():
        before, after = zip(*pairs)
        delta = median(b - a for a, b in pairs)
        percent = median(100 * (b / a - 1) for a, b in pairs)
        faster = sum(b < a for a, b in pairs)
        print(f"{task},{median(before):.4f},{median(after):.4f},{delta:+.4f},{percent:+.2f},{faster},{len(pairs)}")


def metadata(path):
    info = json.loads((path / "build.json").read_text(encoding="utf-8"))
    require(info["inputs"]["wire_sha256"] == WIRE, "unexpected fixture digest")
    require(preflight(info["checks"]) == info["sizes"], "incorrect preflight metadata")
    require(info["flags"] == FLAGS and info["features"] == FEATURES, "unexpected compile flags")
    require(len(info["probes"]) == 6, "missing size controls")
    return info


def measure(args):
    out = args.path.resolve()
    exe = out / ("paired" + SUFFIX)
    info = metadata(out)
    require(digest(exe) == info["exe_sha256"] and info["host"] == host(), "changed host or executable")
    require(0 < args.cycles <= 10_000_000, "invalid cycle count")
    require(2 <= args.rounds <= 4096 and not args.rounds % 2, "need an even number of rounds")
    flags = 0
    if args.above_normal:
        require(WIN, "--above-normal is Windows only")
        flags = sp.ABOVE_NORMAL_PRIORITY_CLASS
    raw, details = out / "raw.csv", out / "run.json"
    require(not raw.exists() and not details.exists(), "use a clean build directory")
    result = sp.check_output([exe, "time", str(args.rounds), str(args.cycles)],
                             creationflags=flags, text=True)
    samples = validate(result, args.rounds, args.cycles)
    with raw.open("x", encoding="ascii", newline="") as f:
        f.write(result)
    record = dict(cycles=args.cycles, rounds=args.rounds, above_normal=args.above_normal,
                  build_sha256=digest(out / "build.json"), raw_sha256=digest(raw))
    with details.open("x", encoding="utf-8", newline="") as f:
        json.dump(record, f, indent=2)
        f.write("\n")
    summarize(samples)


def verify(args):
    raw = args.path
    rounds, cycles = args.rounds, args.cycles
    if raw.is_dir():
        metadata(raw)
        record = json.loads((raw / "run.json").read_text(encoding="utf-8"))
        require(record["build_sha256"] == digest(raw / "build.json"), "build record changed")
        raw = raw / "raw.csv"
        require(record["raw_sha256"] == digest(raw), "raw CSV changed")
        require(rounds in (None, record["rounds"]) and cycles in (None, record["cycles"]),
                "measurement settings changed")
        rounds, cycles = record["rounds"], record["cycles"]
    data = raw.read_text(encoding="utf-8-sig")
    samples = validate(data, 16 if rounds is None else rounds, cycles)
    if raw.resolve() == HERE / "windows.csv":
        for name, expected in (
                ("fixtures.psv", "3356d635d4388b53a0e0854195872ce914fb4d0a363bc6a3a6562d5e1b4d82c1"),
                ("windows-resources.csv", "aace2d463c97dec42234f9a8b2ee3d05c6086589e0d06adcb5ac387815d8d89a")):
            contents = (HERE / name).read_text(encoding="ascii")
            require(sha256(contents.encode("ascii")).hexdigest() == expected, f"{name} changed")
        require(sha256(data.encode("ascii")).hexdigest() ==
                "2beefc07cdd1f58bdf1c66b492f637379b230f7cfd8edec1a57c9a8781af22f1",
                "published timing rows changed")
    summarize(samples)


def main():
    parser = ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    b = commands.add_parser("build", help="build, check both revisions and collect static resource data")
    b.add_argument("baseline", type=Path)
    b.add_argument("out", type=Path)
    b.add_argument("--current", type=Path, default=ROOT)
    b.add_argument("--llvm-bin", type=Path, help="directory with llvm-mc and llvm-objcopy")
    b.set_defaults(action=build)
    t = commands.add_parser("time", help="explicitly run a verified build")
    t.add_argument("--above-normal", action="store_true")
    t.set_defaults(action=measure)
    v = commands.add_parser("verify", help="verify a saved run directory or standalone raw CSV")
    v.set_defaults(action=verify)
    for command in (t, v):
        command.add_argument("path", type=Path)
        command.add_argument("--cycles", type=int, default=1024 if command is t else None)
        command.add_argument("--rounds", type=int, default=16 if command is t else None)
    args = parser.parse_args()
    args.action(args)


if __name__ == "__main__":
    main()
