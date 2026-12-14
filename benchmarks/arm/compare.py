"""Compile archived and current Arm backends offline and compare only A64 profiles."""
from argparse import ArgumentParser
import csv
from hashlib import sha256
import os
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def resources(out, name, dest):
    # Reuse the static Microsoft x64 ABI inspection in the development harness.
    sys.path.insert(0, str(HERE.parent / "stages"))
    from prepare import report
    sys.path.pop(0)
    dest.mkdir(parents=True, exist_ok=True)
    parts = report(out / f"{name}.o", dest, name)
    file = dest / f"{name}.csv"
    with file.open(encoding="utf-8") as src:
        rows = list(csv.DictReader(src))
    peak = max(int(row["stackalloc"] or 0) + int(row["push_bytes"] or 0) for row in rows)
    print(f"{name} {len(parts)} code sections, largest local frame {peak} bytes", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--full", "--all-features", dest="full", action="store_true",
                        help="include A64 format, encode, asm, relocate and info features")
    parser.add_argument("--asimd-profiles", action="store_true",
                        help="run the dedicated A64 SIMD profile differential against the pre-change tree")
    parser.add_argument("--compact-baseline", action="store_true",
                        help="also check and time the old compact API, when present")
    parser.add_argument("--decode-only", action="store_true", help="skip downstream timing stages")
    parser.add_argument("--transfers", action="store_true",
                        help="check the A64 register-offset space and pair operand timing with --compact-baseline")
    parser.add_argument("--fp-transfers", action="store_true",
                        help="include the A64 FP transfer selector, profile and adjacent-class comparison")
    parser.add_argument("--integers", action="store_true",
                        help="include A64 scalar integer extension, exception and adjacent-class checks")
    parser.add_argument("--scalar-fp", action="store_true",
                        help="include A64 scalar FP selectors, profiles and neighboring SIMD")
    parser.add_argument("--asimd", action="store_true",
                        help="include Advanced SIMD copies, data, structures and neighboring words")
    parser.add_argument("--raw", action="store_true",
                        help="print raw nanoseconds, counts and checksums from each decode measurement")
    parser.add_argument("--extra-stream", action="append", default=[], metavar="NAME",
                        help="also load NAME.bin and NAME.names from --streams")
    parser.add_argument("--retained", type=Path, metavar="CSV",
                        help="also measure filling and visiting retained compact records")
    parser.add_argument("--resources", type=Path, help="directory for static Windows x64 resource CSVs")
    parser.add_argument("--streams", type=Path, help="directory created by prepare.py")
    parser.add_argument("--farm", type=Path, help="optional fARM64 reference checkout")
    parser.add_argument("--cycles", type=int, default=0, help="timing cycles after successful checks")
    args = parser.parse_args()
    base = args.baseline.resolve(strict=True)
    if base == ROOT:
        parser.error("Choose a separate baseline tree")
    if args.asimd_profiles and (not args.full or args.compact_baseline or args.farm or args.streams):
        parser.error("--asimd-profiles requires --full and a standalone comparison")
    if args.retained and (not args.streams or not args.compact_baseline):
        parser.error("--retained needs --streams and --compact-baseline")
    if args.transfers and not args.compact_baseline:
        parser.error("--transfers requires --compact-baseline")
    if args.cycles < 0 or args.cycles and not args.streams:
        parser.error("Use --streams and a positive --cycles for timings")
    if args.extra_stream and not args.streams:
        parser.error("--extra-stream requires --streams")
    names = ["backend", "mixed", *args.extra_stream]
    if len(set(names)) != len(names) or not all(n.isascii() and n.isidentifier() for n in names):
        parser.error("Use distinct ASCII identifiers as stream names")
    if args.streams:
        for name in names:
            path = args.streams/f"{name}.bin"
            print(f"{name} SHA-256 {sha256(path.read_bytes()).hexdigest()}", flush=True)
    for path in (ROOT / "crates/core/src").rglob("*.rs"):
        if (base / path.relative_to(ROOT)).read_bytes() != path.read_bytes():
            raise ValueError(f"{path} differs from baseline, need the same shared core")
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        rustc = ["rustc", "-O", "-C", "codegen-units=1", "--out-dir", out]
        links = []

        def build(name, crate, features, options=(), edition="2024", measure=False):
            flags = [*rustc, crate, "--edition", edition, "--crate-name", name, "--crate-type=rlib"]
            for feature in features:
                flags.extend(["--cfg", f'feature="{feature}"'])
            if measure:
                flags.append("--emit=link,asm,obj")
            run([*flags, *options], cwd=out, check=True)
            if measure:
                resources(out, name, args.resources)
            lib = out / f"lib{name}.rlib"
            links.extend(["--extern", f"{name}={lib}"])
            return lib

        full = ["format", "encode", "asm", "relocate", "info"] if args.full else []
        core = build("varcha_core", ROOT/"crates/core/src/lib.rs", full[:1])
        for name, tree in [("archived", base), ("current", ROOT)]:
            build(name, tree/"backends/arm/src/lib.rs", full,
                  ["--extern", f"varcha_core={core}"], measure=bool(args.resources))
        if args.asimd_profiles:
            run([*rustc, HERE / "availability.rs", "--edition", "2024", "-L", out, *links],
                cwd=out, check=True)
            run([out / ("availability.exe" if os.name == "nt" else "availability")], cwd=out, check=True)
            return
        if args.resources:
            probes = ["--cfg", "compact_baseline"] if args.compact_baseline else []
            run([*rustc, HERE / "probe.rs", "--crate-type=rlib", "--emit=asm,obj",
                 "--edition", "2024", "-L", out, *links, *probes], cwd=out, check=True)
            resources(out, "probe", args.resources)
        if args.full:
            links.extend(["--cfg", "with_format"])
        if args.compact_baseline:
            links.extend(["--cfg", "compact_baseline"])
        if args.decode_only:
            links.extend(["--cfg", "decode_only"])
        if args.transfers:
            links.extend(["--cfg", "transfers"])
        if args.fp_transfers:
            links.extend(["--cfg", "fp_transfers"])
        if args.integers:
            links.extend(["--cfg", "integers"])
        if args.scalar_fp:
            links.extend(["--cfg", "scalar_fp"])
        if args.asimd:
            links.extend(["--cfg", "asimd"])
        if args.raw:
            links.extend(["--cfg", "raw_samples"])
        if args.farm:
            build("farm", args.farm.resolve(strict=True)/"src/lib.rs",
                  ["sme", "sve", "crypto", "full"], edition="2021")
            links.extend(["--cfg", "farm"])
        run([*rustc, HERE / "compare.rs", "--edition", "2024", "-L", out, *links], cwd=out, check=True)
        exe = out / ("compare.exe" if os.name == "nt" else "compare")
        inputs = [args.streams.resolve(), *args.extra_stream] if args.streams else []
        run([exe, str(args.cycles), *inputs], cwd=out, check=True)
        if args.retained:
            run([*rustc, HERE / "word/retained.rs", "--edition", "2024", "-L", out, *links],
                cwd=out, check=True)
            measure = out / ("retained.exe" if os.name == "nt" else "retained")
            result = run([measure, args.streams.resolve(), *names], cwd=out, check=True,
                         capture_output=True)
            args.retained.write_bytes(result.stdout)


if __name__ == "__main__":
    main()
