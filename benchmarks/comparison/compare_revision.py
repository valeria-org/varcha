"""Compare Varcha x86 decoders using rustc and Python. Fixture bytes are data only."""

from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
from subprocess import PIPE, run
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def reference_links():
    """Use only the external workspace's frozen reference graph."""
    build = run(
        ["cargo", "build", "--release", "--frozen", "--features", "yaxpeax",
         "--bin", "varcha-comparison", "--message-format", "json-render-diagnostics",
         "--target-dir", HERE / "target/reference"],
        cwd=HERE, stdout=PIPE, check=True, env={**os.environ, "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"},
    )
    wanted = {"iced_x86": "iced", "yaxpeax_x86": "yaxpeax_x86", "yaxpeax_arch": "yaxpeax_arch"}
    links = []
    directories = set()
    for line in build.stdout.splitlines():
        item = json.loads(line)
        if item["reason"] != "compiler-artifact":
            continue
        libraries = [Path(p) for p in item["filenames"] if p.endswith(".rlib")]
        directories.update(p.parent for p in libraries)
        if item["target"]["name"] in wanted:
            name = wanted.pop(item["target"]["name"])
            (library,) = libraries
            links.extend(["--extern", f"{name}={library}"])
    for directory in sorted(directories):
        links.extend(["-L", f"dependency={directory}"])
    if wanted:
        raise RuntimeError(f"Missing reference libraries {wanted}")
    return links


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="local Varcha revision with compatible core and x86 APIs")
    parser.add_argument("fixtures", type=Path, help="iced/src/UnitTests/Intel at eb021de2c929")
    parser.add_argument("--all-features", action="store_true", help="enable all features in both backends")
    parser.add_argument("--stream", type=Path, action="append", nargs=2, default=[],
                        metavar=("CODE", "WIDTHS"),
                        help="also check a compiler-produced x86-64 stream and independent instruction lengths")
    parser.add_argument("--redundant-selectors", action="store_true",
                        help="check expanded SSE and HRESET coverage against same-length selector controls")
    parser.add_argument("--scalar-repeat", action="store_true",
                        help="bridge scalar F2/F3 coverage with same-length archived prefix controls")
    parser.add_argument("--xabort-flow", action="store_true",
                        help="require the old XABORT fallthrough classification and check its conditional replacement")
    parser.add_argument("--structural-jmpabs", action="store_true",
                        help="require archived invalid JMPABS W=1 and check structural output via its W=0 neighbor")
    parser.add_argument("--rex2-xstate", action="store_true",
                        help="check the four seeded forbidden REX2 state forms against archived REX controls")
    parser.add_argument("--wide", action="store_true",
                        help="include the opcode, ModRM, address, prefix and profile matrices")
    parser.add_argument("--vector-matrix", action="store_true",
                        help="include AMD64 vector prefixes, payloads, ModRM and truncation checks")
    parser.add_argument("--packed-selectors", action="store_true",
                        help="include AMD64 packed selector and LLVM anchor checks on matched AVX10 snapshots")
    parser.add_argument("--compare-avx10", action="store_true",
                        help="include AVX10.1 alternatives when the archive supports converged vectors")
    parser.add_argument("--expand-rounds", type=int,
                        help="also check full, retained and slot projections, timing N rounds after --references")
    parser.add_argument("--packed-rounds", type=int,
                        help="also check deferred projections, timing complete eight-round rotations after --references")
    parser.add_argument("--field-rounds", type=int,
                        help="also check physical fields and time both fresh and retained views")
    parser.add_argument("--field-legacy", type=Path, metavar="CORPUS",
                        help="also use the paired x86-legacy workloads in --field-rounds")
    parser.add_argument("--operand-rounds", type=int,
                        help="also check reusable x86 operands and time complete six-round rotations after --references")
    parser.add_argument("--vector-rounds", type=int, default=0,
                        help="after --references, time two compact APIs on the supplied streams")
    parser.add_argument("--vector-profiles", action="store_true",
                        help="include both CPU profiles on every stream in --vector-rounds")
    parser.add_argument("--capture-replays", type=Path, nargs=2, metavar=("CORPUS", "OUT"),
                        help="extract the primary/fallback study's compact controls into a fresh directory")
    parser.add_argument("--vector-resources", type=Path,
                        help="report x64 MSVC COFF code and unwind sizes in a fresh directory")
    parser.add_argument("--full-only", action="store_true",
                        help="control run against a candidate tree predating CompactDecoder")
    parser.add_argument("--references", action="store_true",
                        help="cross-check every stream with iced and yaxpeax using the frozen comparison workspace")
    parser.add_argument("--cpp512-mask-controls", action="store_true",
                        help="audit 15 pinned yaxpeax failures on cpp512.bin and omit only that timing")
    parser.add_argument("--cycles", type=int, default=0,
                        help="balanced timing cycles per checked stream after --references (default 0, checks only)")
    args = parser.parse_args()
    if args.capture_replays and (args.full_only or args.capture_replays[1].exists()):
        parser.error("--capture-replays requires the compact API and a fresh output directory")
    if args.references and (not args.stream or args.full_only):
        parser.error("--references needs at least one --stream and the compact API")
    if args.cycles < 0 or (args.cycles and not args.references):
        parser.error("Use --references and a positive --cycles to enable timings")
    if args.packed_selectors and args.full_only:
        parser.error("--packed-selectors requires the compact API")
    if args.compare_avx10 and not args.vector_matrix:
        parser.error("--compare-avx10 needs --vector-matrix")
    if args.vector_profiles and not args.references:
        parser.error("--vector-profiles needs --references")
    if args.vector_rounds < 0 or (args.vector_rounds and not args.references):
        parser.error("--vector-rounds needs --references and a baseline with CompactDecoder")
    if args.expand_rounds is not None and (not args.references or args.expand_rounds < 0):
        parser.error("--expand-rounds needs --references and a baseline with the stream and compact APIs")
    if args.packed_rounds is not None and (
            not args.references or args.packed_rounds < 0 or args.packed_rounds % 8):
        parser.error("--packed-rounds needs --references and a non-negative multiple of 8")
    if args.operand_rounds is not None and (
            not args.references or args.operand_rounds < 0 or args.operand_rounds % 6):
        parser.error("--operand-rounds needs --references and a non-negative multiple of 6")
    if args.field_rounds is not None and (
        not args.references or args.field_rounds < 0 or args.field_rounds % 4
    ):
        parser.error("--field-rounds needs --references and a non-negative multiple of 4")
    if args.field_legacy and args.field_rounds is None:
        parser.error("--field-legacy needs --field-rounds")
    if args.field_legacy:
        from csv import DictReader
        with (HERE.parent / "x86-legacy/paired-inputs.csv").open(newline="", encoding="utf-8") as file:
            for row in DictReader(file):
                for ext, key in (("bin", "sha256"), ("widths", "fixture_widths_sha256")):
                    path = args.field_legacy / f"{row['stream']}.{ext}"
                    if row[key] and sha256(path.read_bytes()).hexdigest() != row[key]:
                        parser.error(f"--field-legacy requires the paired corpus, hash mismatch in {path}")
    if args.vector_resources:
        args.vector_resources.mkdir(parents=True, exist_ok=False)
        import sys
        sys.path.insert(0, str(HERE.parent / "stages"))
        from prepare import report
    baseline = args.baseline.resolve(strict=True)
    fixtures = args.fixtures.resolve(strict=True)
    if baseline == ROOT:
        parser.error("Choose a separate baseline tree")
    checker_args = []
    if args.cpp512_mask_controls:
        pairs = [(code, widths) for code, widths in args.stream if code.name == "cpp512.bin"]
        if not args.references or len(pairs) != 1:
            parser.error("--cpp512-mask-controls requires --references and a single cpp512.bin")
        if tuple(sha256(path.read_bytes()).hexdigest() for path in pairs[0]) != (
            "3fde731aedd4631f5c8bf2c19104451881fa5315b9f17da78ead9f9e759c3b97",
            "d45d4c5bd1c78c0e9028901c17c524a1bc71542cf0d3459830bcfc9df4e0af18",
        ):
            parser.error("--cpp512-mask-controls only applies to the pinned cpp512 bytes and widths")
        checker_args.append("--cpp512-mask-controls")
    inputs = []
    for code, widths in args.stream:
        for path in (code, widths):
            data = path.read_bytes()
            inputs.append(path.resolve(strict=True))
            print(f"{path}  {len(data)} bytes  SHA-256 {sha256(data).hexdigest()}", flush=True)
    with TemporaryDirectory(prefix="varcha-compare-") as directory:
        out = Path(directory)
        rustc = ["rustc", "--edition=2024", "-O", "-C", "codegen-units=1", "--out-dir", out]
        links = []

        def build(name, crate, features, dependencies=()):
            flags = [*rustc, crate, "--crate-name", name, "--crate-type=rlib"]
            if args.vector_resources:
                flags.append("--emit=asm,obj,link")
            if args.all_features:
                for feature in features:
                    flags.extend(["--cfg", f'feature="{feature}"'])
            run([*flags, *dependencies], cwd=out, check=True)
            if args.vector_resources and name.endswith(("_x86", "_stream")):
                report(out / f"{name}.o", args.vector_resources, name)
            library = out / f"lib{name}.rlib"
            links.extend(["--extern", f"{name}={library}"])
            return library

        for name, tree in (("archived", baseline), ("current", ROOT)):
            core = build(name + "_core", tree / "crates/core/src/lib.rs", ("format",))
            x86 = build(name + "_x86", tree / "backends/x86/src/lib.rs",
                        ("format", "info", "encode", "asm", "relocate"),
                        ["--extern", f"varcha_core={core}"])
            if args.expand_rounds is not None:
                build(name + "_stream", tree / "crates/disasm/src/lib.rs", (),
                      ["--cfg", 'feature="x86"', "--extern", f"varcha_core={core}", "--extern", f"x86={x86}"])
        exe = out / ("compare_revision.exe" if os.name == "nt" else "compare_revision")
        options = []
        if not args.full_only:
            options.extend(["--cfg", "compare_compact"])
        if args.redundant_selectors:
            options.extend(["--cfg", "redundant_selectors"])
        if args.scalar_repeat:
            options.extend(["--cfg", "scalar_repeat"])
        if args.xabort_flow:
            options.extend(["--cfg", "xabort_flow"])
        if args.structural_jmpabs:
            options.extend(["--cfg", "structural_jmpabs"])
        if args.rex2_xstate:
            options.extend(["--cfg", "rex2_xstate"])
        if args.operand_rounds is not None or args.packed_selectors:
            options.extend(["--cfg", "compare_operands_into"])
        if args.vector_matrix:
            options.extend(["--cfg", "vector_matrix"])
        if args.packed_selectors:
            options.extend(["--cfg", "packed_selectors"])
        if args.compare_avx10 or args.packed_selectors:
            options.extend(["--cfg", "compare_avx10"])
        if args.wide:
            options.extend(["--cfg", "wide_matrix"])
        run([*rustc, HERE / "compare_revision.rs", "-L", out, *links, *options], cwd=out, check=True)
        run([exe, fixtures, *inputs], cwd=out, check=True)
        if args.capture_replays:
            corpus, destination = args.capture_replays
            capture = out / ("replay.exe" if os.name == "nt" else "replay")
            run([*rustc, HERE / "primary/replay.rs", "-L", out, *links], cwd=out, check=True)
            run([capture, corpus.resolve(strict=True), destination.resolve()], cwd=out, check=True)
        if args.references:
            refs = reference_links()
            checker = out / ("check_streams.exe" if os.name == "nt" else "check_streams")
            run([*rustc, HERE / "check_streams.rs", "-L", out, *links, *refs], cwd=out, check=True)
            run([checker, str(args.cycles), *checker_args, *inputs], cwd=out, check=True)
            if args.expand_rounds is not None:
                pair = out / ("expand_pair.exe" if os.name == "nt" else "expand_pair")
                run([*rustc, HERE / "expand_pair.rs", "-L", out, *links], cwd=out, check=True)
                run([pair, str(args.expand_rounds), "100000", *inputs], cwd=out, check=True)
            if args.packed_rounds is not None:
                pair = out / ("packed_pair.exe" if os.name == "nt" else "packed_pair")
                run([*rustc, HERE / "packed_pair.rs", "-L", out, *links], cwd=out, check=True)
                run([pair, str(args.packed_rounds), "65536", *inputs], cwd=out, check=True)
            if args.field_rounds is not None:
                pair = out / ("paired.exe" if os.name == "nt" else "paired")
                legacy = args.field_legacy.resolve(strict=True) if args.field_legacy else "-"
                run([*rustc, HERE / "fields/paired.rs", "-L", out, *links, *refs], cwd=out, check=True)
                run([pair, str(args.field_rounds), "131072", legacy, *inputs], cwd=out, check=True)
            if args.operand_rounds is not None:
                pair = out / ("operand_pair.exe" if os.name == "nt" else "operand_pair")
                run([*rustc, HERE / "operand_pair.rs", "-L", out, *links], cwd=out, check=True)
                run([pair, str(args.operand_rounds), "65536", *inputs], cwd=out, check=True)
            if args.vector_rounds or args.vector_profiles:
                pair = out / ("vector_pair.exe" if os.name == "nt" else "vector_pair")
                options = ["--cfg", "vector_profiles"] if args.vector_profiles else []
                run([*rustc, HERE / "vector_pair.rs", "-L", out, *links, *options], cwd=out, check=True)
                run([pair, str(args.vector_rounds), "300000", *inputs], cwd=out, check=True)


if __name__ == "__main__":
    main()
