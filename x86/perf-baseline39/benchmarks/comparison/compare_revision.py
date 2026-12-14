"""Compare two local Varcha decoders against the same buffers using only rustc and Python."""

from argparse import ArgumentParser
import os
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="Local Varcha revision with compatible core and x86 APIs")
    parser.add_argument("fixtures", type=Path, help="iced/src/UnitTests/Intel at eb021de2c929")
    parser.add_argument("--all-features", action="store_true", help="Enable all features in both backends")
    args = parser.parse_args()
    baseline = args.baseline.resolve(strict=True)
    fixtures = args.fixtures.resolve(strict=True)
    if baseline == ROOT:
        parser.error("Choose a separate baseline tree")
    with TemporaryDirectory(prefix="varcha-compare-") as directory:
        out = Path(directory)
        rustc = ["rustc", "--edition=2024", "-O", "-C", "codegen-units=1", "--out-dir", out]
        links = []

        def build(name, crate, features, dependencies=()):
            flags = [*rustc, crate, "--crate-name", name, "--crate-type=rlib"]
            if args.all_features:
                for feature in features:
                    flags.extend(["--cfg", f'feature="{feature}"'])
            run([*flags, *dependencies], cwd=out, check=True)
            library = out / f"lib{name}.rlib"
            links.extend(["--extern", f"{name}={library}"])
            return library

        for name, tree in (("archived", baseline), ("current", ROOT)):
            core = build(name + "_core", tree / "crates/core/src/lib.rs", ("format",))
            build(name + "_x86", tree / "backends/x86/src/lib.rs",
                  ("format", "info", "encode", "asm", "relocate"),
                  ["--extern", f"varcha_core={core}"])
        exe = out / ("compare_revision.exe" if os.name == "nt" else "compare_revision")
        run([*rustc, HERE / "compare_revision.rs", "-L", out, *links], cwd=out, check=True)
        run([exe, fixtures], cwd=out, check=True)


if __name__ == "__main__":
    main()
