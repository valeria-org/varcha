"""Check AVX10 U=0 and adjacent complete inputs without executing any sample.

Optionally pass an archived backends/x86 directory to compare every record
against the reader from before structural YMM support. See AVX-CENSUS.md.
"""
from argparse import ArgumentParser
import os
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def check(archive):
    with TemporaryDirectory(prefix="varcha-ymm-") as directory:
        out = Path(directory)
        rustc = ["rustc", "--edition=2024", "-O", "-C", "codegen-units=1"]

        def build(name, crate, features, dependencies=()):
            rlib = out / f"lib{name}.rlib"
            flags = [*rustc, crate / "src/lib.rs", "--crate-name", name,
                     "--crate-type=rlib", "-o", rlib]
            for feature in features:
                flags.extend(["--cfg", f'feature="{feature}"'])
            run([*flags, *dependencies], cwd=out, check=True)
            return ["--extern", f"{name}={rlib}"]

        core = build("varcha_core", ROOT / "crates/core", ["format"])
        features = ["format", "info", "encode", "asm", "relocate"]
        links = [*core, *build("varcha_x86", ROOT / "backends/x86", features, core)]
        if archive is not None:
            links += build("prior_x86", archive.resolve(strict=True), features, core)
            links += ["--cfg", "compare_prior"]
        exe = out / ("ymm-check.exe" if os.name == "nt" else "ymm-check")
        run([*rustc, HERE / "check_ymm_revision.rs", *links, "-o", exe], cwd=out, check=True)
        run([exe], cwd=out, check=True)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="pre-change backends/x86 source directory")
    check(parser.parse_args().archive)
