"""Build an additional x86-64 input from a frozen tree, without executing the object."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stages"))
from prepare import read_sections, llvm_widths
sys.path.pop(0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--llvm", type=Path, required=True)
    args = parser.parse_args()
    base = args.baseline.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        # Use a different subsystem and optimization policy from the training stream.
        subprocess.run(["cargo", "rustc", "--release", "--frozen", "--target-dir", tmp,
                        "-p", "varcha-arm", "--all-features", "--",
                        "--emit=obj", "-Ccodegen-units=1", "-Copt-level=s"],
                       cwd=base, check=True)
        obj, = Path(tmp).rglob("varcha_arm-*.o")
        sections = read_sections(obj.read_bytes())
        lengths = llvm_widths(args.llvm.resolve(strict=True), sections)
    code = b"".join(sections)
    if not lengths or not all(1 <= n <= 15 for n in lengths) or sum(lengths) != len(code):
        raise SystemExit("incomplete or invalid x86 instruction boundaries")
    print(f"{len(sections)} executable sections")
    args.output.mkdir(parents=True, exist_ok=True)
    for name, data in [("holdout.bin", code), ("holdout.widths", lengths)]:
        path = args.output / name
        path.write_bytes(data)
        print(f"{path}  {len(data)} bytes  SHA-256 {sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
