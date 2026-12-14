"""Produce a compiler workload for compare_revision.py without linking or executing inputs."""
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
    parser.add_argument("baseline", type=Path, help="frozen Varcha source checkout")
    parser.add_argument("output", type=Path, help="output directory for cpp.bin and cpp.widths")
    parser.add_argument("--clangxx", default="clang++")
    parser.add_argument("--llvm", type=Path, required=True, help="path to LLVM-C.dll")
    parser.add_argument("--vector-width", type=int, choices=(256, 512),
                        help="also enable x86-64-v3 or v4 and select the preferred vector width")
    args = parser.parse_args()
    options = []
    stem = "cpp"
    if args.vector_width:
        cpu = "x86-64-v3" if args.vector_width == 256 else "x86-64-v4"
        options = ["-march=" + cpu, f"-mprefer-vector-width={args.vector_width}"]
        stem += str(args.vector_width)
    base = args.baseline.resolve(strict=True)
    subprocess.run([args.clangxx, "--version"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "client.obj"
        subprocess.run(
            [args.clangxx, "-O3", "-std=c++17", "-c", *options,
             "-I", base / "bindings/c/include", "-I", base / "bindings/cpp/include",
             base / "consumers/examples/client.cpp", "-o", obj],
            cwd=base, check=True,
        )
        sections = read_sections(obj.read_bytes())
        lengths = llvm_widths(args.llvm.resolve(strict=True), sections)
    code = b"".join(sections)
    if not lengths or not all(1 <= n <= 15 for n in lengths) or sum(lengths) != len(code):
        raise SystemExit("incomplete or invalid x86 instruction boundaries")
    print(f"{len(sections)} executable sections")
    args.output.mkdir(parents=True, exist_ok=True)
    for name, data in [(stem + ".bin", code), (stem + ".widths", lengths)]:
        path = args.output / name
        path.write_bytes(data)
        print(f"{path}  {len(data)} bytes  SHA-256 {sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
