"""Compile the same vectorizable C loops for three AMD64 baselines."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stages"))
from prepare import read_sections, llvm_widths


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--clang", required=True, type=Path)
    parser.add_argument("--llvm", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for name, cpu, width in (("sse", "x86-64", 128), ("avx", "x86-64-v3", 256),
                             ("evex", "x86-64-v4", 512)):
        obj = args.out / (name + ".obj")
        subprocess.run([args.clang, "--target=x86_64-pc-windows-msvc", "-O3", "-c",
                        "-march=" + cpu, "-mprefer-vector-width=" + str(width),
                        "-ffp-contract=off", "-ffreestanding", HERE / "vector.c", "-o", obj],
                       check=True)
        sections = read_sections(obj.read_bytes())
        data = b"".join(sections)
        widths = llvm_widths(args.llvm, sections)
        if not widths or sum(widths) != len(data):
            raise ValueError(f"{name} incomplete code sections")
        (args.out / (name + ".bin")).write_bytes(data)
        (args.out / (name + ".widths")).write_bytes(widths)
        print(name, len(data), len(widths), sha256(data).hexdigest(),
              sha256(widths).hexdigest())


if __name__ == "__main__":
    main()
