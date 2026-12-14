"""Validate A64 paired integer stage measurements and optional compiler inputs."""
import argparse
import hashlib
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
COMMON = runpy.run_path(HERE.parent / "fp-transfer/verify.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--streams", type=Path)
    args = parser.parse_args()
    rows = COMMON["read"]("streams.csv", HERE)
    expected = [("backend", 147934), ("mixed", 454), ("simd", 290),
                ("isolated", 90536), ("integer", 712)]
    if [(row["stream"], int(row["instructions"])) for row in rows] != expected:
        raise ValueError("unexpected streams or counts")
    for row in rows:
        count = int(row["instructions"])
        if int(row["bytes"]) != 4 * count:
            raise ValueError("invalid input length")
        if args.streams:
            root = args.streams / row["stream"]
            for ext, digest in [(".bin", "sha256"), (".names", "names_sha256")]:
                path = root.with_suffix(ext)
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() != row[digest]:
                    raise ValueError(f"{path} differs")
            names = data.splitlines()
            if len(names) != count or len(set(names)) != int(row["distinct_spellings"]):
                raise ValueError(f"invalid spelling count for {root}")
    size, total, medians, pairs = COMMON["check"](HERE)
    if medians != COMMON["read"]("medians.csv", HERE) or pairs != COMMON["read"]("paired.csv", HERE):
        raise ValueError("recorded results differ from samples")
    print(f"{size} samples covering {total} instructions verified")


if __name__ == "__main__":
    main()
