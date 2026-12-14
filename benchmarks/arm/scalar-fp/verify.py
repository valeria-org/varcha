"""Check the recorded scalar FP samples and optionally the original compiler inputs."""
import argparse
import hashlib
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
COMMON = runpy.run_path(HERE.parent / "fp-transfer/verify.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--streams", type=Path)
    folder = parser.parse_args().streams
    observations = COMMON["read"]("streams.csv", HERE)
    expected = [("backend", 147934), ("mixed", 454), ("simd", 290),
                ("isolated", 90536), ("integer", 712), ("scalarfp", 152)]
    if [(o["stream"], int(o["instructions"])) for o in observations] != expected:
        raise ValueError("unexpected streams or counts")
    for row in observations:
        if 4 * int(row["instructions"]) != int(row["bytes"]):
            raise ValueError("inconsistent word count")
        if folder:
            for ext, digest in [(".bin", "sha256"), (".names", "names_sha256")]:
                path = (folder / row["stream"]).with_suffix(ext)
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() != row[digest]:
                    raise ValueError(f"{path} differs")
            names = data.splitlines()
            if len(names) != int(row["instructions"]) or len(set(names)) != int(row["distinct_spellings"]):
                raise ValueError("invalid spelling count")
    size, total, medians, pairs = COMMON["check"](HERE)
    if medians != COMMON["read"]("medians.csv", HERE) or pairs != COMMON["read"]("paired.csv", HERE):
        raise ValueError("recorded results differ from samples")
    print(f"{size} samples covering {total} instructions verified")


if __name__ == "__main__":
    main()
