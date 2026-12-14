"""Extract scalar FP from prepared A64 compiler inputs, preserving order."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import sys


def extract(root):
    selected = bytearray()
    labels = []
    for stem in ("backend", "mixed", "simd", "isolated"):
        data = (root / f"{stem}.bin").read_bytes()
        names = (root / f"{stem}.names").read_text().splitlines()
        counts = Counter()
        for name, (word,) in zip(names, struct.iter_unpack("<I", data), strict=True):
            if word >> 24 in (0x1e, 0x9e, 0x1f):
                selected.extend(struct.pack("<I", word))
                counts[name] += 1
                labels.append(name)
        print(stem, sum(counts.values()), dict(sorted(counts.items())))
    if not labels:
        raise ValueError("No scalar FP words")
    (root / "scalarfp.bin").write_bytes(selected)
    (root / "scalarfp.names").write_bytes(("\n".join(labels) + "\n").encode())
    print(len(labels), "words, SHA-256", sha256(selected).hexdigest())


if __name__ == "__main__":
    extract(Path(sys.argv[1]))
