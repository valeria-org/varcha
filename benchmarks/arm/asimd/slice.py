"""Extract Advanced SIMD arithmetic, copies and structures from the pinned streams."""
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
            if word >> 24 in (0x0c,0x0d,0x4c,0x4d,0x0e,0x0f,0x2e,0x2f,
                              0x4e,0x4f,0x5e,0x5f,0x6e,0x6f,0x7e,0x7f):
                selected.extend(struct.pack("<I", word))
                counts[name] += 1
                labels.append(name)
        print(stem, sum(counts.values()), dict(sorted(counts.items())))
    if not labels:
        raise ValueError("No matching words")
    (root / "asimd.bin").write_bytes(selected)
    (root / "asimd.names").write_bytes(("\n".join(labels) + "\n").encode())
    print(len(labels), "words, SHA-256", sha256(selected).hexdigest())


if __name__ == "__main__":
    extract(Path(sys.argv[1]))
