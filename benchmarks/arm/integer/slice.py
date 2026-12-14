"""Extract the integer extension control from prepared A64 compiler inputs."""
from collections import Counter
from pathlib import Path
import struct
import sys


def extract(root):
    selected = bytearray()
    labels = []
    for stem in ("backend", "mixed", "simd", "isolated"):
        data = (root / f"{stem}.bin").read_bytes()
        names = (root / f"{stem}.names").read_text().splitlines()
        assert len(data) == 4 * len(names)
        counts = Counter()
        for name, (word,) in zip(names, struct.iter_unpack("<I", data)):
            if (word & 0x7fffc000 == 0x5ac00000       # unary
                    or word & 0x1fe00000 == 0x0b200000  # extended register
                    or word & 0xff600000 == 0x9b200000  # widening multiply
                    or word & 0xff608000 == 0x9b400000    # high product
                    or word & 0xffe0001f == 0xd4200000):  # BRK
                selected.extend(struct.pack("<I", word))
                counts[name] += 1
                labels.append(name)
        print(stem, sum(counts.values()), dict(sorted(counts.items())))
    (root / "integer.bin").write_bytes(selected)
    (root / "integer.names").write_bytes(("\n".join(labels) + "\n").encode())
    print(len(labels), "words")


if __name__ == "__main__":
    extract(Path(sys.argv[1]))
