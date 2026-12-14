"""Assemble the gate C5 stream set without running any compiled input.

Copies the four pinned compiler streams after checking their hashes,
compiles the SVE2 and SME2 C workloads with Clang, and writes four
inventory candidate streams split by the Arm top-level A64 encoding groups.
The benchmark drops inventory candidates that any engine rejects.
"""
from argparse import ArgumentParser
import csv
from hashlib import sha256
from pathlib import Path
import shutil
import struct
from subprocess import run

HERE = Path(__file__).resolve().parent
PINNED = HERE.parent / "word/streams.csv"
# Order and membership digest of the 46,379 inventory inputs, as pinned by
# backends/arm/tests/a64_inventory/inventory.py.
ORDER = "8b359843deb68ff14d5f89b393e81be60cb03daaef4956461b089304cf63724f"
FLAGS = ["--target=aarch64-none-elf", "-O3", "-ffreestanding", "-ffp-contract=fast", "-c"]
WORKLOADS = [
    ("sve", "sve.c", "-march=armv9-a+sve2"),
    ("sme", "sme.c", "-march=armv9.4-a+sme2p1+sme-f64f64+sme-i16i64+sme-f16f16+sve2p1"),
]


def sections(obj):
    if obj[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", obj, 18)[0] != 183:
        raise ValueError("expected little-endian ELF64 AArch64")
    start, = struct.unpack_from("<Q", obj, 40)
    stride, n = struct.unpack_from("<HH", obj, 58)
    if not n or stride != 64 or start + n * stride > len(obj):
        raise ValueError("invalid section table")
    for row in range(n):
        kind, flags, offset, length = struct.unpack_from("<I Q 8x Q Q", obj, start + row * stride + 4)
        if not (flags & 4 and length):
            continue
        if kind != 1 or length % 4 or offset + length > len(obj):
            raise ValueError(f"unexpected executable section {row}")
        yield obj[offset:offset+length]


def group(w):
    """Arm A64 top-level encoding group from op0 (bit 31) and op1 (28:25)."""
    op1 = w >> 25 & 15
    if op1 == 0:
        return "sme" if w >> 31 else "base"  # reserved space stays with base
    if op1 == 2:
        return "sve"
    if op1 & 7 == 7:
        return "simd"  # scalar FP and Advanced SIMD data processing
    return "base"  # immediate and register data processing, branches, loads and stores


def shuffle(items, seed=0x2545F4914F6CDD1D):
    """Deterministic Fisher-Yates with a 64-bit xorshift generator."""
    items = list(items)
    for k in range(len(items) - 1, 0, -1):
        seed ^= seed << 13 & (1 << 64) - 1
        seed ^= seed >> 7
        seed ^= seed << 17 & (1 << 64) - 1
        j = seed % (k + 1)
        items[k], items[j] = items[j], items[k]
    return items


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help="archived backend, isolated, mixed and simd streams")
    parser.add_argument("inventory", type=Path, help="inventory lines: word, canonical word, Arm record")
    parser.add_argument("output", type=Path)
    parser.add_argument("--clang", type=Path, required=True)
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    with open(PINNED, newline="") as f:
        for row in csv.DictReader(f):
            data = (args.corpus / f"{row['stream']}.bin").read_bytes()
            if sha256(data).hexdigest() != row["sha256"]:
                raise ValueError(f"{row['stream']} does not match {PINNED}")
            shutil.copyfile(args.corpus / f"{row['stream']}.bin", out / f"{row['stream']}.bin")
            rows.append((row["stream"], len(data) // 4, row["sha256"], "pinned compiler stream"))
    run([args.clang, "--version"], check=True)
    for name, source, march in WORKLOADS:
        obj = out / f"{name}.o"
        run([args.clang, *FLAGS, march, HERE / source, "-o", obj], check=True)
        code = b"".join(sections(obj.read_bytes()))
        obj.unlink()
        (out / f"{name}.bin").write_bytes(code)
        rows.append((name, len(code) // 4, sha256(code).hexdigest(), f"clang {march}"))
    lines = args.inventory.read_text(encoding="ascii").split()
    words = [int(w, 16) for w in lines[0::3]]
    order = sha256("".join(f"{w} {r}\n" for w, r in zip(lines[0::3], lines[2::3])).encode())
    if order.hexdigest() != ORDER or len(words) != 46379:
        raise ValueError("inventory does not match the pinned order digest")
    for name in ["base", "simd", "sve", "sme"]:
        chosen = shuffle(w for w in words if group(w) == name)
        data = b"".join(struct.pack("<I", w) for w in chosen)
        (out / f"inv-{name}.raw").write_bytes(data)
        rows.append((f"inv-{name}", len(chosen), sha256(data).hexdigest(), "inventory candidates"))
    with open(out / "manifest.csv", "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["stream", "words", "sha256", "source"])
        w.writerows(rows)
    for row in rows:
        print(*row)


if __name__ == "__main__":
    main()
