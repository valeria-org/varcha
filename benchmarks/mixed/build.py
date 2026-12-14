"""Reproduce the mixed x86-64 input from Rust source without linking or running it."""

import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parents[1] / "target" / "benchmarks" / "x86-mixed.bin"
EXPECTED = "08300eae7e2e17033b224a1126ce6f8154cab7b9e3399b8658f087f9dc5ad33b"


def text_sections(obj):
    """Read ordinary AMD64 COFF section records from this rustc object."""
    machine, count, optional = struct.unpack_from("<HH12xH", obj)
    if machine != 0x8664 or optional != 0 or 20 + count * 40 > len(obj):
        raise ValueError("Expected an AMD64 COFF object with no optional header")
    for index in range(count):
        name, size, offset, flags = struct.unpack_from("<8s8xII12xI", obj, 20 + 40 * index)
        if size == 0 or not flags & 0x20000020:  # IMAGE_SCN_MEM_EXECUTE or IMAGE_SCN_CNT_CODE
            continue
        if name.rstrip(b"\0") != b".text" or offset + size > len(obj):
            raise ValueError(f"Unexpected code section at index {index}")
        yield obj[offset:offset + size]


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUTPUT.parent) as tmp:
        obj = Path(tmp) / "workload.obj"
        subprocess.run([
            "rustc", "workload.rs", "--edition", "2024", "--target", "x86_64-pc-windows-msvc",
            "--crate-type=lib", "--emit=obj", "-C", "opt-level=s", "-C", "codegen-units=1",
            "-C", "panic=abort", "-C", "target-cpu=x86-64", "-o", str(obj),
        ], cwd=HERE, check=True)
        parts = list(text_sections(obj.read_bytes()))
    data = b"".join(parts)
    digest = hashlib.sha256(data).hexdigest()
    if len(parts) != 10 or digest != EXPECTED:
        raise SystemExit(
            f"Found {len(parts)} code sections and SHA-256 {digest}. "
            "The pinned corpus requires the output of rustc 1.100.1. No file was written."
        )
    OUTPUT.write_bytes(data)
    print(f"{OUTPUT}  {len(data)} bytes  SHA-256 {digest}")


if __name__ == "__main__":
    main()
