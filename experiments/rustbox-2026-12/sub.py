"""Exact substring replacement preserving line endings: sub.py FILE OLD NEW [COUNT]"""
import sys
from pathlib import Path
p = Path(sys.argv[1]); old = sys.argv[2].encode(); new = sys.argv[3].encode()
want = int(sys.argv[4]) if len(sys.argv) > 4 else 1
b = p.read_bytes()
if b"\r\n" in b and b"\n" in old:
    old = old.replace(b"\n", b"\r\n"); new = new.replace(b"\n", b"\r\n")
n = b.count(old)
if n != want:
    sys.exit(f"{p}: expected {want} got {n} for {old[:80]!r}")
p.write_bytes(b.replace(old, new))
