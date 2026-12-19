"""eol.py lf|crlf FILE... : convert line endings in place."""
import sys
from pathlib import Path
mode, files = sys.argv[1], sys.argv[2:]
for f in files:
    p = Path(f)
    data = p.read_bytes().replace(b"\r\n", b"\n")
    assert b"\r" not in data, f
    if mode == "crlf":
        data = data.replace(b"\n", b"\r\n")
    p.write_bytes(data)
    print(mode, f)
