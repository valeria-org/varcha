import sys
from pathlib import Path
for name in sys.argv[1:]:
    p = Path(name)
    b = p.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    p.write_bytes(b)
