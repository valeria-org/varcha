"""Rename A64 flag masks N, Z, C, V to NF, ZF, CF, VF in dormant code, outside comments."""
import re, sys
from pathlib import Path
SKIP = re.compile(r"const N:|; N\]|<N>|::<N|\[N\]|<const N")
for name in sys.argv[1:]:
    p = Path(name)
    lines = p.read_bytes().decode().split("\n")
    letters = "NZCV" if not name.endswith("tests/wip/cde.rs") else "NZC"
    pat = re.compile(rf"\b([{letters}])\b")
    n = 0
    for k, line in enumerate(lines):
        code, sep, comment = line.partition("//")
        if code.lstrip().startswith(("#", "use ")) or SKIP.search(code):
            continue
        new = pat.sub(r"\1F", code)
        if new != code:
            n += 1
            lines[k] = new + sep + comment
    if n:
        p.write_bytes("\n".join(lines).encode())
        print(n, name)
