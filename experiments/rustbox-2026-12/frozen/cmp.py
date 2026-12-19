import re, sys
from pathlib import Path
S = Path(sys.argv[1])
points = sys.argv[2:]
def size(c):
    f = S / (f"hist-{c}-size.md" if c not in ("HEAD-old", "HEAD-new") else {"HEAD-old": "footprint-size-oldprobe.md", "HEAD-new": "footprint-size-newprobe.md"}[c])
    out = {}
    for line in f.read_text().splitlines():
        m = re.match(r"\| ([^|]+) \| ([\d,]+) \| ([\d,]+) \| ([\d,]+) \|", line)
        if m: out[m[1]] = tuple(int(x.replace(",", "")) for x in m.groups()[1:])
    return out
def stack(c):
    f = S / (f"hist-{c}-stack.md" if not c.startswith("HEAD") else "footprint-stack.md")
    out = {}
    for line in f.read_text().splitlines():
        m = re.match(r"\| `([^`]+)`( \([a-z]+\))? \| (\d+) \|", line)
        if m: out[m[1] + (m[2] or "")] = int(m[3])
    return out
sz = {c: size(c) for c in points}
for row in sz[points[0]]:
    print(row[:44].ljust(44), " ".join(f"{sz[c].get(row, (0,0,0))[0]:>9,}/{sz[c].get(row,(0,0,0))[1]:>8,}" for c in points))
st = {c: stack(c) for c in points}
keys = sorted(set().union(*st.values()))
for k in keys:
    vals = [st[c].get(k) for c in points]
    if len(set(vals)) > 1:
        print(k[:44].ljust(44), " ".join(f"{v if v is not None else '-':>18}" for v in vals))
