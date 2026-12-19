import sys
p = sys.argv[1]
s = open(p).read()
pairs = [
("in the standing `inst-next` moved by at most 0.8% on the seven long-mode streams (mixed 4.17 → 4.13, cpp 6.53 → 6.56)",
 "in the standing `inst-next` moved by at most 1% on the seven long-mode streams (mixed 4.17 → 4.13, cpp 6.53 → 6.56)"),
("\n* iced on `floating64` runs at 4.55 ns, faster than on any other 64-bit stream, so the margin there is as much iced's as Varcha's.", ""),
]
for a, b in pairs:
    assert s.count(a) == 1, a[:50]
    s = s.replace(a, b)
open(p, "w").write(s)
