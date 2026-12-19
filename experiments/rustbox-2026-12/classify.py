import re, sys, json, subprocess, collections
from concurrent.futures import ThreadPoolExecutor
import varcha as v
def load(path, styles):
    out = collections.defaultdict(dict)
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"^(\S+) default: ([0-9a-f]+) -> (None|Some\(\"([0-9a-f]*)\"\)) `(.*)`$", line.rstrip("\n"))
        if m and m[1] in styles:
            out[m[1]][m[2]] = (m[4] if m[3] != "None" else None, m[5])
    return out
nasm = load(sys.argv[1], {"nasm"})["nasm"]
others = load(sys.argv[2], {"intel", "gnu-intel"})
p = v.Profile.default(v.Target.X86)
def dec(b):
    try:
        i = v.decode(p, b, 0x1000)
        return i if i.len == len(b) else None
    except v.VarchaError:
        return None
def message(line):
    with open(f"rej/{abs(hash(line))}.asm", "w") as f:
        f.write("bits 64\ndefault abs\n" + line + "\n")
    r = subprocess.run(["nasm", "-Werror=label-orphan", "-f", "bin", "-o", "/dev/null", f"rej/{abs(hash(line))}.asm"], capture_output=True, text=True)
    e = re.findall(r": error: (.*)$", r.stderr, re.M)
    return re.sub(r"`[^']*'", "`X'", e[0]) if e else ("accepted alone" if r.returncode == 0 else "?")
rejected = [(h, t) for h, (r, t) in nasm.items() if r is None]
with ThreadPoolExecutor(12) as ex:
    msgs = dict(zip([h for h, _ in rejected], ex.map(message, [t for _, t in rejected])))
rows = []
for h, (r, t) in nasm.items():
    shared = h in others["intel"] and h in others["gnu-intel"]
    intel_text = others["intel"].get(h, (None, ""))[1]
    o = dec(bytes.fromhex(h))
    first = t.split()[0]
    if r is None:
        cat = ("rejected", msgs[h])
    else:
        n = dec(bytes.fromhex(r)) if r else None
        ob, nb = bytes.fromhex(h), bytes.fromhex(r)
        if re.search(r"\[(?:nosplit )?[a-z0-9]+\*2(?: [+-] [^\]]+)?\]", t) and not re.search(r"\[[a-z0-9]+ \+ [a-z0-9]+\*2", t):
            k = "split scaled index"
        elif sorted(ob) == sorted(nb):
            k = "prefix order"
        elif n is None:
            k = "output is not one valid instruction"
        elif n.format() == o.format() and len(nb) > len(ob) and ob[0] == 0x62:
            k = "disp8*N not used"
        elif n.format() == o.format():
            k = "same listing"
        elif sorted(map(str, n.operands)) == sorted(map(str, o.operands)) and n.mnemonic == o.mnemonic:
            k = "operands swapped"
        elif n.mnemonic == o.mnemonic:
            k = "narrower register (REX.W or EVEX.W dropped)" if len(nb) <= len(ob) else "same mnemonic, other operands"
        else:
            k = "different instruction"
        cat = ("changed", k)
    rows.append(dict(h=h, r=r, t=t, shared=shared, cat=cat, first=first,
                     pseudo=("{evex}" in intel_text or "{vex}" in intel_text) and "{" not in first))
json.dump(rows, open("nasm-final-rows.json", "w"))
c = collections.Counter((r["shared"], r["cat"]) for r in rows)
for k, n in sorted(c.items(), key=lambda x: (x[0][0], -x[1])):
    print(f"{n:6} {'shared' if k[0] else 'NASM-specific'} {k[1]}")
print("NASM-specific lines whose Intel listing has {evex}/{vex} and NASM's does not:",
      sum(1 for r in rows if not r["shared"] and r["pseudo"]))
