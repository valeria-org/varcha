import re, sys, subprocess, collections
import varcha as v
rows = []
for line in open(sys.argv[1]):
    m = re.match(r"^nasm-relative default: ([0-9a-f]+) -> (None|Some\(\"([0-9a-f]*)\"\)) `(.*)`$", line.rstrip("\n"))
    if m: rows.append(m[1])
BASE = 0x80000000
p = v.Profile.default(v.Target.X86)
opts = v.X86FormatOptions(v.Syntax.NASM, show_branch_size=True)
items = []
for k, h in enumerate(rows):
    i = v.decode(p, bytes.fromhex(h), BASE + 16 * k)
    items.append((h, i, i.format_with(opts)))
def assemble(keep):
    src = ["bits 64", "default abs", f"org {BASE:#x}"]
    for k in keep:
        src += [f"times {16*k} - ($ - $$) db 0x90", f"v{k}:", items[k][2], f"e{k}:"]
    src += [f"dd v{k} - $$, e{k} - $$" for k in keep]
    open("rel.asm", "w").write("\n".join(src) + "\n")
    return subprocess.run(["nasm", "-Werror=label-orphan", "-f", "bin", "-o", "rel.bin", "rel.asm"], capture_output=True, text=True)
keep = list(range(len(items))); msgs = {}
for _ in range(8):
    r = assemble(keep)
    if r.returncode == 0: break
    bad = set()
    for m in re.finditer(r"^rel\.asm:(\d+): error: (.*)$", r.stderr, re.M):
        n = int(m[1])
        if n >= 6 and (n - 6) % 4 in (0, 2):
            k = keep[(n - 6) // 4]; bad.add(k); msgs.setdefault(k, m[2])
    if not bad: sys.exit(r.stderr[:500])
    keep = [k for k in keep if k not in bad]
out = open("rel.bin", "rb").read()
table = len(out) - 8 * len(keep)
res = {}
for j, k in enumerate(keep):
    a, b = (int.from_bytes(out[table + 8*j + 4*x: table + 8*j + 4*x + 4], "little") for x in (0, 1))
    res[k] = out[a:b].hex()
c = collections.Counter(); ex = {}
for k, (h, i, text) in enumerate(items):
    rip = any(o.kind == v.Kind.MEM and o.value.target is not None for o in i.operands)
    if k not in res: kind = "rejected: " + re.sub(r"`[^']*'", "`X'", msgs.get(k, "?"))
    elif res[k] == h: kind = "exact"
    else: kind = "changed"
    key = (kind, "rip-relative" if rip else "branch", "" if rip else text.split()[0])
    c[key] += 1; ex.setdefault(key, (h, res.get(k), text))
print(len(items), "default non-exact relative lines")
for k, n in sorted(c.items(), key=lambda x: -x[1]): print(n, k, ex[k])
