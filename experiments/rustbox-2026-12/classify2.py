import json, collections, re
import varcha as v
rows = json.load(open("nasm-final-rows.json"))
p = v.Profile.default(v.Target.X86)
def esc(b):
    i = 0
    while b[i] in (0x26,0x2e,0x36,0x3e,0x64,0x65,0x66,0x67,0xf0,0xf2,0xf3) or 0x40 <= b[i] <= 0x4f: i += 1
    return {0x62: "EVEX", 0xc4: "VEX", 0xc5: "VEX", 0xd5: "REX2", 0x8f: "XOP"}.get(b[i], "legacy")
def sub(r):
    o = bytes.fromhex(r["h"]); n = bytes.fromhex(r["r"]) if r["r"] else b""
    i = v.decode(p, o, 0x1000)
    intel = i.format(v.Syntax.INTEL)
    pseudo = intel.split()[0] in ("{evex}", "{vex}") and not r["t"].startswith("{")
    if pseudo: return f"Intel listing has {intel.split()[0]}, NASM listing has none: {esc(o)} -> {esc(n)}"
    if esc(o) != esc(n): return f"encoding space {esc(o)} -> {esc(n)}"
    if len(n) == len(o) and esc(o) == "VEX" and (o[2] ^ n[2]) & 0x80 and r["first"].startswith(("vfmadd","vfmsub","vfnm","vpcmov","vpperm","vpermil2","vpshl","vprot","vpsha")): return "FMA4/XOP operand form (VEX.W)"
    if len(n) == len(o): return "same length"
    return "shorter" if len(n) < len(o) else "longer"
groups = collections.defaultdict(collections.Counter); examples = {}
for r in rows:
    if r["shared"]: continue
    kind, k = r["cat"]
    if kind == "changed" and k == "same listing":
        s = sub(r)
    elif kind == "changed":
        s = k
    else:
        s = "rejected: " + k
    groups[s][r["first"]] += 1
    examples.setdefault(s, (r["h"], r["r"], r["t"]))
for s, c in sorted(groups.items(), key=lambda x: -sum(x[1].values())):
    print(f"{sum(c.values()):5} {s}  e.g. {examples[s]}")
    print("        ", ", ".join(f"{m} {n}" for m, n in c.most_common(14)))
