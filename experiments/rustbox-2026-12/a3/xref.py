"""Cross-reference the mxcsr-class mnemonics with every reference on rustbox.

Usage: python3 -I xref.py LEDGER XED_DATAFILES LLVM_JSON BDDISASM_INSTRUCTIONS ZYDIS_DEFS
"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ledger, xed_dir, llvm_json, bdd_dir, zydis_defs = sys.argv[1:6]
want = sys.argv[6] if len(sys.argv) > 6 else "?mxcsr-class"

names = defaultdict(int)
if not want.startswith("?"):
    for n in want.split(","):
        names[n] = 0
for line in (open(ledger) if want.startswith("?") else []):
    f = line.rstrip("\r\n").split("|")
    if f[0] == "mode":
        continue
    if want in f[4:10]:
        names[f[3]] += 1

# XED
xed = defaultdict(set)
for p in Path(xed_dir).rglob("*isa*.txt"):
    rec = {}
    for line in open(p, errors="replace"):
        line = line.split("#", 1)[0].rstrip()
        if line.strip() == "}":
            if "ICLASS" in rec:
                n = rec["ICLASS"].lower()
                attrs = set(rec.get("ATTRIBUTES", "").split())
                keep = sorted(a for a in attrs if "MXCSR" in a or "ROUND" in a or a in ("SIMD_SCALAR",))
                ops = rec.get("OPERANDS", "")
                mx = "MXCSR-op" if "MXCSR" in ops else ""
                xed[n].add((rec.get("EXCEPTIONS", "-"), " ".join(keep) or "noMXCSR", mx, p.parent.name))
            rec = {}
            continue
        m = re.match(r"\s*([A-Z_]+)\s*:\s*(.*)", line)
        if m and m.group(1) in ("ICLASS", "EXCEPTIONS", "ATTRIBUTES", "OPERANDS"):
            rec[m.group(1)] = m.group(2).strip()

# LLVM
d = json.load(open(llvm_json))
llvm = defaultdict(set)
for k, r in d.items():
    if not isinstance(r, dict) or "AsmString" not in r:
        continue
    a = r["AsmString"]
    if not isinstance(a, str):
        continue
    mn = a.split("\t")[0].split(" ")[0].strip().lower()
    if not mn:
        continue
    uses = [u["def"] for u in r.get("Uses", []) if isinstance(u, dict)]
    llvm[mn].add((("raise" if r.get("mayRaiseFPException") else "noraise"),
                  ("MXCSR" if "MXCSR" in uses else "noMXCSR")))

# bddisasm
bdd = defaultdict(set)
for p in Path(bdd_dir).glob("table_*.dat"):
    for line in open(p, errors="replace"):
        if line.startswith("#") or ";" not in line:
            continue
        parts = [x.strip() for x in line.split(";")]
        mn = parts[0].lower()
        meta = parts[4] if len(parts) > 4 else ""
        x = re.search(r"\bx:([A-Z|]+)", meta)
        e = re.search(r"\be:([A-Z0-9]+)", meta)
        bdd[mn].add(((x.group(1) if x else "-"), (e.group(1) if e else "-")))

# Zydis
zy = defaultdict(set)
for line in open(zydis_defs, errors="replace"):
    m = re.search(r"ZYDIS_MNEMONIC_([A-Z0-9_]+).*?ZYDIS_EXCEPTION_CLASS_([A-Z0-9_]+)", line)
    if m:
        zy[m.group(1).lower()].add(m.group(2))

def fmt(s):
    return "; ".join(" ".join(x for x in t if x) for t in sorted(s)) if s else "ABSENT"

for n in sorted(names):
    print(f"{n} ({names[n]})")
    print(f"   xed : {fmt(xed.get(n))}")
    print(f"   llvm: {fmt(llvm.get(n))}")
    print(f"   bdd : {fmt(bdd.get(n))}")
    print(f"   zyd : {fmt(zy.get(n))}")
