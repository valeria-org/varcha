"""c6sum.py OUTDIR: C6 rows per rotation; medians over rotations, ratio ranges within rotations."""
import sys, glob, os, re, statistics as st, csv
d = sys.argv[1]
streams = ["compiler16", "floating16", "compiler32", "floating32", "floating64"]
rots = sorted({int(m.group(1)) for f in os.listdir(d) for m in [re.match(r"zydis-medians-(\d+)\.csv", f)] if m})
def cb(side, s, r):
    out = {}
    for line in open(os.path.join(d, f"c-{side}-{s}-{r}.txt")):
        p = line.strip().split(",")
        if len(p) == 5 and p[1].startswith("c-decode"):
            out[p[1]] = float(p[2])
    return out
def rust(side, r):
    out = {}
    for line in open(os.path.join(d, f"inst-{side}-{r}.txt")):
        p = line.strip().split(",")
        if len(p) == 5 and p[0] in streams:
            try: out[(p[0], p[1])] = float(p[2])
            except ValueError: pass
    return out
def zy(r):
    return {row["stream"]: row for row in csv.DictReader(open(os.path.join(d, f"zydis-medians-{r}.csv")))}
def rng(v): return f"{min(v):.2f}-{max(v):.2f}"
print(f"{len(rots)} rotations")
print("stream,side,Rust inst,C batch,C+fields,Zydis visible,Zydis full,C/Rust inst,C+f/visible,C+f/full")
for s in streams:
    for side in ("main", "end"):
        rows = []
        for r in rots:
            c = cb(side, s, r); ru = rust(side, r); z = zy(r)[s]
            vis, full = float(z["visible"]), float(z["full"])
            rows.append((ru[(s, "inst")], c["c-decode"], c["c-decode+fields"], vis, full))
        med = [st.median(x[i] for x in rows) for i in range(5)]
        cr = [x[1] / x[0] for x in rows]; cv = [x[2] / x[3] for x in rows]; cf = [x[2] / x[4] for x in rows]
        print(f"{s},{side}," + ",".join(f"{m:.2f}" for m in med) + f",{rng(cr)},{rng(cv)},{rng(cf)}")
