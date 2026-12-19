import sys, os, re, csv, statistics as st
d = sys.argv[1]
streams = ["compiler16", "floating16", "compiler32", "floating32", "floating64"]
trees = ["c019428", "75f4f76", "end"]
def cb(t, s, r):
    out = {}
    p = os.path.join(d, f"c-{t}-{s}-{r}.txt")
    for line in open(p):
        q = line.strip().split(",")
        if len(q) == 5 and q[1].startswith("c-decode"):
            out[q[1]] = float(q[2])
    return out
def rust(t, r):
    out = {}
    for line in open(os.path.join(d, f"inst-{t}-{r}.txt")):
        q = line.strip().split(",")
        if len(q) == 5 and q[0] in streams:
            try: out[(q[0], q[1])] = float(q[2])
            except ValueError: pass
    return out
def zy(r):
    return {row["stream"]: row for row in csv.DictReader(open(os.path.join(d, f"zydis-medians-{r}.csv")))}
rots = [1, 2, 3]
def rng(v): return f"{min(v):.2f}-{max(v):.2f}"
print("stream,tree,Rust inst,C batch,C+fields,Zydis visible,Zydis full,C/Rust,C+f/visible,C+f/full")
for s in streams:
    for t in trees:
        rows = []
        for r in rots:
            c = cb(t, s, r); ru = rust(t, r); z = zy(r)[s]
            inst = ru.get((s, "inst"))
            rows.append((inst, c["c-decode"], c["c-decode+fields"], float(z["visible"]), float(z["full"])))
        med = [st.median(x[i] for x in rows) if rows[0][i] is not None else float("nan") for i in range(5)]
        cr = [x[1] / x[0] for x in rows if x[0]]; cv = [x[2] / x[3] for x in rows]; cf = [x[2] / x[4] for x in rows]
        print(f"{s},{t}," + ",".join(f"{m:.2f}" for m in med) + f",{rng(cr) if cr else '-'},{rng(cv)},{rng(cf)}")
