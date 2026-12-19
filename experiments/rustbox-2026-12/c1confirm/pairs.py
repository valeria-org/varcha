"""pairs.py DIR: per job and stream, median over pairs of raw time b/a; lists cells >= 1.015 and <= 0.985,
and per stream the gate readings of b (C1 inst-next and stream, C2, C3) per run."""
import sys, glob, re, statistics, os
d = sys.argv[1]
def load(f):
    r = {}
    for line in open(f):
        p = line.strip().split(",")
        if len(p) == 5 and p[0] != "stream":
            r[(p[0], p[1])] = float(p[2])
    return r
ks = sorted({int(re.search(r"-(\d+)\.txt", f).group(1)) for f in glob.glob(d + "/a-*.txt")})
P = [(load(f"{d}/a-{k}.txt"), load(f"{d}/b-{k}.txt")) for k in ks if os.path.exists(f"{d}/b-{k}.txt")]
streams = []
for (s, j) in P[0][0]:
    if s not in streams: streams.append(s)
jobs = []
for (s, j) in P[0][0]:
    if j not in jobs: jobs.append(j)
print(f"{len(P)} pairs")
for j in jobs:
    if j in ("iced", "yaxpeax", "iced+ops"): continue
    slow, fast, allr = [], [], []
    for s in streams:
        if (s, j) not in P[0][0]: continue
        rs = [b[(s, j)] / a[(s, j)] for a, b in P]
        m = statistics.median(rs); allr.append(m)
        if m >= 1.015: slow.append(f"{s} {m:.3f}")
        if m <= 0.985: fast.append(f"{s} {m:.3f}")
    print(f"{j:15s} range {min(allr):.3f}-{max(allr):.3f}  slower>=1.5%: {', '.join(slow) or '-'}  faster>=1.5%: {', '.join(fast) or '-'}")
def rng(v): return f"{statistics.median(v):.3f} ({min(v):.3f}-{max(v):.3f})"
print("gate readings of b per run: C1 inst-next | C1 stream | C2 | C3 lengths")
for s in streams:
    B = [b for a, b in P]
    f = lambda r, j: r[(s, j)] / min(r[(s, "iced")], r[(s, "yaxpeax")])
    print(f"{s:13s} {rng([f(r,'inst-next') for r in B])} | {rng([f(r,'stream') for r in B])} | {rng([r[(s,'inst-next')]/r[(s,'iced')] for r in B])} | {rng([r[(s,'lengths')]/r[(s,'iced')] for r in B])}")
