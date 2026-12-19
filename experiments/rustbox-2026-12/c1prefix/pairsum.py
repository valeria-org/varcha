"""pairsum.py DIR [JOB...]: per-pair ratios b/a of (job / own iced) and of raw job time; medians and ranges."""
import sys, glob, os, re, statistics, collections
d = sys.argv[1]
jobs = sys.argv[2:] or ["inst-next", "stream", "summary", "lengths"]
def load(f):
    r = {}
    for line in open(f):
        p = line.strip().split(",")
        if len(p) == 5 and p[0] != "stream" and not line.startswith("#"):
            r[(p[0], p[1])] = float(p[2])
    return r
ks = sorted({int(re.search(r"-(\d+)\.txt", f).group(1)) for f in glob.glob(os.path.join(d, "a-*.txt"))})
runs = [(load(os.path.join(d, f"a-{k}.txt")), load(os.path.join(d, f"b-{k}.txt"))) for k in ks
        if os.path.exists(os.path.join(d, f"b-{k}.txt"))]
streams = []
for (s, j) in runs[0][0]:
    if s not in streams: streams.append(s)
print(f"{len(runs)} pairs; cells: median of per-pair (b/iced_b)/(a/iced_a) [min-max]; then b C1 range, b/iced range")
hdr = ["stream"] + [f"{j} rel" for j in jobs] + ["C1 a", "C1 b", "C3 lengths b"]
print(",".join(hdr))
for s in streams:
    row = [s]
    for j in jobs:
        rs = []
        for a, b in runs:
            if (s, j) in a and (s, j) in b:
                rs.append((b[(s, j)] / b[(s, "iced")]) / (a[(s, j)] / a[(s, "iced")]))
        row.append(f"{statistics.median(rs):.3f} ({min(rs):.3f}-{max(rs):.3f})" if rs else "-")
    def c1(r):
        fast = min(r[(s, "iced")], r.get((s, "yaxpeax"), 1e9))
        return r[(s, "inst-next")] / fast
    ca = [c1(a) for a, b in runs]; cb = [c1(b) for a, b in runs]
    row.append(f"{statistics.median(ca):.3f} ({min(ca):.3f}-{max(ca):.3f})")
    row.append(f"{statistics.median(cb):.3f} ({min(cb):.3f}-{max(cb):.3f})")
    if (s, "lengths") in runs[0][1]:
        c3 = [b[(s, "lengths")] / b[(s, "iced")] for a, b in runs]
        row.append(f"{statistics.median(c3):.3f} ({min(c3):.3f}-{max(c3):.3f})")
    print(",".join(row))
