"""sum.py FILES... : median over runs of each (stream, job) median; prints selected jobs per stream."""
import sys, statistics, collections
jobs = ["iced", "yaxpeax", "inst-next", "stream", "visit", "summary", "lengths", "inst"]
d = collections.defaultdict(list)
order = []
for f in sys.argv[1:]:
    for line in open(f):
        p = line.strip().split(",")
        if len(p) == 5 and p[0] != "stream" and not line.startswith("#"):
            try:
                v = float(p[2])
            except ValueError:
                continue
            d[(p[0], p[1])].append(v)
            if p[0] not in order:
                order.append(p[0])
print("stream," + ",".join(jobs) + ",C1 inst-next,C2,C3 lengths")
for s in order:
    m = {j: statistics.median(d[(s, j)]) for j in jobs if d.get((s, j))}
    fast = min(m.get("iced", 1e9), m.get("yaxpeax", 1e9))
    c1 = m["inst-next"] / fast if "inst-next" in m else float("nan")
    c2 = m["inst-next"] / m["iced"] if "inst-next" in m else float("nan")
    c3 = m["lengths"] / m["iced"] if "lengths" in m else float("nan")
    print(s + "," + ",".join(f"{m.get(j, float('nan')):.2f}" for j in jobs) + f",{c1:.3f},{c2:.3f},{c3:.3f}")
