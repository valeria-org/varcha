"""sum.py DIR: per-stream C1 (inst-next / min(iced, yaxpeax)) per run, C2 (inst-next / iced), C3 (lengths / iced)."""
import sys, glob, statistics
d = sys.argv[1]
runs = []
for f in sorted(glob.glob(d + "/*.txt")):
    r = {}
    for line in open(f):
        p = line.strip().split(",")
        if len(p) == 5 and p[0] != "stream":
            r[(p[0], p[1])] = float(p[2])
    if r: runs.append(r)
streams = []
for (s, j) in runs[0]:
    if s not in streams: streams.append(s)
def rng(v): return f"{statistics.median(v):.3f} ({min(v):.3f}-{max(v):.3f})"
print(f"{len(runs)} runs")
worst = 0
for s in streams:
    c1 = [r[(s, "inst-next")] / min(r[(s, "iced")], r[(s, "yaxpeax")]) for r in runs]
    c2 = [r[(s, "inst-next")] / r[(s, "iced")] for r in runs]
    worst = max(worst, max(c1))
    row = [s.ljust(13), "C1", rng(c1), "C2", rng(c2)]
    if (s, "lengths") in runs[0]:
        row += ["C3", rng([r[(s, "lengths")] / r[(s, "iced")] for r in runs])]
    if (s, "stream") in runs[0]:
        row += ["C1stream", rng([r[(s, "stream")] / min(r[(s, "iced")], r[(s, "yaxpeax")]) for r in runs])]
    print(" ".join(row))
print(f"highest single C1 run {worst:.3f}")
