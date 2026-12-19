"""standsum.py DIR: standing table, median of the three runs' medians per side; C1/C3 ranges per run."""
import sys, os, glob, statistics as st, collections
d = sys.argv[1]
def load(f):
    r = {}
    for line in open(f):
        p = line.strip().split(",")
        if len(p) == 5 and p[0] != "stream" and not line.startswith("#"):
            try: r[(p[0], p[1])] = float(p[2])
            except ValueError: pass
    return r
A = [load(f) for f in sorted(glob.glob(os.path.join(d, "a-*.txt")))]
B = [load(f) for f in sorted(glob.glob(os.path.join(d, "b-*.txt")))]
streams = []
for (s, j) in A[0]:
    if s not in streams: streams.append(s)
def med(runs, s, j): return st.median(r[(s, j)] for r in runs)
def rng(v): return f"{min(v):.2f}–{max(v):.2f}" if f"{min(v):.2f}" != f"{max(v):.2f}" else f"{min(v):.2f}"
print("| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | inst | C1 inst-next | C1 stream | C2 inst-next | C3 lengths |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for s in streams:
    def c1(runs, j): return [r[(s, j)] / min(r[(s, "iced")], r[(s, "yaxpeax")]) for r in runs]
    def c2(runs): return [r[(s, "inst-next")] / r[(s, "iced")] for r in runs]
    def c3(runs): return [r[(s, "lengths")] / r[(s, "iced")] for r in runs]
    cells = [f"{med(B, s, 'iced'):.2f}", f"{med(B, s, 'yaxpeax'):.2f}"]
    for j in ["inst-next", "stream", "visit", "summary", "lengths", "inst"]:
        cells.append(f"{med(A, s, j):.2f} → {med(B, s, j):.2f}")
    cells.append(f"{rng(c1(A, 'inst-next'))} → {rng(c1(B, 'inst-next'))}")
    cells.append(f"{rng(c1(A, 'stream'))} → {rng(c1(B, 'stream'))}")
    cells.append(f"{rng(c2(A))} → {rng(c2(B))}")
    cells.append(f"{rng(c3(A))} → {rng(c3(B))}")
    print(f"| {s} | " + " | ".join(cells) + " |")
