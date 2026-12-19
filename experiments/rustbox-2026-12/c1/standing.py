# standing.py OUTDIR LABEL N : table from runs LABEL-a1..aN (base) and LABEL-b1..bN (final)
import sys, statistics as st
d, l, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
NAMES = ["mixed","backend","cpp","holdout","sse","avx","evex","address16","arithmetic16","branch16","compiler16","address32","arithmetic32","branch32","compiler32"]
runs = {'a': [], 'b': []}
for x in 'ab':
    for i in range(1, n+1):
        r = {}
        for line in open(f"{d}/{l}-{x}{i}.txt"):
            f = line.strip().split(',')
            if len(f) == 5 and f[0] != 'stream':
                r[(f[0], f[1])] = float(f[2])
        runs[x].append(r)
def med(x, s, j):
    return st.median(r[(s, j)] for r in runs[x])
def ratios(x, s, num, den):
    out = []
    for r in runs[x]:
        d_ = min(r[(s, k)] for k in den)
        out.append(r[(s, num)] / d_)
    return min(out), max(out)
def rng(a):
    lo, hi = a
    return f"{lo:.2f}" if f"{lo:.2f}" == f"{hi:.2f}" else f"{lo:.2f}–{hi:.2f}"
print("| Stream | iced | yaxpeax | inst-next | summary | compact | inst | full | iced+ops | inst+access | inst+kinds | stream | C1 | C2 | C3 |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for s in NAMES:
    if ('%s' % s, 'iced') not in runs['b'][0]: continue
    cells = [f"{med('b', s, 'iced'):.2f}", f"{med('b', s, 'yaxpeax'):.2f}"]
    for j in ['inst-next','summary','compact','inst','full']:
        cells.append(f"{med('a', s, j):.2f} → {med('b', s, j):.2f}")
    cells.append(f"{med('b', s, 'iced+ops'):.2f}")
    for j in ['inst+access','inst+kinds','stream']:
        cells.append(f"{med('a', s, j):.2f} → {med('b', s, j):.2f}")
    for (num, den) in [('inst-next', ['iced','yaxpeax']), ('inst-next', ['iced']), ('summary', ['iced'])]:
        cells.append(f"{rng(ratios('a', s, num, den))} → {rng(ratios('b', s, num, den))}")
    print(f"| {s} | " + " | ".join(cells) + " |")
