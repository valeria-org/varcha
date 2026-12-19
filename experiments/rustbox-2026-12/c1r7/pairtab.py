# pairtab.py OUTDIR LABEL N : per-pair ratios B/A and medians, with load per run
import sys, statistics as st, re
d, l, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
res = {}
loads = {}
for x in 'ab':
    for i in range(1, n + 1):
        path = f"{d}/{l}-{x}{i}.txt"
        for line in open(path):
            if line.startswith('# label'):
                m = re.search(r'load_before=(\S+)', line); loads[(x, i)] = m.group(1)
            f = line.strip().split(',')
            if len(f) == 5 and f[0] != 'stream':
                res.setdefault((f[0], f[1], x), {})[i] = float(f[2])
print("loads: " + " ".join(f"{x}{i}={loads.get((x,i))}" for i in range(1, n + 1) for x in 'ab'))
keys = list(dict.fromkeys((s, j) for (s, j, x) in res))
print(f"{'stream':13s} {'job':10s} {'A':>7s} {'B':>7s} {'B/A':>6s}  per-pair B/A")
for s, j in keys:
    a = res.get((s, j, 'a'), {}); b = res.get((s, j, 'b'), {})
    ma, mb = st.median(a.values()), st.median(b.values())
    pr = [b[i] / a[i] for i in range(1, n + 1) if i in a and i in b]
    print(f"{s:13s} {j:10s} {ma:7.2f} {mb:7.2f} {mb/ma:6.3f}  " + " ".join(f"{r:.3f}" for r in pr))
