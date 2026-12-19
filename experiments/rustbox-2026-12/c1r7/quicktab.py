# quicktab.py OUTDIR LABEL NBIN NRUNS : medians per binary, ratio to binary 0, and median per-run ratio to iced
import sys, statistics as st, re
d, l, n, k = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
res = {}; loads = []
for i in range(n):
    for r in range(1, k + 1):
        run = {}
        for line in open(f"{d}/{l}-{i}-{r}.txt"):
            if line.startswith('# label'):
                loads.append(re.search(r'load_before=(\S+)', line).group(1))
            f = line.strip().split(',')
            if len(f) == 5 and f[0] != 'stream':
                run[(f[0], f[1])] = float(f[2])
        for (s, j), v in run.items():
            res.setdefault((s, j), {}).setdefault(i, []).append(v)
            res.setdefault((s, j + '/iced'), {}).setdefault(i, []).append(v / run[(s, 'iced')])
print('loads', ' '.join(loads))
print(f"{'stream':9s} {'job':16s} " + " ".join(f"{'b'+str(i):>15s}" for i in range(n)))
for (s, j), v in res.items():
    if j == 'iced/iced': continue
    base = st.median(v[0])
    print(f"{s:9s} {j:16s} " + " ".join(f"{st.median(v[i]):6.3f} ({st.median(v[i])/base:5.3f})" for i in range(n)))
