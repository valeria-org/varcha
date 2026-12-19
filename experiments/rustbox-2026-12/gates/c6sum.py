"""C6: Rust packed loop against the C batch, and C decoding with details against Zydis. c6sum.py OUT ZDIR"""
import sys, csv, statistics
OUT, Z = sys.argv[1], sys.argv[2]
RUNS = ['1', '2', '3']
med = statistics.median
def rows(f, w):
    loads = []
    out = []
    for line in open(f):
        if line.startswith('# label'): loads.append(float(line.split('load_before=')[1].split()[0]))
        if line.startswith('# end'): loads.append(float(line.split('load_after=')[1].split()[0]))
        p = line.strip().split(',')
        if line.startswith('#') or len(p) != w or p[0] == 'stream': continue
        out.append(p)
    return out, loads
allloads = []
inst = {}; nxt = {}
for r in RUNS:
    rs, l = rows(f'{OUT}/inst-{r}.txt', 5); allloads += l
    for s, e, m, lo, hi in rs:
        if e == 'inst': inst.setdefault(s, []).append(float(m))
        if e == 'inst-next': nxt.setdefault(s, []).append(float(m))
S = ['mixed', 'backend', 'cpp', 'holdout', 'sse', 'avx', 'evex']
cb = {}
for s in S:
    dec, fld = [], []
    for r in RUNS:
        rs, l = rows(f'{OUT}/cbench-{s}-{r}.txt', 5); allloads += l
        for name, job, m, lo, hi in rs:
            (dec if job == 'c-decode' else fld).append(float(m))
    cb[s] = (dec, fld)
print('loads inst/cbench', min(allloads), max(allloads))
rng = lambda v: f'{min(v):.2f}–{max(v):.2f}' if f'{min(v):.2f}' != f'{max(v):.2f}' else f'{v[0]:.2f}'
print('| Stream | Rust `inst` | C batch | C batch with header and operands | C batch / Rust `inst` |')
print('|---|---:|---:|---:|---:|')
for s in S:
    dec, fld = cb[s]
    print(f'| {s} | {med(inst[s]):.2f} | {med(dec):.2f} | {med(fld):.2f} | {rng([c / i for c, i in zip(dec, inst[s])])} |')
zr = []
zl = []
for n in (1, 2):
    zr.append({r['stream']: r for r in csv.DictReader(open(f'{Z}/medians-r{n}.csv'))})
    _, l = rows(f'{OUT}/zc6-r{n}.txt', 99); zl += l
print('loads zydis', min(zl), max(zl))
print()
print('| Stream | C batch with header and operands | Zydis visible | Zydis full | C / visible | C / full |')
print('|---|---:|---:|---:|---:|---:|')
for s in S:
    fld = cb[s][1]
    vis = [float(z[s]['visible']) for z in zr]; full = [float(z[s]['full']) for z in zr]
    rv = [c / v for c in fld for v in vis]; rf = [c / f for c in fld for f in full]
    print(f'| {s} | {med(fld):.2f} | {statistics.mean(vis):.2f} ({min(vis):.2f}–{max(vis):.2f}) | {statistics.mean(full):.2f} ({min(full):.2f}–{max(full):.2f}) | {rng(rv)} | {rng(rf)} |')
print()
print('Stage table, run 1 (run 2 deviation max)')
cols = [('summary', 'minimal'), ('compact', 'context'), ('operands', 'visible'), ('expanded', 'full')]
print('| Stream | Summary / minimal | Compact / context | Operands / visible | Expanded / full |')
print('|---|---:|---:|---:|---:|')
dev = 0
for s, r in zr[0].items():
    cells = []
    for a, b in cols:
        cells.append(f"{float(r[a]):.2f} / {float(r[b]):.2f}")
        for k in (a, b):
            dev = max(dev, abs(float(zr[1][s][k]) / float(r[k]) - 1))
    print(f'| {s} | ' + ' | '.join(cells) + ' |')
print(f'max deviation run2/run1 {dev*100:.1f}%')
