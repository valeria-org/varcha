"""C4 pairs: A (5905e5a) against B (28e66ec). Medians of three runs, per-run ratio ranges from ns."""
import sys, statistics
OUT = sys.argv[1]
def load(f):
    d = {}; loads = []
    for line in open(f):
        if line.startswith('# label'): loads.append(float(line.split('load_before=')[1].split()[0]))
        if line.startswith('# end'): loads.append(float(line.split('load_after=')[1].split()[0]))
        if line.startswith('#') or line.startswith('stream'): continue
        p = line.strip().split(',')
        if len(p) != 5: continue
        d[(p[0], p[1])] = (float(p[2]), float(p[3]))
    return d, loads
runs = {k: load(f'{OUT}/c4-{k}.txt') for k in ('a1', 'b1', 'b2', 'a2', 'a3', 'b3')}
allloads = [l for k in runs for l in runs[k][1]]
print('loads', ' '.join(f'{k}={runs[k][1]}' for k in runs), 'range', min(allloads), max(allloads))
keys = list(runs['b1'][0].keys())
gate = sys.argv[2].split(',') if len(sys.argv) > 2 else None
def cell(side, key):
    v = [runs[side + str(i)][0][key] for i in (1, 2, 3)]
    r = [x[0] / x[1] for x in v]
    return statistics.median(x[0] for x in v), statistics.median(x[1] for x in v), min(r), max(r)
print('| Stream | Row | 5905e5a | 28e66ec | Varcha B/A |')
print('|---|---|---:|---:|---:|')
worst = {}
for key in keys:
    if gate and key[1] not in gate: continue
    a = cell('a', key); b = cell('b', key)
    pairs = [runs['b%d' % i][0][key][0] / runs['a%d' % i][0][key][0] for i in (1, 2, 3)]
    f = lambda c: f'{c[0]:.1f} / {c[1]:.1f}, {c[2]:.2f}' + (f'–{c[3]:.2f}' if f'{c[3]:.2f}' != f'{c[2]:.2f}' else '')
    print(f'| {key[0]} | {key[1]} | {f(a)} | {f(b)} | {b[0]/a[0]:.2f} |', '  <!--', ' '.join(f'{p:.3f}' for p in pairs), f'raw max {b[3]:.4f} -->')
