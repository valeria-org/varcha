"""Zydis C4 rows: means of N alternations, ranges of per-run ratios. zc4sum.py OUT ZDIR [N]"""
import sys, csv, statistics
OUT, Z = sys.argv[1], sys.argv[2]
N = int(sys.argv[3]) if len(sys.argv) > 3 else 3
MAP = {'format-intel-inst': 'format-intel', 'format-gas-inst': 'format-att', 'encode-inst': 'encode'}
def loadv(f):
    d = {}; loads = []
    for line in open(f):
        if line.startswith('# label'): loads.append(float(line.split('load_before=')[1].split()[0]))
        if line.startswith('# end'): loads.append(float(line.split('load_after=')[1].split()[0]))
        p = line.strip().split(',')
        if line.startswith('#') or len(p) != 5 or p[0] == 'stream': continue
        d[(p[0], p[1])] = (float(p[2]), float(p[3]))
    return d, loads
def loadz(n):
    return {(r['stream'], k): float(r[k]) for r in csv.DictReader(open(f'{Z}/c4-medians-r{n}.csv')) for k in r if k != 'stream'}
def zl(n):
    l = []
    for line in open(f'{OUT}/zc4-zydis-r{n}.txt'):
        if line.startswith('# label'): l.append(float(line.split('load_before=')[1].split()[0]))
        if line.startswith('# end'): l.append(float(line.split('load_after=')[1].split()[0]))
    return l
V = [loadv(f'{OUT}/zc4-varcha-r{n}.txt') for n in range(1, N + 1)]
Zs = [loadz(n) for n in range(1, N + 1)]
loads = [l for v in V for l in v[1]] + [l for n in range(1, N + 1) for l in zl(n)]
print('loads', min(loads), max(loads))
print('| Stream | Row | Varcha / iced / Zydis | Varcha / iced | Varcha / Zydis |')
print('|---|---|---|---:|---:|')
for s in ('mixed', 'backend', 'cpp', 'holdout'):
    for row, zrow in MAP.items():
        v = [x[0][(s, row)] for x in V]
        z = [x[(s, zrow)] for x in Zs]
        ri = [a / b for a, b in v]; rz = [a[0] / b for a, b in zip(v, z)]
        m = lambda xs: sum(xs) / len(xs)
        rng = lambda r: f'{min(r):.2f}' + (f'–{max(r):.2f}' if f'{max(r):.2f}' != f'{min(r):.2f}' else '')
        print(f'| {s} | {row} | {m([a for a, _ in v]):.1f} / {m([b for _, b in v]):.1f} / {m(z):.1f} | {rng(ri)} | {rng(rz)} |',
              '<!--', ' '.join(f'{x:.3f}' for x in rz), '| iced', ' '.join(f'{x:.3f}' for x in ri), '-->')
