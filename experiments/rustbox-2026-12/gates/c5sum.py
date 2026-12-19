"""C5: medians of per-run medians and per-run ratio ranges. c5sum.py OUT PREFIX RUNS"""
import sys, statistics
OUT, PRE = sys.argv[1], sys.argv[2]
RUNS = sys.argv[3].split(',')
def load(f):
    d = {}; loads = []
    for line in open(f):
        if line.startswith('# label'): loads.append(float(line.split('load_before=')[1].split()[0]))
        if line.startswith('# end'): loads.append(float(line.split('load_after=')[1].split()[0]))
        p = line.strip().split(',')
        if line.startswith('#') or len(p) != 5 or p[0] == 'stream': continue
        try: d[(p[0], p[1])] = float(p[2])
        except ValueError: pass
    return d, loads
runs = [load(f'{OUT}/{PRE}{r}.txt') for r in RUNS]
loads = [l for _, ls in runs for l in ls]
print('loads', min(loads), max(loads))
streams = list(dict.fromkeys(s for s, _ in runs[0][0]))
jobs = list(dict.fromkeys(j for _, j in runs[0][0]))
RAT = [(a, b) for a, b in [('compact', 'farm'), ('record', 'farm'), ('record+print', 'farm+print'), ('record+print', 'llvm'),
                           ('print', 'farm+print'), ('print', 'llvm'), ('compact', 'llvm'),
                           ('record+print', 'capstone'), ('record', 'capstone'), ('record+print', 'capstone+detail'),
                           ('llvm', 'capstone'), ('farm+print', 'capstone')] if a in jobs and b in jobs]
print('| Stream | ' + ' | '.join(jobs) + ' | ' + ' | '.join(f'{a} / {b}' for a, b in RAT) + ' |')
print('|---|' + '---:|' * (len(jobs) + len(RAT)))
mx = {}
for s in streams:
    med = [f'{statistics.median(d[(s, j)] for d, _ in runs):.2f}' for j in jobs]
    rs = []
    for a, b in RAT:
        r = [d[(s, a)] / d[(s, b)] for d, _ in runs]
        mx[(a, b)] = max(mx.get((a, b), 0), max(r))
        rs.append(f'{min(r):.2f}–{max(r):.2f}' if f'{min(r):.2f}' != f'{max(r):.2f}' else f'{min(r):.2f}')
    print(f'| {s} | ' + ' | '.join(med) + ' | ' + ' | '.join(rs) + ' |')
print('max per ratio:', {f'{a}/{b}': round(v, 3) for (a, b), v in mx.items()})
