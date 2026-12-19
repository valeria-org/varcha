"""Legacy C rows: c_bench against Rust inst and Zydis. legsum.py OUTDIR RUNS ZYDIS_MEDIANS..."""
import csv, statistics, sys
O = sys.argv[1]; RUNS = sys.argv[2].split(','); ZF = sys.argv[3:]
med = statistics.median
loads = []
def meta(f):
    for line in open(f):
        if line.startswith('# label'): loads.append(float(line.split('load_before=')[1].split()[0]))
        if line.startswith('# end'):
            loads.append(float(line.split('load_after=')[1].split()[0])); assert 'rc=0' in line, f
inst = {}
for r in RUNS:
    f = f'{O}/inst-{r}.txt'; meta(f)
    for line in open(f):
        p = line.strip().split(',')
        if len(p) == 5 and p[1] == 'inst': inst.setdefault(p[0], []).append(float(p[2]))
S = ['address16', 'arithmetic16', 'branch16', 'compiler16', 'floating16', 'address32', 'arithmetic32', 'branch32', 'compiler32', 'floating32']
zr = [{r['stream']: r for r in csv.DictReader(open(z))} for z in ZF]
rng = lambda v: f'{min(v):.2f}' if f'{min(v):.2f}' == f'{max(v):.2f}' else f'{min(v):.2f}–{max(v):.2f}'
out = []
for s in S:
    dec, fld = [], []
    for r in RUNS:
        f = f'{O}/cbench-{s}-{r}.txt'; meta(f)
        for line in open(f):
            p = line.strip().split(',')
            if len(p) == 5 and p[1] == 'c-decode': dec.append(float(p[2]))
            if len(p) == 5 and p[1] == 'c-decode+fields': fld.append(float(p[2]))
    vis = [float(z[s]['visible']) for z in zr]; full = [float(z[s]['full']) for z in zr]
    if len(zr) == len(RUNS):  # paired by run
        rv = [c / v for c, v in zip(fld, vis)]; rf = [c / x for c, x in zip(fld, full)]
    else:
        rv = [c / v for c in fld for v in vis]; rf = [c / x for c in fld for x in full]
    ri = [c / i for c, i in zip(dec, inst[s])] if s in inst else None
    ins = f'{med(inst[s]):.2f}' if s in inst else '–'
    out.append(f"| {s} | {ins} | {med(dec):.2f} | {med(fld):.2f} | {med(vis):.2f} | {med(full):.2f} | {rng(ri) if ri else '–'} | {rng(rv)} | {rng(rf)} |")
print('loads', min(loads), max(loads))
print('| Stream | Rust `inst` | C batch | C batch with header and operands | Zydis visible | Zydis full | C batch / Rust `inst` | C / visible | C / full |')
print('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
print('\n'.join(out))
