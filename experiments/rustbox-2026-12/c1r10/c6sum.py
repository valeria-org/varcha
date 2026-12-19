import csv, glob, re
from statistics import median
C='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10/c6/'
N=6
streams=['mixed','backend','cpp','holdout','sse','avx','evex','address16','arithmetic16','branch16','compiler16','floating16','address32','arithmetic32','branch32','compiler32','floating32']
names={}
loads=[]
def rust(r):
    d={}
    for l in open(C+f'inst-r{r}.txt'):
        if l.startswith('# label'): loads.append(float(l.split('load_before=')[1].split()[0]))
        p=l.strip().split(',')
        if len(p)==5 and p[1]=='inst': d[p[0]]=float(p[2])
    return d
def cb(r,s):
    v={}
    for l in open(C+f'cb-{s}-r{r}.txt'):
        if l.startswith('# label'): loads.append(float(l.split('load_before=')[1].split()[0]))
        p=l.strip().split(',')
        if len(p)==5 and p[1] in ('c-decode','c-decode+fields'): v[p[1]]=float(p[2])
    return v
def zy(r):
    d={}
    for row in csv.DictReader(open(C+f'medians-r{r}.csv')): d[row['stream']]=(float(row['visible']),float(row['full']))
    return d
R=[rust(r) for r in range(1,N+1)]; CB=[{s:cb(r,s) for s in streams} for r in range(1,N+1)]; Z=[zy(r) for r in range(1,N+1)]
rng=lambda v: f"{min(v):.2f}–{max(v):.2f}" if f"{min(v):.2f}"!=f"{max(v):.2f}" else f"{min(v):.2f}"
print('loads', min(loads), max(loads))
print('| Stream | Rust `inst` | C batch | C batch with header and operands | Zydis visible | Zydis full | C batch / Rust `inst` | C / visible | C / full |')
print('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
worst={}
for s in streams:
    ri=[R[k][s] for k in range(N)]; c=[CB[k][s]['c-decode'] for k in range(N)]; cf=[CB[k][s]['c-decode+fields'] for k in range(N)]
    zv=[Z[k][s][0] for k in range(N)]; zf=[Z[k][s][1] for k in range(N)]
    a=[c[k]/ri[k] for k in range(N)]; b=[cf[k]/zv[k] for k in range(N)]; e=[cf[k]/zf[k] for k in range(N)]
    print(f"| {s} | {median(ri):.2f} | {median(c):.2f} | {median(cf):.2f} | {median(zv):.2f} | {median(zf):.2f} | {rng(a)} | {rng(b)} | {rng(e)} |")
