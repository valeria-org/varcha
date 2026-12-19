"""standing.py PREFIX : the ninth round's standing table from 3 alternating pairs (a = start, b = end)."""
import sys
from statistics import median
OUT='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10/out/'
P=sys.argv[1]
def load(name):
    d={}; meta=''
    for l in open(OUT+name+'.txt'):
        if l.startswith('# label'): meta=l.split('load_before=')[1].split()[0]
        if l.startswith('# end'): meta+='..'+l.split('load_after=')[1].split()[0]
        p=l.strip().split(',')
        if len(p)==5 and p[0]!='stream' and not l.startswith('#'): d[(p[0],p[1])]=float(p[2])
    return d, meta
A=[load(f'{P}-{k}a') for k in (1,2,3)]; B=[load(f'{P}-{k}b') for k in (1,2,3)]
print('loads A', [m for _,m in A], 'B', [m for _,m in B])
A=[d for d,_ in A]; B=[d for d,_ in B]
streams=list(dict.fromkeys(s for s,_ in B[0]))
med=lambda R,s,j: median(r[(s,j)] for r in R)
def rng(v):
    lo,hi=min(v),max(v)
    return f"{lo:.2f}" if f"{lo:.2f}"==f"{hi:.2f}" else f"{lo:.2f}–{hi:.2f}"
def c1(r,s,j): return r[(s,j)]/min(r[(s,'iced')],r[(s,'yaxpeax')])
def c2(r,s,j): return r[(s,j)]/r[(s,'iced')]
print('| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C2 | C3 summary | C3 lengths |')
print('|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|')
for s in streams:
    cells=[f"{med(B,s,'iced'):.2f}", f"{med(B,s,'yaxpeax'):.2f}"]
    for j in ('inst-next','stream','visit','summary','lengths'):
        cells.append(f"{med(A,s,j):.2f} → {med(B,s,j):.2f}")
    cells.append(f"{rng([c1(r,s,'inst-next') for r in A])} → {rng([c1(r,s,'inst-next') for r in B])}")
    cells.append(f"{rng([c1(r,s,'stream') for r in A])} → {rng([c1(r,s,'stream') for r in B])}")
    cells.append(f"{rng([c2(r,s,'inst-next') for r in A])} → {rng([c2(r,s,'inst-next') for r in B])}")
    cells.append(f"{rng([c2(r,s,'summary') for r in A])} → {rng([c2(r,s,'summary') for r in B])}")
    cells.append(f"{rng([c2(r,s,'lengths') for r in A])} → {rng([c2(r,s,'lengths') for r in B])}")
    print('| '+s+' | '+' | '.join(cells)+' |')
# max per-run C1 of end tree
print()
for s in streams:
    print(s, 'C1 inst-next end max', f"{max(c1(r,s,'inst-next') for r in B):.3f}", 'C1 stream end max', f"{max(c1(r,s,'stream') for r in B):.3f}")
