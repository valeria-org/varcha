"""pairsum.py PREFIX N [jobs]: per-stream C1 (inst-next / min(iced, yaxpeax)) for A and B, and per-pair B/A of each job normalized by the run's iced."""
import sys
from statistics import median
OUT='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10/out/'
P=sys.argv[1]; N=int(sys.argv[2])
jobs=sys.argv[3].split(',') if len(sys.argv)>3 else ['inst-next','summary','lengths','stream']
def load(name):
    d={}; meta=''
    for l in open(OUT+name+'.txt'):
        if l.startswith('# label'): meta=l.split('load_before=')[1].split()[0]
        if l.startswith('# mhz'): meta+='/'+str(int(l.strip().split('=')[1])//1000)
        p=l.strip().split(',')
        if len(p)==5 and p[0]!='stream' and not l.startswith('#'): d[(p[0],p[1])]=float(p[2])
    return d, meta
A=[load(f'{P}-{k}a') for k in range(1,N+1)]
B=[load(f'{P}-{k}b') for k in range(1,N+1)]
print('load/MHz A', [m for _,m in A]); print('load/MHz B', [m for _,m in B])
A=[d for d,_ in A]; B=[d for d,_ in B]
streams=[s for s in dict.fromkeys(s for s,_ in B[0]) if (s,'iced') in A[0]]
rng=lambda v: f"{min(v):.3f}-{max(v):.3f}"
c1=lambda r,s,j='inst-next': r[(s,j)]/min(r[(s,'iced')],r[(s,'yaxpeax')])
print(f"{'stream':13} {'C1 A med':>8} {'C1 B med':>8} {'C1 B range':>13} | " + ' | '.join(f"{j} B/A norm (med, range)" for j in jobs))
for s in streams:
    a=[c1(r,s) for r in A]; b=[c1(r,s) for r in B]
    cells=[]
    for j in jobs:
        if (s,j) not in B[0]: cells.append('-'); continue
        rr=[(y[(s,j)]/y[(s,'iced')])/(x[(s,j)]/x[(s,'iced')]) for x,y in zip(A,B)]
        ra=[y[(s,j)]/x[(s,j)] for x,y in zip(A,B)]
        cells.append(f"{median(rr):.3f} ({rng(rr)}) raw {median(ra):.3f}")
    print(f"{s:13} {median(a):8.3f} {median(b):8.3f} {rng(b):>13} | "+' | '.join(cells))
