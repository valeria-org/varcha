"""Summarize three alternating pairs: python3 pairsum.py PREFIX"""
import sys
from statistics import median
OUT='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/out/'
P=sys.argv[1]
def load(name):
    d={}; meta=''
    for l in open(OUT+name+'.txt'):
        if l.startswith('# label'): meta=l.split('load_before=')[1].split()[0]
        if l.startswith('# mhz'): meta+=' '+l.strip().split('=')[1]
        p=l.strip().split(',')
        if len(p)==5 and p[0]!='stream' and not l.startswith('#'): d[(p[0],p[1])]=float(p[2])
    return d, meta
A=[load(f'{P}-{k}a') for k in (1,2,3)]
B=[load(f'{P}-{k}b') for k in (1,2,3)]
print('loads/MHz A', [m for _,m in A], 'B', [m for _,m in B])
A=[d for d,_ in A]; B=[d for d,_ in B]
streams=list(dict.fromkeys(s for s,_ in B[0]))
rng=lambda v: f"{min(v):.2f}–{max(v):.2f}" if f"{min(v):.2f}"!=f"{max(v):.2f}" else f"{v[0]:.2f}"
med=lambda runs,s,j: median(r[(s,j)] for r in runs)
jobs=['iced','yaxpeax','inst-next','stream','visit','summary','lengths','inst-widths','inst-scan']
mode=sys.argv[2] if len(sys.argv)>2 else 'table'
if mode=='table':
    print('| Stream | iced | yaxpeax | inst-next | stream | visit | summary | lengths | C1 inst-next | C1 stream | C3 summary | C3 lengths |')
    print('|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|')
    for s in streams:
        fast=[min(r[(s,'iced')],r[(s,'yaxpeax')]) for r in B]
        cells=[]
        for j in ['iced','yaxpeax']:
            cells.append(f"{med(B,s,j):.2f}")
        for j in ['inst-next','stream','visit','summary']:
            cells.append(f"{med(A,s,j):.2f} → {med(B,s,j):.2f}")
        cells.append(f"{med(B,s,'lengths'):.2f}")
        c1a=[r[(s,'inst-next')]/min(r[(s,'iced')],r[(s,'yaxpeax')]) for r in A]
        c1b=[r[(s,'inst-next')]/min(r[(s,'iced')],r[(s,'yaxpeax')]) for r in B]
        c1s=[r[(s,'stream')]/min(r[(s,'iced')],r[(s,'yaxpeax')]) for r in B]
        c3a=[r[(s,'summary')]/r[(s,'iced')] for r in A]
        c3b=[r[(s,'summary')]/r[(s,'iced')] for r in B]
        c3l=[r[(s,'lengths')]/r[(s,'iced')] for r in B]
        cells+= [f"{rng(c1a)} → {rng(c1b)}", rng(c1s), f"{rng(c3a)} → {rng(c3b)}", rng(c3l)]
        print(f"| {s} | "+" | ".join(cells)+" |")
elif mode=='ratios':
    # per-pair ratio B/A for each job
    for s in streams:
        row=[]
        for j in ['inst-next','stream','visit','summary','inst','compact','full','iced']:
            if (s,j) in A[0] and (s,j) in B[0]:
                r=[b[(s,j)]/a[(s,j)] for a,b in zip(A,B)]
                row.append(f"{j} {rng(r)}")
        print(s, ' | '.join(row))
elif mode=='extra':
    for s in streams:
        print(s, ' '.join(f"{j} {med(B,s,j):.2f} ({med(B,s,j)/med(B,s,'iced'):.2f})" for j in ['inst-widths','inst-scan','lengths'] ))
