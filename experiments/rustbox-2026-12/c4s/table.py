import sys, statistics
S='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/out'
tag=sys.argv[1]; rows=sys.argv[2].split(','); title=sys.argv[3] if len(sys.argv)>3 else 'Row'
def load(f):
    d={}
    for line in open(f):
        if line.startswith('#') or line.startswith('stream'): continue
        p=line.strip().split(',')
        if len(p)==5: d[(p[0],p[1])]=(float(p[2]),float(p[3]),float(p[4]))
    return d
runs={k:load(f'{S}/c4s-{tag}-{k}.txt') for k in ['a1','a2','a3','b1','b2','b3']}
def cell(side,key):
    v=[runs[side+k][key] for k in '123']
    mv=statistics.median(x[0] for x in v); mi=statistics.median(x[1] for x in v); r=[x[2] for x in v]
    lo,hi=f"{min(r):.2f}",f"{max(r):.2f}"
    rr=lo if lo==hi else f"{lo}–{hi}"
    return f"{mv:.1f} / {mi:.1f}, {rr}"
print(f"| Stream | {title} | Before | After | Varcha B/A |"); print("|---|---|---:|---:|---:|")
for st in ['mixed','backend','cpp','holdout']:
    for row in rows:
        key=(st,row)
        b=statistics.median(runs['b'+k][key][0] for k in '123')/statistics.median(runs['a'+k][key][0] for k in '123')
        print(f"| {st} | {row} | {cell('a',key)} | {cell('b',key)} | {b:.2f} |")
