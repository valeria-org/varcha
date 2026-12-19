import sys,glob,statistics
S='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/out'
tag=sys.argv[1]; rows=sys.argv[2].split(',')
res={}
for side in 'ab':
    for f in sorted(glob.glob(f'{S}/c4-{tag}-{side}*.txt')):
        for line in open(f):
            if line.startswith('#') or line.startswith('stream'): continue
            p=line.strip().split(',')
            if len(p)!=5: continue
            res.setdefault((p[0],p[1]),{}).setdefault(side,[]).append((float(p[2]),float(p[3]),float(p[4])))
def cell(v):
    mv=statistics.median([x[0] for x in v]); mi=statistics.median([x[1] for x in v])
    r=[x[2] for x in v]; lo,hi=min(r),max(r)
    rr=f"{lo:.2f}" if f"{lo:.2f}"==f"{hi:.2f}" else f"{lo:.2f}–{hi:.2f}"
    return f"{mv:.1f} / {mi:.1f}, {rr}"
print("| Stream | Row | Before | After |")
print("|---|---|---:|---:|")
for st in ['mixed','backend','cpp','holdout']:
    for row in rows:
        d=res.get((st,row))
        if not d: continue
        print(f"| {st} | {row} | {cell(d['a'])} | {cell(d['b'])} |")
