import sys,glob,re,statistics
S='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/out'
tag=sys.argv[1]
res={}
for side in 'ab':
    for f in sorted(glob.glob(f'{S}/c4-{tag}-{side}*.txt')):
        for line in open(f):
            if line.startswith('#') or line.startswith('stream'): continue
            p=line.strip().split(',')
            if len(p)!=5: continue
            res.setdefault((p[0],p[1]),{}).setdefault(side,[]).append((float(p[2]),float(p[3]),float(p[4])))
        loads=[l for l in open(f) if l.startswith('# label')]
print(f"{'stream':8} {'row':18} {'A varcha/iced, ratio range':34} {'B varcha/iced, ratio range':34} B/A varcha")
for (st,row),d in res.items():
    out=[]
    for side in 'ab':
        v=d.get(side,[])
        if not v: out.append(''); continue
        mv=statistics.median([x[0] for x in v]); mi=statistics.median([x[1] for x in v])
        r=[x[2] for x in v]
        out.append(f"{mv:6.1f} / {mi:6.1f}, {min(r):.2f}-{max(r):.2f}")
    ratio=''
    if 'a' in d and 'b' in d:
        ratio=f"{statistics.median([x[0] for x in d['b']])/statistics.median([x[0] for x in d['a']]):.3f}"
    print(f"{st:8} {row:18} {out[0]:34} {out[1]:34} {ratio}")
