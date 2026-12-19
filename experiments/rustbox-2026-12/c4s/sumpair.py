import sys, glob, statistics
S='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/out'
tag=sys.argv[1]
only=sys.argv[2].split(',') if len(sys.argv)>2 else None
def load(f):
    d={}; load=None
    for line in open(f):
        if line.startswith('# label'): load=line.split('load_before=')[1].split()[0]
        if line.startswith('#') or line.startswith('stream'): continue
        p=line.strip().split(',')
        if len(p)!=5: continue
        d[(p[0],p[1])]=(float(p[2]),float(p[3]),float(p[4]))
    return d, load
runs={}
for side in 'ab':
    for k in (1,2,3):
        f=f'{S}/c4s-{tag}-{side}{k}.txt'
        try: runs[side+str(k)]=load(f)
        except FileNotFoundError: pass
print('loads:', ' '.join(f"{k}={v[1]}" for k,v in sorted(runs.items())))
keys=[k for k in runs.get('a1',({},))[0].keys()]
print(f"{'stream':8} {'row':18} {'before: V/iced, ratio range':30} {'after: V/iced, ratio range':30} {'B/A':6} pairs")
for key in keys:
    if only and key[1] not in only: continue
    out=[]
    for side in 'ab':
        v=[runs[side+str(k)][0][key] for k in (1,2,3) if side+str(k) in runs and key in runs[side+str(k)][0]]
        if not v: out.append(''); continue
        mv=statistics.median(x[0] for x in v); mi=statistics.median(x[1] for x in v); r=[x[2] for x in v]
        out.append((mv,mi,min(r),max(r)))
    pairs=[]
    for a,b in (('a1','b1'),('a2','b2'),('a3','b3')):
        if a in runs and b in runs and key in runs[b][0]:
            pairs.append(runs[b][0][key][0]/runs[a][0][key][0])
    ba = out[1][0]/out[0][0] if out[0] and out[1] else 0
    fmt=lambda o: f"{o[0]:.1f} / {o[1]:.1f}, {o[2]:.2f}-{o[3]:.2f}" if o else ''
    print(f"{key[0]:8} {key[1]:18} {fmt(out[0]):30} {fmt(out[1]):30} {ba:.3f} {' '.join(f'{p:.3f}' for p in pairs)}")
