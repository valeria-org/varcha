import re, sys
def parse(path):
    sec=None; classes={}; cur=None
    for line in open(path):
        m=re.match(r'== (.*) difference classes', line)
        if m: sec=m.group(1); continue
        if line.startswith('== '): sec=None; cur=None; continue
        m=re.match(r'\[([A-Z]+)\d+\] (.*) -- (\d+) witnesses, (\d+) iclasses', line)
        if m and sec:
            cur=(sec,m.group(2)); classes[cur]={'w':int(m.group(3)),'n':int(m.group(4)),'ic':{},'verdict':''}
            continue
        if cur and line.startswith('    verdict:'): classes[cur]['verdict']=line.strip(); continue
        if cur and line.startswith('    ') and not line.startswith('    variants') and not line.startswith('    e.g.'):
            for tok in line.split():
                k,_,v=tok.rpartition(':')
                if v.isdigit(): classes[cur]['ic'][k]=int(v)
    return classes
o=parse(sys.argv[1]); n=parse(sys.argv[2])
print('old classes',len(o),'new classes',len(n))
for k in sorted(set(o)|set(n)):
    a=o.get(k); b=n.get(k)
    if a and b and a['w']==b['w'] and a['ic']==b['ic']: continue
    if not a: print('NEW ',k,b['w'],b['n']); 
    elif not b: print('GONE',k,a['w'],a['n']); 
    else:
        print('CHG ',k,a['w'],'->',b['w'],' iclasses',a['n'],'->',b['n'])
    ia=a['ic'] if a else {}; ib=b['ic'] if b else {}
    d=[]
    for ic in sorted(set(ia)|set(ib)):
        if ia.get(ic)!=ib.get(ic): d.append(f"{ic}:{ia.get(ic,0)}->{ib.get(ic,0)}")
    print('     ',' '.join(d)[:1500])
