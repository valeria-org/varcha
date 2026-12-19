import sys, re
# usage: show.py KEY [N] [extra workers...]; reads report-*/samples.txt
import os
BASE=os.environ.get('BASE','/home/claude/projects/varcha-ws/varcha-mishegos/target/mishegos/campaign')
key=sys.argv[1]; n=int(sys.argv[2]) if len(sys.argv)>2 else 6
extra=sys.argv[3:]
w=key.split('.',1)[0]
import glob
for path in sorted(glob.glob(BASE+'/report-*/samples.txt')):
    mode=path.split('report-')[1].split('/')[0]
    txt=open(path).read()
    m=re.search(r'^== '+re.escape(key)+r' \((\d+)\)\n(.*?)(?=^== |\Z)', txt, re.M|re.S)
    if not m: continue
    print('#### %s %s count=%s'%(mode,key,m.group(1)))
    blocks=m.group(2).split('bytes ')[1:]
    for b in blocks[:n]:
        lines=('bytes '+b).rstrip('\n').split('\n')
        keep=[lines[0], lines[1]]
        for l in lines[2:]:
            t=l.strip()
            name=t.split()[0] if t else ''
            if t.startswith('fuzzer') or name in [w,'xed','iced','llvm','zydis','bddisasm']+extra:
                keep.append(l)
        print('\n'.join(keep)); print()
