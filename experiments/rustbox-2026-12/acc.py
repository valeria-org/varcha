import re,os,sys
root='/home/claude/projects/varcha-ws/varcha-e1/backends/'+sys.argv[1]+'/src'
names=sys.argv[2].split(',')
fnre=re.compile(r'^\s*pub (?:const )?fn ('+'|'.join(names)+r')\s*\(([^)]*)\)\s*(?:->\s*([^{]+))?')
for dp,dn,fn in os.walk(root):
    for f in sorted(fn):
        if not f.endswith('.rs'): continue
        p=os.path.join(dp,f); lines=open(p,encoding='utf-8').read().split('\n')
        impl=None; cfg=None
        for i,l in enumerate(lines):
            m=re.match(r'^impl(?:<[^>]*>)?\s+(?:([\w:]+)\s+for\s+)?([\w]+)',l)
            if m: impl=(m.group(1)+' for ' if m.group(1) else '')+m.group(2)
            m=fnre.match(l)
            if m:
                cfgs=[x.strip() for x in lines[max(0,i-3):i] if 'cfg(' in x]
                print(f"{os.path.relpath(p,root)}:{i+1}\t{impl}::{m.group(1)}({m.group(2).strip()}) -> {(m.group(3) or '').strip()}\t{' '.join(cfgs)}")
