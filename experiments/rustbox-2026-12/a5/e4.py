exec(open('load.py').read())
from collections import Counter
c=Counter(); ex={}
for r in sel:
    if not r.xed.ok: continue
    for o in r.xed.operands:
        k=(o.name, o.visibility, o.nonterminal if o.nonterminal!='INVALID' else ('fixed:'+o.reg if o.name.startswith('REG') else '-'))
        c[k]+=1; ex.setdefault(k, r)
for k,v in sorted(c.items()): print(v,k, ex[k].text)
vk=Counter()
for r in sel:
    for o in r.operands: vk[re.sub(r'\(\d+\)','(n)',o)]+=1
print(vk)
