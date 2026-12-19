exec(open('load.py').read())
from collections import Counter
c=Counter(); ex={}
for r in sel:
    x=r.xed; l=r.llvm
    xk = 'xed-fail' if not x.ok else ('xed-eq' if x.encoded==r.raw.hex() else ('xed-encfail' if x.encoded.startswith('!') else 'xed-diff'))
    lk = 'llvm-fail' if not l.ok else ('llvm-eq' if l.encoded==r.raw else 'llvm-diff')
    k=(r.mode, r.encoding, xk, lk); c[k]+=1; ex.setdefault(k, []).append(r)
for k,v in sorted(c.items()): 
    e=ex[k][0]; print(v,k, e.raw.hex(), e.text, '| xed', e.xed.encoded, e.xed.text, '| llvm', e.llvm.encoded.hex() if e.llvm.ok else '', e.llvm.name, e.llvm.text)
