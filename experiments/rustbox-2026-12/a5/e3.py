exec(open('load.py').read())
from collections import Counter
c=Counter(); ex={}
for r in sel:
    l=r.llvm
    if l.ok and l.encoded==r.raw: continue
    if not l.ok:
        k=('fail', r.encoding, l.count, r.xed.iclass if r.xed.ok else 'XEDFAIL')
    else:
        a=layout(r.raw,r.mode); b=layout(l.encoded,r.mode)
        k=('diff', r.encoding, a.kind, b.kind, r.raw[a.opcode_at:]==l.encoded[b.opcode_at:])
    c[k]+=1; ex.setdefault(k,[]).append(r)
for k,v in sorted(c.items(), key=str):
    print(v,k)
    for r in ex[k][:3]: print('   ', r.raw.hex(), r.text, '|', r.llvm.name, r.llvm.text, r.llvm.encoded.hex(), '| xed', r.xed.iform)
