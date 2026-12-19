exec(open('load.py').read())
from collections import Counter
need=set()
for r in sel:
    if r.xed.ok and not r.xed.encoded.startswith('!') and r.xed.encoded!=r.raw.hex():
        need.add((r.mode, r.xed.encoded))
x2=run_xed(T+'xed_opinfo', sorted(need))
c=Counter(); ex={}
def sig(x):
    return (x.iclass, tuple((o.name,o.reg,o.bits) for o in x.explicit()))
for r in sel:
    if (r.mode, r.xed.encoded) in x2:
        y=x2[(r.mode,r.xed.encoded)]
        same = sig(y)==sig(r.xed)
        a=layout(r.raw,r.mode); b=layout(bytes.fromhex(r.xed.encoded),r.mode)
        k=(r.encoding, same, a.kind, b.kind, r.raw[a.opcode_at]==bytes.fromhex(r.xed.encoded)[b.opcode_at], r.xed.iform==y.iform)
        c[k]+=1; ex.setdefault(k,[]).append((r,y))
for k,v in sorted(c.items(), key=str):
    print(v,k)
    for r,y in ex[k][:4]: print('   ', r.raw.hex(), r.text, '|', r.xed.iform, '->', r.xed.encoded, y.iform, y.text)
