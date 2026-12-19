exec(open('load.py').read())
from collections import Counter
T6=0x8d5|0x400|0x200|0x40000  # OSZAPC DF IF AC
c=Counter(); ex={}
for r in sel:
    if not r.xed.ok: continue
    xr, xw, xu = r.xed.rflags
    ours=(r.flags_read & T6, r.flags_changed & T6)
    theirs=(xr & T6, (xw|xu) & T6)
    k=(r.cls, r.encoding, ours==theirs)
    c[k]+=1
    if ours!=theirs: 
        kk=(r.mnemonic, ours, theirs); ex.setdefault(kk, r)
print(c)
cc=Counter((k[0]) for k in ex)
for k,r in list(ex.items())[:40]: print(k, r.text, r.raw.hex())
print(len(ex))
