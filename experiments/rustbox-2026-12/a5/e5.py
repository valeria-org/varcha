exec(open('load.py').read())
from collections import Counter
c=Counter()
for r in rows:
    if r.cls=='avx10.3':
        c[(r.xed.ok and r.xed.length==len(r.raw), r.llvm.ok)]+=1
print(c)
