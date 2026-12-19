import os, sys, re, collections
root = sys.argv[1]; names = [l.strip().upper() for l in open(sys.argv[2]) if l.strip()]
recs = collections.defaultdict(list)
for dp, dn, fn in os.walk(root):
    for f in fn:
        if not f.endswith('.txt'): continue
        p = os.path.join(dp, f)
        try: text = open(p, errors='replace').read()
        except: continue
        if 'ICLASS' not in text: continue
        for block in re.split(r'\n\s*\{', text):
            m = re.search(r'^\s*ICLASS\s*:\s*(\S+)', block, re.M)
            if not m: continue
            ic = m.group(1)
            attrs = re.search(r'^\s*ATTRIBUTES\s*:\s*(.*)$', block, re.M)
            attrs = attrs.group(1).split() if attrs else []
            exc = re.search(r'^\s*EXCEPTIONS\s*:\s*(\S+)', block, re.M)
            ext = re.search(r'^\s*EXTENSION\s*:\s*(\S+)', block, re.M)
            isa = re.search(r'^\s*ISA_SET\s*:\s*(\S+)', block, re.M)
            ud = 'UDELETE' in block
            recs[ic].append(dict(mx=('MXCSR' in attrs), rd=('MXCSR_RD' in attrs), exc=exc.group(1) if exc else '-', isa=isa.group(1) if isa else '-', file=os.path.relpath(p, root), ud=ud))
for n in names:
    r = recs.get(n)
    if not r: print(f"{n}\tABSENT"); continue
    mx = collections.Counter(x['mx'] for x in r); exc = collections.Counter(x['exc'] for x in r)
    isa = sorted(set(x['isa'] for x in r)); files = sorted(set(x['file'] for x in r))
    print(f"{n}\trecords={len(r)}\tMXCSR={dict(mx)}\tEXC={dict(exc)}\tISA={isa}\tfiles={files}")
