import json, sys, re, collections
d = json.load(open(sys.argv[1]))
names = [l.strip() for l in open(sys.argv[2]) if l.strip()]
insts = d['!instanceof']['X86Inst']
by = collections.defaultdict(list)
for n in insts:
    r = d[n]
    asm = r.get('AsmString') or ''
    mn = asm.split('\t')[0].split(' ')[0].strip().lower()
    mn = re.sub(r'\{.*?\}', '', mn)
    if not mn: continue
    uses = [u['def'] for u in r.get('Uses', [])]
    by[mn].append((n, r.get('mayRaiseFPException'), 'MXCSR' in uses, [p['def'] for p in r.get('Predicates', [])]))
for name in names:
    recs = by.get(name, [])
    if not recs:
        print(f"{name}\tABSENT"); continue
    raise_ = collections.Counter(x[1] for x in recs)
    mx = collections.Counter(x[2] for x in recs)
    preds = sorted(set(p for x in recs for p in x[3]))
    # records with MXCSR use
    mxrecs = [x[0] for x in recs if x[2]]
    print(f"{name}\trecords={len(recs)}\tmayRaiseFPException={dict(raise_)}\tusesMXCSR={dict(mx)}\tpreds={preds}\tmxcsr_recs={mxrecs[:6]}")
