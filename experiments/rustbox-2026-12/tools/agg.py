import collections, sys
base=sys.argv[1] if len(sys.argv)>1 else '/home/claude/projects/varcha-ws/varcha-mishegos/target/mishegos/explore'
modes=sys.argv[2].split(',') if len(sys.argv)>2 else ['sliding','havoc','structured']
tot=collections.defaultdict(lambda: collections.Counter())
for m in modes:
    for line in open(f'{base}/report-{m}/categories.tsv'):
        k,v=line.rstrip("\n").split("\t")[:2]
        w,cat=k.split('.',1)
        tot[cat][w]+=int(v)
workers=['bfd','capstone','dynamorio','fadec','zydis','bddisasm','ghidra','xed','iced','llvm','yaxpeax','varcha-strict']
print('%-52s'%'category'+''.join('%9s'%w[:8] for w in workers))
for cat in sorted(tot):
    print('%-52s'%cat[:52]+''.join('%9s'%(tot[cat][w] or '') for w in workers))
