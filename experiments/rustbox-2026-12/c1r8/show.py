import sys
d={}
for l in open(sys.argv[1]):
    p=l.strip().split(',')
    if len(p)==5 and p[0]!='stream' and not l.startswith('#'): d[(p[0],p[1])]=float(p[2])
jobs=sys.argv[2].split(',') if len(sys.argv)>2 else ['lengths','summary']
for s in dict.fromkeys(k[0] for k in d):
    ic=d[(s,'iced')]
    print(f'{s:13s} iced {ic:6.2f} '+' '.join(f'{j} {d[(s,j)]:6.2f} ({d[(s,j)]/ic:.2f})' for j in jobs if (s,j) in d))
