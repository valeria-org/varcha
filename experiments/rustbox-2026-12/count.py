import json, sys, collections
seen=set()
per=collections.Counter()
perfile=collections.Counter()
kinds=collections.Counter()
items=[]
for line in open(sys.argv[1]):
    try: m=json.loads(line)
    except: continue
    if m.get('reason')!='compiler-message': continue
    d=m['message']
    if not d.get('code') or d['code']['code']!='missing_docs': continue
    sp=[s for s in d['spans'] if s['is_primary']][0]
    key=(sp['file_name'],sp['line_start'],sp['column_start'],d['message'])
    if key in seen: continue
    seen.add(key)
    per[m['target']['name']]+=1
    perfile[sp['file_name']]+=1
    kinds[d['message']]+=1
    items.append(key)
for k,v in per.most_common(): print(k,v)
print()
if len(sys.argv)>2:
    for k,v in perfile.most_common(): print(v,k)
    print()
    for k,v in kinds.most_common(): print(v,k)
