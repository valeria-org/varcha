import json, sys
seen=set()
for line in open(sys.argv[1]):
    try: m=json.loads(line)
    except: continue
    if m.get('reason')!='compiler-message': continue
    d=m['message']
    if not d.get('code') or d['code']['code']!='missing_docs': continue
    sp=[s for s in d['spans'] if s['is_primary']][0]
    seen.add(f"{sp['file_name']}:{sp['line_start']}:{sp['column_start']}:{d['message']}")
for k in sorted(seen): print(k)
