#!/usr/bin/env python3
"""Count token uses of an identifier in Rust code (comments and strings stripped).
usage: tok.py REGEX [--home DIR]... prints per-area counts.
Areas: product src (crates/*/src, backends/{x86,arm}/src, bindings/c/src), tests/examples/benches of those,
benchmarks, consumers, fuzz, tools, wip backends."""
import os, re, sys
ROOT='/home/claude/projects/varcha-ws/varcha-e1'
pat=re.compile(sys.argv[1])
def strip(src):
    out=[];i=0;n=len(src)
    while i<n:
        c=src[i]
        if src.startswith('//',i):
            j=src.find('\n',i); i=n if j<0 else j; continue
        if src.startswith('/*',i):
            j=src.find('*/',i+2); i=n if j<0 else j+2; continue
        if c=='"' :
            j=i+1
            while j<n and src[j]!='"':
                if src[j]=='\\': j+=1
                j+=1
            out.append('""'); i=j+1; continue
        if c=='r' and re.match(r'r#*"',src[i:i+5]) and (i==0 or not (src[i-1].isalnum() or src[i-1]=='_')):
            m=re.match(r'r(#*)"',src[i:]); h=m.group(1); end='"'+h
            j=src.find(end,i+len(m.group(0))); i=n if j<0 else j+len(end); out.append('""'); continue
        if c=="'" and i+2<n and (src[i+2]=="'" or (src[i+1]=='\\' )):
            j=src.find("'",i+2 if src[i+1]!='\\' else i+3); 
            if j>0 and j-i<12: out.append("' '"); i=j+1; continue
        out.append(c); i+=1
    return ''.join(out)
def area(p):
    r=os.path.relpath(p,ROOT)
    parts=r.split(os.sep)
    if parts[0] in ('crates','backends','bindings'):
        crate='/'.join(parts[:2])
        if crate in ('backends/cil','backends/cpython','backends/evm','backends/lua','backends/mips','backends/power','backends/wasm'): return 'wip backends'
        if '/wip/' in r or parts[2]=='wip' : return crate+' (wip)'
        if parts[2]=='src': return crate+' src'
        return crate+' tests/examples'
    return parts[0]
counts={}
for dp,dn,fn in os.walk(ROOT):
    dn[:]=[d for d in dn if d not in ('target','.git')]
    for f in fn:
        if not f.endswith('.rs'): continue
        p=os.path.join(dp,f)
        try: s=strip(open(p,encoding='utf-8',errors='replace').read())
        except Exception: continue
        k=len(pat.findall(s))
        if k: a=area(p); counts[a]=counts.get(a,0)+k
tot=sum(counts.values())
print(f"total {tot}: "+", ".join(f"{a} {c}" for a,c in sorted(counts.items(),key=lambda x:-x[1])))
