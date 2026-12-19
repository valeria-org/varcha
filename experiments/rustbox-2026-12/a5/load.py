import sys, json, pickle, os
sys.argv=['x']
src=open('/home/claude/projects/varcha-ws/varcha-zydis/tools/check_opinfo_refs.py').read().replace('if __name__ == "__main__":\n    main()','')
exec(src)
T='/home/claude/projects/varcha-ws/varcha-zydis/target/a5ref/'
def build():
    rows = load_varcha(T+'varcha.tsv')
    for r in rows:
        r.probes = probes(r) if r.cls in ("apx", "avx10.2") else {}
    xin = {(r.mode, r.raw.hex()) for r in rows}
    xin |= {(r.mode, p.hex()) for r in rows for p in r.probes.values()}
    xin |= {(32, r.raw.hex()) for r in rows if r.mode == 64 and r.cls == "apx"}
    xed = run_xed(T+'xed_opinfo', sorted(xin))
    llvm = {}
    for mode in (16, 32, 64):
        hexes = sorted({r.raw.hex() for r in rows if r.mode == mode} | {p.hex() for r in rows if r.mode == mode for p in r.probes.values()})
        llvm[mode] = run_llvm('llvm-mc-21', mode, hexes)
    for r in rows:
        r.xed = xed[(r.mode, r.raw.hex())]
        r.llvm = llvm[r.mode].get(r.raw.hex())
    return rows, xed, llvm
rows, xed, llvm = build()
tg = json.load(open(T+'x86-21.json'))
sel=[r for r in rows if r.cls in ('apx','avx10.2')]
