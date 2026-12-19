"""shapecost.py BIN_DIR CORE: cycles and instructions per record of each distinct floating64 encoding
as a repeated shape (inst-next), weighted by its count; prints the sum and the costliest."""
import subprocess, sys, os
bindir, core = sys.argv[1], sys.argv[2]
rows = [l.split() for l in open(os.path.join(os.path.dirname(__file__) or ".", "f64-shapes.txt"))]
def run(h, passes):
    env = dict(os.environ, SHAPES_COUNT=f"inst-next:{passes}")
    best = None
    for _ in range(3):
        out = subprocess.run(["taskset","-c",core,"perf","stat","-x,","-e","cpu_core/instructions/u,cpu_core/cycles/u",
                              os.path.join(bindir,"shapes"),"64",h],env=env,capture_output=True,text=True)
        v = {}
        for line in out.stderr.splitlines():
            p = line.split(",")
            if len(p) > 3 and p[2].startswith("cpu_core/"): v[p[2].split("/")[1]] = int(p[0])
        t = (v["instructions"], v["cycles"])
        best = t if best is None else tuple(min(a,b) for a,b in zip(best,t))
    return best
res = []
for n, h in rows:
    a = run(h, 1000); b = run(h, 6000)
    i, c = ((y-x)/(5000*1000) for x, y in zip(a, b))
    res.append((int(n), h, i, c))
    print(f"{n},{h},{i:.1f},{c:.1f}", flush=True)
tot = sum(n for n,_,_,_ in res)
print("weighted", sum(n*i for n,_,i,_ in res)/tot, sum(n*c for n,_,_,c in res)/tot)
