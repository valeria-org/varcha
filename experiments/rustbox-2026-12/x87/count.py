"""count.py BIN_DIR CORE STREAM... : instructions, cycles, branch misses per record (min of 5 runs at two pass counts)."""
import subprocess, sys, os
bindir, core, streams = sys.argv[1], sys.argv[2], sys.argv[3:]
P1, P2 = 1000, 20000
I = "/home/claude/projects/varcha-ws/varcha-c4/target/inputs-x87"
V = "/home/claude/projects/varcha-ws/varcha/target/inputs-legacy"
jobs = os.environ.get("JOBS", "inst-next,summary,lengths,iced").split(",")
def run(path, bits, job, passes):
    env = dict(os.environ, SHAPES_COUNT=f"{job}:{passes}")
    best = None
    for _ in range(5):
        out = subprocess.run(["taskset", "-c", core, "perf", "stat", "-x,", "-e",
                              "cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u",
                              os.path.join(bindir, "shapes"), str(bits), "@" + path],
                             env=env, capture_output=True, text=True)
        vals = {}
        n = None
        for line in out.stdout.splitlines():
            p = line.split(",")
            if len(p) == 5 and p[1] == job:
                n = int(p[2])
        for line in out.stderr.splitlines():
            p = line.split(",")
            if len(p) > 3 and p[2].startswith("cpu_core/"):
                vals[p[2].split("/")[1]] = int(p[0])
        v = (vals["instructions"], vals["cycles"], vals["branch-misses"])
        best = v if best is None else tuple(min(a, b) for a, b in zip(best, v))
    return n, best
print("stream,job,instructions,cycles,branch-misses per record")
for s in streams:
    path = os.path.join(I if s.startswith("floating") else V, s + ".bin")
    if s in ("mixed","backend","cpp","holdout"): path = "/home/claude/projects/varcha-ws/varcha/target/inputs/" + s + ".bin"
    if s in ("sse","avx","evex"): path = "/home/claude/projects/varcha-ws/varcha/target/inputs-vector/" + s + ".bin"
    bits = int(s[-2:]) if s[-2:] in ("16","32","64") else 64
    for job in jobs:
        n, a = run(path, bits, job, P1)
        _, b = run(path, bits, job, P2)
        d = [(y - x) / ((P2 - P1) * n) for x, y in zip(a, b)]
        print(f"{s},{job},{d[0]:.1f},{d[1]:.1f},{d[2]:.3f}", flush=True)
