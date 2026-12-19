"""cnt.py BIN_DIR CORE BITS SHAPE... : instructions, cycles, branch misses per record of `shapes`
(SHAPES_COUNT, min of 5 runs at two pass counts). SHAPE is hex or @stream-name. JOBS env (default inst-next)."""
import subprocess, sys, os
bindir, core, bits, shapes = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
W = "/home/claude/projects/varcha-ws/varcha-c1/target"
def path(s):
    for d in ("inputs", "inputs-vector", "inputs-x87", "inputs-legacy"):
        p = f"{W}/{d}/{s}.bin"
        if os.path.exists(p): return "@" + p
    raise SystemExit(s)
jobs = os.environ.get("JOBS", "inst-next").split(",")
reps = int(os.environ.get("REPS", "5"))
def run(arg, job, passes):
    env = dict(os.environ, SHAPES_COUNT=f"{job}:{passes}")
    best = None; n = None
    for _ in range(reps):
        out = subprocess.run(["taskset", "-c", core, "perf", "stat", "-x,", "-e",
                              "cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u",
                              os.path.join(bindir, "shapes"), bits, arg], env=env, capture_output=True, text=True)
        vals = {}
        for line in out.stdout.splitlines():
            p = line.split(",")
            if len(p) == 5 and p[1] == job: n = int(p[2])
        for line in out.stderr.splitlines():
            p = line.split(",")
            if len(p) > 3 and p[2].startswith("cpu_core/"): vals[p[2].split("/")[1]] = int(p[0])
        v = (vals["instructions"], vals["cycles"], vals["branch-misses"])
        best = v if best is None else tuple(min(a, b) for a, b in zip(best, v))
    return n, best
for s in shapes:
    arg = path(s[1:]) if s.startswith("@") else s
    big = arg.startswith("@") and os.path.getsize(arg[1:]) > 100000
    P1, P2 = (10, 40) if big else (1000, 20000)
    for job in jobs:
        n, a = run(arg, job, P1)
        _, b = run(arg, job, P2)
        d = [(y - x) / ((P2 - P1) * n) for x, y in zip(a, b)]
        print(f"{s},{job},{d[0]:.1f},{d[1]:.1f},{d[2]:.3f}", flush=True)
