"""bcnt.py BIN_DIR CORE STREAM... : instructions, cycles, branch misses per record of the benchmark
binary itself (one job, rounds R1 and R2, min of REPS runs each). JOBS env (default inst-next)."""
import subprocess, sys, os
bindir, core, streams = sys.argv[1], sys.argv[2], sys.argv[3:]
W = "/home/claude/projects/varcha-ws/varcha-c1/target"
DIRS = [f"{W}/inputs", f"{W}/inputs-vector", f"{W}/inputs-legacy", f"{W}/inputs-x87"]
jobs = os.environ.get("JOBS", "inst-next").split(",")
reps = int(os.environ.get("REPS", "3"))
R1, R2 = 3, 13
TARGET = 300000
def count(s):
    import math
    for d in DIRS:
        b = f"{d}/{s}.bin"
        if os.path.exists(b):
            wf = f"{d}/{s}.widths"
            if os.path.exists(wf): return os.path.getsize(wf)
            return {"floating64": 260, "compiler16": 197, "floating16": 232, "compiler32": 258, "floating32": 272}[s]
def run(s, job, rounds):
    env = dict(os.environ, VARCHA_BENCH_JOBS=job, VARCHA_BENCH_STREAMS=s)
    best = None
    for _ in range(reps):
        out = subprocess.run(["taskset", "-c", core, "perf", "stat", "-x,", "-e",
                              "cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u",
                              os.path.join(bindir, "varcha-inst-bench"), DIRS[0], str(rounds), str(TARGET)] + DIRS[1:],
                             env=env, capture_output=True, text=True)
        vals = {}
        for line in out.stderr.splitlines():
            p = line.split(",")
            if len(p) > 3 and p[2].startswith("cpu_core/"): vals[p[2].split("/")[1]] = int(p[0])
        v = (vals["instructions"], vals["cycles"], vals["branch-misses"])
        best = v if best is None else tuple(min(a, b) for a, b in zip(best, v))
    return best
for s in streams:
    n = count(s)
    import math
    reps_per_round = max(1, math.ceil(TARGET / n))
    recs = (R2 - R1) * (reps_per_round + 1) * n
    for job in jobs:
        a = run(s, job, R1); b = run(s, job, R2)
        d = [(y - x) / recs for x, y in zip(a, b)]
        print(f"{s},{job},{d[0]:.1f},{d[1]:.1f},{d[2]:.3f}", flush=True)
