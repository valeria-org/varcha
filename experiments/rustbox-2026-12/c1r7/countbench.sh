#!/bin/bash
# countbench.sh BIN STREAM JOB [CORE] : instructions and branch misses per record of one bench job on one stream,
# from two runs with 1 and 5 rounds (each round runs the job reps+1 times over n records).
BIN=$1; ST=$2; JOB=$3; CORE=${4:-12}
T=/home/claude/projects/varcha-ws/varcha/target
if [ "$CORE" -ge 8 ]; then PMU=cpu_atom; else PMU=cpu_core; fi
run() { VARCHA_BENCH_STREAMS=$ST VARCHA_BENCH_JOBS=$JOB taskset -c $CORE perf stat -x, -e $PMU/instructions/u,$PMU/branch-misses/u $BIN $T/inputs $1 300000 $T/inputs-vector $T/inputs-legacy 2>&1 >/dev/null | awk -F, '{print $1}' | tr '\n' ' '; }
a=($(run 1)); b=($(run 5))
n=$(python3 -c "
import os
for d in ['inputs','inputs-vector','inputs-legacy']:
    p='$T/'+d+'/$ST.widths'
    if os.path.exists(p): print(os.path.getsize(p)); break
else:
    print(0)")
python3 - "$n" "${a[0]}" "${b[0]}" "${a[1]}" "${b[1]}" <<'PY'
import sys
n=int(sys.argv[1]); a,b,ma,mb=map(float,sys.argv[2:6])
reps=-(-300000//n)
per=(b-a)/(4*(reps+1)*n)
print(f"ins/rec {per:.2f} miss/rec {(mb-ma)/(4*(reps+1)*n):.4f}")
PY
