#!/bin/bash
# cyc.sh BIN MODE JOB ARG [PASSES] : cycles and instructions per record on core 3
BIN=$1; MODE=$2; JOB=$3; ARG=$4; P=${5:-200}
O=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7/cyc.out.$$
run() { SHAPES_COUNT=$JOB:$1 taskset -c 3 perf stat -x, -e cpu_core/cycles/u,cpu_core/instructions/u "$BIN" $MODE "$ARG" 2>&1 >$O | grep -v '^records'; }
a=$(run 0); b=$(run $P); n=$(tail -1 $O | cut -d, -f3); rm -f $O
python3 - "$a" "$b" "$n" "$P" <<'PY'
import sys
def parse(s):
    d={}
    for line in s.strip().splitlines():
        f=line.split(','); d[f[2].split('/')[1]]=float(f[0])
    return d
a,b=parse(sys.argv[1]),parse(sys.argv[2]); n=int(sys.argv[3]); p=int(sys.argv[4])
c=(b['cycles']-a['cycles'])/(n*p); i=(b['instructions']-a['instructions'])/(n*p)
print(f"cyc/rec {c:.2f} ins/rec {i:.2f} ipc {i/c:.2f}")
PY
