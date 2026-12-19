#!/bin/bash
# count.sh BIN MODE JOB ARG [CORE] [PASSES]
# Instructions (and branch misses, branches) per record of JOB over ARG
# (@FILE, @FILE:BYTES or a hex shape) from the shapes binary: the difference
# between PASSES passes and zero passes.
set -eu
BIN=$1; MODE=$2; JOB=$3; ARG=$4; CORE=${5:-3}; P=${6:-50}
if [ "$CORE" -ge 8 ]; then PMU=cpu_atom; else PMU=cpu_core; fi
EV="$PMU/instructions/u,$PMU/branch-misses/u,$PMU/branches/u"
run() {
  SHAPES_COUNT=$JOB:$1 taskset -c $CORE perf stat -x, -e $EV "$BIN" $MODE "$ARG" 2>&1 >/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7/count.out.$$ | grep -v '^records' 
}
a=$(run 0); b=$(run $P)
n=$(tail -1 /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7/count.out.$$ | cut -d, -f3)
rm -f /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7/count.out.$$
python3 - "$a" "$b" "$n" "$P" <<'PY'
import sys
def parse(s):
    d={}
    for line in s.strip().splitlines():
        f=line.split(',')
        d[f[2].split('/')[1]]=float(f[0])
    return d
a,b=parse(sys.argv[1]),parse(sys.argv[2]); n=int(sys.argv[3]); p=int(sys.argv[4])
r=lambda k:(b[k]-a[k])/(n*p)
print(f"ins/rec {r('instructions'):.2f} br/rec {r('branches'):.2f} miss/rec {r('branch-misses'):.4f} n={n}")
PY
