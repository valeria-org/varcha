#!/bin/bash
# count.sh BIN JOB MODE INPUT [CORE] [P1 P2] -> instructions, cycles, branch misses per record (difference of P2 and P1 passes)
BIN=$1; JOB=$2; MODE=$3; IN=$4; CORE=${5:-3}; P1=${6:-10}; P2=${7:-40}
run() {
  SHAPES_COUNT=$JOB:$1 perf stat -x, -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u taskset -c $CORE $BIN $MODE $IN 2>&1 >/dev/null | grep -E "instructions|cycles|branch-misses" | cut -d, -f1 | tr '\n' ' '
}
recs=$(SHAPES_COUNT=$JOB:1 taskset -c $CORE $BIN $MODE $IN 2>&1 >/dev/null | grep records | awk '{print $2}')
[ -z "$recs" ] && recs=1000
a=($(run $P1)); b=($(run $P2))
python3 -c "
r=$recs; a=[${a[0]},${a[1]},${a[2]}]; b=[${b[0]},${b[1]},${b[2]}]
d=[(y-x)/($P2-$P1)/r for x,y in zip(a,b)]
print(f'$JOB $(basename $IN) records={r} instr={d[0]:.1f} cycles={d[1]:.1f} ipc={d[0]/d[1]:.2f} brmiss={d[2]:.3f}')
"
