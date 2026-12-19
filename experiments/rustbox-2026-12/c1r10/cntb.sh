#!/bin/bash
# cntb.sh BIN JOB CORE STREAM... -> per-record instructions, cycles, branch misses in the bench binary (difference of 5 and 25 rounds, min of 3)
BIN=$1; JOB=$2; CORE=$3; shift 3
I=/home/claude/projects/varcha-ws/varcha/target
declare -A N=([mixed]=282 [backend]=103117 [cpp]=79790 [holdout]=120891 [sse]=357 [avx]=448 [evex]=465 [address16]=981 [arithmetic16]=511 [branch16]=344 [compiler16]=197 [address32]=981 [arithmetic32]=511 [branch32]=344 [compiler32]=258)
run1() { VARCHA_BENCH_JOBS=$JOB VARCHA_BENCH_STREAMS=$S1 perf stat -x, -e cpu_core/instructions/u,cpu_core/cycles/u,cpu_core/branch-misses/u taskset -c $CORE $BIN $I/inputs $1 300000 $I/inputs-vector $I/inputs-legacy 2>&1 >/dev/null | grep -E "instructions|cycles|branch-misses" | cut -d, -f1 | tr '\n' ' '; }
run() { for k in 1 2 3; do run1 $1; echo; done | sort -n | head -1; }
for S1 in "$@"; do
  n=${N[$S1]}; reps=$(( (300000 + n - 1) / n ))
  a=($(run 5)); b=($(run 25))
  python3 -c "
r=$n*($reps+1)*20; a=[${a[0]},${a[1]},${a[2]}]; b=[${b[0]},${b[1]},${b[2]}]
d=[(y-x)/r for x,y in zip(a,b)]
print(f'$JOB $S1 instr={d[0]:.1f} cycles={d[1]:.1f} ipc={d[0]/d[1]:.2f} brmiss={d[2]:.3f}')
"
done
