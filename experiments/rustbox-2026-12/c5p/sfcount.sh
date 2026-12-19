#!/bin/bash
# icount.sh BIN STREAMS JOB : user instructions and branch misses per word
# of one job, from the difference of a 1-round and a 4-round run, pinned to
# P-core 5. Prints stream, instructions/word, branch-misses/word.
set -u
BIN=$1; STREAMS=$2; JOB=$3; W=${W:-200000}
DIR=/home/claude/projects/varcha-ws/varcha/target/a64-oracle/a64
declare -A N=( [backend]=147934 [isolated]=90536 [mixed]=454 [simd]=290 [sve]=888 [sme]=260 [inv-base]=13098 [inv-simd]=8647 [inv-sve]=14485 [inv-sme]=9611 )
for s in ${STREAMS//,/ }; do
  n=${N[$s]}
  reps=$(( (W + n - 1) / n )); [ $reps -lt 1 ] && reps=1
  vals=()
  for r in 1 4; do
    out=$(VARCHA_C5_STREAMS=$s VARCHA_C5_JOBS=$JOB taskset -c ${CORE:-5} perf stat -x, -e cpu_core/instructions/u,cpu_core/ld_blocks.store_forward/u $BIN $DIR $r $W 2>&1 >/dev/null | grep cpu_core)
    i=$(echo "$out" | grep instructions | cut -d, -f1); b=$(echo "$out" | grep store_forward | cut -d, -f1)
    vals+=($i $b)
  done
  python3 -c "
import sys
v=[float(x) for x in sys.argv[1:]]
n=$n; reps=$reps
w=3*(reps+1)*n
print(f'$s,$JOB,{(v[2]-v[0])/w:.1f},{(v[3]-v[1])/w:.3f}')" ${vals[@]}
done
