#!/bin/bash
# pairs.sh NAME A_DIR B_DIR NPAIRS ROUNDS JOBS [CORE] : alternating pairs (A B, B A, ...) of the
# packed-record benchmark on all 17 streams; output in x87/out-NAME/{a,b}-K.txt
set -u
NAME=$1; A=$2; B=$3; N=$4; ROUNDS=$5; JOBS=$6; CORE=${7:-6}
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/x87/out-$NAME
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
V=/home/claude/projects/varcha-ws/varcha/target
I=/home/claude/projects/varcha-ws/varcha-c4/target/inputs-x87
ARGS="$V/inputs $ROUNDS 300000 $V/inputs-vector $V/inputs-legacy $I"
ENVS="VARCHA_BENCH_JOBS=$JOBS"
[ -n "${STREAMS:-}" ] && ENVS="$ENVS VARCHA_BENCH_STREAMS=$STREAMS"
for k in $(seq 1 $N); do
  if [ $((k % 2)) -eq 1 ]; then first=a; second=b; else first=b; second=a; fi
  for s in $first $second; do
    if [ $s = a ]; then bin=$A; else bin=$B; fi
    $R $s-$k $CORE -- env $ENVS $bin/varcha-inst-bench $ARGS || exit 1
  done
done
echo all-done
