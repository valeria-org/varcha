#!/bin/bash
# pair.sh LABEL BIN_A BIN_B [ROUNDS] [MIN_WORDS]
# Paired alternating runs (A B, B A, A B) of two c5 builds on core 5.
# Honors VARCHA_C5_STREAMS / VARCHA_C5_JOBS from the environment.
set -u
LABEL=$1; A=$2; B=$3; R=${4:-5}; W=${5:-200000}
RUN=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/out
DIR=/home/claude/projects/varcha-ws/varcha/target/a64-oracle/a64
export MAXLOAD=${MAXLOAD:-80}
for k in 1 2 3; do
  if [ $((k % 2)) -eq 1 ]; then order="a b"; else order="b a"; fi
  for x in $order; do
    if [ $x = a ]; then bin=$A; else bin=$B; fi
    envs=()
    [ -n "${VARCHA_C5_STREAMS:-}" ] && envs+=("VARCHA_C5_STREAMS=$VARCHA_C5_STREAMS")
    [ -n "${VARCHA_C5_JOBS:-}" ] && envs+=("VARCHA_C5_JOBS=$VARCHA_C5_JOBS")
    $RUN c5p-$LABEL-$x$k 5 -- env "${envs[@]}" $bin $DIR $R $W
  done
done
python3 -I /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c5p/py/summ.py $OUT c5p-$LABEL
